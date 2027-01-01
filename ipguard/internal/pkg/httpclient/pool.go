// Package httpclient 提供共享 HTTP 客户端池。
// 代理配置失敗時直接返回錯誤，不會回退到直連，避免 IP 關聯風險。
package httpclient

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/moltskin/ai-browser/ipguard/internal/pkg/proxyutil"
)

const (
	defaultMaxIdleConns        = 100
	defaultMaxIdleConnsPerHost = 10
	defaultIdleConnTimeout     = 90 * time.Second
	defaultDialTimeout         = 5 * time.Second
	defaultTLSHandshakeTimeout = 5 * time.Second
	validatedHostTTL           = 30 * time.Second
)

// Options 定義共享 HTTP 客戶端的構建參數
type Options struct {
	ProxyURL              string
	Timeout               time.Duration
	ResponseHeaderTimeout time.Duration
	InsecureSkipVerify    bool
	ValidateResolvedIP    bool
	AllowPrivateHosts     bool

	MaxIdleConns        int
	MaxIdleConnsPerHost int
	MaxConnsPerHost     int
}

var sharedClients sync.Map

// GetClient 返回共享的 HTTP 客戶端實例
func GetClient(opts Options) (*http.Client, error) {
	key := buildClientKey(opts)
	if cached, ok := sharedClients.Load(key); ok {
		if client, ok := cached.(*http.Client); ok {
			return client, nil
		}
	}

	client, err := buildClient(opts)
	if err != nil {
		return nil, err
	}

	actual, _ := sharedClients.LoadOrStore(key, client)
	if c, ok := actual.(*http.Client); ok {
		if c != client {
			closeClientIdleConnections(client)
		}
		return c, nil
	}
	return client, nil
}

// EvictProxyClients 移除指定代理 URL 的共享客戶端並關閉閒置連線。
func EvictProxyClients(proxyURL string) {
	trimmed := strings.TrimSpace(proxyURL)
	if trimmed == "" {
		return
	}
	targets := map[string]bool{trimmed: true}
	if parsed, err := parseProxyURL(trimmed); err == nil && parsed != nil {
		targets[parsed.String()] = true
		if parsed.Scheme == "socks5h" {
			v5 := *parsed
			v5.Scheme = "socks5"
			targets[v5.String()] = true
		}
	}
	sharedClients.Range(func(k, v any) bool {
		key, ok := k.(clientKey)
		if !ok {
			return true
		}
		matched := targets[key.proxyURL]
		if !matched {
			if kp, err := parseProxyURL(key.proxyURL); err == nil && kp != nil && targets[kp.String()] {
				matched = true
			}
		}
		if !matched {
			return true
		}
		sharedClients.Delete(k)
		if client, ok := v.(*http.Client); ok {
			closeClientIdleConnections(client)
		}
		return true
	})
}

func closeClientIdleConnections(client *http.Client) {
	if client == nil || client.Transport == nil {
		return
	}
	switch rt := client.Transport.(type) {
	case *http.Transport:
		rt.CloseIdleConnections()
	case *validatedTransport:
		if tr, ok := rt.base.(*http.Transport); ok && tr != nil {
			tr.CloseIdleConnections()
		}
	default:
		client.CloseIdleConnections()
	}
}

func buildClient(opts Options) (*http.Client, error) {
	transport, err := buildTransport(opts)
	if err != nil {
		return nil, err
	}

	var rt http.RoundTripper = transport
	if opts.ValidateResolvedIP && !opts.AllowPrivateHosts && strings.TrimSpace(opts.ProxyURL) == "" {
		baseDialer := &net.Dialer{Timeout: defaultDialTimeout}
		transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialValidatedPublicIP(ctx, baseDialer, network, address)
		}
		rt = newValidatedTransport(transport)
	}
	return &http.Client{
		Transport: rt,
		Timeout:   opts.Timeout,
	}, nil
}

func buildTransport(opts Options) (*http.Transport, error) {
	maxIdleConns := opts.MaxIdleConns
	if maxIdleConns <= 0 {
		maxIdleConns = defaultMaxIdleConns
	}
	maxIdleConnsPerHost := opts.MaxIdleConnsPerHost
	if maxIdleConnsPerHost <= 0 {
		maxIdleConnsPerHost = defaultMaxIdleConnsPerHost
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: defaultDialTimeout,
		}).DialContext,
		TLSHandshakeTimeout:   defaultTLSHandshakeTimeout,
		MaxIdleConns:          maxIdleConns,
		MaxIdleConnsPerHost:   maxIdleConnsPerHost,
		MaxConnsPerHost:       opts.MaxConnsPerHost,
		IdleConnTimeout:       defaultIdleConnTimeout,
		ResponseHeaderTimeout: opts.ResponseHeaderTimeout,
	}

	if opts.InsecureSkipVerify {
		return nil, fmt.Errorf("insecure_skip_verify is not allowed; install a trusted certificate instead")
	}

	parsed, err := parseProxyURL(opts.ProxyURL)
	if err != nil {
		return nil, err
	}
	if parsed == nil {
		return transport, nil
	}

	if err := proxyutil.ConfigureTransportProxy(transport, parsed); err != nil {
		return nil, err
	}

	return transport, nil
}

// parseProxyURL 解析代理 URL：socks5 自動升級為 socks5h。
func parseProxyURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme: %s", u.Scheme)
	}
	if u.Scheme == "socks5" {
		u.Scheme = "socks5h"
	}
	return u, nil
}

type clientKey struct {
	proxyURL              string
	timeout               time.Duration
	responseHeaderTimeout time.Duration
	insecureSkipVerify    bool
	validateResolvedIP    bool
	allowPrivateHosts     bool
	maxIdleConns          int
	maxIdleConnsPerHost   int
	maxConnsPerHost       int
}

func buildClientKey(opts Options) clientKey {
	return clientKey{
		proxyURL:              strings.TrimSpace(opts.ProxyURL),
		timeout:               opts.Timeout,
		responseHeaderTimeout: opts.ResponseHeaderTimeout,
		insecureSkipVerify:    opts.InsecureSkipVerify,
		validateResolvedIP:    opts.ValidateResolvedIP,
		allowPrivateHosts:     opts.AllowPrivateHosts,
		maxIdleConns:          opts.MaxIdleConns,
		maxIdleConnsPerHost:   opts.MaxIdleConnsPerHost,
		maxConnsPerHost:       opts.MaxConnsPerHost,
	}
}

type validatedTransport struct {
	base           http.RoundTripper
	validatedHosts sync.Map
	now            func() time.Time
}

func newValidatedTransport(base http.RoundTripper) *validatedTransport {
	return &validatedTransport{base: base, now: time.Now}
}

func (t *validatedTransport) isValidatedHost(host string, now time.Time) bool {
	if t == nil {
		return false
	}
	raw, ok := t.validatedHosts.Load(host)
	if !ok {
		return false
	}
	expireAt, ok := raw.(time.Time)
	if !ok {
		t.validatedHosts.Delete(host)
		return false
	}
	if now.Before(expireAt) {
		return true
	}
	t.validatedHosts.Delete(host)
	return false
}

func (t *validatedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req != nil && req.URL != nil {
		host := strings.ToLower(strings.TrimSpace(req.URL.Hostname()))
		if host != "" {
			now := time.Now()
			if t != nil && t.now != nil {
				now = t.now()
			}
			if !t.isValidatedHost(host, now) {
				if err := ValidateResolvedIP(host); err != nil {
					return nil, err
				}
				t.validatedHosts.Store(host, now.Add(validatedHostTTL))
			}
		}
	}
	if t == nil || t.base == nil {
		return nil, fmt.Errorf("validated transport base is nil")
	}
	return t.base.RoundTrip(req)
}

var disallowedIPv4Prefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func isDisallowedAddr(ip net.IP) bool {
	if len(ip) == 0 {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	if addr.Is4() {
		for _, pfx := range disallowedIPv4Prefixes {
			if pfx.Contains(addr) {
				return true
			}
		}
	}
	return false
}

func resolveValidatedPublicIPs(ctx context.Context, host string) ([]net.IP, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("dns resolution failed: %w", err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("dns resolution failed: no addresses for %s", host)
	}
	for _, ip := range ips {
		if isDisallowedAddr(ip) {
			return nil, fmt.Errorf("resolved ip %s is not allowed", ip.String())
		}
	}
	return ips, nil
}

func dialValidatedPublicIP(ctx context.Context, dialer *net.Dialer, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	ips, err := resolveValidatedPublicIPs(resolveCtx, host)
	cancel()
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ip := range ips {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

// ValidateResolvedIP 驗證 DNS 解析後的 IP 位址是否安全（防 DNS Rebinding 與 CGNAT/內網探測）。
func ValidateResolvedIP(host string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := resolveValidatedPublicIPs(ctx, host)
	return err
}

package ipacceptance

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/moltskin/ai-browser/ipguard/internal/pkg/proxyutil"
)

// BrowserBridge adapts the existing proxy transports to Chrome's loopback
// HTTP CONNECT interface. The candidate is fixed for this process lifetime.
func BrowserBridge(ctx context.Context, w Work) (string, func(), error) {
	return browserBridge(ctx, w, nil)
}

type bufferReaderConn struct {
	io.Reader
	net.Conn
}

func (b bufferReaderConn) Read(p []byte) (int, error) {
	return b.Reader.Read(p)
}

func browserBridge(ctx context.Context, w Work, failed func(string, error)) (string, func(), error) {
	if err := w.Endpoint.Validate(); err != nil {
		return "", nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	var connections sync.Map
	// Smooth bursty browser multi-tab CONNECT storms against supplier 3proxy gateways:
	// allow up to 16 concurrent upstream dials with a 50 dials/sec pacing gate after a 10-dial burst.
	dialSem := make(chan struct{}, 16)
	var paceMu sync.Mutex
	var nextDial time.Time
	const dialInterval = 20 * time.Millisecond
	burstRemaining := 10

	acquireBridgeDial := func(dialCtx context.Context) error {
		select {
		case dialSem <- struct{}{}:
		case <-dialCtx.Done():
			return dialCtx.Err()
		}
		var wait time.Duration
		paceMu.Lock()
		now := time.Now()
		if burstRemaining > 0 {
			burstRemaining--
			if nextDial.Before(now) {
				nextDial = now
			}
		} else if nextDial.After(now) {
			wait = nextDial.Sub(now)
			nextDial = nextDial.Add(dialInterval)
		} else {
			nextDial = now.Add(dialInterval)
		}
		paceMu.Unlock()
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-dialCtx.Done():
				timer.Stop()
				<-dialSem
				return dialCtx.Err()
			}
		}
		return nil
	}

	server := &http.Server{ReadHeaderTimeout: 5 * time.Second}
	server.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		host, port, e := net.SplitHostPort(r.Host)
		if e != nil || port != "443" || r.Method != http.MethodConnect || !browserHost(host) {
			http.Error(rw, "target refused", http.StatusForbidden)
			return
		}
		dialCtx, cancelDial := context.WithTimeout(r.Context(), 10*time.Second)
		stopParent := context.AfterFunc(ctx, cancelDial)
		if e := acquireBridgeDial(dialCtx); e != nil {
			stopParent()
			cancelDial()
			http.Error(rw, "candidate connection cancelled", http.StatusBadGateway)
			return
		}
		upstream, e := candidateDial(dialCtx, w.Endpoint, r.Host)
		<-dialSem
		stopParent()
		cancelDial()
		if e != nil {
			if failed != nil {
				failed(host, e)
			}
			http.Error(rw, "candidate connection failed", http.StatusBadGateway)
			return
		}
		h, ok := rw.(http.Hijacker)
		if !ok {
			_ = upstream.Close()
			http.Error(rw, "tunnel unavailable", 500)
			return
		}
		downstream, buffer, e := h.Hijack()
		if e != nil {
			_ = upstream.Close()
			return
		}
		connections.Store(upstream, true)
		connections.Store(downstream, true)
		defer func() {
			_ = upstream.Close()
			_ = downstream.Close()
			connections.Delete(upstream)
			connections.Delete(downstream)
		}()
		if _, e = buffer.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
			return
		}
		if buffer.Flush() != nil {
			return
		}
		relay(bufferReaderConn{Reader: buffer, Conn: downstream}, upstream, 25*time.Second)
	})
	stop := func() {
		_ = server.Close()
		connections.Range(func(k, v any) bool {
			if conn, ok := k.(net.Conn); ok {
				_ = conn.Close()
			}
			return true
		})
	}
	go func() { _ = server.Serve(listener) }()
	return "http://" + listener.Addr().String(), stop, nil
}

// relay copies both ways until either side closes or the tunnel as a whole has
// been silent for idle. A download is one-way traffic, not an idle connection.
func relay(downstream, upstream net.Conn, idle time.Duration) {
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	pipe := func(dst, src net.Conn) {
		buf := make([]byte, 32*1024)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idle))
			n, rErr := src.Read(buf)
			if n > 0 {
				lastActive.Store(time.Now().UnixNano())
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
				if _, wErr := dst.Write(buf[:n]); wErr != nil {
					return
				}
			}
			if rErr != nil {
				var netErr net.Error
				if errors.As(rErr, &netErr) && netErr.Timeout() && time.Since(time.Unix(0, lastActive.Load())) < idle {
					continue
				}
				return
			}
		}
	}
	done := make(chan struct{})
	go func() { pipe(upstream, downstream); _ = upstream.Close(); close(done) }()
	pipe(downstream, upstream)
	_ = downstream.Close()
	<-done
}

func isGoogleInternationalHost(host string) bool {
	// Matches google.<tld>, www.google.<tld>, consent.google.<tld>, scholar.google.<tld>, ipv4/ipv6.google.<tld>
	// where <tld> is com, <cc> (2 letters), co.<cc>, or com.<cc>, never allowing attacker suffixes.
	for _, prefix := range []string{"www.google.", "consent.google.", "scholar.google.", "ipv4.google.", "ipv6.google.", "accounts.google.", "policies.google.", "apis.google.", "clients1.google.", "google."} {
		if strings.HasPrefix(host, prefix) {
			tld := strings.TrimPrefix(host, prefix)
			if tld == "com" || (len(tld) == 2 && isLowerAlpha(tld)) {
				return true
			}
			if (strings.HasPrefix(tld, "co.") && len(tld) == 5 && isLowerAlpha(tld[3:])) ||
				(strings.HasPrefix(tld, "com.") && len(tld) == 6 && isLowerAlpha(tld[4:])) {
				return true
			}
			return false
		}
	}
	return false
}

func isLowerAlpha(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return len(s) > 0
}

func browserHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil && !PublicIP(addr.String()) {
		return false
	}
	if host == "checkout.stripe.dev" || isGoogleInternationalHost(host) {
		return true
	}
	for _, root := range browserSpecAllowedRoots() {
		if host == root || strings.HasSuffix(host, "."+root) {
			return true
		}
	}
	for _, root := range []string{
		"gstatic.com", "googleusercontent.com", "googleapis.com",
		"stripe.com", "stripe.network", "stripecdn.com", "stripeassets.com",
		"api.ipify.org", "iprisk.top", "cloudflare-cn.com",
		"api.myip.la", "get.geojs.io", "ipv4.surfsharkdns.com", "u.fastly-analytics.com",
		"challenges.cloudflare.com", "one.one.one.one",
		"hcaptcha.com", "arkoselabs.com", "funcaptcha.com", "captcha-delivery.com", "datadome.co",
	} {
		if host == root || strings.HasSuffix(host, "."+root) {
			return true
		}
	}
	return false
}

// proxyDialError preserves controlled failure facts, never proxy credentials or
// arbitrary transport strings. Its cause remains available to errors.Is/As.
type proxyDialError struct {
	diagnostic Diagnostic
	cause      error
}

func (e *proxyDialError) Error() string { return e.diagnostic.Reason }
func (e *proxyDialError) Unwrap() error { return e.cause }

func proxyFailure(stage string, err error) error {
	return &proxyDialError{Diagnostic{Stage: stage, State: "fail", Reason: transportErrorCode(err)}, err}
}

func proxyDiagnostic(err error) Diagnostic {
	var failure *proxyDialError
	if errors.As(err, &failure) {
		return failure.diagnostic
	}
	return Diagnostic{Stage: "proxy_connect", State: "fail", Reason: transportErrorCode(err)}
}

func candidateDial(ctx context.Context, p Endpoint, target string) (net.Conn, error) {
	if p.Protocol == "socks5" || p.Protocol == "socks5h" {
		t := &http.Transport{}
		u, _ := url.Parse(proxyURLForEndpoint(p))
		if err := proxyutil.ConfigureTransportProxy(t, u); err != nil {
			return nil, err
		}
		conn, err := t.DialContext(ctx, "tcp", target)
		if err != nil {
			stage := "proxy_socks_connect"
			var op *net.OpError
			if errors.As(err, &op) && op.Op == "dial" {
				stage = "proxy_tcp_connect"
			}
			return nil, proxyFailure(stage, err)
		}
		return conn, nil
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(p.Host, itoa(p.Port)))
	if err != nil {
		return nil, proxyFailure("proxy_tcp_connect", err)
	}
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	if p.Protocol == "https" {
		secure := tls.Client(conn, &tls.Config{ServerName: p.Host, MinVersion: tls.VersionTLS12})
		if err = secure.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, proxyFailure("proxy_tls", err)
		}
		conn = secure
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: target}, Host: target, Header: make(http.Header)}
	if p.Username != "" {
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(p.Username+":"+p.Password)))
	}
	if err = req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, proxyFailure("proxy_connect_write", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		_ = conn.Close()
		return nil, proxyFailure("proxy_connect_response", err)
	}
	if resp.StatusCode != 200 {
		_ = resp.Body.Close()
		_ = conn.Close()
		reason := "proxy_connect_http_error"
		if resp.StatusCode == http.StatusProxyAuthRequired {
			reason = "proxy_authentication_required"
		}
		httpStatus := resp.StatusCode
		if httpStatus < 0 || httpStatus > 599 {
			httpStatus = 0
		}
		return nil, &proxyDialError{Diagnostic{Stage: "proxy_connect_response", State: "fail", Reason: reason, HTTPStatus: httpStatus}, ErrUnavailable}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

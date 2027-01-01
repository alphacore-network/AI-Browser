package httpclient

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDirectClientBlocksPrivateAndLoopbackResolution(t *testing.T) {
	client, err := buildClient(Options{
		ProxyURL:           "",
		Timeout:            2 * time.Second,
		ValidateResolvedIP: true,
	})
	if err != nil {
		t.Fatalf("buildClient direct failed: %v", err)
	}
	if _, ok := client.Transport.(*validatedTransport); !ok {
		t.Fatalf("expected direct client with ValidateResolvedIP to use *validatedTransport, got %T", client.Transport)
	}

	for _, target := range []string{
		"http://127.0.0.1:8080/probe",
		"http://10.0.0.1:8080/probe",
		"http://192.168.1.1:8080/probe",
		"http://100.64.0.1:8080/probe",
		"http://100.127.255.254:8080/probe",
		"http://[::ffff:127.0.0.1]:8080/probe",
		"http://[fd00::1]:8080/probe",
		"http://localhost:8080/probe",
	} {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "is not allowed") {
			t.Fatalf("expected direct request to %s to be blocked by local IP validation, got err=%v", target, err)
		}
	}

	// Verify CGNAT / reserved / IPv4-mapped addresses are blocked by isDisallowedAddr directly
	for _, rawIP := range []string{
		"100.64.0.1", "100.100.100.100", "198.18.0.1", "192.0.2.1", "240.0.0.1",
		"::1", "fe80::1", "fc00::1", "::ffff:10.0.0.1", "::ffff:100.64.0.1",
	} {
		ip := net.ParseIP(rawIP)
		if ip == nil {
			t.Fatalf("parse %s failed", rawIP)
		}
		if !isDisallowedAddr(ip) {
			t.Fatalf("expected isDisallowedAddr(%s) == true", rawIP)
		}
	}
	for _, publicIP := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		ip := net.ParseIP(publicIP)
		if ip == nil {
			t.Fatalf("parse %s failed", publicIP)
		}
		if isDisallowedAddr(ip) {
			t.Fatalf("expected public IP %s to be allowed", publicIP)
		}
	}
}

func TestProxyClientSkipsLocalDNSPreResolution(t *testing.T) {
	// 1. Verify socks5h://8.8.8.8:1080 does NOT wrap validatedTransport and never triggers local DNS/IP block.
	socksClient, err := GetClient(Options{
		ProxyURL:           "socks5h://8.8.8.8:1080",
		Timeout:            500 * time.Millisecond,
		ValidateResolvedIP: true,
	})
	if err != nil {
		t.Fatalf("GetClient socks5h failed: %v", err)
	}
	defer EvictProxyClients("socks5h://8.8.8.8:1080")

	if _, isValidated := socksClient.Transport.(*validatedTransport); isValidated {
		t.Fatal("proxy client must not wrap transport with local validatedTransport")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel before dial so no external network packet is needed; local DNS check would run before dial if wrapped
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1/cdn-cgi/trace", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := socksClient.Do(req)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil && (strings.Contains(err.Error(), "is not allowed") || strings.Contains(err.Error(), "dns resolution failed")) {
		t.Fatalf("proxy client triggered local DNS validation error: %v", err)
	}

	// 2. Verify a domain unresolvable on the Worker host reaches the proxy tunnel without local DNS failure.
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "proxied-ok:"+r.URL.Host)
	}))
	defer proxySrv.Close()

	httpProxyClient, err := buildClient(Options{
		ProxyURL:           proxySrv.URL,
		Timeout:            2 * time.Second,
		ValidateResolvedIP: true,
	})
	if err != nil {
		t.Fatalf("buildClient http proxy failed: %v", err)
	}
	proxyReq, err := http.NewRequest(http.MethodGet, "http://unresolvable-on-worker-host.invalid/check", nil)
	if err != nil {
		t.Fatal(err)
	}
	proxyResp, err := httpProxyClient.Do(proxyReq)
	if err != nil {
		t.Fatalf("proxy request failed due to local DNS pre-resolution: %v", err)
	}
	body, _ := io.ReadAll(proxyResp.Body)
	_ = proxyResp.Body.Close()
	if proxyHits.Load() != 1 || string(body) != "proxied-ok:unresolvable-on-worker-host.invalid" {
		t.Fatalf("expected request to traverse proxy without local DNS lookup, hits=%d body=%q", proxyHits.Load(), string(body))
	}
}

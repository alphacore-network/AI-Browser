package ipacceptance

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTimeRequestExcludesConnectionSetup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer srv.Close()
	const setup = 400 * time.Millisecond
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		time.Sleep(setup)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}}
	ctx, sinceSent := timeRequest(context.Background())
	if _, status, _, err := fetchText(ctx, client, srv.URL, nil, 16); err != nil || status != http.StatusNoContent {
		t.Fatalf("status=%d err=%v", status, err)
	}
	if ms := sinceSent(); ms >= setup.Milliseconds() {
		t.Fatalf("connection setup counted as latency: %dms", ms)
	}
}

func TestDirectLookupFillsMissingASNFromSecondSource(t *testing.T) {
	r := Runner{Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
		return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
			body := `{"isp":{"asn":"AS0"},"location":{"country_code":"ZA"}}`
			if req.URL.Hostname() == "ipwho.is" {
				body = `{"success":true,"country_code":"US","connection":{"asn":32043}}`
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})}, nil
	}}
	if cc, asn := r.lookupDirectCountryASN(context.Background(), "8.8.8.8"); cc != "ZA" || asn != 32043 {
		t.Fatalf("got %s AS%d", cc, asn)
	}
}

func TestTunnelOverheadSubtractsOneEntryRoundTrip(t *testing.T) {
	r := Runner{
		EntryRTTProbe: func(context.Context, Endpoint) (int64, bool) { return 100, true },
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				body := ""
				if req.URL.Hostname() == "one.one.one.one" {
					time.Sleep(180 * time.Millisecond)
					body = "loc=US\ncolo=IAD\n"
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})}, nil
		},
	}
	_, attrs := r.probeTunnelNetprobe(context.Background(), Work{Address: "8.8.8.8", CountryCode: "US", Endpoint: Endpoint{Protocol: "socks5h", Host: "1.2.3.4", Port: 1080}})
	if attrs == nil || attrs.TunnelOverheadMS == nil || *attrs.TunnelOverheadMS < 80 || *attrs.TunnelOverheadMS > 150 {
		t.Fatalf("expected about 80ms of overhead: %+v", attrs)
	}
}

func TestTunnelOverheadIgnoresOneSlowSample(t *testing.T) {
	calls := 0
	r := Runner{
		EntryRTTProbe: func(context.Context, Endpoint) (int64, bool) { return 5, true },
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				body := ""
				if req.URL.Hostname() == "one.one.one.one" {
					if calls++; calls == 1 {
						time.Sleep(300 * time.Millisecond)
					}
					body = "loc=US\ncolo=IAD\n"
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})}, nil
		},
	}
	c, attrs := r.probeTunnelNetprobe(context.Background(), Work{Address: "8.8.8.8", CountryCode: "US", Endpoint: Endpoint{Protocol: "socks5h", Host: "1.2.3.4", Port: 1080}})
	if c.State != "pass" || attrs == nil || attrs.TunnelChainRisk == nil || *attrs.TunnelChainRisk {
		t.Fatalf("one slow sample flagged the tunnel: %+v", c)
	}
}

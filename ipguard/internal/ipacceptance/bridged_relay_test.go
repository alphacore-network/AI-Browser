package ipacceptance

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestBridgedRelayPersistenceAndManagedBridgePortConstruction(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	// 1. Client-supplied Endpoint.Managed=true MUST still be rejected even when loopback allowlist is enabled.
	t.Setenv("IPGUARD_ALLOW_MANAGED_LOOPBACK", "true")
	clientManaged := ImportItem{
		Address:      "8.8.8.8",
		CountryCode:  "US",
		ExternalID:   "proxy-1",
		BridgedRelay: true,
		Endpoint:     &Endpoint{Managed: true, Protocol: "http", Host: "127.0.0.1", Port: 18080},
	}
	if err := clientManaged.Validate(); err != ErrInvalid {
		t.Fatalf("expected client-supplied Endpoint.Managed=true to return ErrInvalid, got %v", err)
	}

	// 2. ManagedBridgePort requires IPGUARD_ALLOW_MANAGED_LOOPBACK == "true".
	t.Setenv("IPGUARD_ALLOW_MANAGED_LOOPBACK", "false")
	bridgeItem := ImportItem{
		Address:           "8.8.8.8",
		Label:             "bridge-node",
		Supplier:          "moltskin",
		CountryCode:       "US",
		Batch:             "b1",
		ExternalID:        "proxy-ext-1",
		BridgedRelay:      true,
		ManagedBridgePort: 18080,
	}
	if err := bridgeItem.Validate(); err != ErrInvalid {
		t.Fatalf("expected ManagedBridgePort without IPGUARD_ALLOW_MANAGED_LOOPBACK=true to fail, got %v", err)
	}

	// 3. With IPGUARD_ALLOW_MANAGED_LOOPBACK=true, server constructs Managed=true 127.0.0.1:<port> endpoint
	// and persists BridgedRelay & ExternalID through Candidate -> Claim() -> Work.
	t.Setenv("IPGUARD_ALLOW_MANAGED_LOOPBACK", "true")
	if err := bridgeItem.Validate(); err != nil {
		t.Fatalf("expected valid ManagedBridgePort import item, got %v", err)
	}
	batch, err := svc.ImportAndCreate(ctx, []ImportItem{bridgeItem}, "bridged-batch-1", 1, "full")
	if err != nil {
		t.Fatalf("ImportAndCreate failed: %v", err)
	}
	if len(batch.Runs) != 1 || batch.Runs[0].Candidate == nil || !batch.Runs[0].Candidate.BridgedRelay {
		t.Fatalf("expected BridgedRelay=true on batch run candidate snapshot, got %+v", batch.Runs)
	}

	cands, err := svc.Candidates(ctx)
	if err != nil || len(cands) != 1 || !cands[0].BridgedRelay || cands[0].ExternalID != "proxy-ext-1" {
		t.Fatalf("expected persisted BridgedRelay & ExternalID on candidate, got %+v (err=%v)", cands, err)
	}

	work, err := svc.Claim(ctx)
	if err != nil || work == nil {
		t.Fatalf("Claim failed: %v (work=%+v)", err, work)
	}
	if !work.BridgedRelay || work.ExternalID != "proxy-ext-1" {
		t.Fatalf("expected Claim() to copy BridgedRelay and ExternalID, got %+v", work)
	}
	if !work.Endpoint.Managed || work.Endpoint.Protocol != "http" || work.Endpoint.Host != "127.0.0.1" || work.Endpoint.Port != 18080 {
		t.Fatalf("expected server-constructed managed loopback endpoint, got %+v", work.Endpoint)
	}
}

func TestBridgedRelayDowngradesTunnelNetprobeToAdvisory(t *testing.T) {
	r := Runner{
		EntryRTTProbe: func(_ context.Context, _ Endpoint) (int64, bool) {
			return 5, true
		},
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				hdr := make(http.Header)
				body := ""
				switch req.URL.Hostname() {
				case "one.one.one.one":
					time.Sleep(240 * time.Millisecond) // would normally trigger chained_tunnel_latency_anomaly
					body = "ip=73.15.20.1\nloc=US\ncolo=IAD\n"
				case "www.redditstatic.com":
					hdr.Set("X-Served-By", "cache-iad-kiad70001-IAD")
				case "d1.awsstatic.com":
					hdr.Set("X-Amz-Cf-Pop", "SEA53-P2")
				}
				return &http.Response{StatusCode: 200, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}, nil
		},
	}

	ch, attrs := r.probeTunnelNetprobe(context.Background(), Work{
		Address:      "73.15.20.1",
		CountryCode:  "US",
		BridgedRelay: true,
		Endpoint:     Endpoint{Protocol: "http", Host: "127.0.0.1", Port: 18080, Managed: true},
	})
	if ch.State != "pass" {
		t.Fatalf("expected tunnel_netprobe State=pass for BridgedRelay, got %+v", ch)
	}
	if ch.Reason == "chained_tunnel_latency_anomaly" || ch.Reason != "" {
		t.Fatalf("expected no chained_tunnel_latency_anomaly penalty for BridgedRelay, got %+v", ch)
	}
	if !strings.Contains(ch.Evidence, "advisory=true; bridged_relay=true") {
		t.Fatalf("expected advisory=true; bridged_relay=true in Evidence, got %q", ch.Evidence)
	}
	if attrs != nil && attrs.TunnelChainRisk != nil && *attrs.TunnelChainRisk {
		t.Fatalf("expected TunnelChainRisk not flagged true for BridgedRelay, got %+v", attrs)
	}

	// Also verify applyBridgedRelayAdvisory in runner.go normalizes any pre-built check/attrs.
	checks := []Check{{
		Name:     "tunnel_netprobe",
		State:    "review",
		Reason:   "chained_tunnel_latency_anomaly",
		Evidence: "cdn_colos=[CF:IAD] overhead_ms=260 chain_risk=true",
	}}
	riskTrue := true
	testAttrs := &IPAttributes{TunnelChainRisk: &riskTrue}
	applyBridgedRelayAdvisory(Work{BridgedRelay: true}, checks, testAttrs)
	if checks[0].State != "pass" || checks[0].Reason != "" || !strings.Contains(checks[0].Evidence, "advisory=true; bridged_relay=true") {
		t.Fatalf("applyBridgedRelayAdvisory did not downgrade check: %+v", checks[0])
	}
	if *testAttrs.TunnelChainRisk {
		t.Fatalf("applyBridgedRelayAdvisory left TunnelChainRisk=true")
	}
}

func TestReputationBrowserEnvAllowlist(t *testing.T) {
	allowedVars := map[string]string{
		"MOLTSKIN_CHROMIUM_BINARY":     "/opt/moltskin/Chromium",
		"MOLTSKIN_DATA_DIR":            "/tmp/moltskin-data",
		"MOLTSKIN_KEY_BACKEND":         "file",
		"MOLTSKIN_PORT":                "8000",
		"MOLTSKIN_INTERNAL_TOKEN":      "probe-slot-token",
		"PYTHONPATH":                   "/app",
		"VIRTUAL_ENV":                  "/app/.venv",
		"IPGUARD_PROBE_BASE_URLS_JSON": `{"claude_web":"http://127.0.0.1:9999"}`,
		"DYLD_LIBRARY_PATH":            "/usr/local/lib",
		"LD_LIBRARY_PATH":              "/usr/lib",
	}
	excludedVars := map[string]string{
		"IPGUARD_ADMIN_TOKEN":     "secret-admin-token-0123456789abcdef",
		"IPGUARD_WORKER_TOKEN":    "secret-worker-token-0123456789abcdef",
		"IPGUARD_ENCRYPTION_KEY":  "secret-enc-key-0123456789abcdef01",
		"IPGUARD_FINGERPRINT_KEY": "secret-fp-key-0123456789abcdef012",
	}

	for k, v := range allowedVars {
		t.Setenv(k, v)
	}
	for k, v := range excludedVars {
		t.Setenv(k, v)
	}

	env := reputationBrowserEnv()
	got := make(map[string]string, len(env))
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			got[k] = v
		}
	}

	for k, want := range allowedVars {
		if got[k] != want {
			t.Errorf("expected allowlisted env %s=%q, got %q", k, want, got[k])
		}
	}
	for k := range excludedVars {
		if _, present := got[k]; present {
			t.Errorf("secret env %s must NOT be passed to reputationBrowserEnv()", k)
		}
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moltskin/ai-browser/ipguard/internal/ipacceptance"
)

const testToken = "worker-token-0123456789abcdef0123456789"

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestValidateServerConfigAndLoopbackGuard(t *testing.T) {
	validToken := "admin-token-0123456789abcdef0123456789"
	shortSecret := "short-secret-must-not-echo"

	// 1. Default mode (!allowInsecure): empty and <32-char tokens MUST fail without echoing token value.
	if err := validateServerConfig("127.0.0.1:8080", "", false); err == nil {
		t.Fatal("expected empty adminToken to be rejected when allowInsecure=false")
	}
	if err := validateServerConfig("127.0.0.1:8080", shortSecret, false); err == nil {
		t.Fatal("expected <32-char adminToken to be rejected")
	} else if strings.Contains(err.Error(), shortSecret) {
		t.Fatalf("validateServerConfig leaked short token value in error: %v", err)
	}
	if err := validateServerConfig(":8080", validToken, false); err != nil {
		t.Fatalf("expected >=32-char adminToken to be accepted on :8080, got %v", err)
	}

	// 2. allowInsecure=true: permitted ONLY on strict loopback addresses (127.0.0.1, ::1, localhost).
	for _, loopAddr := range []string{"127.0.0.1:8080", "[::1]:8080", "localhost:8080"} {
		if err := validateServerConfig(loopAddr, "", true); err != nil {
			t.Fatalf("expected allowInsecure=true on %s to be permitted, got %v", loopAddr, err)
		}
	}
	for _, nonLoop := range []string{":8080", "0.0.0.0:8080", "[::]:8080", "192.168.1.10:8080", "8.8.8.8:8080", "invalid-addr"} {
		if err := validateServerConfig(nonLoop, "", true); err == nil {
			t.Fatalf("expected allowInsecure=true on non-loopback %q to be rejected", nonLoop)
		}
	}
	// Even under allowInsecure=true on loopback, a non-empty weak token (<32 chars) must be rejected without echoing it.
	if err := validateServerConfig("127.0.0.1:8080", shortSecret, true); err == nil || strings.Contains(err.Error(), shortSecret) {
		t.Fatalf("expected weak non-empty token on loopback to fail cleanly, got %v", err)
	}

	// 3. Default envOr fallback check for listen flag
	t.Setenv("IPGUARD_LISTEN", "")
	if got := envOr("IPGUARD_LISTEN", "127.0.0.1:0"); got != "127.0.0.1:0" {
		t.Fatalf("expected default listen fallback 127.0.0.1:0, got %s", got)
	}
}

func TestServeStopsWhenContextIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, "127.0.0.1:0", http.NotFoundHandler()) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server ignored the shutdown signal")
	}
}

func TestExampleSecretsAreRejected(t *testing.T) {
	keys := []string{"IPGUARD_ADMIN_TOKEN", "IPGUARD_WORKER_TOKEN", "IPGUARD_ENCRYPTION_KEY", "IPGUARD_FINGERPRINT_KEY"}
	for _, key := range keys {
		t.Setenv(key, "real-secret-0123456789abcdef0123456789")
	}
	if err := rejectExampleSecrets(); err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "change-me-0123456789abcdef0123456789")
			if err := rejectExampleSecrets(); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("example value accepted: %v", err)
			}
		})
	}
}

func TestValidateAPIToken(t *testing.T) {
	admin, worker, own := strings.Repeat("a", 32), strings.Repeat("w", 32), strings.Repeat("x", 32)
	for token, valid := range map[string]bool{"": true, own: true, "short": false, admin: false, worker: false} {
		if err := validateAPIToken(token, admin, worker); (err == nil) != valid {
			t.Errorf("%q: %v", token, err)
		}
	}
}

func TestBuildRunnerFromEnvRequiresAbsBrowserHelper(t *testing.T) {
	t.Setenv("IPGUARD_BROWSER_HELPER", "relative/path/probe.py")
	if _, err := buildRunnerFromEnv(); err == nil {
		t.Fatal("expected relative IPGUARD_BROWSER_HELPER to be rejected")
	}

	absHelper := filepath.Join(t.TempDir(), "ipguard_probe_runner.py")
	t.Setenv("IPGUARD_BROWSER_HELPER", absHelper)
	t.Setenv("IPGUARD_PYTHON", "/usr/bin/python3")
	runner, err := buildRunnerFromEnv()
	if err != nil {
		t.Fatalf("expected absolute IPGUARD_BROWSER_HELPER to succeed, got %v", err)
	}
	if len(runner.BrowserCommand) != 2 || runner.BrowserCommand[0] != "/usr/bin/python3" || runner.BrowserCommand[1] != absHelper {
		t.Fatalf("unexpected BrowserCommand: %+v", runner.BrowserCommand)
	}
}

func TestModeBothStartupHealthAndShutdown(t *testing.T) {
	adminToken := strings.Repeat("a", 64)
	workerToken := strings.Repeat("w", 64)
	fpKey := strings.Repeat("f", 64)
	encKey := hex.EncodeToString(bytes.Repeat([]byte{0x42}, 32))

	t.Setenv("IPGUARD_ADMIN_TOKEN", adminToken)
	t.Setenv("IPGUARD_WORKER_TOKEN", workerToken)
	t.Setenv("IPGUARD_FINGERPRINT_KEY", fpKey)
	t.Setenv("IPGUARD_ENCRYPTION_KEY", encKey)
	t.Setenv("IPGUARD_WORKER_CONCURRENCY", "2")
	t.Setenv("IPGUARD_ALLOW_INSECURE_ADMIN", "")
	t.Setenv("IPGUARD_BROWSER_HELPER", "")

	dbPath := filepath.Join(t.TempDir(), "ipguard.db")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var readyBuf syncBuffer
	done := make(chan error, 1)
	go func() {
		done <- startServerAndWorker(ctx, "both", "127.0.0.1:0", dbPath, false, &readyBuf)
	}()

	var listenAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		out := readyBuf.String()
		if line, _, ok := strings.Cut(out, "\n"); ok && strings.HasPrefix(line, "IPGUARD_READY listen=") {
			listenAddr = strings.TrimPrefix(line, "IPGUARD_READY listen=")
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if listenAddr == "" {
		cancel()
		t.Fatalf("did not receive IPGUARD_READY line; got %q", readyBuf.String())
	}

	resp, err := http.Get("http://" + listenAddr + "/health")
	if err != nil {
		cancel()
		t.Fatalf("health GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"available":true`) {
		cancel()
		t.Fatalf("unexpected health response: %d %s", resp.StatusCode, string(body))
	}

	// Verify admin auth works on /api/v1/ip-inventory/info
	req, _ := http.NewRequest(http.MethodGet, "http://"+listenAddr+"/api/v1/ip-inventory/info", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	infoResp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("info GET failed: %v", err)
	}
	_ = infoResp.Body.Close()
	if infoResp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("expected 200 on authenticated info endpoint, got %d", infoResp.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("startServerAndWorker returned error on shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("startServerAndWorker did not shut down within 10s")
	}
}

func testClient(t *testing.T, handler http.HandlerFunc) client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Errorf("%s sent without the worker token", r.URL.Path)
		}
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	return client{base: srv.URL, token: testToken, http: srv.Client()}
}

func TestPostTellsTemporaryFromRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		status    int
		body      string
		temporary bool
		ok        bool
	}{
		"success":         {200, `{"data":{"allowed":true}}`, false, true},
		"server restart":  {503, ``, true, false},
		"truncated reply": {200, `{"data":`, true, false},
		"empty reply":     {200, ``, true, false},
		"not json":        {200, `<html>`, false, false},
		"lease lost":      {409, `{"error":"x"}`, false, false},
		"bad token":       {401, ``, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			err := c.post(context.Background(), "/x", nil, nil)
			if (err == nil) != tc.ok || errors.Is(err, errWorkerAPITemporary) != tc.temporary {
				t.Fatalf("err=%v", err)
			}
		})
	}
	down := client{base: "http://127.0.0.1:1", http: http.DefaultClient}
	if err := down.post(context.Background(), "/x", nil, nil); !errors.Is(err, errWorkerAPITemporary) {
		t.Fatalf("unreachable server: %v", err)
	}
}

func TestCompleteLeaseOutlastsARestartButNotARefusal(t *testing.T) {
	var calls atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(502)
			return
		}
		_, _ = io.WriteString(w, `{"data":{}}`)
	})
	if err := c.completeLease(context.Background(), "r", nil, time.Millisecond); err != nil || calls.Load() != 3 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
	calls.Store(0)
	refused := testClient(t, func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(409) })
	if err := refused.completeLease(context.Background(), "r", nil, time.Millisecond); err == nil || calls.Load() != 1 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	stuck := testClient(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) })
	if err := stuck.completeLease(ctx, "r", nil, time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err=%v", err)
	}
}

func TestKeepLeaseToleratesOutagesAndReportsALostLease(t *testing.T) {
	var calls atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Lease string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/api/v1/ip-acceptance-worker/run-1/heartbeat" || body.Lease != "secret" {
			t.Errorf("%s %+v", r.URL.Path, body)
		}
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(503)
		case 2:
			_, _ = io.WriteString(w, `{"data":{}}`)
		default:
			w.WriteHeader(409)
		}
	})
	work := &ipacceptance.Work{RunID: "run-1", Lease: "secret"}
	if err := c.keepLease(context.Background(), work, time.Millisecond); err == nil || calls.Load() != 3 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.keepLease(ctx, work, time.Hour); err != nil {
		t.Fatalf("a finished run is not a lost lease: %v", err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fakeRunner() ipacceptance.Runner {
	return ipacceptance.Runner{Factory: func(ipacceptance.Endpoint, time.Duration) (*http.Client, error) {
		return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			status, body := 204, ""
			if strings.Contains(r.URL.Host, "ipify") {
				status, body = 200, `{"ip":"8.8.8.8"}`
			}
			return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
		})}, nil
	}}
}

func TestRunNextTaskClaimsExecutesAndSubmits(t *testing.T) {
	var mu sync.Mutex
	var submitted struct {
		Lease  string
		Result ipacceptance.Result
	}
	completeStatus := 200
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/claim") {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": ipacceptance.Work{
				RunID: "run-1", Lease: "secret", Address: "8.8.8.8", Profile: ipacceptance.L1Profile,
				Endpoint: ipacceptance.Endpoint{Protocol: "socks5h", Host: "9.9.9.9", Port: 1080},
			}})
			return
		}
		if r.URL.Path != "/api/v1/ip-acceptance-worker/run-1/complete" {
			t.Errorf("unexpected call %s", r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&submitted)
		w.WriteHeader(completeStatus)
		_, _ = io.WriteString(w, `{"data":{}}`)
	})
	profile, claimed, available := runNextTask(context.Background(), c, fakeRunner())
	if profile != ipacceptance.L1Profile || !claimed || !available {
		t.Fatalf("%q %v %v", profile, claimed, available)
	}
	if submitted.Lease != "secret" || submitted.Result.PlatformVerdict != "pass" || len(submitted.Result.Checks) != 2 {
		t.Fatalf("%+v", submitted)
	}
	mu.Lock()
	completeStatus = 409
	mu.Unlock()
	if profile, claimed, available = runNextTask(context.Background(), c, fakeRunner()); profile != "" || !claimed || !available {
		t.Fatalf("an unconfirmed result must not count as done: %q %v %v", profile, claimed, available)
	}
}

func TestRunNextTaskWithoutWork(t *testing.T) {
	idle := testClient(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"data":null}`) })
	if _, claimed, available := runNextTask(context.Background(), idle, fakeRunner()); claimed || !available {
		t.Fatal("an empty queue must keep the worker polling")
	}
	broken := testClient(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) })
	if _, claimed, available := runNextTask(context.Background(), broken, fakeRunner()); claimed || !available {
		t.Fatal("a failed claim must keep the worker polling")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, available := runNextTask(ctx, idle, fakeRunner()); available {
		t.Fatal("a stopped worker must not poll again")
	}
}

func TestSharedQuotaCalls(t *testing.T) {
	var bodies []string
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, r.URL.Path+" "+string(raw))
		_, _ = io.WriteString(w, `{"data":{"allowed":false}}`)
	})
	if allowed, err := c.AcquireProviderQuota(context.Background(), "ipqs"); err != nil || allowed {
		t.Fatalf("%v %v", allowed, err)
	}
	if err := c.StartProviderCooldown(context.Background(), "ipqs"); err != nil {
		t.Fatal(err)
	}
	want := []string{`/api/v1/ip-acceptance-worker/quota {"provider":"ipqs"}`, `/api/v1/ip-acceptance-worker/quota {"cooldown":true,"provider":"ipqs"}`}
	if strings.Join(bodies, "|") != strings.Join(want, "|") {
		t.Fatalf("%q", bodies)
	}
}

func TestWorkerDefaults(t *testing.T) {
	for raw, want := range map[string]int{"": 4, "x": 4, "0": 4, "1": 1, " 8 ": 8, "99": 32} {
		if got := workerConcurrency(raw); got != want {
			t.Errorf("%q -> %d, want %d", raw, got, want)
		}
	}
	var got []time.Duration
	for d, i := time.Duration(0), 0; i < 5; i++ {
		d = nextPollBackoff(d)
		got = append(got, d)
	}
	if got[0] != 3*time.Second || got[1] != 6*time.Second || got[2] != 12*time.Second || got[4] != maxPollBackoff {
		t.Fatalf("%v", got)
	}
}

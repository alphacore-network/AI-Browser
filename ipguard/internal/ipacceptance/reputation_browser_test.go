package ipacceptance

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type browserAPITransport func(*http.Request) (*http.Response, error)

func (f browserAPITransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// Exercise the actual subprocess boundary. Its input must contain only the
// target IP; the helper cannot receive a customer's endpoint, lease or token.
func TestIPRiskBrowserChild(t *testing.T) {
	if len(os.Args) < 2 || os.Args[len(os.Args)-1] != "browser-helper-fixture" {
		return
	}
	var input map[string]string
	if json.NewDecoder(os.Stdin).Decode(&input) != nil || len(input) != 1 || input["address"] != "8.8.8.8" {
		os.Exit(2)
	}
	if os.Getenv("IP_ACCEPTANCE_WORKER_TOKEN") != "" || os.Getenv("IP_ACCEPTANCE_IP_API_PRO_KEY") != "" || os.Getenv("IP_ACCEPTANCE_IPRISK_KEY") != "" || os.Getenv("IP_ACCEPTANCE_IPAPI_IS_KEY") != "" || os.Getenv("IP_ACCEPTANCE_PROXYCHECK_KEY") != "" {
		os.Exit(3)
	}
	now := time.Now().UTC()
	score, no := 94.0, false
	c := Check{Name: "iprisk", State: "pass", CheckedAt: now, Proxy: &no, Hosting: &no,
		Report: &ReputationReport{CollectionMethod: "browser_ui", CollectedAt: &now, ObservedAt: &now,
			TargetIP: input["address"], QueryMode: "explicit_ip", Metric: "cleanliness", ScoreAvailable: true, Score: &score}}
	switch os.Args[len(os.Args)-2] {
	case "ipok":
		c.Name = "ipok"
		c.Report.Metric = "risk"
		c.Report.Level = "current"
		score = 2
	case "wrong-target":
		c.Report.TargetIP = "1.1.1.1"
	case "wrong-method":
		c.Report.CollectionMethod = "api"
	case "quota":
		c = facts("iprisk", "review", "provider_subscription_required")
	case "process-failure":
		_, _ = os.Stderr.WriteString("synthetic-sensitive-diagnostic-must-not-escape")
		os.Exit(7)
	case "invalid-json":
		_, _ = os.Stdout.WriteString("invalid helper output")
		os.Exit(0)
	}
	if err := json.NewEncoder(os.Stdout).Encode(c); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

func TestBrowserReputationFailuresKeepControlledCauses(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ mode, reason string }{
		{"process-failure", "provider_browser_process_failed"},
		{"invalid-json", "provider_browser_response_invalid"},
		{"wrong-target", "provider_browser_response_invalid"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			r := Runner{IPRiskBrowserCommand: []string{executable, "-test.run=^TestIPRiskBrowserChild$", "--", tc.mode, "browser-helper-fixture"}}
			c := r.reputation(context.Background(), Work{Address: "8.8.8.8"}, "iprisk")
			if c.State != "review" || c.Report != nil || c.Reason != tc.reason || c.Evidence != "" {
				t.Fatalf("source failure was hidden or leaked raw process output: %+v", c)
			}
		})
	}
	for _, timeout := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		want := "provider_browser_cancelled"
		if timeout {
			cancel()
			ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			want = "provider_browser_timeout"
		}
		cancel()
		r := Runner{IPRiskBrowserCommand: []string{executable, "-test.run=^TestIPRiskBrowserChild$", "--", "ok", "browser-helper-fixture"}}
		if c := r.reputation(ctx, Work{Address: "8.8.8.8"}, "iprisk"); c.State != "review" || c.Report != nil || c.Reason != want {
			t.Fatalf("context termination cause was lost: %+v", c)
		}
	}
	r := Runner{IPRiskBrowserCommand: []string{filepath.Join(t.TempDir(), "missing-helper")}}
	if c := r.reputation(context.Background(), Work{Address: "8.8.8.8"}, "iprisk"); c.State != "review" || c.Report != nil || c.Reason != "provider_browser_start_failed" {
		t.Fatalf("missing executable was confused with a network failure: %+v", c)
	}
}

func TestNativeBrowserInvalidResponseChild(t *testing.T) {
	if os.Args[len(os.Args)-1] != "native-browser-invalid-response" {
		return
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil || strings.Contains(string(raw), "must-not-escape") {
		os.Exit(2)
	}
	_, _ = os.Stdout.WriteString("not JSON")
	os.Exit(0)
}

func TestNativeBrowserProcessFailuresRemainUnresolved(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, reason string
		command      []string
	}{
		{"missing", "browser_start_failed", []string{filepath.Join(t.TempDir(), "missing-browser-helper")}},
		{"invalid", "browser_response_invalid", []string{executable, "-test.run=^TestNativeBrowserInvalidResponseChild$", "--", "native-browser-invalid-response"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Runner{BrowserCommand: tc.command}
			result := r.browser(context.Background(), Work{Address: "8.8.8.8", Endpoint: Endpoint{Protocol: "http", Host: "8.8.8.8", Port: 8080, Password: "must-not-escape"}})
			if len(result.Checks) != 4 || len(result.Artifacts) != 0 {
				t.Fatalf("invalid helper changed the result shape: %+v", result)
			}
			for _, c := range result.Checks {
				if c.State != "review" || c.Reason != tc.reason || c.Evidence != "" {
					t.Fatalf("a tool failure became an IP verdict or leaked output: %+v", c)
				}
			}
		})
	}
}

func TestBrowserReputationTypedProcessBoundary(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("IP_ACCEPTANCE_WORKER_TOKEN", "synthetic-worker-token-must-stay-in-parent")
	t.Setenv("IP_ACCEPTANCE_IP_API_PRO_KEY", "synthetic-other-source-key")
	t.Setenv("IP_ACCEPTANCE_IPAPI_IS_KEY", "synthetic-free-key")
	t.Setenv("IP_ACCEPTANCE_PROXYCHECK_KEY", "synthetic-proxy-key")
	for _, mode := range []string{"ok", "wrong-target", "wrong-method", "quota"} {
		t.Run(mode, func(t *testing.T) {
			r := Runner{IPRiskBrowserCommand: []string{executable, "-test.run=^TestIPRiskBrowserChild$", "--", mode, "browser-helper-fixture"}}
			c := r.reputation(context.Background(), Work{Address: "8.8.8.8", Endpoint: Endpoint{Password: "never-send"}}, "iprisk")
			if mode == "ok" && (c.State != "pass" || c.Report == nil || c.Report.CollectionMethod != "browser_ui") {
				t.Fatalf("valid UI report lost: %+v", c)
			}
			if (mode == "wrong-target" || mode == "wrong-method") && (c.Report != nil || c.State != "review") {
				t.Fatalf("untrusted helper output accepted: %+v", c)
			}
			if mode == "quota" && c.Reason != "provider_subscription_required" {
				t.Fatalf("source limit hidden: %+v", c)
			}
		})
	}
}

func TestExplicitIPOKBrowserModeKeepsDirectAPIPaused(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r := Runner{IPOKPauseReason: "retained-direct-denial", IPOKBrowserCommand: []string{executable, "-test.run=^TestIPRiskBrowserChild$", "--", "ipok", "browser-helper-fixture"}}
	r.Factory = func(Endpoint, time.Duration) (*http.Client, error) {
		t.Fatal("explicit browser mode contacted direct API")
		return nil, ErrInvalid
	}
	c := r.reputation(context.Background(), Work{Address: "8.8.8.8"}, "ipok")
	if c.State != "pass" || c.Report == nil || c.Report.Metric != "risk" || c.Report.CollectionMethod != "browser_ui" {
		t.Fatalf("explicit IPOK UI report lost: %+v", c)
	}
}

func TestAPIRefusalDoesNotInvokeBrowserFallback(t *testing.T) {
	r := Runner{IPRiskKey: "present", IPRiskBrowserCommand: []string{"must-not-run"}}
	r.Factory = func(Endpoint, time.Duration) (*http.Client, error) {
		return &http.Client{Transport: browserAPITransport(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 403, Body: io.NopCloser(strings.NewReader("denied")), Header: make(http.Header)}, nil
		})}, nil
	}
	c := r.reputation(context.Background(), Work{Address: "8.8.8.8"}, "iprisk")
	if c.Reason != "provider_access_denied" || c.HTTPStatus != 403 {
		t.Fatalf("API refusal was hidden or retried: %+v", c)
	}
}

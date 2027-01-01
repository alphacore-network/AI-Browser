package ipacceptance

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestBrowserRuntimeIsContextOnly(t *testing.T) {
	now := time.Now()
	locale := RuntimeLocale{Timezone: "Asia/Tokyo", Locale: "ja", Language: "ja-JP"}
	runtime := func() *BrowserRuntime {
		return &BrowserRuntime{BrowserVersion: "Chrome/159.0.8154.112", WebGLRenderer: "SwiftShader", Page: locale, Frame: &locale, Limitations: []string{"software_rendering"}}
	}
	build := func(name string, r *BrowserRuntime) Result {
		res := goodResult()
		for i := range res.Checks {
			if res.Checks[i].Name == name {
				res.Checks[i].Runtime = r
			}
		}
		return res
	}
	with := build("iprisk_environment", runtime())
	if err := ValidateResult(with, now); err != nil {
		t.Fatalf("valid runtime rejected: %v", err)
	}
	if got, want := Evaluate(with, "8.8.8.8", "SG"), Evaluate(goodResult(), "8.8.8.8", "SG"); got != want {
		t.Fatalf("runtime changed the verdict: %s, want %s", got, want)
	}
	if ValidateResult(build("google_browser", runtime()), now) == nil {
		t.Fatal("runtime accepted on another check")
	}
	for _, spoil := range []func(*BrowserRuntime){
		func(r *BrowserRuntime) { r.WebGLRenderer = strings.Repeat("x", 201) },
		func(r *BrowserRuntime) { r.Page.Timezone = "UTC\nx" },
		func(r *BrowserRuntime) { r.Limitations = []string{"not an identifier"} },
		func(r *BrowserRuntime) { r.Limitations = make([]string, 9) },
	} {
		bad := runtime()
		spoil(bad)
		if ValidateResult(build("iprisk_environment", bad), now) == nil {
			t.Fatalf("invalid runtime accepted: %+v", bad)
		}
	}
}

func goodResult() Result {
	no := false
	now := time.Now().UTC()
	checks := []Check{}
	for _, name := range requiredChecks() {
		checks = append(checks, Check{Name: name, State: "pass", CheckedAt: now})
	}
	for i := range checks {
		c := &checks[i]
		switch c.Name {
		case "iprisk_environment":
			c.Environment = &BrowserEnvironment{TargetIP: "8.8.8.8", ExitIP: "8.8.8.8", PageURL: "https://iprisk.top/env", Signals: []EnvironmentSignal{}}
			for _, n := range environmentSignals {
				c.Environment.Signals = append(c.Environment.Signals, EnvironmentSignal{Name: n, State: "pass"})
			}
		case "exit_before", "exit_after":
			c.ExitIP = "8.8.8.8"
		case "ip-api", "ipapi-is", "proxycheck":
			c.Proxy = &no
			c.Hosting = &no
			c.CountryCode = "SG"
			c.VPN, c.Tor, c.Abuser = &no, &no, &no
			c.Anonymous, c.Compromised, c.Scraper = &no, &no, &no
		case "ipwho", "google_region":
			c.CountryCode = "SG"
		case "ipok", "iprisk":
			score, metric := 10.0, "risk"
			if c.Name == "iprisk" {
				score, metric = 90, "cleanliness"
			}
			c.Proxy, c.Hosting = &no, &no
			c.Report = &ReputationReport{TargetIP: "8.8.8.8", QueryMode: "explicit_ip", Metric: metric, Level: "current", Score: &score, ScoreAvailable: true, ObservedAt: &now}
		case "google_browser":
			c.SearchResults = 5
		case "stripe_checkout":
			c.Checkout = &CheckoutEvidence{Origin: "https://js.stripe.com", PaymentFormReady: true, CardFieldsReady: true, TestMode: true}
		case "stripe_api":
			c.HTTPStatus = 404
		}
	}
	return Result{Checks: checks}
}
func TestEvaluateDoesNotTurnMissingOrConflictingEvidenceGreen(t *testing.T) {
	if Evaluate(goodResult(), "8.8.8.8", "SG") != "pass" {
		t.Fatal("complete facts should pass")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Result)
		want   string
	}{
		{"missing", func(r *Result) { r.Checks = r.Checks[:2] }, "review"},
		{"provider_unavailable_with_complete_alternative_evidence", func(r *Result) { r.Checks[1].State = "review" }, "pass"},
		{"observed_country_conflict", func(r *Result) { r.Checks[1].CountryCode = "TH" }, "fail"},
		{"exit_mismatch", func(r *Result) { r.Checks[0].ExitIP = "1.1.1.1" }, "fail"},
		{"positive_flag", func(r *Result) { yes := true; r.Checks[1].Proxy = &yes }, "fail"},
		{"duplicate", func(r *Result) { r.Checks = append(r.Checks, r.Checks[0]) }, "review"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := goodResult()
			tc.mutate(&r)
			if got := Evaluate(r, "8.8.8.8", "SG"); got != tc.want {
				t.Fatalf("got %s want %s", got, tc.want)
			}
		})
	}
}
func TestValidateRequiresEvidenceForSuccess(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Check)
	}{
		{"google_browser", func(c *Check) { c.SearchResults = 0 }},
		{"stripe_checkout", func(c *Check) { c.Checkout.CardFieldsReady = false }},
		{"stripe_api", func(c *Check) { c.HTTPStatus = 403 }},
		{"ipapi-is", func(c *Check) { c.Hosting = nil }},
		{"exit_before", func(c *Check) { c.ExitIP = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := goodResult()
			for i := range r.Checks {
				if r.Checks[i].Name == tc.name {
					tc.mutate(&r.Checks[i])
				}
			}
			if ValidateResult(r, time.Now()) == nil {
				t.Fatal("accepted incomplete success facts")
			}
		})
	}
	if e := ValidateResult(goodResult(), time.Now()); e != nil {
		t.Fatal(e)
	}
}
func TestCandidateLimitsAndPrivateAddressProtection(t *testing.T) {
	for _, v := range []string{"127.0.0.1", "10.1.2.3", "169.254.169.254", "100.100.100.200", "192.0.2.1", "203.0.113.2", "198.18.0.1", "240.1.1.1", "::1", "::ffff:8.8.8.8"} {
		if PublicIP(v) {
			t.Fatalf("allowed private or reserved endpoint %s", v)
		}
	}
	p := Endpoint{Protocol: "socks5h", Host: "8.8.8.8", Port: 9489, Username: "user", Password: "p@ss:word"}
	if p.Validate() != nil {
		t.Fatal("valid endpoint refused")
	}
	i := ImportItem{Address: "8.8.8.8", CountryCode: "SG", Endpoint: &p}
	if i.Validate() != nil {
		t.Fatal("valid candidate refused")
	}
	id := int64(4)
	i.ProxyID = &id
	if i.Validate() == nil {
		t.Fatal("ambiguous credentials accepted")
	}
	c := Candidate{Address: i.Address, Endpoint: p, Fingerprint: "private-fingerprint"}
	raw, _ := json.Marshal(c)
	if strings.Contains(string(raw), "p@ss") || strings.Contains(string(raw), "private-fingerprint") {
		t.Fatal("candidate API reveals secrets")
	}
}
func TestPrimaryProviderMissingKeyDoesNotMakeRequest(t *testing.T) {
	count := 0
	r := Runner{Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) { count++; return nil, ErrInvalid }}
	c := r.classification(context.Background(), Work{Address: "8.8.8.8"}, "ip-api")
	if c.State != "review" || c.Reason != "primary_provider_key_missing" || count != 0 {
		t.Fatalf("bad missing-key handling: %+v %d", c, count)
	}
}
func TestBrowserBridgeOnlyAllowsNamedPublicDestinations(t *testing.T) {
	for _, host := range []string{"localhost", "169.254.169.254", "google.com.attacker.invalid", "example.invalid"} {
		if browserHost(host) {
			t.Fatal("unexpected host allowed", host)
		}
	}
	for _, host := range []string{"www.google.com", "policies.google.com", "js.stripe.com", "api.stripe.com"} {
		if !browserHost(host) {
			t.Fatal("expected host refused", host)
		}
	}
}

type plainCipher struct{}

func (plainCipher) Encrypt(s string) (string, error) { return "sealed:" + s, nil }
func (plainCipher) Decrypt(s string) (string, error) {
	if !strings.HasPrefix(s, "sealed:") {
		return "", ErrInvalid
	}
	return strings.TrimPrefix(s, "sealed:"), nil
}

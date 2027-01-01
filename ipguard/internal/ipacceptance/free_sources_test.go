package ipacceptance

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestFreeClassificationKeysAndExplicitTargets(t *testing.T) {
	r := Runner{IPAPIIsKey: "fixture-is-key", ProxyCheckKey: "fixture-proxy-key"}
	r.Factory = func(_ Endpoint, _ time.Duration) (*http.Client, error) {
		return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
			body := ""
			switch req.URL.Hostname() {
			case "api.ipapi.is":
				var payload map[string]string
				if req.Method != http.MethodPost || req.URL.RawQuery != "" || req.Header.Get("Content-Type") != "application/json" || json.NewDecoder(req.Body).Decode(&payload) != nil || payload["key"] != "fixture-is-key" || payload["q"] != "8.8.8.8" {
					t.Fatal("wrong free classifier request")
				}
				body = `{"ip":"8.8.8.8","is_proxy":false,"is_datacenter":false,"is_vpn":false,"is_tor":false,"location":{"country_code":"US","city":"New York","timezone":"America/New_York"}}`
			case "proxycheck.io":
				if req.URL.Query().Get("key") != "fixture-proxy-key" || req.URL.Path != "/v3/8.8.8.8" {
					t.Fatal("wrong proxycheck request")
				}
				body = `{"status":"ok","8.8.8.8":{"detections":{"proxy":false,"hosting":false},"location":{"country_code":"US","city_name":"New York","timezone":"America/New_York"}}}`
			default:
				t.Fatal("unexpected provider")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})}, nil
	}
	for _, name := range []string{"ipapi-is", "proxycheck"} {
		c := r.classification(context.Background(), Work{Address: "8.8.8.8", CountryCode: "US"}, name)
		if c.State != "pass" || c.CountryCode != "US" || c.Timezone != "America/New_York" {
			t.Fatalf("valid free facts lost: %+v", c)
		}
	}
}

func TestIPAPIIsTruthyVPNValueCannotPassClassification(t *testing.T) {
	// https://ipapi.is/developers.html documents truthiness rather than === true.
	for _, value := range []string{`true`, `"provider name"`, `1`, `{}`, `[]`} {
		t.Run(value, func(t *testing.T) {
			r := Runner{IPAPIIsKey: "fixture"}
			r.Factory = func(_ Endpoint, _ time.Duration) (*http.Client, error) {
				return &http.Client{Transport: acceptanceTransport(func(_ *http.Request) (*http.Response, error) {
					body := `{"ip":"8.8.8.8","is_proxy":false,"is_datacenter":false,"is_vpn":` + value + `,"is_tor":false,"location":{"country_code":"US"}}`
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
				})}, nil
			}
			c := r.classification(context.Background(), Work{Address: "8.8.8.8", CountryCode: "US"}, "ipapi-is")
			if c.State != "fail" || c.Reason != "proxy_or_hosting_flag" || c.Proxy == nil || !*c.Proxy {
				t.Fatalf("truthy VPN flag was ignored: %+v", c)
			}
		})
	}
}

func TestIPAPIIsIncompleteFlagsCannotPassButKnownAdverseStillFails(t *testing.T) {
	for _, tc := range []struct {
		flags, state string
	}{
		{`"is_proxy":false,"is_datacenter":false,"is_tor":false`, "review"},
		{`"is_proxy":false,"is_datacenter":false,"is_vpn":null,"is_tor":false`, "review"},
		{`"is_proxy":false,"is_datacenter":false,"is_vpn":false`, "review"},
		{`"is_proxy":false,"is_datacenter":true`, "fail"},
		{`"is_proxy":true`, "fail"},
		{`"is_proxy":false,"is_datacenter":false,"is_vpn":false,"is_tor":false`, "pass"},
	} {
		r := Runner{IPAPIIsKey: "fixture"}
		r.Factory = func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(_ *http.Request) (*http.Response, error) {
				body := `{"ip":"8.8.8.8",` + tc.flags + `,"location":{"country_code":"US"}}`
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})}, nil
		}
		c := r.classification(context.Background(), Work{Address: "8.8.8.8", CountryCode: "US"}, "ipapi-is")
		if c.State != tc.state {
			t.Fatalf("flags %s: wanted %s, got %+v", tc.flags, tc.state, c)
		}
	}
}

func TestAlternativeClassifierKeepsUniqueTypeGapsVisible(t *testing.T) {
	r := goodResult()
	if ValidateResult(r, time.Now()) != nil || EvaluateProfile(r, "8.8.8.8", "SG", Profile) != "pass" {
		t.Fatal("complete free-source checklist rejected")
	}
	for i := range r.Checks {
		if r.Checks[i].Name == "ipapi-is" {
			r.Checks[i].Name = "ip-api"
		}
	}
	if EvaluateProfile(r, "8.8.8.8", "SG", Profile) != "pass" {
		t.Fatal("complete alternative typed observations were discarded")
	}
	for i := range r.Checks {
		if r.Checks[i].Name == "ip-api" || r.Checks[i].Name == "proxycheck" {
			r.Checks[i].Scraper = nil
		}
	}
	if EvaluateProfile(r, "8.8.8.8", "SG", Profile) != "review" {
		t.Fatal("a unique missing scraper test was hidden by alternative fields")
	}
}

func TestAdverseReputationStillCollectsAnonymousDiagnosticEvidence(t *testing.T) {
	r := Runner{IPAPIIsKey: "fixture", IPOKPauseReason: "paused"}
	r.Factory = func(_ Endpoint, _ time.Duration) (*http.Client, error) {
		return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
			body, status := `{}`, 200
			switch req.URL.Hostname() {
			case "api.ipify.org":
				body = `{"ip":"8.8.8.8"}`
			case "api.ipapi.is":
				body = `{"ip":"8.8.8.8","is_proxy":false,"is_datacenter":true,"location":{"country_code":"US"}}`
			case "api.stripe.com":
				status = 404
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})}, nil
	}
	result, _ := r.Execute(context.Background(), Work{Address: "8.8.8.8", CountryCode: "US", Profile: Profile})
	found := map[string]bool{}
	for _, c := range result.Checks {
		found[c.Name] = true
	}
	if !found["google_browser"] || !found["stripe_api"] || !found["exit_after"] {
		t.Fatal("reputation failure hid later diagnostics")
	}
	if Evaluate(result, "8.8.8.8", "US") != "fail" {
		t.Fatal("diagnostic continuation erased the adverse flag")
	}
}

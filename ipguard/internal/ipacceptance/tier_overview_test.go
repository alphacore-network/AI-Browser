package ipacceptance

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOverviewRunsLineThenReputationChecks(t *testing.T) {
	proxy := Endpoint{Protocol: "socks5h", Host: "9.9.9.9", Port: 1080}
	limiter := NewEntryLimiter(1, 1000)
	exit := "8.8.8.8"
	var direct atomic.Int32
	r := Runner{
		IPAPIIsKey: "is-key", ProxyCheckKey: "pc-key", IPRiskKey: "risk-key", IPOKPauseReason: "paused", EntryLimiter: limiter, WorkerExitIP: "198.51.100.10",
		Factory: func(ep Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				status, body, host := 200, `{}`, req.URL.Hostname()
				switch {
				case host == "api.ipify.org":
					body = `{"ip":"` + exit + `"}`
				case host == "www.google.com" || host == "www.gstatic.com":
					status = 204
				case host == "api.stripe.com":
					status, body = 404, `{"error":{"type":"invalid_request_error"}}`
				case strings.HasSuffix(host, "edns.ip-api.com"):
					body = `{"dns":{"ip":"8.8.8.1"}}`
				case host == "api.ipquery.io":
					body = `{"ip":"` + strings.TrimPrefix(req.URL.Path, "/") + `","isp":{"asn":"AS15169"},"location":{"country_code":"US"}}`
				case host == "stat.ripe.net":
					body = `{"status":"ok","data":{"resource":"8.8.8.0/24","announced":true,"asns":[{"asn":15169}]}}`
				case host == "api.ipapi.is" || host == "proxycheck.io" || host == "ipwho.is":
					direct.Add(1)
					if ep != (Endpoint{}) {
						t.Errorf("%s was asked through the proxy", host)
					}
					// The reputation part must not hold the proxy's only entry slot.
					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					release, err := limiter.Acquire(ctx, proxy)
					if err != nil {
						t.Errorf("entry slot still held during reputation checks: %v", err)
					} else {
						release()
					}
					switch host {
					case "api.ipapi.is":
						body = `{"ip":"8.8.8.8","is_proxy":false,"is_datacenter":false,"is_vpn":false,"is_tor":false,"asn":{"asn":15169,"org":"Google"},"location":{"country_code":"US"}}`
					case "proxycheck.io":
						body = `{"status":"ok","8.8.8.8":{"detections":{"proxy":false,"hosting":false,"vpn":false,"tor":false,"risk":0},"location":{"country_code":"US"}}}`
					default:
						body = `{"success":true,"ip":"8.8.8.8","country_code":"US"}`
					}
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}, nil
		},
	}
	work := Work{Address: "8.8.8.8", CountryCode: "US", Profile: OverviewProfile, Endpoint: proxy}

	res, artifacts := r.Execute(context.Background(), work)
	if err := ValidateResult(res, time.Now()); err != nil || len(artifacts) != 0 {
		t.Fatalf("%v %d", err, len(artifacts))
	}
	names := map[string]string{}
	for _, c := range res.Checks {
		names[c.Name] = c.State
	}
	for _, name := range append(l2Checks(), publicChecks()...) {
		if names[name] == "" {
			t.Errorf("%s is missing: %v", name, names)
		}
	}
	if res.Tier != "overview" || res.Network == nil || res.DNS == nil || res.Attributes == nil || res.Attributes.ASN != 15169 || len(res.Sources) == 0 || direct.Load() != 3 {
		t.Fatalf("direct=%d %+v", direct.Load(), res)
	}
	// iprisk was asked but gave no usable answer: the run finishes and needs review.
	if res.PlatformVerdict != "review" || names["iprisk"] != "review" {
		t.Fatalf("%s %v", res.PlatformVerdict, names)
	}

	// A wrong exit ends the run before any reputation source is asked.
	exit = "8.8.4.4"
	direct.Store(0)
	res, _ = r.Execute(context.Background(), work)
	if res.PlatformVerdict != "fail" || len(res.Checks) != len(l2Checks()) || direct.Load() != 0 {
		t.Fatalf("direct=%d %+v", direct.Load(), res)
	}
}

func TestOverviewVerdictIsTheWorseOfBothParts(t *testing.T) {
	yes, no := true, false
	result := func(line, reputation string) Result {
		var r Result
		for _, name := range l2Checks() {
			r.Checks = append(r.Checks, Check{Name: name, State: "pass"})
		}
		r.Checks[1].State = line
		c := Check{Name: "proxycheck", State: reputation, Proxy: &no, Hosting: &no}
		if reputation == "fail" {
			c.Hosting = &yes
		}
		r.Checks = append(r.Checks, c)
		return r
	}
	for _, tc := range [][3]string{
		{"pass", "pass", "pass"}, {"pass", "review", "review"}, {"review", "pass", "review"},
		{"fail", "pass", "fail"}, {"fail", "review", "fail"}, {"pass", "fail", "fail"}, {"review", "fail", "fail"},
	} {
		if got := EvaluateProfile(result(tc[0], tc[1]), "8.8.8.8", "", OverviewProfile); got != tc[2] {
			t.Errorf("line %s, reputation %s: got %s, want %s", tc[0], tc[1], got, tc[2])
		}
	}
	mixed := result("pass", "fail")
	mixed.Checks = append(mixed.Checks, Check{Name: "ipapi-is", State: "pass", Proxy: &no, Hosting: &no})
	if verdict, conflicts := evaluateOverview(mixed, "8.8.8.8", ""); verdict != "review" || !slices.Equal(conflicts, []string{"ipapi-is", "proxycheck"}) {
		t.Fatalf("%s %v", verdict, conflicts)
	}
}

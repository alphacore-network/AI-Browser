package ipacceptance

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func publicFixture() Result {
	checks := []Check{}
	for _, check := range goodResult().Checks {
		if publicCheck(check.Name) {
			checks = append(checks, check)
		}
	}
	return Result{Checks: checks}
}

func TestPublicLookupDoesNotQualifyFullExitOrProduceScore(t *testing.T) {
	result := publicFixture()
	if EvaluateProfile(result, "8.8.8.8", "", PublicProfile) != "pass" {
		t.Fatal("complete public source facts were not recognized")
	}
	if Evaluate(result, "8.8.8.8", "SG") != "review" {
		t.Fatal("public facts qualified actual connectivity")
	}
	run := assessedRun(Run{Address: "8.8.8.8", Profile: PublicProfile, Status: "completed", Result: &result})
	if run.Result.Assessment == nil || run.Result.Assessment.Score != nil || run.Result.Assessment.Coverage >= 100 {
		t.Fatal("public lookup must use the shared incomplete checklist without a full total")
	}
	shared := Assess(result.Checks, run.Address, time.Now().UTC())
	if run.Result.Assessment.Points != shared.Points || shared.Points.Unresolved < 55 {
		t.Fatal("public lookup used a smaller scoring denominator")
	}
	result.Checks[1].State = "review"
	if EvaluateProfile(result, "8.8.8.8", "", PublicProfile) != "review" {
		t.Fatal("uncollected provider was presented as passed")
	}
	result = publicFixture()
	result.Checks[1].CountryCode = "US"
	if EvaluateProfile(result, "8.8.8.8", "SG", PublicProfile) != "fail" {
		t.Fatal("a country mismatch was hidden")
	}
	result.Checks = append(result.Checks, facts("stripe_api", "pass", ""))
	if validatePublicResult(result) == nil {
		t.Fatal("public query admitted actual payment-path evidence")
	}
}

func TestPublicRunnerNeverDialsCandidateOrStartsExitBrowser(t *testing.T) {
	var mu sync.Mutex
	var hosts []string
	runner := Runner{IPAPIIsKey: "test", ProxyCheckKey: "test", IPRiskKey: "test", BrowserCommand: []string{"must-not-run"}, Factory: func(endpoint Endpoint, _ time.Duration) (*http.Client, error) {
		if endpoint != (Endpoint{}) {
			t.Fatal("public query used candidate proxy credentials")
		}
		return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
			mu.Lock()
			hosts = append(hosts, req.URL.Hostname())
			mu.Unlock()
			body := `{}`
			switch req.URL.Hostname() {
			case "api.ipapi.is":
				body = `{"ip":"8.8.8.8","is_proxy":false,"is_datacenter":false,"is_vpn":false,"is_tor":false,"is_abuser":false,"location":{"country_code":"SG","city":"Singapore","timezone":"Asia/Singapore"}}`
			case "proxycheck.io":
				body = `{"status":"ok","8.8.8.8":{"detections":{"proxy":false,"hosting":false,"vpn":false,"tor":false,"risk":0},"location":{"country_code":"SG","city_name":"Singapore","timezone":"Asia/Singapore"}}}`
			case "ipwho.is":
				body = `{"success":true,"ip":"8.8.8.8","country_code":"SG","city":"Singapore","timezone":{"id":"Asia/Singapore"}}`
			case "ipok.io", "iprisk.top":
			default:
				t.Errorf("public lookup escaped its source allowlist: %s", req.URL.Hostname())
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
		})}, nil
	}}
	result, artifacts := runner.Execute(context.Background(), Work{Address: "8.8.8.8", Profile: PublicProfile, Endpoint: Endpoint{Protocol: "socks5", Host: "9.9.9.9", Port: 9999}})
	if len(hosts) != 5 || len(result.Checks) != 5 || len(artifacts) != 0 || ValidateResult(result, time.Now()) != nil || validatePublicResult(result) != nil {
		t.Fatalf("unexpected public collection: hosts=%v result=%+v", hosts, result)
	}
	if result.Checks[1].Risk == nil || *result.Checks[1].Risk != 0 {
		t.Fatal("provider risk zero was lost")
	}
	hosts = nil
	runner.Execute(context.Background(), Work{Address: "127.0.0.1", Profile: PublicProfile})
	if len(hosts) != 0 {
		t.Fatal("a nonpublic lookup contacted providers")
	}
}

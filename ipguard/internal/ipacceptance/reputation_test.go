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

// Contract fixtures are synthetic. A successful normal browser query is retained
// separately from the direct API probe, which received an access denial.
func ipokContract(now time.Time) map[string]any {
	return map[string]any{
		"apiVersion": "1",
		"geo":        map[string]any{"ip": "8.8.8.8"}, "risk": float64(10),
		"riskAssessment": map[string]any{"scoreAvailable": true, "status": "current", "assessedAt": now.Format(time.RFC3339)},
		"sources":        []any{map[string]any{"source": "proxycheck", "observedAt": now.Format(time.RFC3339), "flags": map[string]any{"proxy": false, "hosting": false}}},
	}
}

func TestReputationExplicitTargetAndOppositeScoreDirections(t *testing.T) {
	now := time.Now().UTC()
	risk := parseReputation(facts("ipok", "review", ""), ipokContract(now), "8.8.8.8", now)
	if risk.State != "pass" || risk.Report.Metric != "risk" || *risk.Report.Score != 10 || risk.Report.Sources[0].Name != "proxycheck.io" {
		t.Fatalf("bad risk contract: %+v", risk)
	}
	d := map[string]any{"success": true, "data": map[string]any{"ip": "8.8.8.8", "score": float64(90), "checked_at": now.Format(time.RFC3339), "proxy": false, "hosting": false}}
	clean := parseReputation(facts("iprisk", "review", ""), d, "8.8.8.8", now)
	if clean.State != "pass" || clean.Report.Metric != "cleanliness" || *clean.Report.Score != 90 || len(clean.Report.Sources) != 0 {
		t.Fatal("cleanliness inverted or advertised sources fabricated")
	}
	for _, provider := range []string{"ipok", "iprisk"} {
		x := ipokContract(now)
		if provider == "iprisk" {
			x = d
		}
		got := parseReputation(facts(provider, "review", ""), x, "1.1.1.1", now)
		if got.Report != nil || got.State == "pass" || got.Reason != "provider_target_mismatch" {
			t.Fatalf("accepted another target's report: %+v", got)
		}
	}
}

func TestReputationCollectionProvenance(t *testing.T) {
	now := time.Now().UTC()
	r := parseReputation(facts("ipok", "review", ""), ipokContract(now), "8.8.8.8", now).Report
	if r.CollectionMethod != "api" || r.CollectedAt == nil || !r.CollectedAt.Equal(now) {
		t.Fatal("missing actual collection time")
	}
	r.CollectionMethod = "browser_ui"
	if r.Validate("ipok", now) != nil {
		t.Fatal("valid explicit browser query rejected")
	}
	r.CollectedAt = nil
	if r.Validate("ipok", now) == nil {
		t.Fatal("browser evidence without collection time accepted")
	}
	r.CollectedAt = &now
	r.CollectionMethod = "unknown_automated_fallback"
	if r.Validate("ipok", now) == nil {
		t.Fatal("unknown collection route accepted")
	}
}

func TestReputationDoesNotInventZeroOrFreshness(t *testing.T) {
	now := time.Now().UTC()
	for _, test := range []string{"score_denied", "assessment_absent", "undated", "stale", "invalid_score"} {
		t.Run(test, func(t *testing.T) {
			d := ipokContract(now)
			a := mapField(d, "riskAssessment")
			switch test {
			case "score_denied":
				a["scoreAvailable"] = false
			case "assessment_absent":
				delete(d, "riskAssessment")
			case "undated":
				delete(a, "assessedAt")
			case "stale":
				a["assessedAt"] = now.Add(-73 * time.Hour).Format(time.RFC3339)
			case "invalid_score":
				d["risk"] = float64(-1)
			}
			got := parseReputation(facts("ipok", "review", ""), d, "8.8.8.8", now)
			if got.State != "review" || got.Report.ScoreAvailable || got.Report.Score != nil {
				t.Fatalf("invented current score: %+v", got)
			}
		})
	}
	d := ipokContract(now)
	d["risk"] = float64(0)
	got := parseReputation(facts("ipok", "review", ""), d, "8.8.8.8", now)
	if !got.Report.ScoreAvailable || got.Report.Score == nil || *got.Report.Score != 0 {
		t.Fatal("valid zero lost")
	}
}

func TestReputationKeepsDatedFlagsAndUnknowns(t *testing.T) {
	now := time.Now().UTC()
	d := ipokContract(now)
	rows, ok := d["sources"].([]any)
	if !ok || len(rows) != 1 {
		t.Fatal("invalid synthetic source fixture")
	}
	s, ok := rows[0].(map[string]any)
	if !ok {
		t.Fatal("invalid synthetic source row")
	}
	s["flags"] = map[string]any{"vpn": false, "hosting": false}
	got := parseReputation(facts("ipok", "review", ""), d, "8.8.8.8", now)
	if got.Proxy != nil || got.State != "review" {
		t.Fatal("vpn=false fabricated proxy=false")
	}
	s["flags"] = map[string]any{"abuser": true, "proxy": false, "hosting": false}
	got = parseReputation(facts("ipok", "review", ""), d, "8.8.8.8", now)
	if got.State != "fail" {
		t.Fatal("current abuse flag ignored")
	}
	s["observedAt"] = now.Add(-74 * time.Hour).Format(time.RFC3339)
	got = parseReputation(facts("ipok", "review", ""), d, "8.8.8.8", now)
	if got.State != "review" || got.Report.Sources[0].State != "stale" {
		t.Fatal("old flags treated as current")
	}
}

func TestReputationUsesDocumentedExplicitQueriesAndNeverRetriesDenial(t *testing.T) {
	for _, provider := range []string{"ipok", "iprisk"} {
		for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests} {
			calls := 0
			r := Runner{IPRiskKey: "synthetic-private-key", Factory: func(p Endpoint, _ time.Duration) (*http.Client, error) {
				if p.Host != "" {
					t.Fatal("metadata query unexpectedly uses candidate credentials")
				}
				return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
					calls++
					if provider == "ipok" {
						if req.URL.Host != "ipok.io" || req.URL.Path != "/api/ip" || req.URL.Query().Get("ip") != "8.8.8.8" || req.Header.Get("Accept-Version") != "1" {
							t.Fatal("not explicit IPOK contract")
						}
					} else {
						var body map[string]string
						_ = json.NewDecoder(req.Body).Decode(&body)
						if req.Method != "POST" || req.URL.Path != "/v1/check" || body["ip"] != "8.8.8.8" || req.Header.Get("Authorization") != "Bearer synthetic-private-key" || req.Header.Get("Idempotency-Key") != "run-1" {
							t.Fatal("not documented authenticated IPRisk contract")
						}
					}
					return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("error code: 1010")), Header: make(http.Header)}, nil
				})}, nil
			}}
			c := r.reputation(context.Background(), Work{Address: "8.8.8.8", RunID: "run-1"}, provider)
			if calls != 1 || c.State != "review" || c.HTTPStatus != status || c.Report != nil {
				t.Fatalf("bad denial handling %+v calls %d", c, calls)
			}
		}
	}
}

func TestReputationAccessPauseAndMissingKeyDoNotMakeRequests(t *testing.T) {
	r := Runner{IPOKPauseReason: "signature_banned", Factory: func(Endpoint, time.Duration) (*http.Client, error) {
		t.Fatal("queried a paused or unconfigured source")
		return nil, ErrInvalid
	}}
	if r.reputation(context.Background(), Work{}, "ipok").Reason != "provider_access_paused" {
		t.Fatal("pause not retained")
	}
	if r.reputation(context.Background(), Work{}, "iprisk").Reason != "provider_key_not_configured" {
		t.Fatal("missing key not reported")
	}
}

func TestEvaluateRejectsReportForAnotherTarget(t *testing.T) {
	r := goodResult()
	for i := range r.Checks {
		if r.Checks[i].Name == "ipok" {
			r.Checks[i].Report.TargetIP = "1.1.1.1"
		}
	}
	if Evaluate(r, "8.8.8.8", "SG") != "fail" {
		t.Fatal("accepted target mismatch")
	}
}

func TestReputationMalformedReportRemainsAReviewableCompletedCheck(t *testing.T) {
	now := time.Now().UTC()
	for _, field := range []string{"future_time", "oversized_cache"} {
		d := ipokContract(now)
		if field == "future_time" {
			mapField(d, "riskAssessment")["assessedAt"] = now.Add(time.Hour).Format(time.RFC3339)
		}
		if field == "oversized_cache" {
			d["upstream"] = strings.Repeat("x", 100)
		}
		c := parseReputation(facts("ipok", "review", ""), d, "8.8.8.8", now)
		if c.Report != nil || c.State != "review" || c.Reason != "provider_response_invalid" {
			t.Fatalf("malformed report retained: %+v", c)
		}
		if err := ValidateResult(Result{Checks: []Check{c}}, now); err != nil {
			t.Fatalf("one malformed source prevents committing other evidence: %v", err)
		}
	}
}

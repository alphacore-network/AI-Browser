package ipacceptance

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Model the actual limited IPOK + available direct classifier + paused IPRisk
// shape. A missing channel must not delete independently verified test types.
func alternativeReputationResult() Result {
	r := goodResult()
	no := false
	now := time.Now().UTC()
	for i := range r.Checks {
		c := &r.Checks[i]
		switch c.Name {
		case "ipapi-is":
			*c = Check{Name: c.Name, State: "review", Reason: "provider_key_not_configured", CheckedAt: now}
		case "proxycheck":
			c.Abuser = nil // compromised=false is not proof of absence from threat lists.
		case "ipok":
			c.State, c.Reason, c.Report.Level = "review", "provider_evidence_incomplete", "limited"
			c.Report.Sources = []ReputationSource{{Name: "StopForumSpam", State: "current", ObservedAt: &now, Abuser: &no}}
		case "iprisk":
			*c = Check{Name: c.Name, State: "review", Reason: "provider_browser_challenge_or_incomplete", CheckedAt: now}
		}
	}
	return r
}

func reputationDimension(a Assessment) AssessmentDimension {
	for _, d := range a.Dimensions {
		if d.Name == "reputation" {
			return d
		}
	}
	panic("reputation dimension missing")
}

func TestLimitedIPOKWarningRequiresIndependentClearEvidence(t *testing.T) {
	cases := []struct {
		name, level, want  string
		alternate, flagged bool
	}{
		{"limited with corroboration", "limited", "pass", true, false},
		{"limited without corroboration", "limited", "review", false, false},
		{"complete vendor warning", "current", "review", true, false},
		{"positive provider classification", "limited", "fail", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := goodResult()
			risk, flagged := 70.0, true
			for i := range r.Checks {
				c := &r.Checks[i]
				switch c.Name {
				case "ipok":
					c.Report.Level, c.Report.Score = tc.level, &risk
					c.State, c.Reason = "review", "provider_evidence_incomplete"
				case "iprisk":
					c.Report.Level = "standard"
					if !tc.alternate {
						c.State, c.Reason, c.Report = "review", "provider_unavailable", nil
					}
				case "ipapi-is":
					if tc.flagged {
						c.Hosting = &flagged
					}
				}
			}
			if got := Evaluate(r, "8.8.8.8", "SG"); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
			if tc.want == "pass" {
				d := reputationDimension(Assess(r.Checks, "8.8.8.8", time.Now()))
				if !strings.Contains(strings.Join(d.Reasons, " "), "limited_vendor_score_advisory") {
					t.Fatalf("limited provider warning was lost: %+v", d)
				}
			}
		})
	}
}

func TestAlternativeChannelsCoverAllReputationTypes(t *testing.T) {
	r := alternativeReputationResult()
	a := Assess(r.Checks, "8.8.8.8", time.Now())
	if a.TypeCoverage != 100 || a.State != "checked" || len(reputationDimension(a).Tests) != 8 || len(a.Missing) != 0 || len(a.Unavailable) != 3 {
		t.Fatalf("typed evidence or unavailable channels lost: %+v", a)
	}
	if EvaluateProfile(r, "8.8.8.8", "SG", Profile) != "pass" {
		t.Fatal("complete typed evidence did not pass")
	}
}

func TestDuplicateVendorFlagsMergeChannelsWithoutInflatingCoverage(t *testing.T) {
	r := alternativeReputationResult()
	no := false
	var observed time.Time
	for _, c := range r.Checks {
		if c.Name == "proxycheck" {
			observed = c.CheckedAt
		}
	}
	for i := range r.Checks {
		c := &r.Checks[i]
		if c.Name == "ipok" {
			c.Report.Sources = append(c.Report.Sources,
				ReputationSource{Name: "proxycheck", State: "current", ObservedAt: &observed, VPN: &no},
				ReputationSource{Name: "PROXYCHECK.IO", State: "current", ObservedAt: &observed, VPN: &no})
		}
	}
	a := Assess(r.Checks, "8.8.8.8", time.Now())
	for _, test := range reputationDimension(a).Tests {
		if test.Name == "vpn" && (len(test.Evidence) != 1 || test.Evidence[0].Source != "proxycheck.io" || len(test.Evidence[0].Channels) != 2) {
			t.Fatalf("alias/channel duplication remained: %+v", test)
		}
	}
	if len(a.Sources) != 2 || a.TypeCoverage != 100 {
		t.Fatalf("duplicate evidence changed source independence: %+v", a)
	}
}

func TestMissingTypeCannotBeInferredFromOtherClearFlags(t *testing.T) {
	for _, kind := range reputationTypes {
		t.Run(kind, func(t *testing.T) {
			r := alternativeReputationResult()
			for i := range r.Checks {
				c := &r.Checks[i]
				if c.Name == "proxycheck" {
					switch kind {
					case "proxy":
						c.Proxy = nil
					case "hosting":
						c.Hosting = nil
					case "vpn":
						c.VPN = nil
					case "tor":
						c.Tor = nil
					case "anonymous":
						c.Anonymous = nil
					case "compromised":
						c.Compromised = nil
					case "scraper":
						c.Scraper = nil
					}
				}
				if kind == "abuser" && c.Report != nil {
					c.Report.Sources = nil
				}
			}
			a := Assess(r.Checks, "8.8.8.8", time.Now())
			if a.TypeCoverage != 96 || a.State != "review" || len(a.Missing) != 1 || a.Missing[0] != "reputation:"+kind {
				t.Fatalf("missing type was inferred away: %+v", a)
			}
		})
	}
}

func TestStaleAndConflictingReputationEvidenceCannotDisappearThroughDedup(t *testing.T) {
	for _, current := range []bool{false, true} {
		r := alternativeReputationResult()
		yes := true
		observed, state := time.Now().UTC(), "current"
		if !current {
			observed, state = observed.Add(-74*time.Hour), "stale"
		}
		for i := range r.Checks {
			if r.Checks[i].Name == "ipok" {
				r.Checks[i].Report.Sources = append(r.Checks[i].Report.Sources, ReputationSource{Name: "IP2Location", State: state, ObservedAt: &observed, Hosting: &yes})
			}
		}
		a := Assess(r.Checks, "8.8.8.8", time.Now())
		if current && (a.State != "fail" || a.TypeCoverage != 100 || a.Score == nil || *a.Score != 95.63) {
			t.Fatalf("current adverse lost: %+v", a)
		}
		if !current && (a.State != "review" || a.TypeCoverage != 96) {
			t.Fatalf("stale adverse lost: %+v", a)
		}
	}
}

func TestV5CannotOmitNonReputationTestTypes(t *testing.T) {
	for _, name := range []string{"exit_before", "exit_after", "ipwho", "google_browser", "google_region", "stripe_api", "stripe_checkout", "iprisk_environment"} {
		r := alternativeReputationResult()
		for i, c := range r.Checks {
			if c.Name == name {
				r.Checks = append(r.Checks[:i], r.Checks[i+1:]...)
				break
			}
		}
		if Evaluate(r, "8.8.8.8", "SG") != "review" {
			t.Fatalf("omitted %s passed", name)
		}
	}
}

func TestClassifierRetainsAllV3DetectionTypesAndKnownPositives(t *testing.T) {
	for _, positive := range []string{"", "vpn", "tor", "anonymous", "compromised", "scraper"} {
		runner := Runner{}
		runner.Factory = func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(_ *http.Request) (*http.Response, error) {
				body := fmt.Sprintf(`{"status":"ok","8.8.8.8":{"detections":{"proxy":false,"hosting":false,"vpn":%t,"tor":%t,"anonymous":%t,"compromised":%t,"scraper":%t},"location":{"country_code":"SG"}}}`, positive == "vpn", positive == "tor", positive == "anonymous", positive == "compromised", positive == "scraper")
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})}, nil
		}
		c := runner.classification(context.Background(), Work{Address: "8.8.8.8", CountryCode: "SG"}, "proxycheck")
		if c.VPN == nil || c.Tor == nil || c.Anonymous == nil || c.Compromised == nil || c.Scraper == nil || positive != "" && c.State != "fail" || positive == "" && c.State != "pass" {
			t.Fatalf("detection %q discarded: %+v", positive, c)
		}
	}
}

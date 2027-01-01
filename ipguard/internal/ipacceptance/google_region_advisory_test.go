package ipacceptance

import (
	"slices"
	"testing"
	"time"
)

func TestGoogleRegionDisagreementBecomesAdvisoryOnlyWithSupportedStableExit(t *testing.T) {
	for _, tt := range []struct {
		name         string
		change       func(*Check)
		wantAdvisory bool
	}{
		{name: "stable Singapore exit with US Google locale", wantAdvisory: true},
		{name: "unknown Google locale", change: func(c *Check) {
			if c.Name == "google_region" {
				c.CountryCode = "ZZ"
			}
		}},
		{name: "unsupported Google locale", change: func(c *Check) {
			if c.Name == "google_region" {
				c.CountryCode = "CN"
			}
		}},
		{name: "unsupported exit", change: func(c *Check) {
			if slices.Contains([]string{"ipwho", "ipapi-is", "proxycheck"}, c.Name) {
				c.CountryCode = "CN"
			}
		}},
		{name: "disagreement among independent sources", change: func(c *Check) {
			if c.Name == "ipwho" {
				c.CountryCode = "JP"
			}
		}},
		{name: "only one fresh source", change: func(c *Check) {
			if c.Name == "ipwho" || c.Name == "proxycheck" {
				c.CheckedAt = c.CheckedAt.Add(-EvidenceMaxAge - time.Hour)
			}
		}},
		{name: "exit changed during the check", change: func(c *Check) {
			if c.Name == "exit_after" {
				c.ExitIP = "1.1.1.1"
			}
		}},
		{name: "failure other than country disagreement", change: func(c *Check) {
			if c.Name == "google_region" {
				c.Reason = "browser_connection_failed"
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := goodResult()
			for i := range r.Checks {
				c := &r.Checks[i]
				if c.Name == "google_region" {
					c.State, c.Reason, c.CountryCode = "fail", "google_country_disagreement", "US"
				}
				if tt.change != nil {
					tt.change(c)
				}
			}
			a := Assess(r.Checks, "8.8.8.8", time.Now())
			if a.GoogleRegionAdvisory != tt.wantAdvisory {
				t.Fatalf("Google region advisory = %v, want %v", a.GoogleRegionAdvisory, tt.wantAdvisory)
			}
			if verdict := Evaluate(r, "8.8.8.8", "SG"); (verdict == "pass") != tt.wantAdvisory {
				t.Fatalf("verdict = %q with advisory %v", verdict, tt.wantAdvisory)
			}
			if tt.wantAdvisory {
				if verdict := Evaluate(r, "8.8.8.8", "JP"); verdict == "pass" {
					t.Fatal("advisory bypassed the independently observed delivery country")
				}
				for _, d := range a.Dimensions {
					if d.Name == "web" && !slices.ContainsFunc(d.Items, func(item AssessmentItem) bool {
						return item.Name == "google_region" && slices.Contains(item.Reasons, googleRegionAdvisoryReason) && item.Observations[0].Value == "US"
					}) {
						t.Fatal("the advisory lost the original Google observation")
					}
				}
			}
		})
	}
}

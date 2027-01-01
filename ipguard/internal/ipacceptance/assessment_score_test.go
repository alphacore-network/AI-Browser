package ipacceptance

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestSharedPointRangeKeepsUnknownTestsSeparateFromDeductions(t *testing.T) {
	now := time.Now().UTC()
	partial := publicFixture()
	yes := true
	for i := range partial.Checks {
		if partial.Checks[i].Name == "iprisk" {
			partial.Checks[i].State = "fail"
			partial.Checks[i].Report.Sources = []ReputationSource{{Name: "IP2Location", State: "current", ObservedAt: &now, Hosting: &yes}}
		}
	}
	a := Assess(partial.Checks, "8.8.8.8", now)
	if a.Score != nil || a.Coverage != 45 || a.State != "fail" || a.Points != (AssessmentPoints{Earned: 40.63, Deducted: 4.37, Unresolved: 55, Minimum: 40.63, Maximum: 95.63}) {
		t.Fatalf("missing route tests were passed, deducted, or given a smaller denominator: %+v", a)
	}
	full := goodResult()
	for i := range full.Checks {
		for _, c := range partial.Checks {
			if full.Checks[i].Name == c.Name {
				full.Checks[i] = c
			}
		}
	}
	complete := Assess(full.Checks, "8.8.8.8", now)
	if complete.Score == nil || *complete.Score != 95.63 || complete.Points.Deducted != a.Points.Deducted || complete.Points.Unresolved != 0 || complete.Points.Minimum != complete.Points.Maximum {
		t.Fatalf("public and full assessments did not preserve shared weights: %+v", complete)
	}
	expired := Assess(partial.Checks, "8.8.8.8", now.Add(73*time.Hour))
	if expired.Score != nil || expired.Points != (AssessmentPoints{Unresolved: 100, Maximum: 100}) {
		t.Fatalf("stale evidence still awarded or deducted points: %+v", expired)
	}
}

func TestExpiredSiblingCannotInvalidateCurrentHostingEvidence(t *testing.T) {
	now := time.Now().UTC()
	r := goodResult()
	yes, no := true, false
	old, recent := now.Add(-73*time.Hour), now.Add(-2*time.Hour)
	for i := range r.Checks {
		c := &r.Checks[i]
		if c.Name == "iprisk" {
			c.State = "fail"
			c.Report.Sources = []ReputationSource{
				{Name: "IPsum", State: "current", ObservedAt: &old, Abuser: &no},
				{Name: "IP2Location", State: "current", ObservedAt: &recent, Hosting: &yes},
			}
			if c.Report.Validate(c.Name, now) == nil {
				t.Fatal("new payload admission incorrectly relaxed")
			}
		}
	}
	before, _ := json.Marshal(r)
	a := Assess(r.Checks, "8.8.8.8", now)
	if a.Coverage != 100 || a.Score == nil || *a.Score != 95.63 || a.State != "fail" {
		t.Fatalf("expired sibling erased a current adverse observation: %+v", a)
	}
	for _, test := range reputationDimension(a).Tests {
		if test.Name == "hosting" && (test.State != "fail" || test.Evidence[0].ObservedAt == nil) {
			t.Fatal("hosting conclusion or original observation date lost")
		}
	}
	// When the hosting observation itself expires it must become unresolved,
	// even though the collecting check is still within its own validity window.
	aged := Assess(r.Checks, "8.8.8.8", now.Add(71*time.Hour))
	if aged.Score != nil || aged.Coverage != 96 {
		t.Fatal("collection time was used to refresh an expired adverse observation")
	}
	for _, item := range reputationDimension(aged).Items {
		if item.Deducted != 0 {
			t.Fatal("an unresolved old flag was converted into a new current deduction")
		}
	}
	after, _ := json.Marshal(r)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("read-time assessment rewrote source states or timestamps")
	}
}

func TestMalformedStoredReportStillCannotSupplyCurrentEvidence(t *testing.T) {
	for _, malformed := range []string{"future", "duplicate", "metric"} {
		t.Run(malformed, func(t *testing.T) {
			r := goodResult()
			now := time.Now().UTC()
			yes := true
			for i := range r.Checks {
				c := &r.Checks[i]
				if c.Name != "iprisk" {
					continue
				}
				c.Report.Sources = []ReputationSource{{Name: "IP2Location", State: "current", ObservedAt: &now, Hosting: &yes}}
				switch malformed {
				case "future":
					future := now.Add(time.Hour)
					c.Report.Sources[0].ObservedAt = &future
				case "duplicate":
					c.Report.Sources = append(c.Report.Sources, c.Report.Sources[0])
				case "metric":
					c.Report.Metric = "risk"
				}
			}
			a := Assess(r.Checks, "8.8.8.8", now)
			if a.Coverage != 96 || a.Score != nil {
				t.Fatalf("malformed report supplied current evidence: %+v", a)
			}
		})
	}
}

func TestScoreExplainsIndependentDeductionsWithoutDimensionCliffs(t *testing.T) {
	r := goodResult()
	yes := true
	for i := range r.Checks {
		c := &r.Checks[i]
		c.CountryCode, c.City = "JP", ""
		switch c.Name {
		case "ipapi-is":
			c.Hosting, c.State = &yes, "fail"
		case "proxycheck":
			c.City = "Shinjuku"
		case "ipwho":
			c.City = "Tokyo"
		case "google_region":
			c.State, c.CountryCode, c.Reason = "fail", "CN", "google_country_disagreement"
		}
	}
	a := Assess(r.Checks, "8.8.8.8", time.Now())
	if a.Coverage != 100 || a.Score == nil || *a.Score != 91.13 || a.State != "fail" {
		t.Fatalf("independent deductions were lost or gated as approved: %+v", a)
	}
	deductions, weights, earned := map[string]int{}, 0, 0
	for _, d := range a.Dimensions {
		dimensionEarned := 0
		for _, item := range d.Items {
			weights += pointCents(item.Weight)
			earned += pointCents(item.Earned)
			dimensionEarned += pointCents(item.Earned)
			if item.Deducted > 0 {
				deductions[item.Name] = pointCents(item.Deducted)
			}
		}
		if dimensionEarned != pointCents(d.Earned) {
			t.Fatal("dimension and item points disagree")
		}
	}
	if weights != 10000 || earned != 9113 || !reflect.DeepEqual(deductions, map[string]int{"hosting": 437, "location_city": 200, "google_region": 250}) {
		t.Fatalf("score cannot be reconciled with visible deductions: %d %d %+v", weights, earned, deductions)
	}
}

func TestFailedStripeDoesNotRemovePassedGooglePoints(t *testing.T) {
	r := goodResult()
	for i := range r.Checks {
		if r.Checks[i].Name == "stripe_checkout" {
			r.Checks[i].State = "fail"
			r.Checks[i].Reason = "stripe_payment_form_unavailable"
		}
	}
	a := Assess(r.Checks, "8.8.8.8", time.Now())
	if a.Score == nil || *a.Score != 97.5 || a.State != "fail" || a.Coverage != 100 {
		t.Fatalf("Stripe failure hid independent Google checks: %+v", a)
	}
}

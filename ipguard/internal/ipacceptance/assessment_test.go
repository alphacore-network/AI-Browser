package ipacceptance

import (
	"testing"
	"time"
)

func TestCheckReuseWindow(t *testing.T) {
	for profile, want := range map[string]time.Duration{Profile: 72 * time.Hour, PublicProfile: 72 * time.Hour, LightProfile: 24 * time.Hour} {
		if got := reuseWindow(profile); got != want {
			t.Errorf("profile %s reuses results for %v, want %v", profile, got, want)
		}
	}
}

func TestAssessmentKeepsCoverageSeparateFromScore(t *testing.T) {
	r := goodResult()
	a := Assess(r.Checks, "8.8.8.8", time.Now())
	if a.Score == nil || *a.Score != 100 || a.TypeCoverage != 100 || a.State != "checked" || a.PendingPoints() != nil {
		t.Fatalf("complete: %+v", a)
	}
	a = Assess(r.Checks[:1], "8.8.8.8", time.Now())
	if a.Coverage != 10 || a.Score != nil || a.State != "review" {
		t.Fatalf("partial exit became complete: %+v", a)
	}
	if points := a.PendingPoints(); points == nil || *points != a.Points {
		t.Fatalf("partial exit lost its measured bounds: %+v", a)
	}
	a = Assess(nil, "8.8.8.8", time.Now())
	if a.Score != nil || a.State != "review" || a.PendingPoints() != nil {
		t.Fatal("no evidence was scored")
	}
}

func TestRecordedAssessmentKeepsExpiredScoreSeparateFromCurrentEvidence(t *testing.T) {
	r := goodResult()
	finished := time.Now().UTC()
	for i := range r.Checks {
		if r.Checks[i].Name == "stripe_api" {
			r.Checks[i].State = "fail"
		}
	}
	before := AssessRecorded(r.Checks, "8.8.8.8", &finished, finished)
	if before.Score == nil || *before.Score != 97.5 || before.State != "fail" || before.HistoricalScore != nil {
		t.Fatalf("unexpected fresh score: %+v", before)
	}
	after := AssessRecorded(r.Checks, "8.8.8.8", &finished, finished.Add(EvidenceMaxAge+time.Second))
	if after.Score != nil || after.Coverage != 0 || after.State != "review" || after.RecordedAt == nil ||
		!after.RecordedAt.Equal(finished) || after.HistoricalScore == nil ||
		after.HistoricalScore.Score != 97.5 || after.HistoricalScore.State != "fail" {
		t.Fatalf("expired evidence lost its original result or remained current: %+v", after)
	}
}

func TestRecordedAssessmentCannotScoreChecksNeverObservedOrVisible(t *testing.T) {
	r := goodResult()
	finished := time.Now().UTC()
	for i := range r.Checks {
		if r.Checks[i].Name == "google_region" {
			r.Checks[i].State = "review"
		}
	}
	got := AssessRecorded(r.Checks, "8.8.8.8", &finished, finished.Add(EvidenceMaxAge+time.Second))
	if got.Score != nil || got.HistoricalScore != nil {
		t.Fatalf("incomplete evidence gained a historical total: %+v", got)
	}
	before := Assess(r.Checks, "8.8.8.8", finished)
	if got.HistoricalRange == nil || got.HistoricalRange.Minimum != before.Points.Minimum ||
		got.HistoricalRange.Maximum != before.Points.Maximum || got.HistoricalRange.State != before.State {
		t.Fatalf("lost the range actually supported at completion: %+v", got.HistoricalRange)
	}
	empty := AssessRecorded(nil, "8.8.8.8", &finished, finished.Add(EvidenceMaxAge+time.Second))
	if empty.HistoricalRange != nil || empty.HistoricalScore != nil {
		t.Fatal("empty run acquired a historical measurement")
	}
}

func TestIncompleteRerunKeepsPriorFullScoreAndDate(t *testing.T) {
	result := goodResult()
	earlier := time.Now().UTC()
	for i := range result.Checks {
		result.Checks[i].CheckedAt = earlier
	}
	later := earlier.Add(3 * time.Hour)
	current := AssessRecorded(nil, "8.8.8.8", &later, later)
	current.RetainPriorAssessment(result.Checks, "8.8.8.8", &earlier)
	if current.Score != nil || current.State != "review" || current.HistoricalScore == nil ||
		current.HistoricalScore.Score != 100 || !current.HistoricalScore.RecordedAt.Equal(earlier) ||
		!current.RecordedAt.Equal(later) {
		t.Fatalf("historical result was lost or used as the new verdict: %+v", current)
	}
}

func TestCollectionGapsAreSeparateFromMissingTestTypes(t *testing.T) {
	r := alternativeReputationResult()
	a := Assess(r.Checks, "8.8.8.8", time.Now())
	if a.TypeCoverage != 100 || a.Coverage != 100 || a.CheckCoverage != 75 || a.CompletedChecks != 9 || a.TotalChecks != 12 || len(a.PendingChecks) != 3 || a.Score == nil || *a.Score != 100 || a.State != "checked" {
		t.Fatalf("collection gaps hid covered tests or disappeared: %+v", a)
	}
	r = goodResult()
	for i := range r.Checks {
		if r.Checks[i].Name == "stripe_checkout" {
			r.Checks[i].State = "fail"
		}
		if r.Checks[i].Name == "google_region" {
			r.Checks[i].State = "review"
			r.Checks[i].Reason = "google_country_not_confirmed"
		}
	}
	a = Assess(r.Checks, "8.8.8.8", time.Now())
	if a.TypeCoverage != 97 || a.Coverage != 97 || a.Score != nil || a.State != "fail" || len(a.PendingChecks) != 1 || a.PendingChecks[0] != "google_region" {
		t.Fatalf("Stripe failure hid unknown Google region: %+v", a)
	}
}

func TestLocationAloneCannotLookLikeAFullScore(t *testing.T) {
	now := time.Now().UTC()
	a := Assess([]Check{{Name: "ipwho", State: "pass", CountryCode: "TZ", CheckedAt: now}}, "8.8.8.8", now)
	if a.TypeCoverage != 10 || a.Score != nil || a.State != "review" || len(a.Dimensions) != 5 {
		t.Fatalf("partial location evidence advertised a comparable score: %+v", a)
	}
}

func TestFreshCountryConflictIsObservedAdverseEvidence(t *testing.T) {
	r := goodResult()
	now := time.Now().UTC()
	for i := range r.Checks {
		c := &r.Checks[i]
		c.CountryCode, c.City = "SG", ""
		if c.Name == "ipwho" {
			c.CountryCode = "HK"
		}
	}
	a := Assess(r.Checks, "8.8.8.8", now)
	if a.Version != AssessmentVersion || a.CompletedChecks != 12 || len(a.PendingChecks) != 0 || a.Coverage != 100 || a.TypeCoverage != 100 || a.Score == nil || *a.Score != 92 || a.State != "fail" {
		t.Fatalf("known country conflict was mistaken for missing evidence: %+v", a)
	}
	for _, d := range a.Dimensions {
		if d.Name == "location" && (d.State != "fail" || len(d.Reasons) != 1 || d.Reasons[0] != "location_countries_disagree") {
			t.Fatalf("country disagreement disappeared: %+v", d)
		}
	}
	// Collection remains incomplete even when another channel covers its types.
	for i := range r.Checks {
		if r.Checks[i].Name == "ipok" {
			r.Checks[i].State = "review"
			r.Checks[i].Reason = "provider_daily_quota_exhausted"
		}
	}
	if a = Assess(r.Checks, "8.8.8.8", now); a.Coverage != 100 || a.Score == nil || *a.Score != 92 || a.State != "fail" || a.CheckCoverage != 91 || len(a.PendingChecks) != 1 || a.PendingChecks[0] != "ipok" {
		t.Fatalf("country disagreement concealed missing source: %+v", a)
	}
}

func TestStaleCountryDoesNotCreateCurrentCountryConflict(t *testing.T) {
	r := goodResult()
	now := time.Now().UTC()
	for i := range r.Checks {
		r.Checks[i].CountryCode, r.Checks[i].City = "SG", ""
	}
	r.Checks = append(r.Checks, Check{Name: "ip-api", State: "pass", CountryCode: "HK", CheckedAt: now.Add(-EvidenceMaxAge - time.Minute)})
	a := Assess(r.Checks, "8.8.8.8", now)
	for _, d := range a.Dimensions {
		if d.Name == "location" && d.State != "pass" {
			t.Fatalf("stale country created a current disagreement: %+v", d)
		}
	}
}

func TestObservedCityTranslationsDoNotManufactureLocationConflicts(t *testing.T) {
	for _, tc := range []struct{ country, english, translated string }{
		{"SG", "Singapore", "新加坡"}, {"TZ", "Dar es Salaam", "达累斯萨拉姆"},
		{"JP", "Osaka", "大阪市"}, {"JP", "Tokyo", "东京"},
	} {
		if assessmentCity(tc.country, tc.english) != assessmentCity(tc.country, tc.translated) {
			t.Fatalf("same observed city was treated as two places: %+v", tc)
		}
	}
	if assessmentCity("TZ", "Mwanza") == assessmentCity("TZ", "达累斯萨拉姆") || assessmentCity("TH", "新加坡") == assessmentCity("SG", "Singapore") || assessmentCity("JP", "Shibuya City") == assessmentCity("JP", "东京") {
		t.Fatal("normalization hid a different city or country")
	}
}

func TestAssessmentDeduplicatesSourcesAndRetainsAdverseFacts(t *testing.T) {
	r := goodResult()
	now := time.Now().UTC()
	yes, no := true, false
	for i := range r.Checks {
		c := &r.Checks[i]
		if c.Report != nil {
			c.Report.Sources = []ReputationSource{{Name: "proxycheck.io", State: "current", ObservedAt: &now, Proxy: &no, Hosting: &no}}
		}
	}
	a := Assess(r.Checks, "8.8.8.8", now)
	if len(a.Sources) != 2 {
		t.Fatalf("expected proxycheck.io and ip-api.com once each: %v", a.Sources)
	}
	for i := range r.Checks {
		if r.Checks[i].Name == "iprisk" {
			r.Checks[i].Report.Sources = append(r.Checks[i].Report.Sources, ReputationSource{Name: "IP2Location", State: "undated", Hosting: &yes})
		}
	}
	a = Assess(r.Checks, "8.8.8.8", now)
	if a.State != "review" || a.Coverage != 96 {
		t.Fatalf("undated hosting conflict disappeared: %+v", a)
	}
	for i := range r.Checks {
		if r.Checks[i].Name == "proxycheck" {
			r.Checks[i].Proxy = &yes
		}
	}
	a = Assess(r.Checks, "8.8.8.8", now)
	if a.State != "fail" || a.Score != nil || a.Coverage != 96 {
		t.Fatalf("positive flag disappeared: %+v", a)
	}
}

func TestConfigurationSkipsDoNotReplaceRealDatedAssessment(t *testing.T) {
	r := goodResult()
	now := time.Now().UTC()
	r.Checks = append(r.Checks, Check{Name: "ipok", State: "review", Reason: "provider_access_paused", CheckedAt: now.Add(time.Minute)})
	a := Assess(r.Checks, "8.8.8.8", now)
	if a.TypeCoverage != 100 {
		t.Fatalf("configuration skip replaced real report: %+v", a)
	}
	for i := range r.Checks {
		r.Checks[i].CheckedAt = now.Add(-73 * time.Hour)
	}
	if a = Assess(r.Checks, "8.8.8.8", now); a.Score != nil || a.Coverage != 0 {
		t.Fatal("stale evidence counted")
	}
}

func TestAssessmentRefusesWrongReportTargetAndReagedSources(t *testing.T) {
	r := goodResult()
	now := time.Now().UTC()
	for i := range r.Checks {
		if r.Checks[i].Report != nil {
			r.Checks[i].Report.TargetIP = "1.1.1.1"
			break
		}
	}
	if Assess(r.Checks, "8.8.8.8", now).State != "fail" {
		t.Fatal("foreign score accepted")
	}
	r = goodResult()
	old := now.Add(-73 * time.Hour)
	for i := range r.Checks {
		if r.Checks[i].Name == "proxycheck" || r.Checks[i].Name == "ipapi-is" {
			r.Checks[i].CheckedAt = old
		}
		if r.Checks[i].Report != nil {
			r.Checks[i].Report.ObservedAt = &old
			for j := range r.Checks[i].Report.Sources {
				r.Checks[i].Report.Sources[j].ObservedAt = &old
			}
		}
	}
	if a := Assess(r.Checks, "8.8.8.8", now); a.Coverage != 65 || a.State != "review" {
		t.Fatal("collect time reaged old report")
	}
}

func TestAssessmentCityAliasesRetainRealLocationDisagreements(t *testing.T) {
	for _, tc := range []struct {
		name, country, first, second, state string
	}{
		{"observed US alias", "US", "New York", "New York City", "pass"},
		{"casing and whitespace", "US", " New  York ", "NEW YORK CITY", "pass"},
		{"actual traditional Chinese label", "US", "紐約", "New York City", "pass"},
		{"simplified Chinese label", "US", "纽约市", "New York", "pass"},
		{"actual Los Angeles translation", "US", "洛杉矶", "Los Angeles", "pass"},
		{"traditional Los Angeles label", "US", "洛杉磯", "Los Angeles", "pass"},
		{"different translated cities", "US", "紐約", "Los Angeles", "fail"},
		{"different US cities", "US", "New York", "Los Angeles", "fail"},
		{"alias is country specific", "CA", "New York", "New York City", "fail"},
		{"observed Japanese labels", "JP", "Tokyo", "Shinjuku", "fail"},
		{"observed Singapore labels", "SG", "Singapore", "Singapore (Kallang)", "fail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := goodResult()
			for i := range r.Checks {
				c := &r.Checks[i]
				c.CountryCode = tc.country
				c.City = ""
				if c.Name == "proxycheck" {
					c.City = tc.first
				}
				if c.Name == "ipwho" {
					c.City = tc.second
				}
			}
			a := Assess(r.Checks, "8.8.8.8", time.Now())
			if a.TypeCoverage != 100 || a.CheckCoverage != 100 || a.Coverage != 100 || a.Score == nil {
				t.Fatalf("observed city comparison lost coverage: %+v", a)
			}
			if tc.state == "fail" && (*a.Score != 98 || a.State != "checked" || Evaluate(r, "8.8.8.8", tc.country) != "pass") {
				t.Fatalf("city advisory failed admission or lost its deduction: %+v", a)
			}
			for _, d := range a.Dimensions {
				if d.Name != "location" {
					continue
				}
				wantCity := "pass"
				if tc.state == "fail" {
					wantCity = "advisory"
				}
				if d.State != "pass" || d.Items[1].State != wantCity {
					t.Fatalf("unexpected country/city result: %+v", d)
				}
			}
		})
	}
}

func TestCityConflictDoesNotHideMissingRequiredEvidence(t *testing.T) {
	for _, missing := range []string{"ipok", "ipwho"} {
		t.Run(missing, func(t *testing.T) {
			r := goodResult()
			for i := range r.Checks {
				c := &r.Checks[i]
				c.CountryCode, c.City = "JP", ""
				if c.Name == "proxycheck" {
					c.City = "Shinjuku"
				}
				if c.Name == "ipapi-is" {
					c.City = "Tokyo"
				}
				if c.Name == missing {
					c.State, c.Reason = "review", "provider_unavailable"
					c.Report = nil
					c.CountryCode, c.City = "", ""
				}
			}
			a := Assess(r.Checks, "8.8.8.8", time.Now())
			wantState := "checked"
			if missing == "ipwho" {
				wantState = "review"
			}
			if a.CheckCoverage != 91 || a.State != wantState ||
				len(a.PendingChecks) != 1 || a.PendingChecks[0] != missing {
				t.Fatalf("city conflict concealed pending %s: %+v", missing, a)
			}
			if missing == "ipwho" && (a.TypeCoverage != 90 || a.Coverage != 90 || a.Score != nil) {
				t.Fatalf("failed comparison hid missing location test: %+v", a)
			}
			if missing == "ipok" && (a.TypeCoverage != 100 || a.Coverage != 100 || a.Score == nil || *a.Score != 98) {
				t.Fatalf("redundant collection gap hid completed comparison: %+v", a)
			}
		})
	}
}

func TestMissingOrStaleLocationIsStillUnobserved(t *testing.T) {
	now := time.Now().UTC()
	for _, stale := range []bool{false, true} {
		r := goodResult()
		for i := range r.Checks {
			c := &r.Checks[i]
			c.CountryCode, c.City = "JP", "Tokyo"
			if c.Name == "ipwho" {
				c.CountryCode, c.City = "", ""
				if stale {
					c.CheckedAt = now.Add(-EvidenceMaxAge - time.Second)
					c.City = "Shinjuku"
				} else {
					c.State, c.Reason = "review", "provider_unavailable"
				}
			}
		}
		a := Assess(r.Checks, "8.8.8.8", now)
		if a.TypeCoverage != 90 || a.CheckCoverage != 91 || a.Coverage != 90 || a.Score != nil || a.State != "review" {
			t.Fatalf("missing/stale location became an observed failure (stale=%v): %+v", stale, a)
		}
	}
}

func TestEnvironmentRejectsForeignTargetsIncompleteAndDuplicateSignals(t *testing.T) {
	r := goodResult()
	var env *BrowserEnvironment
	for _, c := range r.Checks {
		if c.Environment != nil {
			env = c.Environment
		}
	}
	if env == nil {
		t.Fatal("fixture missing environment")
	}
	env.ExitIP = "1.1.1.1"
	if Evaluate(r, "8.8.8.8", "SG") != "fail" {
		t.Fatal("foreign route passed")
	}
	env.ExitIP = env.TargetIP
	env.Signals[0].State = "review"
	if ValidateResult(r, time.Now()) == nil {
		t.Fatal("unconfirmed signal accepted as pass")
	}
	env.Signals[0].State = "pass"
	env.Signals[1].Name = env.Signals[0].Name
	if env.Validate() == nil {
		t.Fatal("duplicate signals accepted")
	}
}

func TestCompletedFullResultKeepsItsVerdictAndScore(t *testing.T) {
	now := time.Now().UTC()
	finished := now.Add(-365 * 24 * time.Hour)
	result := goodResult()
	for i := range result.Checks {
		check := &result.Checks[i]
		check.CheckedAt = finished
		if check.Report != nil {
			checkedAt := finished
			check.Report.ObservedAt = &checkedAt
			for j := range check.Report.Sources {
				check.Report.Sources[j].ObservedAt = &checkedAt
			}
		}
	}
	if got := EvaluateCompleted(result, "8.8.8.8", "SG", finished); got != "pass" {
		t.Fatalf("year-old completed full test: got %s, want pass", got)
	}
	a := AssessCompleted(result.Checks, "8.8.8.8", finished)
	if a.Score == nil || *a.Score != 100 || a.State != "checked" || !a.RecordedAt.Equal(finished) {
		t.Fatalf("lost original evidence: %+v", a)
	}
	for i := range result.Checks {
		if result.Checks[i].Name == "stripe_api" {
			result.Checks[i].State = "fail"
		}
	}
	if got := EvaluateCompleted(result, "8.8.8.8", "SG", finished); got != "fail" {
		t.Fatalf("elapsed time changed a failed result: %s", got)
	}
}

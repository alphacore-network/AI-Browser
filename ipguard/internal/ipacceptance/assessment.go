package ipacceptance

import (
	"sort"
	"strings"
	"time"
)

const AssessmentVersion = "ip-evidence-v13"

// EvidenceMaxAge is shared by native assessments and Inventory source rows.
const EvidenceMaxAge = 72 * time.Hour

// Assessment is a reproducible summary of observed tests, not a calibrated
// fraud probability. Unknown evidence earns no coverage and cannot pass a gate.
type Assessment struct {
	GoogleRegionAdvisory bool                  `json:"google_region_advisory,omitempty"`
	Version              string                `json:"version"`
	Score                *float64              `json:"score"`
	RecordedAt           *time.Time            `json:"recorded_at,omitempty"`
	HistoricalScore      *HistoricalScore      `json:"historical_score,omitempty"`
	HistoricalRange      *HistoricalRange      `json:"historical_range,omitempty"`
	Points               AssessmentPoints      `json:"points"`
	Coverage             int                   `json:"coverage"`
	TypeCoverage         int                   `json:"type_coverage"`
	CheckCoverage        int                   `json:"check_coverage"`
	CompletedChecks      int                   `json:"completed_checks"`
	TotalChecks          int                   `json:"total_checks"`
	PendingChecks        []string              `json:"pending_checks"`
	State                string                `json:"state"`
	Dimensions           []AssessmentDimension `json:"dimensions"`
	Sources              []string              `json:"sources"`
	Missing              []string              `json:"missing"`
	Unavailable          []string              `json:"unavailable,omitempty"`
}

// HistoricalScore is the score supported by the visible evidence at completion.
// It is retained for comparison when some observations age out of the current score.
type HistoricalScore struct {
	Score      float64    `json:"score"`
	State      string     `json:"state"`
	RecordedAt *time.Time `json:"recorded_at,omitempty"`
}

// HistoricalRange preserves only the bounds supported by a partial run at completion.
type HistoricalRange struct {
	Minimum    float64    `json:"minimum"`
	Maximum    float64    `json:"maximum"`
	State      string     `json:"state"`
	RecordedAt *time.Time `json:"recorded_at,omitempty"`
}

// AssessRecorded keeps point-in-time comparison separate from live evidence
// eligibility. Call it only after projecting checks to the requesting caller.
func AssessRecorded(checks []Check, address string, finishedAt *time.Time, now time.Time) Assessment {
	current := Assess(checks, address, now)
	if finishedAt == nil || finishedAt.IsZero() || finishedAt.After(now) {
		return current
	}
	current.RecordedAt = finishedAt
	if current.Score == nil {
		recorded := Assess(checks, address, *finishedAt)
		if recorded.Score != nil {
			current.HistoricalScore = &HistoricalScore{Score: *recorded.Score, State: recorded.State, RecordedAt: finishedAt}
		} else if points := recorded.PendingPoints(); points != nil && *points != current.Points {
			current.HistoricalRange = &HistoricalRange{Minimum: points.Minimum, Maximum: points.Maximum, State: recorded.State, RecordedAt: finishedAt}
		}
	}
	return current
}

// AssessCompleted keeps the score of a completed full run tied to its own
// evidence. Callers still project checks before deriving visible scores.
func AssessCompleted(checks []Check, address string, finishedAt time.Time) Assessment {
	result := Assess(checks, address, finishedAt)
	result.RecordedAt = &finishedAt
	return result
}

// PendingPoints reports the measured bounds of an incomplete assessment.
// A run without measured points has no useful bounds to publish.
func (a Assessment) PendingPoints() *AssessmentPoints {
	if a.Score != nil || a.Coverage == 0 || (a.Points.Minimum == 0 && a.Points.Maximum == 100) {
		return nil
	}
	return &a.Points
}

// RetainPriorAssessment preserves the previous score or measured bounds when
// a new run has incomplete evidence. The caller supplies visible checks for
// the same endpoint revision and checklist.
func (a *Assessment) RetainPriorAssessment(checks []Check, address string, finishedAt *time.Time) {
	if a.Score != nil || a.HistoricalScore != nil || a.RecordedAt == nil || finishedAt == nil || !finishedAt.Before(*a.RecordedAt) {
		return
	}
	prior := Assess(checks, address, *finishedAt)
	if prior.Score != nil {
		a.HistoricalScore = &HistoricalScore{Score: *prior.Score, State: prior.State, RecordedAt: finishedAt}
		a.HistoricalRange = nil
	} else if points := prior.PendingPoints(); a.PendingPoints() == nil && a.HistoricalRange == nil && points != nil {
		a.HistoricalRange = &HistoricalRange{
			Minimum: points.Minimum, Maximum: points.Maximum, State: prior.State, RecordedAt: finishedAt,
		}
	}
}

// Points retain the full 100-point denominator even when evidence is missing.
// The range bounds unresolved tests without awarding or deducting their points.
type AssessmentPoints struct {
	Earned     float64 `json:"earned"`
	Deducted   float64 `json:"deducted"`
	Unresolved float64 `json:"unresolved"`
	Minimum    float64 `json:"minimum"`
	Maximum    float64 `json:"maximum"`
}
type AssessmentDimension struct {
	Name     string           `json:"name"`
	Weight   int              `json:"weight"`
	State    string           `json:"state"`
	Checks   []string         `json:"checks"`
	Reasons  []string         `json:"reasons"`
	Coverage *int             `json:"coverage,omitempty"`
	Tests    []AssessmentTest `json:"tests,omitempty"`
	Earned   float64          `json:"earned"`
	Deducted float64          `json:"deducted"`
	Items    []AssessmentItem `json:"items"`
}

// Assess is shared by run reports and Inventory projections. Aggregator
// scores are shown separately. Underlying flags are keyed by canonical source,
// so a proxycheck result appearing in two reports never becomes two votes.
func Assess(checks []Check, address string, now time.Time) Assessment {
	a := Assessment{Version: AssessmentVersion, State: "review", Dimensions: []AssessmentDimension{}, Sources: []string{}, Missing: []string{}}
	latest := map[string]Check{}
	for _, c := range checks {
		prior, ok := latest[c.Name]
		if !ok || configurationSkip(prior.Reason) && !configurationSkip(c.Reason) || configurationSkip(prior.Reason) == configurationSkip(c.Reason) && c.CheckedAt.After(prior.CheckedAt) {
			latest[c.Name] = c
		}
	}
	a.GoogleRegionAdvisory = googleRegionAdvisory(latest, address, now)
	dimensions := []AssessmentDimension{
		{Name: "exit", Weight: 20, Checks: []string{"exit_before", "exit_after"}},
		{Name: "reputation", Weight: 35, Checks: []string{"proxycheck", "ip-api", "ipok", "iprisk"}},
		{Name: "location", Weight: 10, Checks: []string{"ipwho"}},
		{Name: "environment", Weight: 25, Checks: []string{"iprisk_environment"}},
		{Name: "web", Weight: 10, Checks: []string{"google_browser", "google_region", "stripe_checkout", "stripe_api"}},
	}
	for i := range dimensions {
		if dimensions[i].Name == "reputation" {
			if _, ok := latest["ipapi-is"]; ok {
				dimensions[i].Checks = []string{"proxycheck", "ipapi-is", "ipok", "iprisk"}
				if c, exists := latest["ip-api"]; exists && !configurationSkip(c.Reason) {
					dimensions[i].Checks = append(dimensions[i].Checks, "ip-api")
				}
			}
		}
	}
	observed, earnedCents := 0, 0
	for _, d := range dimensions {
		if d.Name == "reputation" {
			d, sources, unavailable := assessReputation(d, checks, address, now)
			a.Sources = sources
			a.Unavailable = unavailable
			for _, test := range d.Tests {
				if test.State == "review" {
					a.Missing = append(a.Missing, "reputation:"+test.Name)
				}
			}
			observed += *d.Coverage
			if d.State == "fail" {
				a.State = "fail"
			}
			d = scoreReputation(d)
			earnedCents += pointCents(d.Earned)
			a.Dimensions = append(a.Dimensions, d)
			continue
		}
		d.State = "pass"
		d.Reasons = []string{}
		resolved := 0
		for _, name := range d.Checks {
			c, ok := latest[name]
			item := AssessmentItem{Name: name, State: "pass", Checks: []string{name}, Reasons: []string{}, Observations: []AssessmentObservation{}}
			if !ok || c.CheckedAt.IsZero() || c.CheckedAt.After(now.Add(5*time.Minute)) || now.Sub(c.CheckedAt) > EvidenceMaxAge {
				if d.State != "fail" {
					d.State = "review"
				}
				d.Reasons = append(d.Reasons, name+":missing_or_stale")
				a.Missing = append(a.Missing, name)
				item.State, item.Reasons = "review", []string{"missing_or_stale"}
				d.Items = append(d.Items, item)
				continue
			}
			item.Observations = checkObservations(c)
			item.Diagnostics = c.Diagnostics
			conclusive := c.State == "pass" || c.State == "fail"
			regionAdvisory := name == "google_region" && a.GoogleRegionAdvisory
			if regionAdvisory {
				item.Reasons = []string{googleRegionAdvisoryReason}
			}
			if c.State == "fail" && !regionAdvisory || c.ExitIP != "" && c.ExitIP != address {
				d.State = "fail"
				d.Reasons = append(d.Reasons, name+":failed")
				item.State, item.Reasons = "fail", []string{c.Reason}
				if c.ExitIP != "" && c.ExitIP != address {
					item.Reasons = append(item.Reasons, "target_mismatch")
				}
			}
			if c.Report != nil {
				if c.Report.TargetIP != address {
					d.State = "fail"
					d.Reasons = append(d.Reasons, name+":target_mismatch")
					item.State, item.Reasons = "fail", []string{"target_mismatch"}
				} else if c.Report.Validate(name, now) != nil || c.Report.needsReview() || !currentSource(c.Report.ObservedAt, now) {
					conclusive = false
					if d.State != "fail" {
						d.State = "review"
					}
					d.Reasons = append(d.Reasons, name+":incomplete_report")
					if item.State != "fail" {
						item.State = "review"
					}
					item.Reasons = append(item.Reasons, "incomplete_report")
				}
			}
			if c.State != "pass" && c.State != "fail" {
				if d.State != "fail" {
					d.State = "review"
				}
				d.Reasons = append(d.Reasons, name+":"+c.Reason)
				a.Missing = append(a.Missing, name)
				if item.State != "fail" {
					item.State = "review"
				}
				item.Reasons = append(item.Reasons, c.Reason)
			}
			if c.Environment != nil {
				if c.Environment.Validate() != nil || c.Environment.TargetIP != address || c.Environment.verdict() == "fail" {
					d.State = "fail"
					item.State, item.Reasons = "fail", []string{"environment_failed_or_invalid"}
				} else if c.Environment.verdict() != "pass" {
					conclusive = false
					if d.State != "fail" {
						d.State = "review"
					}
					if item.State != "fail" {
						item.State = "review"
					}
				}
			}
			if conclusive {
				resolved++
			}
			d.Items = append(d.Items, item)
		}
		if d.Name == "location" {
			countries, cities, _ := locationObservations(latest, now)
			if len(countries) > 1 {
				// Fresh reports naming different countries are observed adverse
				// evidence. They do not identify which provider is correct, but
				// they are not a missing measurement. Keep the lost location
				// points while counting the comparison as completed.
				d.State = "fail"
				d.Reasons = append(d.Reasons, "location_countries_disagree")
			} else if len(cities) > 1 {
				// Keep the city deduction. A city label disagreement on its
				// own does not invalidate independently verified country evidence.
				d.Reasons = append(d.Reasons, "location_sources_disagree")
			}
		}
		// A failed comparison is covered, but it cannot complete a different
		// unanswered test in the same dimension (for example Stripe/Google).
		coverage := d.Weight * resolved / len(d.Checks)
		d.Coverage = &coverage
		observed += coverage
		if d.State == "fail" {
			a.State = "fail"
		}
		d = scoreOperationalDimension(d, latest, address, now)
		earnedCents += pointCents(d.Earned)
		a.Dimensions = append(a.Dimensions, d)
	}
	sort.Strings(a.Sources)
	sort.Strings(a.Missing)
	a.TypeCoverage = observed
	a.TotalChecks = len(requiredChecks())
	a.PendingChecks = []string{}
	for _, name := range requiredChecks() {
		c, exists := latest[name]
		if !exists || c.CheckedAt.IsZero() || c.CheckedAt.After(now.Add(5*time.Minute)) || now.Sub(c.CheckedAt) > EvidenceMaxAge || (c.State != "pass" && c.State != "fail") {
			a.PendingChecks = append(a.PendingChecks, name)
			continue
		}
		a.CompletedChecks++
	}
	a.CheckCoverage = a.CompletedChecks * 100 / a.TotalChecks
	// Collection progress is independent of test coverage. Reputation channels
	// overlap: an unavailable channel cannot undo current typed observations
	// from another channel. Its raw state/reason and PendingChecks stay visible.
	a.Coverage = observed
	// A partial denominator can turn one passed location check into "100/100".
	// The total is comparable across IPs only after the full checklist is covered.
	complete := observed == 100
	for _, d := range a.Dimensions {
		complete = complete && d.State != "review"
	}
	if complete {
		score := float64(earnedCents) / 100
		a.Score = &score
	}
	deductedCents := 0
	for _, d := range a.Dimensions {
		deductedCents += pointCents(d.Deducted)
	}
	a.Points = AssessmentPoints{
		Earned: float64(earnedCents) / 100, Deducted: float64(deductedCents) / 100,
		Unresolved: float64(10000-earnedCents-deductedCents) / 100,
		Minimum:    float64(earnedCents) / 100, Maximum: float64(10000-deductedCents) / 100,
	}
	if complete && a.State != "fail" && assessmentConfirmed(a.Dimensions) {
		a.State = "checked"
	}
	return a
}

func assessmentCity(country, city string) string {
	city = strings.ToLower(strings.Join(strings.Fields(city), " "))
	// Exact translations observed in the ordinary provider forms. Keep raw
	// labels in reports; translating a city never changes its country evidence.
	if strings.EqualFold(country, "SG") && city == "新加坡" {
		return "singapore"
	}
	if strings.EqualFold(country, "TZ") && city == "达累斯萨拉姆" {
		return "dar es salaam"
	}
	if strings.EqualFold(country, "JP") {
		switch city {
		case "大阪市":
			return "osaka"
		case "东京":
			return "tokyo"
		}
	}
	// The actual US providers return English and Chinese labels. Recognise
	// observed translations, without globally stripping "City" or merging places.
	if strings.EqualFold(country, "US") {
		switch city {
		case "new york city", "纽约", "紐約", "纽约市", "紐約市":
			return "new york"
		case "洛杉矶", "洛杉磯":
			return "los angeles"
		}
	}
	return city
}

func configurationSkip(reason string) bool {
	return reason == "provider_internal_use_only" || reason == "provider_access_paused" || reason == "provider_key_not_configured" || reason == "primary_provider_key_missing" || reason == "reputation_key_not_configured"
}

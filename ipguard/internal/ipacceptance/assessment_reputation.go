package ipacceptance

import (
	"sort"
	"strconv"
	"strings"
	"time"
)

// These are test types, not query channels. A duplicate vendor result cannot
// create another vote, and an unavailable channel cannot hide a covered type.
var reputationTypes = []string{"proxy", "hosting", "vpn", "tor", "abuser", "anonymous", "compromised", "scraper"}

type AssessmentTest struct {
	Name     string               `json:"name"`
	State    string               `json:"state"`
	Evidence []AssessmentEvidence `json:"evidence"`
	Reasons  []string             `json:"reasons"`
}

type AssessmentEvidence struct {
	Source     string     `json:"source"`
	Value      bool       `json:"value"`
	State      string     `json:"state"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	Channels   []string   `json:"channels"`
}

func classificationFlags(c Check) []*bool {
	return []*bool{c.Proxy, c.Hosting, c.VPN, c.Tor, c.Abuser, c.Anonymous, c.Compromised, c.Scraper}
}

func adverseClassification(c Check) bool {
	for _, flag := range classificationFlags(c) {
		if flag != nil && *flag {
			return true
		}
	}
	return false
}

func sourceClassificationFlags(source ReputationSource) []*bool {
	flags := []*bool{source.Proxy, source.Hosting, source.VPN, source.Tor, source.Abuser, source.Anonymous, source.Compromised, source.Scraper}
	// Historical IPRisk adapters named isCompromised "abuser". It does not
	// prove absence from independent threat lists.
	if strings.EqualFold(canonicalSource(source.Name), "proxycheck.io") {
		if flags[6] == nil {
			flags[6] = source.Abuser
		}
		flags[4] = nil
	}
	return flags
}

func mergeReportClassification(c Check, now time.Time) Check {
	if c.Report == nil {
		return c
	}
	for _, source := range c.Report.Sources {
		if source.State != "current" || !currentSource(source.ObservedAt, now) {
			continue
		}
		destinations := []**bool{&c.Proxy, &c.Hosting, &c.VPN, &c.Tor, &c.Abuser, &c.Anonymous, &c.Compromised, &c.Scraper}
		for i, flag := range sourceClassificationFlags(source) {
			mergeFlag(destinations[i], flag)
		}
	}
	return c
}

func assessmentConfirmed(dimensions []AssessmentDimension) bool {
	for _, dimension := range dimensions {
		if dimension.State != "pass" {
			return false
		}
	}
	return true
}

func assessReputation(d AssessmentDimension, checks []Check, address string, now time.Time) (AssessmentDimension, []string, []string) {
	d.State, d.Reasons = "pass", []string{}
	observations := make([]map[string]*AssessmentEvidence, len(reputationTypes))
	for i := range observations {
		observations[i] = map[string]*AssessmentEvidence{}
	}
	seenSources, unavailable := map[string]bool{}, map[string]bool{}
	integrityFailure, scoreReview := false, false
	limitedIPOKWarning, independentClearScore := false, false
	add := func(index int, source, channel, state string, observed *time.Time, value *bool) {
		if value == nil || !*value && (state != "current" || !currentSource(observed, now)) {
			return
		}
		source = strings.ToLower(canonicalSource(source))
		if state == "current" && !currentSource(observed, now) {
			state = "stale"
		}
		stamp := "undated"
		if observed != nil {
			stamp = observed.UTC().Format(time.RFC3339Nano)
		}
		key := source + "|" + state + "|" + stamp + "|" + strconv.FormatBool(*value)
		if prior := observations[index][key]; prior != nil {
			for _, existing := range prior.Channels {
				if existing == channel {
					return
				}
			}
			prior.Channels = append(prior.Channels, channel)
			return
		}
		observations[index][key] = &AssessmentEvidence{Source: source, Value: *value, State: state, ObservedAt: observed, Channels: []string{channel}}
		if state == "current" {
			seenSources[source] = true
		}
	}
	for _, c := range checks {
		if c.Name != "proxycheck" && c.Name != "ip-api" && c.Name != "ipapi-is" && c.Name != "ipok" && c.Name != "iprisk" {
			continue
		}
		if !currentSource(&c.CheckedAt, now) {
			unavailable[c.Name+":missing_or_stale"] = true
			continue
		}
		if c.State == "review" {
			unavailable[c.Name+":"+c.Reason] = true
		}
		if c.CollectionReason != "" {
			unavailable[c.Name+":"+c.CollectionReason] = true
		}
		if c.State == "fail" {
			integrityFailure = true
			d.Reasons = append(d.Reasons, c.Name+":reported_failure")
		}
		if c.ExitIP != "" && c.ExitIP != address {
			integrityFailure = true
			d.Reasons = append(d.Reasons, c.Name+":target_mismatch")
		}
		if c.Name == "proxycheck" || c.Name == "ip-api" || c.Name == "ipapi-is" {
			for i, flag := range classificationFlags(c) {
				add(i, c.Name, c.Name, "current", &c.CheckedAt, flag)
			}
			continue
		}
		r := c.Report
		if r == nil {
			continue
		}
		if r.TargetIP != address {
			integrityFailure = true
			d.Reasons = append(d.Reasons, c.Name+":target_mismatch")
			continue
		}
		valid := r.validate(c.Name, now, false) == nil
		if !valid {
			unavailable[c.Name+":invalid_report"] = true
		}
		if valid && r.ScoreAvailable && currentSource(r.ObservedAt, now) {
			switch {
			case c.Name == "ipok" && r.Level == "limited" && *r.Score >= 50:
				limitedIPOKWarning = true
			case r.Metric == "risk" && *r.Score >= 50 || r.Metric == "cleanliness" && r.Level == "low":
				scoreReview = true
				d.Reasons = append(d.Reasons, c.Name+":vendor_score_requires_review")
			case c.Name == "iprisk" && c.State == "pass" && (r.Level == "standard" || r.Level == "high") && !r.flagged():
				independentClearScore = true
			}
		}
		for _, source := range r.Sources {
			flags := sourceClassificationFlags(source)
			for i, flag := range flags {
				state := source.State
				if !valid {
					state = "undated"
				}
				add(i, source.Name, c.Name, state, source.ObservedAt, flag)
			}
		}
	}
	confirmed := 0
	for i, name := range reputationTypes {
		test := AssessmentTest{Name: name, State: "review", Evidence: []AssessmentEvidence{}, Reasons: []string{}}
		clear, adverse, uncertainAdverse := false, false, false
		keys := make([]string, 0, len(observations[i]))
		for key := range observations[i] {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			fact := observations[i][key]
			sort.Strings(fact.Channels)
			test.Evidence = append(test.Evidence, *fact)
			if fact.State == "current" {
				adverse = adverse || fact.Value
				clear = clear || !fact.Value
			} else {
				uncertainAdverse = uncertainAdverse || fact.Value
			}
		}
		switch {
		case adverse:
			test.State = "fail"
			if clear {
				test.Reasons = append(test.Reasons, "current_sources_disagree_adverse_retained")
			}
		case uncertainAdverse:
			test.Reasons = append(test.Reasons, "undated_or_stale_adverse_source")
		case clear:
			test.State = "pass"
		default:
			test.Reasons = append(test.Reasons, "test_evidence_missing")
		}
		if test.State != "review" {
			confirmed++
		}
		if test.State == "fail" {
			d.State = "fail"
		} else if test.State == "review" && d.State != "fail" {
			d.State = "review"
		}
		for _, reason := range test.Reasons {
			d.Reasons = append(d.Reasons, name+":"+reason)
		}
		d.Tests = append(d.Tests, test)
	}
	if limitedIPOKWarning {
		if independentClearScore && d.State == "pass" && !integrityFailure && !scoreReview {
			d.Reasons = append(d.Reasons, "ipok:limited_vendor_score_advisory")
		} else {
			scoreReview = true
			d.Reasons = append(d.Reasons, "ipok:vendor_score_requires_review")
		}
	}
	if integrityFailure {
		d.State = "fail"
	} else if scoreReview && d.State != "fail" {
		d.State = "review"
	}
	coverage := (d.Weight*confirmed + len(reputationTypes)/2) / len(reputationTypes)
	d.Coverage = &coverage
	sources, missingChannels := []string{}, []string{}
	for source := range seenSources {
		sources = append(sources, source)
	}
	for channel := range unavailable {
		missingChannels = append(missingChannels, channel)
	}
	sort.Strings(sources)
	sort.Strings(missingChannels)
	return d, sources, missingChannels
}

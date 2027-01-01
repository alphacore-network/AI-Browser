package ipacceptance

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Points are an explicit operating policy, not an estimated ban probability.
// The six dimension budgets are unchanged. Independent checks divide a budget;
// collection channels never receive separate votes or deductions.
type AssessmentItem struct {
	Name         string                  `json:"name"`
	State        string                  `json:"state"`
	Weight       float64                 `json:"weight"`
	Earned       float64                 `json:"earned"`
	Deducted     float64                 `json:"deducted"`
	Checks       []string                `json:"checks"`
	Reasons      []string                `json:"reasons"`
	Observations []AssessmentObservation `json:"observations"`
	Diagnostics  []Diagnostic            `json:"diagnostics,omitempty"`
}

type AssessmentObservation struct {
	Source     string     `json:"source"`
	Value      string     `json:"value"`
	State      string     `json:"state"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
}

func pointCents(points float64) int { return int(math.Round(points * 100)) }

func finishScore(d AssessmentDimension, explicitWeights bool) AssessmentDimension {
	if len(d.Items) == 0 {
		return d
	}
	budget, earned, deducted := d.Weight*100, 0, 0
	for i := range d.Items {
		item := &d.Items[i]
		if !explicitWeights {
			// Integer cents make the item sum equal the dimension budget exactly.
			cents := budget / len(d.Items)
			if i == len(d.Items)-1 {
				cents += budget % len(d.Items)
			}
			item.Weight = float64(cents) / 100
		}
		switch item.State {
		case "pass":
			item.Earned = item.Weight
			earned += pointCents(item.Weight)
		case "fail", "advisory":
			item.Deducted = item.Weight
			deducted += pointCents(item.Weight)
		}
	}
	d.Earned, d.Deducted = float64(earned)/100, float64(deducted)/100
	return d
}

func scoreReputation(d AssessmentDimension) AssessmentDimension {
	failed, unresolved := false, false
	for _, test := range d.Tests {
		item := AssessmentItem{Name: test.Name, State: test.State, Checks: []string{}, Reasons: test.Reasons, Observations: []AssessmentObservation{}}
		for _, fact := range test.Evidence {
			item.Observations = append(item.Observations, AssessmentObservation{Source: fact.Source, Value: strconv.FormatBool(fact.Value), State: fact.State, ObservedAt: fact.ObservedAt})
			for _, channel := range fact.Channels {
				if !contains(item.Checks, channel) {
					item.Checks = append(item.Checks, channel)
				}
			}
		}
		sort.Strings(item.Checks)
		failed = failed || test.State == "fail"
		unresolved = unresolved || test.State == "review"
		d.Items = append(d.Items, item)
	}
	if d.State == "fail" && !failed && !unresolved {
		// A foreign report or an unexplained recorded failure must not earn a
		// clean full score just because its remaining flags happen to be clear.
		d.Items = []AssessmentItem{{Name: "report_integrity", State: "fail", Checks: d.Checks, Reasons: d.Reasons, Observations: []AssessmentObservation{}}}
	}
	return finishScore(d, false)
}

func checkObservations(c Check) []AssessmentObservation {
	value := c.State
	if c.CountryCode != "" {
		value = c.CountryCode
		if c.City != "" {
			value += " / " + c.City
		}
	} else if c.ExitIP != "" {
		value = c.ExitIP
	}
	return []AssessmentObservation{{Source: c.Name, Value: value, State: "current", ObservedAt: &c.CheckedAt}}
}

func locationObservations(latest map[string]Check, now time.Time) (map[string]bool, map[string]bool, []AssessmentObservation) {
	countries, cities := map[string]bool{}, map[string]bool{}
	facts := []AssessmentObservation{}
	for _, name := range []string{"ip-api", "ipapi-is", "proxycheck", "ipwho", "ipok", "iprisk"} {
		c, ok := latest[name]
		if !ok || !currentSource(&c.CheckedAt, now) {
			continue
		}
		if c.CountryCode != "" {
			countries[c.CountryCode] = true
			facts = append(facts, checkObservations(c)...)
		}
		if c.City != "" {
			cities[assessmentCity(c.CountryCode, c.City)] = true
		}
	}
	return countries, cities, facts
}

func scoreOperationalDimension(d AssessmentDimension, latest map[string]Check, address string, now time.Time) AssessmentDimension {
	if d.Name == "location" && len(d.Items) == 1 {
		base := d.Items[0]
		countries, cities, observations := locationObservations(latest, now)
		country, city := base, base
		// Country disagreement is more relevant to payment region than city
		// label granularity. Keep the latter visible with a bounded two points.
		country.Name, country.Weight = "location_country", 8
		city.Name, city.Weight = "location_city", 2
		country.Observations, city.Observations = observations, observations
		if len(countries) > 1 {
			country.State, country.Reasons = "fail", []string{"location_countries_disagree"}
		}
		if base.State == "pass" && len(cities) > 1 {
			city.State, city.Reasons = "advisory", []string{"location_sources_disagree"}
		}
		d.Items = []AssessmentItem{country, city}
		return finishScore(d, true)
	}
	if d.Name == "environment" {
		c := latest["iprisk_environment"]
		e := c.Environment
		if currentSource(&c.CheckedAt, now) && e != nil && e.Validate() == nil && e.TargetIP == address && e.ExitIP == address &&
			(c.State == "pass" || c.State == "fail" && e.verdict() == "fail") {
			d.Items = []AssessmentItem{}
			for _, signal := range e.Signals {
				value := signal.State
				switch signal.Name {
				case "routing":
					value = e.ExitIP
				case "webrtc":
					if len(e.WebRTCIPs) > 0 {
						value = strings.Join(e.WebRTCIPs, ",")
					} else if signal.State == "pass" {
						value = "no_leak"
					} else {
						value = signal.State
					}
				case "timezone":
					value = e.Timezone
				case "language":
					value = e.Language
				}
				d.Items = append(d.Items, AssessmentItem{Name: "environment_" + signal.Name, State: signal.State, Checks: []string{c.Name}, Reasons: []string{signal.Reason}, Observations: []AssessmentObservation{{Source: c.Name, Value: value, State: "current", ObservedAt: &c.CheckedAt}}})
			}
		}
	}
	return finishScore(d, false)
}

func contains(values []string, value string) bool {
	for _, existing := range values {
		if strings.EqualFold(existing, value) {
			return true
		}
	}
	return false
}

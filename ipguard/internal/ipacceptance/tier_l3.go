package ipacceptance

import (
	"context"
	"math"
	"sort"
)

func buildRawSourceObservation(c Check, attrs *IPAttributes) RawSourceObservation {
	ts := c.CheckedAt
	obs := RawSourceObservation{
		Source:      c.Name,
		State:       c.State,
		Reason:      c.Reason,
		CountryCode: c.CountryCode,
		Proxy:       c.Proxy,
		Hosting:     c.Hosting,
		VPN:         c.VPN,
		Tor:         c.Tor,
		Abuser:      c.Abuser,
		RiskScore:   c.Risk,
		ObservedAt:  &ts,
	}
	if attrs != nil {
		obs.ASN = attrs.ASN
		obs.ASNType = attrs.ASNType
	}
	if c.Report != nil && c.Report.ScoreAvailable && c.Report.Score != nil {
		if c.Report.Metric == "cleanliness" {
			sc := *c.Report.Score
			obs.CleanScore = &sc
		} else if obs.RiskScore == nil {
			ri := int(math.Round(*c.Report.Score))
			obs.RiskScore = &ri
		}
		if c.Report.ObservedAt != nil {
			obs.ObservedAt = c.Report.ObservedAt
		}
	}
	return obs
}

func (r *Runner) executeL3(ctx context.Context, w Work) Result {
	if !PublicIP(w.Address) {
		return Result{
			Tier:            "L3",
			BusinessLine:    w.BusinessLine,
			PlatformVerdict: "review",
			Checks:          []Check{facts("ipwho", "review", "invalid_public_ip")},
		}
	}
	pubWork := w
	pubWork.Endpoint = Endpoint{}

	probes, checks, attrs := r.collectProbes(ctx, pubWork, r.publicProbes())
	var sources []RawSourceObservation
	for i, c := range checks {
		if isL3ClassifierCheck(c.Name) {
			sources = append(sources, buildRawSourceObservation(c, attrs[i]))
		}
	}

	res := Result{
		Tier:         "L3",
		BusinessLine: w.BusinessLine,
		Attributes:   mergeByPriority(probes, attrs),
		Checks:       checks,
		Sources:      sources,
	}
	verdict, conflicts := evaluateL3WithConflicts(res, w.Address, w.CountryCode)
	res.PlatformVerdict = verdict
	res.ConflictSources = conflicts
	return res
}

func isL3ClassifierCheck(name string) bool {
	switch name {
	case "ipapi-is", "proxycheck", "ipquery_peering", "ipok", "iprisk", "ipinfo", "ip2location", "ipqs", "abuseipdb", "ip-api",
		"ipregistry", "ipdata", "scamalytics":
		return true
	default:
		return false
	}
}

func isExplicitL3Clean(c Check) bool {
	if c.State != "pass" || adverseClassification(c) || (c.Report != nil && c.Report.flagged()) {
		return false
	}
	switch c.Name {
	case "abuseipdb":
		return c.Risk != nil && *c.Risk < 15 && (c.Tor == nil || !*c.Tor)
	case "ipqs":
		return c.Proxy != nil && !*c.Proxy && (c.VPN == nil || !*c.VPN) && (c.Tor == nil || !*c.Tor) && (c.Risk == nil || *c.Risk < 50)
	case "scamalytics":
		return c.Risk != nil && *c.Risk < 25 && (c.Proxy == nil || !*c.Proxy)
	case "ipinfo":
		// Basic IPinfo without Privacy addon only enriches ASN/org (c.Proxy == nil);
		// only count as explicit clean classifier vote when privacy flags are present.
		return c.Proxy != nil && !*c.Proxy && c.Hosting != nil && !*c.Hosting
	default:
		return c.Proxy != nil && !*c.Proxy && c.Hosting != nil && !*c.Hosting
	}
}

func evaluateL3WithConflicts(r Result, address, expectedCountry string) (string, []string) {
	seen := map[string]bool{}
	adverseSet := map[string]bool{}
	cleanSet := map[string]bool{}
	hardFailure := false
	hasQuotaOrReview := false
	countryConflict := false
	countries := map[string]bool{}

	for _, c := range r.Checks {
		if seen[c.Name] {
			return "review", nil
		}
		seen[c.Name] = true
		if c.Report != nil && c.Report.TargetIP != address {
			return "fail", nil
		}
		if !isExtendedCheck(c.Name) && c.CountryCode != "" {
			countries[c.CountryCode] = true
			if expectedCountry != "" && c.CountryCode != expectedCountry {
				countryConflict = true
			}
		}
		if isL3ClassifierCheck(c.Name) {
			isAdverse := c.State == "fail" || adverseClassification(c) || (c.Report != nil && c.Report.flagged())
			isExplicitClean := isExplicitL3Clean(c)
			if isAdverse {
				adverseSet[c.Name] = true
			} else if isExplicitClean {
				cleanSet[c.Name] = true
			} else if c.State != "pass" && !configurationSkip(c.Reason) && !c.Report.limitedLowRisk() {
				hasQuotaOrReview = true
			}
			continue
		}
		// Non-classifier hard security findings (e.g. exposed proxy service port or DNSBL listing)
		if c.State == "fail" {
			hardFailure = true
		} else if !isExtendedCheck(c.Name) && c.State != "pass" {
			hasQuotaOrReview = true
		}
	}

	if len(adverseSet) > 0 && len(cleanSet) > 0 && !hardFailure {
		conflicts := make([]string, 0, len(adverseSet)+len(cleanSet))
		for s := range adverseSet {
			conflicts = append(conflicts, s)
		}
		for s := range cleanSet {
			conflicts = append(conflicts, s)
		}
		sort.Strings(conflicts)
		if len(conflicts) > 16 {
			conflicts = conflicts[:16]
		}
		// Overwhelming multi-vendor adverse consensus (>=3 adverse DBs and >=3:1 ratio)
		// cannot be masked into "review" by a single lenient keyless provider; retain conflicts for audit.
		if len(adverseSet) >= 3 && len(adverseSet) >= len(cleanSet)*3 {
			return "fail", conflicts
		}
		return "review", conflicts
	}
	if hardFailure || len(adverseSet) > 0 || countryConflict || len(countries) > 1 {
		return "fail", nil
	}
	if len(cleanSet) == 0 || hasQuotaOrReview {
		return "review", nil
	}
	return "pass", nil
}

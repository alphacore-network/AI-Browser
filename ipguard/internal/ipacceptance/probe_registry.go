package ipacceptance

import (
	"context"
	"sync"
)

type probeFunc func(context.Context, Work) (Check, *IPAttributes)

// probe is one independent check of a run. Attributes are merged in ascending
// priority, so the lowest number wins when sources disagree.
type probe struct {
	name     string
	priority int
	quota    bool // counted by ProviderQuotaGuard
	run      probeFunc
}

func checkOnly(run func(context.Context, Work) Check) probeFunc {
	return func(ctx context.Context, w Work) (Check, *IPAttributes) { return run(ctx, w), nil }
}

func (r *Runner) classifier(source string) probeFunc {
	return func(ctx context.Context, w Work) (Check, *IPAttributes) {
		return r.classificationWithAttrs(ctx, w, source)
	}
}

func (r *Runner) reputationSource(source string) probeFunc {
	return checkOnly(func(ctx context.Context, w Work) Check { return r.reputation(ctx, w, source) })
}

func (r *Runner) extendedEnabled() bool { return r.Factory == nil || r.EnableExtendedProbes }

// coreProviderProbes query the third-party sources shared by public and full runs.
func (r *Runner) coreProviderProbes() []probe {
	probes := []probe{
		{"ipapi-is", 1, true, r.classifier("ipapi-is")},
		{"proxycheck", 13, true, r.classifier("proxycheck")},
		{"ipwho", 13, true, checkOnly(r.location)},
		{"ipok", 13, true, r.reputationSource("ipok")},
		{"iprisk", 13, true, r.reputationSource("iprisk")},
	}
	if r.IPAPIKey != "" {
		probes = append(probes, probe{"ip-api", 13, true, r.classifier("ip-api")})
	}
	return probes
}

// intelProbes look the address up directly and never touch the candidate proxy.
func (r *Runner) intelProbes() []probe {
	probes := []probe{
		{"shodan_ports", 8, false, r.probeShodan},
		{"rdns_dnsbl", 9, false, r.probeRDNSDNSBL},
		{"ipquery_peering", 6, true, r.probeIPQueryPeering},
		{"offline_intel", 14, false, func(_ context.Context, w Work) (Check, *IPAttributes) { return r.probeOfflineIntel(w.Address) }},
		{"stopforumspam", 14, true, r.probeStopForumSpam},
	}
	for _, keyed := range []struct {
		enabled bool
		probe   probe
	}{
		{r.AbuseIPDBKey != "", probe{"abuseipdb", 5, true, r.probeAbuseIPDB}},
		{r.IPInfoToken != "", probe{"ipinfo", 2, true, r.probeIPInfo}},
		{r.IP2LocationKey != "", probe{"ip2location", 4, true, r.probeIP2Location}},
		{r.IPQSKey != "", probe{"ipqs", 3, true, r.probeIPQS}},
		{r.IpregistryKey != "", probe{"ipregistry", 2, true, r.probeIpregistry}},
		{r.IPDataKey != "", probe{"ipdata", 4, true, r.probeIPData}},
		{r.ScamalyticsKey != "" && r.ScamalyticsUser != "", probe{"scamalytics", 3, true, r.probeScamalytics}},
		{r.GreyNoiseKey != "", probe{"greynoise", 8, true, r.probeGreyNoise}},
	} {
		if keyed.enabled {
			probes = append(probes, keyed.probe)
		}
	}
	return probes
}

func (r *Runner) publicProbes() []probe {
	probes := r.coreProviderProbes()
	if r.extendedEnabled() {
		probes = append(probes, r.intelProbes()...)
	}
	return probes
}

func (r *Runner) fullProbes() []probe {
	probes := append(r.coreProviderProbes(), probe{"stripe_api", 13, false, checkOnly(r.stripeAPI)})
	if r.extendedEnabled() {
		probes = append(probes, r.intelProbes()...)
		probes = append(probes,
			probe{"claude_trace", 10, false, r.probeClaudeTrace},
			probe{"openai_reach", 11, false, r.probeOpenAIReach},
			probe{"reddit_netflix", 12, false, r.probeRedditNetflix},
			probe{"tunnel_netprobe", 14, false, r.probeTunnelNetprobe},
		)
	}
	return probes
}

func (r *Runner) runProbes(ctx context.Context, w Work, probes []probe) ([]Check, *IPAttributes) {
	probes, checks, attrs := r.collectProbes(ctx, w, probes)
	return checks, mergeByPriority(probes, attrs)
}

// collectProbes runs every probe in parallel, then settles the routing checks that
// depend on the ASN and country the other sources observed. The returned slices
// share one order.
func (r *Runner) collectProbes(ctx context.Context, w Work, probes []probe) ([]probe, []Check, []*IPAttributes) {
	routing := r.extendedEnabled()
	rdapIndex, topoIndex := len(probes), len(probes)+1
	var rdapObs rdapObservation
	if routing {
		probes = append(probes,
			probe{"rdap_bgp", 7, false, func(ctx context.Context, w Work) (Check, *IPAttributes) {
				c, a, obs := r.probeRDAP(ctx, w, "")
				rdapObs = obs
				return c, a
			}},
			probe{"bgp_topology", 14, false, func(ctx context.Context, w Work) (Check, *IPAttributes) {
				return r.probeBGPTopology(ctx, w, 0)
			}},
		)
	}

	checks := make([]Check, len(probes))
	attrs := make([]*IPAttributes, len(probes))
	var wg sync.WaitGroup
	wg.Add(len(probes))
	for i, p := range probes {
		go func() {
			defer wg.Done()
			if p.quota {
				checks[i], attrs[i] = r.runQuotaProtected(ctx, p.name, func() (Check, *IPAttributes) { return p.run(ctx, w) })
			} else {
				checks[i], attrs[i] = p.run(ctx, w)
			}
		}()
	}
	wg.Wait()

	if routing {
		if asn := observedASN(rdapObs, attrs); asn > 0 && (attrs[topoIndex] == nil || len(attrs[topoIndex].UpstreamASNs) == 0) {
			r.enrichBGPNeighbours(ctx, asn, &checks[topoIndex], &attrs[topoIndex])
		}
		country := observedCountry(checks)
		if country == "" {
			country = w.CountryCode
		}
		if rdapObs.fetched && country != "" {
			checks[rdapIndex], attrs[rdapIndex] = evaluateRDAPObservation(checks[rdapIndex], rdapObs, country)
		}
	}

	return probes, checks, attrs
}

func mergeByPriority(probes []probe, attrs []*IPAttributes) *IPAttributes {
	ordered := make([]*IPAttributes, 0, len(probes))
	for priority := 1; priority <= 20; priority++ {
		for i, p := range probes {
			if p.priority == priority && attrs[i] != nil {
				ordered = append(ordered, attrs[i])
			}
		}
	}
	return mergeIPAttributes(ordered...)
}

func observedASN(rdap rdapObservation, attrs []*IPAttributes) int {
	if rdap.announcedASN > 0 {
		return rdap.announcedASN
	}
	for _, a := range attrs {
		if a != nil && a.ASN > 0 {
			return a.ASN
		}
	}
	return 0
}

func observedCountry(checks []Check) string {
	for _, name := range []string{"ipwho", "ipapi-is", "proxycheck", "ipquery_peering", "ipregistry", "ipdata"} {
		for _, c := range checks {
			if c.Name == name && countryPattern.MatchString(c.CountryCode) {
				return c.CountryCode
			}
		}
	}
	return ""
}

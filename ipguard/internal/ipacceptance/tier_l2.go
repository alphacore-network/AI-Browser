package ipacceptance

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

func (r *Runner) probeBGPVisibility(ctx context.Context, address string) (Check, *bool, int, string) {
	start := time.Now()
	c := facts("bgp_visibility", "review", "bgp_unavailable")
	subCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	target := "https://stat.ripe.net/data/prefix-overview/data.json?resource=" + url.QueryEscape(address)
	d, status, err := r.getJSON(subCtx, Endpoint{}, target)
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = status
	if err != nil || status != http.StatusOK || d == nil {
		return c, nil, 0, ""
	}
	data := mapField(d, "data")
	if data == nil {
		return c, nil, 0, ""
	}
	prefix := truncateAttr(strings.TrimSpace(stringField(data, "resource")), 64)
	announced, hasAnnounced := data["announced"].(bool)
	originASN := 0
	if rawASNs, ok := data["asns"].([]any); ok && len(rawASNs) > 0 {
		if first, ok := rawASNs[0].(map[string]any); ok && first != nil {
			originASN = parseASNNumber(first["asn"])
		}
		if !hasAnnounced {
			announced = true
		}
	}
	vis := boolPtr(announced)
	if announced {
		c.State = "pass"
		c.Reason = ""
		c.Evidence = fmt.Sprintf("bgp_visible=true origin_asn=AS%d prefix=%s", originASN, orNone(prefix))
	} else {
		c.State = "review"
		c.Reason = "bgp_route_unannounced"
		c.Evidence = "bgp_visible=false"
	}
	return c, vis, originASN, prefix
}

func (r *Runner) probeTargetGoogle(ctx context.Context, p Endpoint) Check {
	start := time.Now()
	c := facts("target_google", "review", "target_timeout")
	subCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	_, status, _, err := r.requestText(subCtx, p, "https://www.google.com/generate_204", nil, 2048)
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = status
	if err != nil {
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			c.State, c.Reason = "review", "target_timeout"
		} else {
			c.State, c.Reason = "fail", "target_unreachable"
		}
		return c
	}
	switch {
	case status == http.StatusNoContent || status == http.StatusOK:
		c.State, c.Reason = "pass", ""
	case status == http.StatusTooManyRequests:
		c.State, c.Reason = "review", "target_rate_limited"
	default:
		c.State, c.Reason = "fail", "target_blocked"
	}
	c.Evidence = fmt.Sprintf("http_status=%d", status)
	return c
}

func (r *Runner) probeTargetStripe(ctx context.Context, w Work) Check {
	sc := r.stripeAPI(ctx, w)
	sc.Name = "target_stripe"
	return sc
}

func l2Checks() []string {
	return []string{"exit_before", "target_google", "target_stripe", "dns_exit", "bgp_visibility", "generate_204"}
}

func (r *Runner) executeL2(ctx context.Context, w Work) Result {
	res := Result{
		Tier:         "L2",
		BusinessLine: w.BusinessLine,
	}
	exitCheck := r.fastExitCheck(ctx, w, "exit_before", 5*time.Second)
	res.Checks = append(res.Checks, exitCheck)
	if exitCheck.State != "pass" {
		for _, name := range l2Checks()[1:] {
			res.Checks = append(res.Checks, facts(name, "review", exitPrerequisiteIncompleteReason))
		}
		exitChanges := 0
		if exitCheck.Reason == "exit_changed" {
			exitChanges = 1
		}
		res.Network = &NetworkMetrics{PacketLossPct: 100, ExitChanges: exitChanges}
		res.PlatformVerdict = evaluateL2(res, w.Address)
		return res
	}

	var (
		googleCheck Check
		stripeCheck Check
		dnsCheck    Check
		dnsObs      *DNSObservation
		bgpCheck    Check
		bgpVis      *bool
		bgpASN      int
		bgpPrefix   string
		genCheck    Check
		rttMS       int64
		p50MS       int64
		p95MS       int64
		jitterMS    int64
		lossPct     float64
	)

	var wg sync.WaitGroup
	wg.Add(5)
	go func() {
		defer wg.Done()
		googleCheck = r.probeTargetGoogle(ctx, w.Endpoint)
	}()
	go func() {
		defer wg.Done()
		stripeCheck = r.probeTargetStripe(ctx, w)
	}()
	go func() {
		defer wg.Done()
		dnsCheck, dnsObs = r.probeDNSExit(ctx, w)
	}()
	go func() {
		defer wg.Done()
		bgpCheck, bgpVis, bgpASN, bgpPrefix = r.probeBGPVisibility(ctx, w.Address)
	}()
	go func() {
		defer wg.Done()
		const samplesTotal = 3
		samples := make([]int64, 0, samplesTotal)
		var lastStatus int
		failed := 0
		for i := 0; i < samplesTotal; i++ {
			st, rtt, _, err := r.probeGenerate204Once(ctx, w.Endpoint, 4*time.Second)
			if err == nil && (st == http.StatusNoContent || st == http.StatusOK) {
				samples = append(samples, rtt)
				lastStatus = st
			} else {
				failed++
			}
		}
		lossPct = math.Round(float64(failed)*10000/float64(samplesTotal)) / 100
		genCheck = facts("generate_204", "review", "generate_204_failed")
		genCheck.HTTPStatus = lastStatus
		if len(samples) > 0 {
			sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
			p50MS = samples[len(samples)/2]
			p95MS = samples[len(samples)-1]
			rttMS = p50MS
			jitterMS = samples[len(samples)-1] - samples[0]
			genCheck.DurationMS = p50MS
		}
		switch {
		case failed == 0:
			genCheck.State, genCheck.Reason = "pass", ""
		case len(samples) > 0:
			genCheck.State, genCheck.Reason = "review", "packet_loss_detected"
		default:
			genCheck.State, genCheck.Reason = "fail", "generate_204_failed"
		}
		genCheck.Evidence = fmt.Sprintf("p50_ms=%d p95_ms=%d jitter_ms=%d loss_pct=%.2f", p50MS, p95MS, jitterMS, lossPct)
	}()
	wg.Wait()

	res.Checks = append(res.Checks, googleCheck, stripeCheck, dnsCheck, bgpCheck, genCheck)
	res.DNS = dnsObs
	res.Network = &NetworkMetrics{
		RTTMS:         rttMS,
		RTTP50MS:      p50MS,
		RTTP95MS:      p95MS,
		JitterMS:      jitterMS,
		PacketLossPct: lossPct,
		BGPVisible:    bgpVis,
		BGPOriginASN:  bgpASN,
		BGPPrefix:     bgpPrefix,
	}
	res.PlatformVerdict = evaluateL2(res, w.Address)
	return res
}

func evaluateL2(r Result, address string) string {
	byName := map[string]Check{}
	verdict := "pass"
	for _, c := range r.Checks {
		if _, dup := byName[c.Name]; dup {
			return "review"
		}
		byName[c.Name] = c
		if c.ExitIP != "" && c.ExitIP != address {
			return "fail"
		}
		// Independent target stations NEVER mask one another: any failed target fails L2.
		if c.State == "fail" {
			verdict = "fail"
		} else if c.State != "pass" && verdict != "fail" {
			verdict = "review"
		}
	}
	for _, req := range l2Checks() {
		if _, ok := byName[req]; !ok && verdict != "fail" {
			verdict = "review"
		}
	}
	return verdict
}

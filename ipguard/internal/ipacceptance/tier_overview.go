package ipacceptance

import (
	"context"
	"slices"
)

// executeOverview runs the L2 line checks, then the L3 address checks. The line
// part goes through Execute, so the proxy entry slot is free again before the
// address part queues for iprisk. A wrong or unread exit ends the run: the other
// sources would describe an address the proxy does not use.
func (r *Runner) executeOverview(ctx context.Context, w Work) Result {
	w.Profile = L2Profile
	res, _ := r.Execute(ctx, w)
	if res.Checks[0].State == "pass" {
		address := r.executeL3(ctx, w)
		res.Checks = append(res.Checks, address.Checks...)
		res.Attributes = address.Attributes
		res.Sources = address.Sources
	}
	res.Tier = "overview"
	res.PlatformVerdict, res.ConflictSources = evaluateOverview(res, w.Address, w.CountryCode)
	return res
}

// evaluateOverview applies the L2 and L3 rules to their own checks and returns
// the worse verdict.
func evaluateOverview(r Result, address, country string) (string, []string) {
	var line, reputation Result
	for _, c := range r.Checks {
		if slices.Contains(l2Checks(), c.Name) {
			line.Checks = append(line.Checks, c)
		} else {
			reputation.Checks = append(reputation.Checks, c)
		}
	}
	lineVerdict := evaluateL2(line, address)
	verdict, conflicts := evaluateL3WithConflicts(reputation, address, country)
	if lineVerdict == "fail" || verdict == "pass" {
		verdict = lineVerdict
	}
	return verdict, conflicts
}

package ipacceptance

import (
	"context"

	"github.com/moltskin/ai-browser/ipguard/internal/pkg/caller"
)

// SourceVisible is a data access boundary, shared by task and Inventory reads.
// The free ipapi.is licence permits internal operations but not persistent
// third-party access. An authenticated partner cannot obtain that source's
// fields, or a score/verdict calculated from them, through another report URL.
// A nil caller is reserved for trusted in-process worker/storage operations;
// HTTP entry points require authenticated portal identity before invoking us.
func SourceVisible(ctx context.Context, source string) bool {
	if source != "ipapi-is" && source != "ipapi.is" {
		return true
	}
	v := caller.FromContext(ctx)
	return v == nil || v.IsRoot()
}

// ChecksForCaller never mutates the canonical stored evidence. A restricted
// source remains an explicit collection gap. Any derived score is recalculated
// exclusively from the remaining visible observations.
func ChecksForCaller(ctx context.Context, checks []Check) []Check {
	if len(checks) == 0 || SourceVisible(ctx, "ipapi-is") {
		return checks
	}
	out := make([]Check, len(checks))
	for i, c := range checks {
		out[i] = c
		if !SourceVisible(ctx, c.Name) {
			out[i] = Check{Name: c.Name, State: "review", Reason: "provider_internal_use_only", CheckedAt: c.CheckedAt,
				Evidence: "This source is available to internal operators only."}
		}
	}
	return out
}

func runForCaller(ctx context.Context, run Run) Run {
	if run.Result == nil || SourceVisible(ctx, "ipapi-is") {
		return run
	}
	result := *run.Result
	result.Checks = ChecksForCaller(ctx, result.Checks)
	run.Result = &result
	// Historical gates remain historical, but their verdict must still be
	// derived from visible facts rather than the stored internal verdict.
	if run.Profile != Profile {
		country := ""
		if run.Candidate != nil {
			country = run.Candidate.CountryCode
		}
		run.Verdict = EvaluateProfile(result, run.Address, country, run.Profile)
	}
	return assessedRun(run)
}

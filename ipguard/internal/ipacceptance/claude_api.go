package ipacceptance

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

func (r *Runner) probeAnthropicAPIReach(ctx context.Context, p Endpoint) Check {
	start := time.Now()
	c := facts("anthropic_api_reach", "review", "anthropic_api_unreachable")
	subCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	body, status, _, err := r.requestText(subCtx, p, "https://api.anthropic.com/", map[string]string{"Accept": "application/json"}, 16*1024)
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = status
	if err != nil {
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			c.State, c.Reason = "review", "anthropic_api_timeout"
		} else {
			c.State, c.Reason = "fail", "anthropic_api_unreachable"
		}
		return c
	}
	lower := strings.ToLower(body)
	cfChallenge := strings.Contains(lower, "cf-chl") || strings.Contains(lower, "just a moment") || strings.Contains(lower, "error code: 1020")
	switch {
	case status == http.StatusForbidden || status == http.StatusUnavailableForLegalReasons || cfChallenge:
		c.State = "fail"
		c.Reason = "anthropic_api_blocked"
	case status == http.StatusTooManyRequests:
		c.State = "review"
		c.Reason = "anthropic_api_rate_limited"
	case status == http.StatusNotFound || status == http.StatusUnauthorized || status == http.StatusMethodNotAllowed || status == http.StatusOK || status == http.StatusBadRequest:
		c.State = "pass"
		c.Reason = ""
	default:
		c.State = "review"
		c.Reason = "anthropic_api_unexpected_status"
	}
	c.Evidence = fmt.Sprintf("http_status=%d", status)
	return c
}

func (r *Runner) executeClaudeAPI(ctx context.Context, w Work) Result {
	bl := w.BusinessLine
	if bl == "" {
		bl = "claude-api"
	}
	res := Result{
		Tier:         "claude_api",
		BusinessLine: bl,
	}
	exitBefore := r.exit(ctx, w, "exit_before")
	res.Checks = append(res.Checks, exitBefore)
	if exitBefore.State != "pass" {
		for _, name := range []string{"anthropic_api_reach", "claude_trace", "exit_after"} {
			res.Checks = append(res.Checks, facts(name, "review", exitPrerequisiteIncompleteReason))
		}
		res.PlatformVerdict = evaluateClaudeAPI(res, w.Address)
		return res
	}

	var (
		apiCheck   Check
		traceCheck Check
		traceAttrs *IPAttributes
	)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		apiCheck = r.probeAnthropicAPIReach(ctx, w.Endpoint)
	}()
	go func() {
		defer wg.Done()
		traceCheck, traceAttrs = r.probeClaudeTrace(ctx, w)
	}()
	wg.Wait()

	exitAfter := r.exit(ctx, w, "exit_after")

	exitChanges := 0
	if exitAfter.ExitIP != "" && exitAfter.ExitIP != w.Address {
		exitChanges = 1
	}
	res.Attributes = mergeIPAttributes(traceAttrs)
	res.Network = &NetworkMetrics{
		RTTMS:       apiCheck.DurationMS,
		ExitChanges: exitChanges,
	}
	res.Checks = append(res.Checks, apiCheck, traceCheck, exitAfter)
	res.PlatformVerdict = evaluateClaudeAPI(res, w.Address)
	return res
}

func evaluateClaudeAPI(r Result, address string) string {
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
		if c.State == "fail" {
			verdict = "fail"
		} else if c.State != "pass" && verdict != "fail" {
			verdict = "review"
		}
	}
	for _, req := range []string{"exit_before", "anthropic_api_reach", "claude_trace", "exit_after"} {
		if _, ok := byName[req]; !ok && verdict != "fail" {
			verdict = "review"
		}
	}
	return verdict
}

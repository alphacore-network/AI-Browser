package ipacceptance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

func classifyProxyTransportFailure(err error, status int) (state, reason string) {
	if status == http.StatusProxyAuthRequired || status == http.StatusForbidden {
		return "fail", "proxy_auth_or_access_denied"
	}
	if err == nil {
		return "review", "exit_query_failed"
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "review", "exit_query_timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "review", "exit_query_timeout"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "fail", "proxy_connection_refused"
	}
	msg := strings.ToLower(err.Error())
	for _, kw := range []string{
		"connection refused", "username/password", "authentication",
		"general socks server failure", "proxyconnect", "no acceptable methods",
	} {
		if strings.Contains(msg, kw) {
			return "fail", "proxy_connection_refused"
		}
	}
	return "review", "exit_query_failed"
}

func (r *Runner) fastExitCheck(ctx context.Context, w Work, name string, timeout time.Duration) Check {
	subCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	c := facts(name, "review", "exit_query_failed")
	client, err := r.client(subCtx, w.Endpoint, timeout)
	if subCtx.Err() != nil {
		return c
	}
	if err != nil {
		c.State = "fail"
		c.Reason = "proxy_configuration_invalid"
		return c
	}
	req, err := http.NewRequestWithContext(subCtx, http.MethodGet, "https://api.ipify.org?format=json", nil)
	if err != nil {
		return c
	}
	req.Header.Set("Accept", "application/json")
	start := time.Now()
	resp, err := client.Do(req)
	c.DurationMS = time.Since(start).Milliseconds()
	if err != nil {
		c.State, c.Reason = classifyProxyTransportFailure(err, 0)
		return c
	}
	defer func() { _ = resp.Body.Close() }()
	c.HTTPStatus = resp.StatusCode
	if resp.StatusCode != http.StatusOK {
		c.State, c.Reason = classifyProxyTransportFailure(nil, resp.StatusCode)
		return c
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return c
	}
	var d map[string]any
	if json.Unmarshal(b, &d) != nil {
		c.Reason = "exit_response_invalid"
		return c
	}
	c.ExitIP = strings.TrimSpace(stringField(d, "ip"))
	switch {
	case c.ExitIP == w.Address:
		c.State = "pass"
		c.Reason = ""
	case PublicIP(c.ExitIP):
		c.State = "fail"
		c.Reason = "exit_changed"
	default:
		c.State = "review"
		c.Reason = "exit_response_invalid"
	}
	return c
}

func (r *Runner) probeGenerate204Once(ctx context.Context, p Endpoint, timeout time.Duration) (status int, rttMS int64, isTimeout bool, err error) {
	subCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client, err := r.client(subCtx, p, timeout)
	if err != nil {
		return 0, 0, false, err
	}
	timedCtx, sinceSent := timeRequest(subCtx)
	req, err := http.NewRequestWithContext(timedCtx, http.MethodGet, "https://www.gstatic.com/generate_204", nil)
	if err != nil {
		return 0, 0, false, err
	}
	resp, err := client.Do(req)
	elapsed := sinceSent()
	if err != nil {
		var netErr net.Error
		to := errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout())
		return 0, elapsed, to, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	return resp.StatusCode, elapsed, false, nil
}

func (r *Runner) probeIPv6SharedEgress(ctx context.Context, p Endpoint) (string, *Check) {
	subCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	client, err := r.client(subCtx, p, 5*time.Second)
	if err != nil {
		return "", nil
	}
	req, err := http.NewRequestWithContext(subCtx, http.MethodGet, "https://api64.ipify.org?format=json", nil)
	if err != nil {
		return "", nil
	}
	req.Header.Set("Accept", "application/json")
	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return "", nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if err != nil {
		return "", nil
	}
	var d map[string]any
	if json.Unmarshal(b, &d) != nil {
		return "", nil
	}
	rawIP := strings.TrimSpace(stringField(d, "ip"))
	addr, err := netip.ParseAddr(rawIP)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return "", nil
	}
	v6 := addr.String()
	ch := facts("ipv6_leak", "review", "ipv6_shared_egress_risk")
	ch.HTTPStatus = resp.StatusCode
	ch.DurationMS = time.Since(t0).Milliseconds()
	ch.Evidence = "ipv6_exit=" + truncateAttr(v6, 64)
	return v6, &ch
}

func (r *Runner) executeL1(ctx context.Context, w Work) Result {
	res := Result{
		Tier:         "L1",
		BusinessLine: w.BusinessLine,
	}
	l1Ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	var (
		exitCheck Check
		genStatus int
		genRTT    int64
		genTO     bool
		genErr    error
		v6Exit    string
		v6Check   *Check
	)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		exitCheck = r.fastExitCheck(l1Ctx, w, "exit_before", 5*time.Second)
	}()
	go func() {
		defer wg.Done()
		genStatus, genRTT, genTO, genErr = r.probeGenerate204Once(l1Ctx, w.Endpoint, 5*time.Second)
	}()
	if r.EnableIPv6LeakCheck {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v6Exit, v6Check = r.probeIPv6SharedEgress(l1Ctx, w.Endpoint)
		}()
	}
	wg.Wait()

	res.Checks = append(res.Checks, exitCheck)
	if exitCheck.State != "pass" {
		genSkip := facts("generate_204", "review", exitPrerequisiteIncompleteReason)
		res.Checks = append(res.Checks, genSkip)
		exitChanges := 0
		if exitCheck.Reason == "exit_changed" {
			exitChanges = 1
		}
		res.Network = &NetworkMetrics{PacketLossPct: 100, ExitChanges: exitChanges}
		res.PlatformVerdict = evaluateL1(res, w.Address)
		return res
	}

	genCheck := facts("generate_204", "review", "generate_204_failed")
	genCheck.DurationMS = genRTT
	genCheck.HTTPStatus = genStatus
	loss := 100.0
	switch {
	case genErr == nil && (genStatus == http.StatusNoContent || genStatus == http.StatusOK):
		genCheck.State = "pass"
		genCheck.Reason = ""
		genCheck.Evidence = fmt.Sprintf("http_status=%d rtt_ms=%d", genStatus, genRTT)
		loss = 0
	case genTO:
		genCheck.State = "review"
		genCheck.Reason = "generate_204_timeout"
	default:
		genCheck.State = "fail"
		genCheck.Reason = "generate_204_failed"
	}
	res.Checks = append(res.Checks, genCheck)

	netMetrics := &NetworkMetrics{
		RTTMS:         genRTT,
		RTTP50MS:      genRTT,
		RTTP95MS:      genRTT,
		PacketLossPct: loss,
	}
	if v6Check != nil {
		netMetrics.IPv6Exit = v6Exit
		netMetrics.IPv6Leak = true
		res.Checks = append(res.Checks, *v6Check)
	}
	res.Network = netMetrics
	res.PlatformVerdict = evaluateL1(res, w.Address)
	return res
}

func evaluateL1(r Result, address string) string {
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
	for _, req := range []string{"exit_before", "generate_204"} {
		if _, ok := byName[req]; !ok && verdict != "fail" {
			verdict = "review"
		}
	}
	return verdict
}

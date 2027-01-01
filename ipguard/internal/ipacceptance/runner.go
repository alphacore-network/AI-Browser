package ipacceptance

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/moltskin/ai-browser/ipguard/internal/pkg/httpclient"
)

// exitPrerequisiteIncompleteReason marks checks skipped because the exit was not verified.
const exitPrerequisiteIncompleteReason = "exit_prerequisite_incomplete"

type Runner struct {
	IPAPIKey        string
	IPAPIIsKey      string
	ProxyCheckKey   string
	IPRiskKey       string
	IPOKPauseReason string
	BrowserCommand  []string
	// Optional ordinary UI collection when no IPRisk API key is configured.
	// It never retries an API denial through another transport.
	IPRiskBrowserCommand []string
	IPOKBrowserCommand   []string
	EnableExtendedProbes bool
	EnableIPv6LeakCheck  bool
	DNSProbeURL          string
	WorkerExitIP         string
	QuotaGuard           *ProviderQuotaGuard
	EntryLimiter         *EntryLimiter
	EntryMaxConcurrency  int
	EntryRPS             int
	AbuseIPDBKey         string
	IPInfoToken          string
	IP2LocationKey       string
	IPQSKey              string
	GreyNoiseKey         string
	IpregistryKey        string
	IPDataKey            string
	ScamalyticsKey       string
	ScamalyticsUser      string
	OfflineStore         *OfflineIntelStore
	EntryRTTProbe        func(context.Context, Endpoint) (int64, bool)
	DNSResolver          DNSResolver
	// Factory is injectable for controlled tests. Production uses the shared,
	// verified HTTP transport; the proxy path never falls back to direct.
	Factory func(Endpoint, time.Duration) (*http.Client, error)
}

type limiterConfigKey struct {
	maxConc int
	rps     int
}

var sharedConfigLimiters sync.Map // limiterConfigKey -> *EntryLimiter

func (r *Runner) activeEntryLimiter() *EntryLimiter {
	if r.EntryLimiter != nil {
		return r.EntryLimiter
	}
	if r.EntryMaxConcurrency > 0 || r.EntryRPS > 0 {
		key := limiterConfigKey{maxConc: r.EntryMaxConcurrency, rps: r.EntryRPS}
		if existing, ok := sharedConfigLimiters.Load(key); ok {
			return existing.(*EntryLimiter)
		}
		created := NewEntryLimiter(r.EntryMaxConcurrency, r.EntryRPS)
		actual, _ := sharedConfigLimiters.LoadOrStore(key, created)
		return actual.(*EntryLimiter)
	}
	if r.Factory == nil {
		return defaultEntryLimiter
	}
	return nil
}

func (r *Runner) providerSecrets() []string {
	secrets := []string{
		r.IPAPIKey, r.IPAPIIsKey, r.ProxyCheckKey, r.IPRiskKey,
		r.AbuseIPDBKey, r.IPInfoToken, r.IP2LocationKey, r.IPQSKey,
		r.GreyNoiseKey, r.IpregistryKey, r.IPDataKey, r.ScamalyticsKey,
	}
	return secrets
}

func proxyURLForEndpoint(p Endpoint) string {
	if p.Host == "" {
		return ""
	}
	if p.Protocol == "socks5" {
		p.Protocol = "socks5h"
	}
	return p.URL()
}

// client returns the transport for one request to p. Requests through a candidate
// entry are paced here, before callers start their latency timers.
func (r *Runner) client(ctx context.Context, p Endpoint, timeout time.Duration) (*http.Client, error) {
	if err := r.activeEntryLimiter().Pace(ctx, p); err != nil {
		return nil, err
	}
	if r.Factory != nil {
		c, err := r.Factory(p, timeout)
		if err != nil || c == nil {
			return c, err
		}
		clone := *c
		if clone.CheckRedirect == nil {
			clone.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
		}
		return &clone, nil
	}
	raw := ""
	if p.Host != "" {
		if p.Validate() != nil {
			return nil, ErrInvalid
		}
		raw = proxyURLForEndpoint(p)
	}
	c, err := httpclient.GetClient(httpclient.Options{ProxyURL: raw, Timeout: timeout, ValidateResolvedIP: true, AllowPrivateHosts: p.Managed, MaxIdleConns: 6, MaxIdleConnsPerHost: 1, MaxConnsPerHost: 2})
	if err != nil {
		return nil, err
	}
	clone := *c
	clone.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	return &clone, nil
}
func facts(name, state, reason string) Check {
	return Check{Name: name, State: state, Reason: reason, CheckedAt: time.Now().UTC()}
}
func (r *Runner) getJSON(ctx context.Context, p Endpoint, target string) (map[string]any, int, error) {
	return r.requestJSON(ctx, p, target, nil)
}

func (r *Runner) requestJSON(ctx context.Context, p Endpoint, target string, payload map[string]string) (map[string]any, int, error) {
	c, err := r.client(ctx, p, 12*time.Second)
	if err != nil {
		return nil, 0, err
	}
	method := http.MethodGet
	var body io.Reader
	if payload != nil {
		encoded, e := json.Marshal(payload)
		if e != nil {
			return nil, 0, e
		}
		method, body = http.MethodPost, bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, 0, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		return nil, resp.StatusCode, ErrUnavailable
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024+1))
	if err != nil || len(b) > 128*1024 {
		return nil, resp.StatusCode, ErrUnavailable
	}
	var d map[string]any
	err = json.Unmarshal(b, &d)
	return d, resp.StatusCode, err
}
func stringField(d map[string]any, k string) string { v, _ := d[k].(string); return v }
func boolField(d map[string]any, k string) *bool {
	v, ok := d[k].(bool)
	if !ok {
		return nil
	}
	return &v
}

// ipapi.is documents is_vpn as a truthy value, not always a JSON boolean.
// Restrict this interpretation to that provider field; other classifiers keep
// their typed boolean contract.
func ipapiVPNField(d map[string]any) *bool {
	value, exists := d["is_vpn"]
	if !exists || value == nil {
		return nil
	}
	positive := true
	switch v := value.(type) {
	case bool:
		positive = v
	case string:
		positive = v != ""
	case float64:
		positive = v != 0
	}
	return &positive
}
func mapField(d map[string]any, k string) map[string]any { v, _ := d[k].(map[string]any); return v }
func (r *Runner) exit(ctx context.Context, w Work, name string) Check {
	d, status, e := r.getJSON(ctx, w.Endpoint, "https://api.ipify.org?format=json")
	attempts := 1
	for attempts < 3 && ctx.Err() == nil && retryExitRead(e, status) {
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return facts(name, "review", "exit_query_cancelled")
		case <-timer.C:
		}
		attempts++
		d, status, e = r.getJSON(ctx, w.Endpoint, "https://api.ipify.org?format=json")
	}
	c := facts(name, "review", "exit_query_failed")
	if attempts > 1 {
		c.Evidence = "transport_attempts=" + strconv.Itoa(attempts)
	}
	c.HTTPStatus = status
	if e == nil {
		c.ExitIP = stringField(d, "ip")
		if c.ExitIP == w.Address {
			c.State = "pass"
			c.Reason = ""
		} else if PublicIP(c.ExitIP) {
			c.State = "fail"
			c.Reason = "exit_changed"
		} else {
			c.Reason = "exit_response_invalid"
		}
	}
	return c
}

// Only the fixed, unauthenticated exit GET can retry. A reported wrong exit,
// invalid response, permission failure or certificate error is never retried.
func retryExitRead(err error, status int) bool {
	if err == nil {
		return false
	}
	if status == 502 || status == 503 || status == 504 {
		return true
	}
	if status != 0 {
		return false
	}
	var network *net.OpError
	var certificate *tls.CertificateVerificationError
	if errors.As(err, &certificate) {
		return false
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		(errors.As(err, &network) && (network.Op == "socks connect" || network.Op == "dial" || network.Op == "read" || network.Op == "write"))
}
func sanitizeCheckGeo(c *Check) {
	c.CountryCode = strings.ToUpper(strings.TrimSpace(c.CountryCode))
	if !countryPattern.MatchString(c.CountryCode) {
		c.CountryCode = ""
	}
	c.City = truncateAttr(c.City, 100)
	c.Timezone = truncateAttr(c.Timezone, 100)
}

func redactCollectorExitIP(checks []Check, extraSecrets ...string) {
	collectorExitIP := strings.TrimSpace(os.Getenv("IP_ACCEPTANCE_REPUTATION_EXIT_IP"))
	for i := range checks {
		if checks[i].Evidence != "" {
			ev := checks[i].Evidence
			if collectorExitIP != "" {
				ev = strings.ReplaceAll(ev, collectorExitIP, "[redacted]")
			}
			for _, secret := range extraSecrets {
				secret = strings.TrimSpace(secret)
				if len(secret) >= 4 {
					ev = strings.ReplaceAll(ev, secret, "[redacted]")
				}
			}
			checks[i].Evidence = truncateAttr(ev, 4096)
		}
		if collectorExitIP != "" && checks[i].Environment != nil {
			for j, ip := range checks[i].Environment.WebRTCIPs {
				if ip == collectorExitIP {
					checks[i].Environment.WebRTCIPs[j] = "collector_host_redacted"
				}
			}
		}
	}
}

func (r *Runner) classification(ctx context.Context, w Work, source string) Check {
	c, _ := r.classificationWithAttrs(ctx, w, source)
	return c
}

func (r *Runner) classificationWithAttrs(ctx context.Context, w Work, source string) (Check, *IPAttributes) {
	c := facts(source, "review", "provider_unavailable")
	target := ""
	var payload map[string]string
	switch source {
	case "ip-api":
		if r.IPAPIKey == "" {
			c.Reason = "primary_provider_key_missing"
			return c, nil
		}
		target = "https://pro.ip-api.com/json/" + url.PathEscape(w.Address) + "?key=" + url.QueryEscape(r.IPAPIKey) + "&fields=status,query,countryCode,city,timezone,proxy,hosting"
	case "ipapi-is":
		if r.IPAPIIsKey == "" {
			c.Reason = "provider_key_not_configured"
			return c, nil
		}
		// The documented POST endpoint keeps the free key out of URL logs.
		target = "https://api.ipapi.is/"
		payload = map[string]string{"q": w.Address, "key": r.IPAPIIsKey}
	default:
		target = "https://proxycheck.io/v3/" + url.PathEscape(w.Address)
		if r.ProxyCheckKey != "" {
			target += "?key=" + url.QueryEscape(r.ProxyCheckKey)
		}
	}
	d, status, err := r.requestJSON(ctx, Endpoint{}, target, payload)
	c.HTTPStatus = status
	if status == 429 {
		c.Reason = "provider_rate_limited"
		return c, nil
	}
	if err != nil {
		return c, nil
	}
	var attrs *IPAttributes
	switch source {
	case "ip-api":
		if stringField(d, "status") != "success" || stringField(d, "query") != w.Address {
			return c, nil
		}
		c.Proxy = boolField(d, "proxy")
		c.Hosting = boolField(d, "hosting")
		c.CountryCode = stringField(d, "countryCode")
		c.City = stringField(d, "city")
		c.Timezone = stringField(d, "timezone")
	case "ipapi-is":
		if stringField(d, "ip") != w.Address {
			c.Reason = "provider_target_mismatch"
			return c, nil
		}
		c.Proxy = boolField(d, "is_proxy")
		vpn, tor := ipapiVPNField(d), boolField(d, "is_tor")
		c.VPN, c.Tor, c.Abuser = vpn, tor, boolField(d, "is_abuser")
		c.Scraper = boolField(d, "is_crawler")
		mergePositiveFlag(&c.Proxy, vpn, tor)
		if c.Proxy != nil && !*c.Proxy && (vpn == nil || tor == nil) {
			c.Proxy = nil
		}
		c.Hosting = boolField(d, "is_datacenter")
		location := mapField(d, "location")
		c.CountryCode = stringField(location, "country_code")
		c.City = stringField(location, "city")
		c.Timezone = stringField(location, "timezone")
		parsedAttrs, evidence := parseIPAPIIsAttributes(d)
		attrs = parsedAttrs
		if evidence != "" {
			c.Evidence = evidence
		}
	default:
		if stringField(d, "status") != "ok" && stringField(d, "status") != "warning" {
			return c, nil
		}
		value := mapField(d, w.Address)
		flags := mapField(value, "detections")
		c.Proxy = boolField(flags, "proxy")
		c.Hosting = boolField(flags, "hosting")
		c.VPN, c.Tor = boolField(flags, "vpn"), boolField(flags, "tor")
		c.Anonymous, c.Compromised, c.Scraper = boolField(flags, "anonymous"), boolField(flags, "compromised"), boolField(flags, "scraper")
		if value, ok := flags["risk"].(float64); ok && value >= 0 && value <= 100 && value == float64(int(value)) {
			risk := int(value)
			c.Risk = &risk
		}
		c.CountryCode = stringField(mapField(value, "location"), "country_code")
		c.City = stringField(mapField(value, "location"), "city_name")
		c.Timezone = stringField(mapField(value, "location"), "timezone")
	}
	sanitizeCheckGeo(&c)
	if adverseClassification(c) {
		c.State = "fail"
		c.Reason = "proxy_or_hosting_flag"
		return c, attrs
	}
	if c.Proxy == nil || c.Hosting == nil {
		c.Reason = "provider_fields_missing"
		return c, attrs
	}
	if !countryPattern.MatchString(c.CountryCode) {
		c.Reason = "provider_country_missing"
		c.CountryCode = ""
		return c, attrs
	}
	c.State = "pass"
	c.Reason = ""
	if w.CountryCode != "" && c.CountryCode != w.CountryCode {
		c.State = "review"
		c.Reason = "country_disagreement"
	}
	return c, attrs
}
func (r *Runner) location(ctx context.Context, w Work) Check {
	c := facts("ipwho", "review", "location_unavailable")
	d, status, err := r.getJSON(ctx, Endpoint{}, "https://ipwho.is/"+url.PathEscape(w.Address))
	c.HTTPStatus = status
	if err != nil || d["success"] != true || stringField(d, "ip") != w.Address {
		return c
	}
	c.CountryCode = stringField(d, "country_code")
	c.City = stringField(d, "city")
	c.Timezone = stringField(mapField(d, "timezone"), "id")
	sanitizeCheckGeo(&c)
	if !countryPattern.MatchString(c.CountryCode) {
		c.CountryCode = ""
		c.Reason = "provider_country_missing"
		return c
	}
	if w.CountryCode == "" || c.CountryCode == w.CountryCode {
		c.State = "pass"
		c.Reason = ""
	} else {
		c.Reason = "country_disagreement"
	}
	return c
}
func (r *Runner) stripeAPI(ctx context.Context, w Work) Check {
	c := facts("stripe_api", "review", "stripe_connection_failed")
	client, e := r.client(ctx, w.Endpoint, 12*time.Second)
	if e != nil {
		c.Diagnostics = []Diagnostic{{Stage: "proxy_configuration", State: "review", Reason: "transport_unavailable"}}
		return c
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.stripe.com/", nil)
	if e != nil {
		return c
	}
	stage := "proxy_connect"
	var stageMu sync.Mutex
	setStage := func(value string) { stageMu.Lock(); stage = value; stageMu.Unlock() }
	trace := &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { setStage("dns") },
		ConnectStart:      func(_, _ string) { setStage("proxy_connect") },
		TLSHandshakeStart: func() { setStage("tls") },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				setStage("http_response")
			}
		},
		GotConn: func(httptrace.GotConnInfo) { setStage("http_response") },
	}
	resp, e := client.Do(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	if e != nil {
		c.State = "fail"
		stageMu.Lock()
		c.Reason = "stripe_" + stage + "_failed"
		c.Diagnostics = []Diagnostic{{Stage: stage, State: "fail", Reason: transportErrorCode(e)}}
		stageMu.Unlock()
		return c
	}
	defer func() { _ = resp.Body.Close() }()
	c.HTTPStatus = resp.StatusCode
	c.Diagnostics = []Diagnostic{{Stage: "http_response", State: "pass", HTTPStatus: resp.StatusCode}}
	// An unauthenticated GET to Stripe's API root normally returns 404.
	switch resp.StatusCode {
	case http.StatusNotFound:
		c.State = "pass"
		c.Reason = ""
	case http.StatusForbidden:
		c.State = "fail"
		c.Reason = "stripe_access_denied"
		c.Diagnostics[0].State = "fail"
	case http.StatusTooManyRequests:
		c.Reason = "stripe_rate_limited"
		c.Diagnostics[0].State = "review"
	default:
		c.Reason = "stripe_unexpected_response"
	}
	return c
}

func transportErrorCode(err error) string {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var network net.Error
	switch {
	case errors.As(err, &cert):
		return "certificate_verification_failed"
	case errors.As(err, &dns):
		return "dns_resolution_failed"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &network) && network.Timeout():
		return "timeout"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "peer_closed_connection"
	default:
		return "transport_failed"
	}
}

type BrowserResult struct {
	Checks    []Check    `json:"checks"`
	Artifacts []Artifact `json:"artifacts"`
}

func (r *Runner) browser(ctx context.Context, w Work) BrowserResult {
	coreNames := coreBrowserChecks()
	missing := BrowserResult{Checks: make([]Check, 0, len(coreNames))}
	for _, name := range coreNames {
		missing.Checks = append(missing.Checks, facts(name, "review", "browser_runtime_unavailable"))
	}
	if len(r.BrowserCommand) == 0 {
		return missing
	}
	failures := &browserFailures{}
	bridge, stop, err := browserBridge(ctx, w, failures.record)
	if err != nil {
		return browserResultFailure(missing, "browser_bridge_unavailable")
	}
	defer stop()
	origUser, origPass := w.Endpoint.Username, w.Endpoint.Password
	w.BrowserProxy = bridge
	w.Endpoint = Endpoint{}
	raw, _ := json.Marshal(w)
	browserCtx := ctx
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		browserCtx, cancel = context.WithDeadline(ctx, deadline.Add(-browserDeadlineReserve))
		defer cancel()
	}
	cmd := exec.CommandContext(browserCtx, r.BrowserCommand[0], r.BrowserCommand[1:]...)
	cmd.Env = reputationBrowserEnv()
	defer usePrivateTempDir(cmd)()
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 20 * time.Second
	var stdout limitedBuffer
	stdout.limit = maxBrowserOutput
	stderrBuf := newBoundedStderrBuffer()
	cmd.Stdout = &stdout
	cmd.Stderr = stderrBuf
	runErr := cmd.Run()
	result, parseErr := parseBrowserEvents(stdout.Bytes())
	// A stopped helper keeps every check it already reported; only the
	// unreported core checks take the failure reason.
	gapReason := "browser_response_invalid"
	if runErr != nil {
		gapReason = browserProcessFailure(browserCtx, runErr, "browser")
		secrets := append(r.providerSecrets(), origUser, origPass)
		logSubprocessStderr("browser", gapReason, stderrBuf.String(), secrets...)
	}
	if parseErr != nil {
		return browserResultFailure(missing, "browser_response_invalid")
	}
	// The server refuses a whole result over one bad screenshot, so drop those here.
	result.Artifacts = slices.DeleteFunc(result.Artifacts, func(a Artifact) bool {
		_, _, err := a.Decode()
		return err != nil
	})
	reported := map[string]bool{}
	for _, c := range result.Checks {
		reported[c.Name] = true
	}
	for _, c := range missing.Checks {
		if !reported[c.Name] {
			if runErr == nil {
				return browserResultFailure(missing, gapReason)
			}
			c.Reason = gapReason
			result.Checks = append(result.Checks, c)
		}
	}
	result = failures.apply(result)
	if ValidateResult(Result{Checks: result.Checks}, time.Now()) != nil {
		return browserResultFailure(missing, "browser_response_invalid")
	}
	return result
}

// browserDeadlineReserve leaves time to stop the browser and run exit_after
// before the whole run expires.
const browserDeadlineReserve = 60 * time.Second

// parseBrowserEvents reads the helper's output: one JSON object per line, each
// holding a finished check or screenshot. An unterminated last line was cut off
// when the helper stopped and is ignored.
func parseBrowserEvents(out []byte) (BrowserResult, error) {
	var result BrowserResult
	checks, artifacts := map[string]bool{}, map[string]bool{}
	for {
		line, rest, complete := bytes.Cut(out, []byte{'\n'})
		if !complete {
			return result, nil
		}
		out = rest
		var event struct {
			Check    *Check    `json:"check"`
			Artifact *Artifact `json:"artifact"`
		}
		if json.Unmarshal(line, &event) != nil {
			return BrowserResult{}, ErrInvalid
		}
		switch {
		case event.Check != nil && isBrowserCheck(event.Check.Name) && !checks[event.Check.Name]:
			checks[event.Check.Name] = true
			result.Checks = append(result.Checks, *event.Check)
		case event.Artifact != nil && isAllowedArtifactName(event.Artifact.Name) && !artifacts[event.Artifact.Name]:
			artifacts[event.Artifact.Name] = true
			result.Artifacts = append(result.Artifacts, *event.Artifact)
		default:
			return BrowserResult{}, ErrInvalid
		}
	}
}

// maxBrowserOutput fits every screenshot at its largest accepted size, plus the checks.
const maxBrowserOutput = MaxBrowserArtifacts*maxArtifactBase64 + 4<<20

// limitedBuffer does not embed bytes.Buffer: io.Copy would then use its ReadFrom
// and never reach the limit in Write.
type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buf.Len() {
		return 0, ErrInvalid
	}
	return b.buf.Write(p)
}

func (b *limitedBuffer) Bytes() []byte { return b.buf.Bytes() }

func applyBridgedRelayAdvisory(w Work, checks []Check, attrs *IPAttributes) {
	if !w.BridgedRelay {
		return
	}
	for i := range checks {
		if checks[i].Name != "tunnel_netprobe" {
			continue
		}
		checks[i].State = "pass"
		if checks[i].Reason != "" {
			checks[i].Reason = ""
		}
		ev := strings.ReplaceAll(checks[i].Evidence, "chain_risk=true", "chain_risk=false")
		if !strings.Contains(ev, "advisory=true; bridged_relay=true") {
			if ev == "" {
				ev = "advisory=true; bridged_relay=true"
			} else {
				ev = "advisory=true; bridged_relay=true " + ev
			}
		}
		checks[i].Evidence = truncateAttr(ev, 4096)
	}
	if attrs != nil && attrs.TunnelChainRisk != nil && *attrs.TunnelChainRisk {
		attrs.TunnelChainRisk = boolPtr(false)
	}
}

func (r *Runner) Execute(ctx context.Context, w Work) (result Result, artifacts []Artifact) {
	defer func() {
		redactCollectorExitIP(result.Checks, r.providerSecrets()...)
	}()
	if w.Profile == OverviewProfile {
		return r.executeOverview(ctx, w), nil
	}
	if w.Endpoint.Host != "" && w.Profile != PublicProfile && w.Profile != L3Profile {
		if lim := r.activeEntryLimiter(); lim != nil {
			release, err := lim.Acquire(ctx, w.Endpoint)
			if err != nil {
				return Result{Checks: []Check{facts("exit_before", "review", "exit_query_cancelled")}}, nil
			}
			defer release()
		}
	}
	if r.Factory == nil && w.Endpoint.Host != "" && w.Profile != PublicProfile && w.Profile != L3Profile {
		proxyURL := proxyURLForEndpoint(w.Endpoint)
		defer httpclient.EvictProxyClients(proxyURL)
	}
	switch w.Profile {
	case L1Profile:
		return r.executeL1(ctx, w), nil
	case L2Profile:
		return r.executeL2(ctx, w), nil
	case L3Profile:
		return r.executeL3(ctx, w), nil
	case ClaudeAPIProfile:
		return r.executeClaudeAPI(ctx, w), nil
	}
	if w.Profile == PublicProfile {
		if !PublicIP(w.Address) {
			return Result{Checks: []Check{facts("ipwho", "review", "invalid_public_ip")}}, nil
		}
		w.Endpoint = Endpoint{}
		result.Checks, result.Attributes = r.runProbes(ctx, w, r.publicProbes())
		return result, nil
	}
	result = Result{Checks: []Check{r.exit(ctx, w, "exit_before")}}
	if result.Checks[0].State != "pass" {
		if w.Profile == Profile {
			for _, name := range requiredChecks()[1:] {
				result.Checks = append(result.Checks, facts(name, "review", exitPrerequisiteIncompleteReason))
			}
		}
		return result, nil
	}
	if w.Profile == LightProfile {
		result.Checks = append(result.Checks, r.stripeAPI(ctx, w), r.exit(ctx, w, "exit_after"))
		return result, nil
	}
	// Reputation flags remain failures. They do not hide the remaining safe,
	// anonymous connectivity/environment evidence in a full diagnostic run.
	checks, attributes := r.runProbes(ctx, w, r.fullProbes())
	applyBridgedRelayAdvisory(w, checks, attributes)
	result.Attributes = attributes
	result.Checks = append(result.Checks, checks...)

	for _, c := range result.Checks {
		if c.Name == "ipwho" && c.State == "pass" && (w.CountryCode == "" || c.CountryCode == w.CountryCode) {
			if _, err := time.LoadLocation(c.Timezone); err == nil {
				w.BrowserTimezone = c.Timezone
				if w.CountryCode == "" {
					w.CountryCode = c.CountryCode
				}
			}
		}
	}
	b := r.browser(ctx, w)
	if browserAttrs := DeriveAttributesFromChecks(b.Checks); browserAttrs != nil {
		result.Attributes = mergeIPAttributes(result.Attributes, browserAttrs)
		if browserAttrs.RedditStatus != "" && result.Attributes != nil {
			result.Attributes.RedditStatus = browserAttrs.RedditStatus
		}
	}
	result.Checks = append(result.Checks, b.Checks...)
	result.Checks = append(result.Checks, r.exit(ctx, w, "exit_after"))
	return result, b.Artifacts
}

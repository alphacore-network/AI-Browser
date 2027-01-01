package ipacceptance

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// A report is a named vendor's assessment, not another independent vote by
// every database that vendor advertises. Collection and observation times differ.
type ReputationReport struct {
	CollectionMethod string             `json:"collection_method,omitempty"`
	CollectedAt      *time.Time         `json:"collected_at,omitempty"`
	TargetIP         string             `json:"target_ip"`
	QueryMode        string             `json:"query_mode"`
	Metric           string             `json:"metric"`
	Level            string             `json:"level,omitempty"`
	Score            *float64           `json:"score,omitempty"`
	ScoreAvailable   bool               `json:"score_available"`
	ObservedAt       *time.Time         `json:"observed_at,omitempty"`
	Cache            string             `json:"cache,omitempty"`
	Sources          []ReputationSource `json:"sources,omitempty"`
}

type ReputationSource struct {
	Name        string     `json:"name"`
	State       string     `json:"state"`
	ObservedAt  *time.Time `json:"observed_at,omitempty"`
	Proxy       *bool      `json:"proxy,omitempty"`
	Hosting     *bool      `json:"hosting,omitempty"`
	VPN         *bool      `json:"vpn,omitempty"`
	Tor         *bool      `json:"tor,omitempty"`
	Abuser      *bool      `json:"abuser,omitempty"`
	Anonymous   *bool      `json:"anonymous,omitempty"`
	Compromised *bool      `json:"compromised,omitempty"`
	Scraper     *bool      `json:"scraper,omitempty"`
}

func finiteScore(v *float64) bool {
	return v != nil && !math.IsNaN(*v) && !math.IsInf(*v, 0) && *v >= 0 && *v <= 100
}

func (r *ReputationReport) Validate(provider string, now time.Time) error {
	return r.validate(provider, now, true)
}

// Stored reports age without changing their original state labels. Read-time
// assessment validates their structure, then dates each score/observation on
// its own. An expired threat-list row must not invalidate a current hosting row.
// Admission of new collector payloads remains strict through Validate.
func (r *ReputationReport) validate(provider string, now time.Time, admission bool) error {
	metric := "risk"
	if provider == "iprisk" {
		metric = "cleanliness"
	}
	if r.CollectionMethod != "" && r.CollectionMethod != "api" && r.CollectionMethod != "browser_ui" ||
		r.CollectionMethod != "" && r.CollectedAt == nil ||
		r.CollectedAt != nil && (r.CollectedAt.After(now.Add(5*time.Minute)) || r.CollectedAt.Before(now.Add(-30*24*time.Hour))) {
		return ErrInvalid
	}
	if !PublicIP(r.TargetIP) || r.QueryMode != "explicit_ip" || r.Metric != metric || len(r.Level) > 60 || len(r.Cache) > 40 || len(r.Sources) > 24 ||
		(r.ScoreAvailable && (!finiteScore(r.Score) || r.ObservedAt == nil || admission && !currentSource(r.ObservedAt, now))) || (!r.ScoreAvailable && r.Score != nil) ||
		(r.ObservedAt != nil && r.ObservedAt.After(now.Add(5*time.Minute))) {
		return ErrInvalid
	}
	if provider == "ipok" && r.ScoreAvailable && r.Level != "current" && r.Level != "limited" {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, s := range r.Sources {
		if !identifierPattern.MatchString(s.Name) || seen[s.Name] ||
			(s.State != "current" && s.State != "stale" && s.State != "undated" && s.State != "unavailable") ||
			(s.ObservedAt != nil && s.ObservedAt.After(now.Add(5*time.Minute))) ||
			(s.State == "current" && (s.ObservedAt == nil || admission && !currentSource(s.ObservedAt, now))) {
			return ErrInvalid
		}
		seen[s.Name] = true
	}
	return nil
}

func (r *ReputationReport) flagged() bool {
	for _, s := range r.Sources {
		if s.State != "current" {
			continue
		}
		for _, v := range []*bool{s.Proxy, s.Hosting, s.VPN, s.Tor, s.Abuser, s.Anonymous, s.Compromised, s.Scraper} {
			if v != nil && *v {
				return true
			}
		}
	}
	return false
}

func (r *ReputationReport) needsReview() bool {
	return !r.ScoreAvailable || r.Metric == "risk" && (r.Level == "limited" || r.Score == nil || *r.Score >= 50) || r.Metric == "cleanliness" && r.Level == "low"
}

// limitedLowRisk reports a low risk score that the vendor marks as based on
// limited data. IPOK marks every free lookup this way, so it is neither a clean
// vote nor an unfinished check.
func (r *ReputationReport) limitedLowRisk() bool {
	return r != nil && r.ScoreAvailable && r.Metric == "risk" && r.Level == "limited" && r.Score != nil && *r.Score < 50
}

func sourceTime(v any) *time.Time {
	s, _ := v.(string)
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.IsZero() {
		return nil
	}
	return &t
}

func currentSource(t *time.Time, now time.Time) bool {
	return t != nil && !t.After(now.Add(5*time.Minute)) && !t.Before(now.Add(-EvidenceMaxAge))
}

func scoreField(d map[string]any, key string) *float64 {
	v, ok := d[key].(float64)
	if !ok || !finiteScore(&v) {
		return nil
	}
	return &v
}

// Only documented interfaces are called, with an explicit target and an honest
// client identity. There are no retries, self-IP fallbacks or browser impersonation.
func (r *Runner) reputation(ctx context.Context, w Work, provider string) Check {
	c := facts(provider, "review", "provider_unavailable")
	if provider == "ipok" && len(r.IPOKBrowserCommand) > 0 {
		return r.browserReputationFor(ctx, w.Address, "ipok", r.IPOKBrowserCommand)
	}
	if provider == "ipok" && r.IPOKPauseReason != "" {
		c.Reason = "provider_access_paused"
		c.Evidence = "IPOK access paused after a recorded nonretryable provider denial; operator review required."
		return c
	}
	if provider == "iprisk" && r.IPRiskKey == "" {
		if len(r.IPRiskBrowserCommand) > 0 {
			return r.browserReputation(ctx, w.Address)
		}
		c.Reason = "provider_key_not_configured"
		return c
	}
	target, method := "https://ipok.io/api/ip?ip="+url.QueryEscape(w.Address), http.MethodGet
	var body io.Reader
	if provider == "iprisk" {
		target, method = "https://iprisk.top/v1/check", http.MethodPost
		raw, _ := json.Marshal(map[string]string{"ip": w.Address})
		body = bytes.NewReader(raw)
	}
	client, err := r.client(ctx, Endpoint{}, 25*time.Second)
	if err != nil {
		return c
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return c
	}
	req.Header.Set("User-Agent", "ipguard-ip-acceptance/2")
	req.Header.Set("Accept", "application/json")
	if provider == "ipok" {
		req.Header.Set("Accept-Version", "1")
	} else {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+r.IPRiskKey)
		// Stable across a worker's one allowed lease recovery; never log the key.
		req.Header.Set("Idempotency-Key", w.RunID)
	}
	resp, err := client.Do(req)
	if err != nil {
		return c
	}
	defer func() { _ = resp.Body.Close() }()
	c.HTTPStatus = resp.StatusCode
	if resp.StatusCode != http.StatusOK {
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			c.Reason = "provider_access_denied"
		case http.StatusTooManyRequests:
			c.Reason = "provider_rate_limited"
		}
		return c
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024+1))
	if err != nil || len(raw) > 1024*1024 {
		c.Reason = "provider_response_invalid"
		return c
	}
	var d map[string]any
	if json.Unmarshal(raw, &d) != nil {
		c.Reason = "provider_response_invalid"
		return c
	}
	return parseReputation(c, d, w.Address, time.Now().UTC())
}

// browserReputationTimeout covers the helper's wait for its turn (240s), its
// collection (120s) and cleanup; see reputation_browser.py.
const browserReputationTimeout = 390 * time.Second

// The UI helper only receives the queried address. Customer proxy credentials,
// worker leases and API keys do not cross this process boundary.
func (r *Runner) browserReputation(ctx context.Context, address string) Check {
	return r.browserReputationFor(ctx, address, "iprisk", r.IPRiskBrowserCommand)
}

func (r *Runner) browserReputationFor(ctx context.Context, address, provider string, command []string) Check {
	missing := facts(provider, "review", "provider_browser_runtime_unavailable")
	if !PublicIP(address) || len(command) == 0 || (provider != "iprisk" && provider != "ipok") {
		return missing
	}
	ctx, cancel := context.WithTimeout(ctx, browserReputationTimeout)
	defer cancel()
	raw, _ := json.Marshal(map[string]string{"address": address})
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Env = reputationBrowserEnv()
	defer usePrivateTempDir(cmd)()
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 15 * time.Second
	var stdout limitedBuffer
	stdout.limit = 128 * 1024
	stderrBuf := newBoundedStderrBuffer()
	cmd.Stdout, cmd.Stderr = &stdout, stderrBuf
	if err := cmd.Run(); err != nil {
		missing.Reason = browserProcessFailure(ctx, err, "provider_browser")
		logSubprocessStderr("provider_browser("+provider+")", missing.Reason, stderrBuf.String(), r.providerSecrets()...)
		return missing
	}
	var c Check
	if json.Unmarshal(stdout.Bytes(), &c) != nil || c.Name != provider ||
		ValidateResult(Result{Checks: []Check{c}}, time.Now()) != nil ||
		(c.Report != nil && (c.Report.TargetIP != address || c.Report.CollectionMethod != "browser_ui")) {
		missing.Reason = "provider_browser_response_invalid"
		return missing
	}
	return c
}

func reputationBrowserEnv() []string {
	allowed := map[string]bool{
		"PATH": true, "HOME": true, "TMPDIR": true, "TMP": true, "TEMP": true, "SYSTEMROOT": true,
		"LANG": true, "LC_ALL": true, "DISPLAY": true, "WAYLAND_DISPLAY": true,
		"XDG_RUNTIME_DIR": true, "XDG_CACHE_HOME": true, "CHROME_BIN": true, "CHROME_PATH": true,
		"IP_ACCEPTANCE_REPUTATION_STATE": true, "IP_ACCEPTANCE_REPUTATION_EXIT_IP": true,
		"IPGUARD_BROWSER_GROUPS":       true,
		"IPGUARD_PROBE_BASE_URLS_JSON": true,
		"MOLTSKIN_CHROMIUM_BINARY":     true,
		"MOLTSKIN_DATA_DIR":            true,
		"MOLTSKIN_KEY_BACKEND":         true,
		"MOLTSKIN_PORT":                true,
		"MOLTSKIN_INTERNAL_TOKEN":      true,
		"PYTHONPATH":                   true,
		"VIRTUAL_ENV":                  true,
		"DYLD_LIBRARY_PATH":            true,
		"LD_LIBRARY_PATH":              true,
	}
	env := []string{}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if allowed[strings.ToUpper(key)] {
			env = append(env, entry)
		}
	}
	return env
}

func parseReputation(c Check, d map[string]any, target string, now time.Time) Check {
	report := &ReputationReport{CollectionMethod: "api", CollectedAt: &now, QueryMode: "explicit_ip", Metric: "risk"}
	if c.Name == "ipok" {
		if d["apiVersion"] != "1" && d["apiVersion"] != float64(1) {
			c.Reason = "provider_response_invalid"
			return c
		}
		report.TargetIP = stringField(mapField(d, "geo"), "ip")
	} else {
		if d["success"] != true {
			c.Reason = "provider_check_incomplete"
			return c
		}
		d = mapField(d, "data")
		report.TargetIP = stringField(d, "ip")
		report.Metric = "cleanliness"
	}
	// Never attach someone else's score or flags to the requested candidate.
	if report.TargetIP != target {
		c.Reason = "provider_target_mismatch"
		return c
	}
	c.Report = report
	if c.Name == "ipok" {
		assessment := mapField(d, "riskAssessment")
		report.Level = stringField(assessment, "status")
		report.ObservedAt = sourceTime(assessment["assessedAt"])
		report.Cache = stringField(d, "upstream")
		score := scoreField(d, "risk")
		report.ScoreAvailable = assessment["scoreAvailable"] == true && (report.Level == "current" || report.Level == "limited") && finiteScore(score) && currentSource(report.ObservedAt, now)
		if report.ScoreAvailable {
			report.Score = score
		}
		rows, _ := d["sources"].([]any)
		seen := map[string]bool{}
		for _, row := range rows {
			s, _ := row.(map[string]any)
			name := canonicalSource(stringField(s, "source"))
			if !identifierPattern.MatchString(name) || seen[name] || len(report.Sources) >= 24 {
				continue
			}
			seen[name] = true
			t := sourceTime(s["observedAt"])
			state := "undated"
			if t != nil {
				state = "stale"
				if currentSource(t, now) {
					state = "current"
				}
			}
			flags := mapField(s, "flags")
			report.Sources = append(report.Sources, ReputationSource{Name: name, State: state, ObservedAt: t,
				Proxy: boolField(flags, "proxy"), Hosting: boolField(flags, "hosting"), VPN: boolField(flags, "vpn"), Tor: boolField(flags, "tor"), Abuser: boolField(flags, "abuser"), Anonymous: boolField(flags, "anonymous"), Compromised: boolField(flags, "compromised"), Scraper: boolField(flags, "scraper")})
		}
		// Negative classification cannot be inferred from an absent signal.
		for _, s := range report.Sources {
			if s.State != "current" {
				continue
			}
			mergeFlag(&c.Proxy, s.Proxy)
			mergePositiveFlag(&c.Proxy, s.VPN, s.Tor)
			mergeFlag(&c.Hosting, s.Hosting)
		}
	} else {
		report.Level = stringField(d, "cleanliness_level")
		report.ObservedAt = sourceTime(d["checked_at"])
		score := scoreField(d, "score")
		report.ScoreAvailable = finiteScore(score) && currentSource(report.ObservedAt, now)
		if report.ScoreAvailable {
			report.Score = score
		}
		c.Proxy, c.Hosting = boolField(d, "proxy"), boolField(d, "hosting")
		mergePositiveFlag(&c.Proxy, boolField(d, "vpn"), boolField(d, "tor"))
		c.CountryCode = stringField(d, "country_code")
		if !countryPattern.MatchString(c.CountryCode) {
			c.CountryCode = ""
		}
		c.City = stringField(d, "city")
		// The documented API returns no per-source observations or freshness.
		// Advertised source names are reference information, never fabricated rows.
	}
	c.Reason = "provider_evidence_incomplete"
	if c.Proxy != nil && *c.Proxy || c.Hosting != nil && *c.Hosting || report.flagged() {
		c.State, c.Reason = "fail", "proxy_or_hosting_flag"
	} else if !report.ScoreAvailable {
		c.Reason = "provider_score_unavailable"
	} else if report.needsReview() {
		c.Reason = "provider_assessment_requires_review"
	} else if c.Proxy != nil && c.Hosting != nil {
		c.State, c.Reason = "pass", ""
	}
	// An invalid vendor payload must not make the entire leased task impossible
	// to commit. Preserve a bounded failure reason alongside other source facts.
	if report.Validate(c.Name, now) != nil || len(c.City) > 100 {
		c.State, c.Reason = "review", "provider_response_invalid"
		c.Report, c.Proxy, c.Hosting = nil, nil, nil
		c.CountryCode, c.City = "", ""
	}
	return c
}

func mergeFlag(target **bool, values ...*bool) {
	for _, v := range values {
		if v != nil && (*target == nil || *v) {
			copy := *v
			*target = &copy
		}
	}
}

func mergePositiveFlag(target **bool, values ...*bool) {
	for _, v := range values {
		if v != nil && *v {
			mergeFlag(target, v)
		}
	}
}

func canonicalSource(s string) string {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "ip-api":
		return "ip-api.com"
	case "proxycheck":
		return "proxycheck.io"
	case "ipapi-is":
		return "ipapi.is"
	default:
		return s
	}
}

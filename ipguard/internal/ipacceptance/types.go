// Package ipacceptance owns on-demand IP acceptance for both the API and UI.
// Observations, decisions and account allocation have independent lifetimes.
package ipacceptance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const Profile = "claude-subscription-v8"
const LightProfile = "connectivity-v1"
const PublicProfile = "public-reputation-v1"
const L1Profile = "tier-l1-heartbeat-v1"
const L2Profile = "tier-l2-subnet-v1"
const L3Profile = "tier-l3-reputation-v1"
const ClaudeAPIProfile = "claude-anthropic-api-v2"
const OverviewProfile = "tier-overview-v1"

// supportedProfile rejects runs queued by a release whose checklist is gone.
func supportedProfile(profile string) bool {
	return profile == Profile || profile == LightProfile || profile == PublicProfile || isTierOrBusinessProfile(profile)
}

const MaxBatch = 50
const MaxImportBatch = 5000
const MaxSyncBatch = 2000
const DefaultCandidateLimit = 5000
const MaxCandidateLimit = 10000
const LeaseDuration = 8 * time.Minute

// RunTimeout bounds one run. Heartbeats renew the lease, so a run may outlast a
// single lease.
const RunTimeout = LeaseDuration + time.Minute

var (
	ErrInvalid          = errors.New("IP_ACCEPTANCE_INVALID")
	ErrConflict         = errors.New("IP_ACCEPTANCE_CONFLICT")
	ErrSharedExitExists = errors.New("IP_ACCEPTANCE_SHARED_EXIT_EXISTS")
	ErrNotFound         = errors.New("IP_ACCEPTANCE_NOT_FOUND")
	ErrUnavailable      = errors.New("IP_ACCEPTANCE_WORKER_UNAVAILABLE")
)

type Endpoint struct {
	Managed  bool   `json:"managed,omitempty"`
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

func (e Endpoint) URL() string {
	u := url.URL{Scheme: e.Protocol, Host: net.JoinHostPort(e.Host, itoa(e.Port))}
	if e.Username != "" {
		u.User = url.UserPassword(e.Username, e.Password)
	}
	return u.String()
}
func itoa(n int) string { return strconv.Itoa(n) }

type ImportItem struct {
	Address           string    `json:"address"`
	Label             string    `json:"label"`
	Supplier          string    `json:"supplier"`
	CountryCode       string    `json:"country_code"`
	Batch             string    `json:"batch"`
	ExternalID        string    `json:"external_id,omitempty"`
	BusinessLine      string    `json:"business_line,omitempty"`
	ReplacementFor    string    `json:"replacement_for,omitempty"`
	ProxyID           *int64    `json:"proxy_id,omitempty"`
	Endpoint          *Endpoint `json:"endpoint,omitempty"`
	ShareWhenPassed   bool      `json:"share_when_passed,omitempty"`
	BridgedRelay      bool      `json:"bridged_relay,omitempty"`
	ManagedBridgePort int       `json:"managed_bridge_port,omitempty"`
}
type Candidate struct {
	PublicOnly      bool     `json:"public_only,omitempty"`
	Address         string   `json:"address"`
	Label           string   `json:"label"`
	Supplier        string   `json:"supplier"`
	CountryCode     string   `json:"country_code"`
	Batch           string   `json:"batch"`
	ExternalID      string   `json:"external_id,omitempty"`
	BusinessLine    string   `json:"business_line,omitempty"`
	ReplacementFor  string   `json:"replacement_for,omitempty"`
	ShareWhenPassed bool     `json:"share_when_passed,omitempty"`
	BridgedRelay    bool     `json:"bridged_relay,omitempty"`
	Revision        int64    `json:"revision"`
	CatalogRevision int64    `json:"catalog_revision,omitempty"`
	ProxyID         *int64   `json:"proxy_id,omitempty"`
	Fingerprint     string   `json:"-"`
	Endpoint        Endpoint `json:"-"`
}
type CreateRequest struct {
	initialTransportRetries map[string]bool
	importHash              string
	Mode                    string   `json:"mode,omitempty"`
	BusinessLine            string   `json:"business_line,omitempty"`
	Force                   bool     `json:"force"`
	Addresses               []string `json:"addresses"`
	IdempotencyKey          string   `json:"idempotency_key"`
}
type Batch struct {
	ID      string           `json:"id"`
	Runs    []Run            `json:"runs"`
	Skipped []SkippedAddress `json:"skipped,omitempty"`
}

const (
	SkipOtherRunActive      = "other_run_active"
	SkipRecentRun           = "recent_run_cooldown"
	SkipFingerprintMismatch = "candidate_fingerprint_mismatch"
)

// SkippedAddress is one address a batch could not queue; the others still run.
type SkippedAddress struct {
	Address string `json:"address"`
	Reason  string `json:"reason"`
	RunID   string `json:"run_id,omitempty"` // the run in the way
}

// ConflictError reports a batch in which no address could be queued.
type ConflictError struct{ Skipped []SkippedAddress }

func (e *ConflictError) Error() string { return ErrConflict.Error() }
func (e *ConflictError) Unwrap() error { return ErrConflict }

type Check struct {
	Diagnostics      []Diagnostic        `json:"diagnostics,omitempty"`
	Checkout         *CheckoutEvidence   `json:"checkout,omitempty"`
	Environment      *BrowserEnvironment `json:"environment,omitempty"`
	Runtime          *BrowserRuntime     `json:"runtime,omitempty"`
	Report           *ReputationReport   `json:"report,omitempty"`
	City             string              `json:"city,omitempty"`
	Timezone         string              `json:"timezone,omitempty"`
	SearchResults    int                 `json:"search_results,omitempty"`
	Challenge        bool                `json:"challenge,omitempty"`
	Name             string              `json:"name"`
	State            string              `json:"state"` // pass, fail, review
	Reason           string              `json:"reason,omitempty"`
	CollectionReason string              `json:"collection_reason,omitempty"`
	CountryCode      string              `json:"country_code,omitempty"`
	ExitIP           string              `json:"exit_ip,omitempty"`
	Proxy            *bool               `json:"proxy,omitempty"`
	Hosting          *bool               `json:"hosting,omitempty"`
	VPN              *bool               `json:"vpn,omitempty"`
	Tor              *bool               `json:"tor,omitempty"`
	Abuser           *bool               `json:"abuser,omitempty"`
	Anonymous        *bool               `json:"anonymous,omitempty"`
	Compromised      *bool               `json:"compromised,omitempty"`
	Scraper          *bool               `json:"scraper,omitempty"`
	Risk             *int                `json:"risk,omitempty"`
	HTTPStatus       int                 `json:"http_status,omitempty"`
	DurationMS       int64               `json:"duration_ms,omitempty"`
	CheckedAt        time.Time           `json:"checked_at"`
	Evidence         string              `json:"evidence,omitempty"` // bounded text, never request headers/cookies
}

// Diagnostics contain controlled stages/codes only. Never include proxy URLs,
// request headers, payment-session secrets or arbitrary upstream error strings.
type Diagnostic struct {
	Stage      string `json:"stage"`
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
}
type CheckoutEvidence struct {
	Origin           string `json:"origin"`
	PaymentFormReady bool   `json:"payment_form_ready"`
	CardFieldsReady  bool   `json:"card_fields_ready"`
	TestMode         bool   `json:"test_mode"`
	PaymentSubmitted bool   `json:"payment_submitted"`
}
type Result struct {
	Tier            string                   `json:"tier,omitempty"`
	BusinessLine    string                   `json:"business_line,omitempty"`
	PlatformVerdict string                   `json:"platform_verdict,omitempty"`
	ValidUntil      *time.Time               `json:"valid_until,omitempty"`
	ConflictSources []string                 `json:"conflict_sources,omitempty"`
	Network         *NetworkMetrics          `json:"network,omitempty"`
	DNS             *DNSObservation          `json:"dns,omitempty"`
	Sources         []RawSourceObservation   `json:"sources,omitempty"`
	Attributes      *IPAttributes            `json:"attributes,omitempty"`
	Assessment      *Assessment              `json:"assessment,omitempty"`
	Checks          []Check                  `json:"checks"`
	Connectivity    *ProxyTestResult         `json:"connectivity,omitempty"`
	Reachability    *ProxyQualityCheckResult `json:"reachability,omitempty"`
}
type Decision struct {
	ID        string    `json:"id"`
	Decision  string    `json:"decision"`
	ActorID   int64     `json:"actor_id"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}
type InstanceRouteReview struct {
	Ready           bool `json:"ready"`
	GoogleChallenge bool `json:"google_challenge,omitempty"`
}
type Run struct {
	Candidate            *Candidate           `json:"candidate,omitempty"`
	ID                   string               `json:"id"`
	BatchID              string               `json:"batch_id"`
	Address              string               `json:"address"`
	Revision             int64                `json:"revision"`
	Profile              string               `json:"profile"`
	Tier                 string               `json:"tier,omitempty"`
	BusinessLine         string               `json:"business_line,omitempty"`
	Status               string               `json:"status"`
	Verdict              string               `json:"verdict"`
	CreatedAt            time.Time            `json:"created_at"`
	StartedAt            *time.Time           `json:"started_at,omitempty"`
	FinishedAt           *time.Time           `json:"finished_at,omitempty"`
	Result               *Result              `json:"result,omitempty"`
	Decision             *Decision            `json:"decision,omitempty"`
	Current              bool                 `json:"current"`
	SharedExitRegistered bool                 `json:"shared_exit_registered,omitempty"`
	Artifacts            []string             `json:"artifacts,omitempty"` // screenshot names, single-run reads only
	InstanceRoute        *InstanceRouteReview `json:"instance_route,omitempty"`
	TargetNode           string               `json:"target_node,omitempty"`
	TargetProxyID        *int64               `json:"target_proxy_id,omitempty"`
	fingerprint          string
}
type Work struct {
	BrowserTimezone string   `json:"browser_timezone,omitempty"`
	BrowserProxy    string   `json:"browser_proxy,omitempty"`
	RunID           string   `json:"run_id"`
	Lease           string   `json:"lease"`
	Address         string   `json:"address"`
	CountryCode     string   `json:"country_code"`
	Endpoint        Endpoint `json:"endpoint"`
	Profile         string   `json:"profile"`
	Tier            string   `json:"tier,omitempty"`
	BusinessLine    string   `json:"business_line,omitempty"`
	TargetProxyID   *int64   `json:"target_proxy_id,omitempty"`
	BridgedRelay    bool     `json:"bridged_relay,omitempty"`
	ExternalID      string   `json:"external_id,omitempty"`
}
type DecisionRequest struct {
	Decision string `json:"decision"`
	Note     string `json:"note"`
}

var countryPattern = regexp.MustCompile("^[A-Z]{2}$")
var identifierPattern = regexp.MustCompile("^[a-zA-Z0-9_.:-]{1,100}$")

func PublicIP(v string) bool {
	p, e := netip.ParseAddr(v)
	if e != nil || !p.Is4() || p.String() != v || !p.IsGlobalUnicast() || p.IsPrivate() || p.IsLoopback() || p.IsLinkLocalUnicast() {
		return false
	}
	for _, network := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if netip.MustParsePrefix(network).Contains(p) {
			return false
		}
	}
	return true
}
func allowManagedLoopback() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("IPGUARD_ALLOW_MANAGED_LOOPBACK")), "true")
}

func (e Endpoint) Validate() error {
	if e.Protocol != "http" && e.Protocol != "https" && e.Protocol != "socks5" && e.Protocol != "socks5h" {
		return ErrInvalid
	}
	if e.Port < 1 || e.Port > 65535 || len(e.Username) > 256 || len(e.Password) > 512 {
		return ErrInvalid
	}
	// Supplier endpoints are explicit public addresses. No DNS rebinding or LAN probes.
	if e.Managed {
		allowed := false
		if allowManagedLoopback() && e.Host == "127.0.0.1" {
			allowed = true
		}
		if !allowed {
			for _, raw := range strings.Split(os.Getenv("IP_ACCEPTANCE_MANAGED_ENDPOINTS"), ",") {
				if strings.TrimSpace(raw) == e.Protocol+"://"+net.JoinHostPort(e.Host, itoa(e.Port)) {
					allowed = true
				}
			}
		}
		if !allowed {
			return ErrInvalid
		}
	} else if !PublicIP(e.Host) {
		return ErrInvalid
	}
	if strings.ContainsAny(e.Username+e.Password, "\r\n\x00") {
		return ErrInvalid
	}
	return nil
}
func (i ImportItem) Validate() error {
	if !PublicIP(i.Address) || i.CountryCode != "" && !countryPattern.MatchString(i.CountryCode) || len(i.Label) > 100 || len(i.Supplier) > 100 || len(i.Batch) > 100 || len(i.ExternalID) > 128 || strings.ContainsAny(i.ExternalID, "\r\n\x00") || len(i.BusinessLine) > 64 || (i.BusinessLine != "" && !identifierPattern.MatchString(i.BusinessLine)) {
		return ErrInvalid
	}
	if i.ReplacementFor != "" && (!PublicIP(i.ReplacementFor) || i.ReplacementFor == i.Address) {
		return ErrInvalid
	}
	if i.ManagedBridgePort < 0 || i.ManagedBridgePort > 65535 || (i.ManagedBridgePort > 0 && !i.BridgedRelay) {
		return ErrInvalid
	}
	if i.Endpoint != nil {
		// Only an existing server-owned device association grants this transport.
		if i.Endpoint.Managed {
			return ErrInvalid
		}
		if i.ManagedBridgePort > 0 || i.ProxyID != nil {
			return ErrInvalid
		}
		return i.Endpoint.Validate()
	}
	if i.BridgedRelay && i.ManagedBridgePort > 0 {
		if i.ProxyID != nil || !allowManagedLoopback() {
			return ErrInvalid
		}
		return nil
	}
	if i.ProxyID == nil || *i.ProxyID <= 0 {
		return ErrInvalid
	}
	return nil
}
func Fingerprint(c Candidate) string {
	// This hash stays server-side. A revision never exposes a password-derived hash.
	b, _ := json.Marshal(struct {
		Address, Country, Replacement string
		Endpoint                      Endpoint
		CatalogRevision               int64 `json:",omitempty"`
		ShareWhenPassed               bool  `json:",omitempty"`
		BridgedRelay                  bool  `json:",omitempty"`
	}{c.Address, c.CountryCode, c.ReplacementFor, c.Endpoint, c.CatalogRevision, c.ShareWhenPassed, c.BridgedRelay})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func requiredChecks() []string {
	return []string{"exit_before", "ipapi-is", "proxycheck", "ipwho", "ipok", "iprisk", "iprisk_environment", "google_region", "google_browser", "stripe_checkout", "stripe_api", "exit_after"}
}
func publicChecks() []string {
	return []string{"ipapi-is", "proxycheck", "ipwho", "ipok", "iprisk"}
}

func publicExtendedChecks() []string {
	return []string{
		"rdap_bgp", "bgp_topology", "offline_intel", "shodan_ports", "rdns_dnsbl",
		"stopforumspam", "ipquery_peering",
		"abuseipdb", "ipinfo", "ip2location", "ipqs",
		"greynoise", "ipregistry", "ipdata", "scamalytics",
	}
}

func publicCheck(name string) bool {
	for _, value := range append(append(publicChecks(), "ip-api"), publicExtendedChecks()...) {
		if name == value {
			return true
		}
	}
	return false
}
func extendedChecks() []string {
	base := []string{
		"rdap_bgp", "bgp_topology", "offline_intel", "tunnel_netprobe",
		"shodan_ports", "rdns_dnsbl", "stopforumspam", "ipquery_peering",
		"claude_trace", "openai_reach", "reddit_netflix",
		"abuseipdb", "ipinfo", "ip2location", "ipqs",
		"greynoise", "ipregistry", "ipdata", "scamalytics",
	}
	return append(base, extendedBrowserChecks()...)
}
func isExtendedCheck(name string) bool {
	for _, ext := range extendedChecks() {
		if name == ext {
			return true
		}
	}
	return false
}
func tierChecks() []string {
	return []string{
		"generate_204", "ipv6_leak",
		"target_google", "target_stripe", "dns_exit", "bgp_visibility",
		"anthropic_api_reach",
	}
}
func allowedChecks() []string {
	return append(append(append(requiredChecks(), "ip-api"), extendedChecks()...), tierChecks()...)
}
func Evaluate(r Result, address, country string) string {
	return EvaluateProfile(r, address, country, Profile)
}
func EvaluateProfile(r Result, address, country, profile string) string {
	return evaluateProfileAt(r, address, country, profile, time.Now().UTC())
}

// EvaluateCompleted assesses a full result at the end of its own run.
func EvaluateCompleted(r Result, address, country string, finishedAt time.Time) string {
	if finishedAt.IsZero() || finishedAt.After(time.Now().UTC()) {
		return "review"
	}
	return evaluateProfileAt(r, address, country, Profile, finishedAt)
}

func evaluateProfileAt(r Result, address, country, profile string, now time.Time) string {
	switch profile {
	case PublicProfile:
		return evaluatePublic(r, address, country, now)
	case L1Profile:
		return evaluateL1(r, address)
	case L2Profile:
		return evaluateL2(r, address)
	case L3Profile:
		v, _ := evaluateL3WithConflicts(r, address, country)
		return v
	case ClaudeAPIProfile:
		return evaluateClaudeAPI(r, address)
	case OverviewProfile:
		v, _ := evaluateOverview(r, address, country)
		return v
	}
	if profile == Profile {
		var latest time.Time
		for _, check := range r.Checks {
			if !isExtendedCheck(check.Name) {
				if check.ExitIP != "" && check.ExitIP != address || check.Report != nil && check.Report.TargetIP != address || check.Environment != nil && (check.Environment.TargetIP != address || check.Environment.ExitIP != address) {
					return "fail"
				}
			}
			if check.CheckedAt.After(latest) {
				latest = check.CheckedAt
			}
		}
		validationTime := now
		if !latest.IsZero() && latest.Before(now) {
			validationTime = latest
		}
		if ValidateResult(r, validationTime) != nil {
			return "review"
		}
		assessment := Assess(r.Checks, address, now)
		if assessment.State == "fail" {
			return "fail"
		}
		for _, c := range r.Checks {
			if isExtendedCheck(c.Name) {
				continue
			}
			if country != "" && c.CountryCode != "" && c.CountryCode != country {
				if c.Name == "google_region" && assessment.GoogleRegionAdvisory {
					continue
				}
				return "review"
			}
		}
		if assessment.State == "checked" {
			return "pass"
		}
		return "review"
	}
	byName := map[string]Check{}
	verdict := "pass"
	for _, c := range r.Checks {

		if _, ok := byName[c.Name]; ok {
			return "review"
		}
		byName[c.Name] = c
		if c.Report != nil && c.Report.TargetIP != address {
			return "fail"
		}
		if c.Environment != nil {
			if c.Environment.Validate() != nil || c.Environment.TargetIP != address || c.Environment.verdict() == "fail" {
				return "fail"
			}
			if c.Environment.verdict() == "review" && verdict != "fail" {
				verdict = "review"
			}
		}
		if c.State == "fail" || adverseClassification(c) || c.Report != nil && c.Report.flagged() {
			verdict = "fail"
		}
		if c.State != "pass" && c.State != "fail" {
			if verdict != "fail" {
				verdict = "review"
			}
		}
		if c.Report != nil && c.Report.needsReview() && verdict != "fail" {
			verdict = "review"
		}
		if c.ExitIP != "" && c.ExitIP != address {
			return "fail"
		}
		if c.CountryCode != "" && c.CountryCode != country && verdict != "fail" {
			verdict = "review"
		}
	}
	required := requiredChecks()
	if profile == LightProfile {
		required = []string{"exit_before", "stripe_api", "exit_after"}
	}
	for _, name := range required {
		if _, ok := byName[name]; !ok && verdict != "fail" {
			verdict = "review"
		}
	}
	return verdict
}
func ValidateResult(r Result, now time.Time) error {
	if r.Attributes != nil && r.Attributes.Validate() != nil {
		return ErrInvalid
	}
	if err := validateTierResultFields(r); err != nil {
		return err
	}
	if len(r.Checks) > len(allowedChecks()) {
		return ErrInvalid
	}
	names := map[string]bool{}
	for _, n := range allowedChecks() {
		names[n] = true
	}
	seen := map[string]bool{}
	for _, c := range r.Checks {
		if c.Risk != nil && (*c.Risk < 0 || *c.Risk > 100 || (c.Name != "proxycheck" && c.Name != "abuseipdb" && c.Name != "ipquery_peering" && c.Name != "ip2location" && c.Name != "ipqs" && c.Name != "scamalytics")) {
			return ErrInvalid
		}
		if len(c.Diagnostics) > 16 {
			return ErrInvalid
		}
		for _, d := range c.Diagnostics {
			if !identifierPattern.MatchString(d.Stage) || d.Reason != "" && !identifierPattern.MatchString(d.Reason) || (d.State != "pass" && d.State != "fail" && d.State != "review") || d.HTTPStatus < 0 || d.HTTPStatus > 599 {
				return ErrInvalid
			}
		}
		if c.Checkout != nil && (c.Name != "stripe_checkout" || c.Checkout.Origin != "https://js.stripe.com" || !c.Checkout.TestMode || c.Checkout.PaymentSubmitted) {
			return ErrInvalid
		}
		if c.Name == "stripe_checkout" && c.State == "pass" && (c.Checkout == nil || !c.Checkout.PaymentFormReady || !c.Checkout.CardFieldsReady) {
			return ErrInvalid
		}
		if c.Runtime != nil && (c.Name != "iprisk_environment" || c.Runtime.Validate() != nil) {
			return ErrInvalid
		}
		if c.Environment != nil && (c.Name != "iprisk_environment" || c.Environment.Validate() != nil) {
			return ErrInvalid
		}
		if c.Name == "iprisk_environment" && (c.State == "pass" && (c.Environment == nil || c.Environment.verdict() != "pass") || c.Environment != nil && c.State != c.Environment.verdict()) {
			return ErrInvalid
		}
		if !names[c.Name] || seen[c.Name] || c.CheckedAt.IsZero() || c.CheckedAt.After(now.Add(time.Minute)) || c.CheckedAt.Before(now.Add(-30*time.Minute)) || len(c.Reason) > 100 || len(c.Evidence) > 4096 || len(c.City) > 100 || len(c.Timezone) > 100 {
			return ErrInvalid
		}
		if c.State != "pass" && c.State != "fail" && c.State != "review" {
			return ErrInvalid
		}
		if c.Name == "ipok" || c.Name == "iprisk" {
			if c.Report != nil && c.Report.Validate(c.Name, now) != nil {
				return ErrInvalid
			}
			if c.State == "pass" && (c.Report == nil || !c.Report.ScoreAvailable || c.Proxy == nil || c.Hosting == nil) {
				return ErrInvalid
			}
		} else if c.Report != nil {
			return ErrInvalid
		}
		if c.Name == "ip-api" || c.Name == "ipapi-is" || c.Name == "proxycheck" {
			if c.State == "pass" && (c.Proxy == nil || c.Hosting == nil) {
				return ErrInvalid
			}
		}
		if (c.Name == "exit_before" || c.Name == "exit_after") && c.State == "pass" && !PublicIP(c.ExitIP) {
			return ErrInvalid
		}
		if c.State == "pass" {
			if (c.Name == "ip-api" || c.Name == "ipapi-is" || c.Name == "proxycheck" || c.Name == "ipwho" || c.Name == "google_region") && !countryPattern.MatchString(c.CountryCode) {
				return ErrInvalid
			}
			if c.Name == "google_browser" && (c.SearchResults < 1 || c.Challenge) {
				return ErrInvalid
			}
			if c.Name == "stripe_api" && c.HTTPStatus != 404 {
				return ErrInvalid
			}
		}
		if c.CountryCode != "" && !countryPattern.MatchString(c.CountryCode) {
			return ErrInvalid
		}
		if c.Reason != "" && !identifierPattern.MatchString(c.Reason) || len(c.CollectionReason) > 100 || c.CollectionReason != "" && !identifierPattern.MatchString(c.CollectionReason) {
			return ErrInvalid
		}
		seen[c.Name] = true
	}
	return nil
}

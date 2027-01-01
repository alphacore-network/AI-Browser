package ipacceptance

import (
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

// NetworkMetrics records latency, packet loss, BGP announcement visibility,
// and dual-stack IPv6 leak facts for L1/L2/Claude-API runs.
type NetworkMetrics struct {
	RTTMS         int64   `json:"rtt_ms"`
	RTTP50MS      int64   `json:"rtt_p50_ms,omitempty"`
	RTTP95MS      int64   `json:"rtt_p95_ms,omitempty"`
	JitterMS      int64   `json:"jitter_ms,omitempty"`
	PacketLossPct float64 `json:"packet_loss_pct"`
	BGPVisible    *bool   `json:"bgp_visible,omitempty"`
	BGPOriginASN  int     `json:"bgp_origin_asn,omitempty"`
	BGPPrefix     string  `json:"bgp_prefix,omitempty"`
	IPv6Exit      string  `json:"ipv6_exit,omitempty"`
	IPv6Leak      bool    `json:"ipv6_leak,omitempty"`
	ExitChanges   int     `json:"exit_changes,omitempty"`
}

const (
	DNSCategoryOK                      = "dns_ok"
	DNSCategorySameCountryOtherNetwork = "dns_same_country_other_network"
	DNSCategoryCrossRegion             = "dns_cross_region"
	DNSCategoryClientLeak              = "dns_client_leak"
	DNSCategoryUnverified              = "dns_unverified"
)

// DNSObservation summarizes the 4-level proxy DNS exit classification.
type DNSObservation struct {
	Category        string `json:"category"`
	ResolverIP      string `json:"resolver_ip,omitempty"`
	ResolverASN     int    `json:"resolver_asn,omitempty"`
	ResolverCountry string `json:"resolver_country,omitempty"`
	EgressCountry   string `json:"egress_country,omitempty"`
	EgressASN       int    `json:"egress_asn,omitempty"`
}

// RawSourceObservation preserves per-provider raw reputation labels and scores
// in L3 runs so multi-database disagreements remain auditable.
type RawSourceObservation struct {
	Source      string     `json:"source"`
	State       string     `json:"state"`
	Reason      string     `json:"reason,omitempty"`
	CountryCode string     `json:"country_code,omitempty"`
	ASN         int        `json:"asn,omitempty"`
	ASNType     string     `json:"asn_type,omitempty"`
	Proxy       *bool      `json:"proxy,omitempty"`
	Hosting     *bool      `json:"hosting,omitempty"`
	VPN         *bool      `json:"vpn,omitempty"`
	Tor         *bool      `json:"tor,omitempty"`
	Abuser      *bool      `json:"abuser,omitempty"`
	RiskScore   *int       `json:"risk_score,omitempty"`
	CleanScore  *float64   `json:"clean_score,omitempty"`
	ObservedAt  *time.Time `json:"observed_at,omitempty"`
}

func validateTierResultFields(r Result) error {
	if r.PlatformVerdict != "" && r.PlatformVerdict != "pass" && r.PlatformVerdict != "review" && r.PlatformVerdict != "fail" {
		return ErrInvalid
	}
	if r.Tier != "" && (len(r.Tier) > 32 || !identifierPattern.MatchString(r.Tier)) {
		return ErrInvalid
	}
	if r.BusinessLine != "" && (len(r.BusinessLine) > 64 || !identifierPattern.MatchString(r.BusinessLine)) {
		return ErrInvalid
	}
	if len(r.ConflictSources) > 16 {
		return ErrInvalid
	}
	for _, src := range r.ConflictSources {
		if !identifierPattern.MatchString(src) {
			return ErrInvalid
		}
	}
	if n := r.Network; n != nil {
		if n.RTTMS < 0 || n.RTTP50MS < 0 || n.RTTP95MS < 0 || n.JitterMS < 0 ||
			math.IsNaN(n.PacketLossPct) || math.IsInf(n.PacketLossPct, 0) || n.PacketLossPct < 0 || n.PacketLossPct > 100 ||
			n.BGPOriginASN < 0 || len(n.BGPPrefix) > 64 || !utf8.ValidString(n.BGPPrefix) || strings.ContainsAny(n.BGPPrefix, "\r\n\x00") ||
			len(n.IPv6Exit) > 64 || !utf8.ValidString(n.IPv6Exit) || strings.ContainsAny(n.IPv6Exit, "\r\n\x00") ||
			n.ExitChanges < 0 {
			return ErrInvalid
		}
	}
	if d := r.DNS; d != nil {
		switch d.Category {
		case DNSCategoryOK, DNSCategorySameCountryOtherNetwork, DNSCategoryCrossRegion, DNSCategoryClientLeak, DNSCategoryUnverified:
		default:
			return ErrInvalid
		}
		if d.ResolverASN < 0 || d.EgressASN < 0 || len(d.ResolverIP) > 64 || strings.ContainsAny(d.ResolverIP, "\r\n\x00") ||
			(d.ResolverCountry != "" && !countryPattern.MatchString(d.ResolverCountry)) ||
			(d.EgressCountry != "" && !countryPattern.MatchString(d.EgressCountry)) {
			return ErrInvalid
		}
	}
	if len(r.Sources) > 32 {
		return ErrInvalid
	}
	for _, s := range r.Sources {
		if !identifierPattern.MatchString(s.Source) || (s.State != "pass" && s.State != "fail" && s.State != "review") ||
			(s.Reason != "" && !identifierPattern.MatchString(s.Reason)) ||
			(s.CountryCode != "" && !countryPattern.MatchString(s.CountryCode)) ||
			s.ASN < 0 || len(s.ASNType) > 64 {
			return ErrInvalid
		}
		if s.RiskScore != nil && (*s.RiskScore < 0 || *s.RiskScore > 100) {
			return ErrInvalid
		}
		if s.CleanScore != nil && !finiteScore(s.CleanScore) {
			return ErrInvalid
		}
	}
	return nil
}

// ResolveMode maps an API mode and optional business_line to (profile, tier, businessLine).
func ResolveMode(mode, businessLine string) (string, string, string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	bl := strings.TrimSpace(businessLine)
	if bl != "" && (len(bl) > 64 || !identifierPattern.MatchString(bl)) {
		return "", "", "", ErrInvalid
	}
	switch m {
	case "", "full":
		if strings.EqualFold(bl, "claude-api") || strings.EqualFold(bl, "claude_api") {
			return ClaudeAPIProfile, "claude_api", "claude-api", nil
		}
		return Profile, "", bl, nil
	case "light":
		return LightProfile, "", bl, nil
	case "public":
		return PublicProfile, "", bl, nil
	case "l1":
		return L1Profile, "L1", bl, nil
	case "l2":
		return L2Profile, "L2", bl, nil
	case "l3":
		return L3Profile, "L3", bl, nil
	case "claude_api", "claude-api":
		if bl == "" {
			bl = "claude-api"
		}
		return ClaudeAPIProfile, "claude_api", bl, nil
	case "overview":
		return OverviewProfile, "overview", bl, nil
	default:
		return "", "", "", ErrInvalid
	}
}

func isTierOrBusinessProfile(profile string) bool {
	switch profile {
	case L1Profile, L2Profile, L3Profile, ClaudeAPIProfile, OverviewProfile:
		return true
	default:
		return false
	}
}

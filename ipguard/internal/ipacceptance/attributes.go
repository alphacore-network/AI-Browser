package ipacceptance

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// IPAttributes summarizes deep network, registry, exposure, topology, physical
// tunnel, threat-feed, and platform risk-control facts collected alongside the
// 14-check acceptance checklist.
type IPAttributes struct {
	ASN                 int               `json:"asn,omitempty"`
	ASNOrg              string            `json:"asn_org,omitempty"`
	ASNType             string            `json:"asn_type,omitempty"`
	ASNCountry          string            `json:"asn_country,omitempty"`
	ASNRoute            string            `json:"asn_route,omitempty"`
	AnnouncedASN        int               `json:"announced_asn,omitempty"`
	AnnouncedOrg        string            `json:"announced_org,omitempty"`
	RPKIStatus          string            `json:"rpki_status,omitempty"`
	PeeringDBType       string            `json:"peeringdb_type,omitempty"`
	CompanyName         string            `json:"company_name,omitempty"`
	CompanyType         string            `json:"company_type,omitempty"`
	AbuserScore         string            `json:"abuser_score,omitempty"`
	UsageType           string            `json:"usage_type,omitempty"`
	DualISP             *bool             `json:"dual_isp,omitempty"`
	NativeIP            *bool             `json:"native_ip,omitempty"`
	GeofeedPresent      *bool             `json:"geofeed_present,omitempty"`
	Mobile              *bool             `json:"mobile,omitempty"`
	PTRRecord           string            `json:"ptr_record,omitempty"`
	PTRClass            string            `json:"ptr_class,omitempty"`
	SpamhausPBL         *bool             `json:"spamhaus_pbl,omitempty"`
	OpenPorts           []int             `json:"open_ports"`
	DNSBLListed         []string          `json:"dnsbl_listed"`
	AbuseScore          *int              `json:"abuse_score,omitempty"`
	RiskScore           *int              `json:"risk_score,omitempty"`
	ScamalyticsScore    *int              `json:"scamalytics_score,omitempty"`
	SharedConnection    *bool             `json:"shared_connection,omitempty"`
	ProxyType           string            `json:"proxy_type,omitempty"`
	EdgeColo            string            `json:"edge_colo,omitempty"`
	EdgeCountry         string            `json:"edge_country,omitempty"`
	EdgeMismatch        *bool             `json:"edge_mismatch,omitempty"`
	RegistrationAgeDays *int              `json:"registration_age_days,omitempty"`
	RecentTransferRisk  *bool             `json:"recent_transfer_risk,omitempty"`
	UpstreamASNs        []int             `json:"upstream_asns,omitempty"`
	ShellISPSuspected   *bool             `json:"shell_isp_suspected,omitempty"`
	CymruASN            int               `json:"cymru_asn,omitempty"`
	TunnelOverheadMS    *int64            `json:"tunnel_overhead_ms,omitempty"`
	TunnelChainRisk     *bool             `json:"tunnel_chain_risk,omitempty"`
	MultiCDNColos       []string          `json:"multi_cdn_colos,omitempty"`
	OfflineFeedsListed  []string          `json:"offline_feeds_listed,omitempty"`
	CloudProvider       string            `json:"cloud_provider,omitempty"`
	ForumSpamAppears    *bool             `json:"forum_spam_appears,omitempty"`
	ForumSpamFrequency  *int              `json:"forum_spam_frequency,omitempty"`
	GreyNoiseNoise      *bool             `json:"greynoise_noise,omitempty"`
	GreyNoiseRIOT       *bool             `json:"greynoise_riot,omitempty"`
	ClaudeRegion        string            `json:"claude_region,omitempty"`
	OpenAIStatus        string            `json:"openai_status,omitempty"`
	RedditStatus        string            `json:"reddit_status,omitempty"`
	NetflixStatus       string            `json:"netflix_status,omitempty"`
	NetflixRegion       string            `json:"netflix_region,omitempty"`
	ClaudeWebStatus     string            `json:"claude_web_status,omitempty"`
	ChatGPTWebStatus    string            `json:"chatgpt_web_status,omitempty"`
	YouTubeStatus       string            `json:"youtube_status,omitempty"`
	ScholarStatus       string            `json:"scholar_status,omitempty"`
	PerplexityStatus    string            `json:"perplexity_status,omitempty"`
	TikTokStatus        string            `json:"tiktok_status,omitempty"`
	AmazonStatus        string            `json:"amazon_status,omitempty"`
	GeminiStatus        string            `json:"gemini_status,omitempty"`
	GitHubStatus        string            `json:"github_status,omitempty"`
	XStatus             string            `json:"x_status,omitempty"`
	InstagramStatus     string            `json:"instagram_status,omitempty"`
	IPInfoCVStatus      string            `json:"ipinfo_cv_status,omitempty"`
	CleanIPStatus       string            `json:"cleanip_status,omitempty"`
	EtsyStatus          string            `json:"etsy_status,omitempty"`
	AppleStatus         string            `json:"apple_status,omitempty"`
	WalmartStatus       string            `json:"walmart_status,omitempty"`
	PayPalStatus        string            `json:"paypal_status,omitempty"`
	ShopifyStatus       string            `json:"shopify_status,omitempty"`
	PlatformChecks      map[string]string `json:"platform_checks,omitempty"`
}

func truncateAttr(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	s = strings.ToValidUTF8(s, "")
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, s))
	if len(s) <= maxLen {
		return s
	}
	end := 0
	for i, r := range s {
		next := i + utf8.RuneLen(r)
		if next > maxLen {
			break
		}
		end = next
	}
	return strings.TrimSpace(s[:end])
}

func boolPtr(v bool) *bool {
	b := v
	return &b
}

func intPtr(v int) *int {
	n := v
	return &n
}

func int64Ptr(v int64) *int64 {
	n := v
	return &n
}

func asnTypeFromPeeringDB(peeringType string) string {
	switch strings.ToLower(strings.TrimSpace(peeringType)) {
	case "cable/dsl/isp":
		return "isp"
	case "content", "nsp", "route server":
		return "hosting"
	case "enterprise":
		return "business"
	default:
		return ""
	}
}

func (a *IPAttributes) IsEmpty() bool {
	if a == nil {
		return true
	}
	return a.ASN == 0 &&
		a.ASNOrg == "" &&
		a.ASNType == "" &&
		a.ASNCountry == "" &&
		a.ASNRoute == "" &&
		a.AnnouncedASN == 0 &&
		a.AnnouncedOrg == "" &&
		a.RPKIStatus == "" &&
		a.PeeringDBType == "" &&
		a.CompanyName == "" &&
		a.CompanyType == "" &&
		a.AbuserScore == "" &&
		a.UsageType == "" &&
		a.DualISP == nil &&
		a.NativeIP == nil &&
		a.GeofeedPresent == nil &&
		a.Mobile == nil &&
		a.PTRRecord == "" &&
		a.PTRClass == "" &&
		a.SpamhausPBL == nil &&
		a.OpenPorts == nil &&
		a.DNSBLListed == nil &&
		a.AbuseScore == nil &&
		a.RiskScore == nil &&
		a.ScamalyticsScore == nil &&
		a.SharedConnection == nil &&
		a.ProxyType == "" &&
		a.EdgeColo == "" &&
		a.EdgeCountry == "" &&
		a.EdgeMismatch == nil &&
		a.RegistrationAgeDays == nil &&
		a.RecentTransferRisk == nil &&
		len(a.UpstreamASNs) == 0 &&
		a.ShellISPSuspected == nil &&
		a.CymruASN == 0 &&
		a.TunnelOverheadMS == nil &&
		a.TunnelChainRisk == nil &&
		len(a.MultiCDNColos) == 0 &&
		a.OfflineFeedsListed == nil &&
		a.CloudProvider == "" &&
		a.ForumSpamAppears == nil &&
		a.ForumSpamFrequency == nil &&
		a.GreyNoiseNoise == nil &&
		a.GreyNoiseRIOT == nil &&
		a.ClaudeRegion == "" &&
		a.OpenAIStatus == "" &&
		a.RedditStatus == "" &&
		a.NetflixStatus == "" &&
		a.NetflixRegion == "" &&
		a.ClaudeWebStatus == "" &&
		a.ChatGPTWebStatus == "" &&
		a.YouTubeStatus == "" &&
		a.ScholarStatus == "" &&
		a.PerplexityStatus == "" &&
		a.TikTokStatus == "" &&
		a.AmazonStatus == "" &&
		a.GeminiStatus == "" &&
		a.GitHubStatus == "" &&
		a.XStatus == "" &&
		a.InstagramStatus == "" &&
		a.IPInfoCVStatus == "" && a.CleanIPStatus == "" &&
		a.EtsyStatus == "" &&
		a.AppleStatus == "" &&
		a.WalmartStatus == "" &&
		a.PayPalStatus == "" &&
		a.ShopifyStatus == "" &&
		len(a.PlatformChecks) == 0
}

func (a *IPAttributes) Clone() *IPAttributes {
	if a == nil {
		return nil
	}
	cp := *a
	if a.DualISP != nil {
		cp.DualISP = boolPtr(*a.DualISP)
	}
	if a.NativeIP != nil {
		cp.NativeIP = boolPtr(*a.NativeIP)
	}
	if a.GeofeedPresent != nil {
		cp.GeofeedPresent = boolPtr(*a.GeofeedPresent)
	}
	if a.Mobile != nil {
		cp.Mobile = boolPtr(*a.Mobile)
	}
	if a.SpamhausPBL != nil {
		cp.SpamhausPBL = boolPtr(*a.SpamhausPBL)
	}
	if a.AbuseScore != nil {
		cp.AbuseScore = intPtr(*a.AbuseScore)
	}
	if a.RiskScore != nil {
		cp.RiskScore = intPtr(*a.RiskScore)
	}
	if a.ScamalyticsScore != nil {
		cp.ScamalyticsScore = intPtr(*a.ScamalyticsScore)
	}
	if a.SharedConnection != nil {
		cp.SharedConnection = boolPtr(*a.SharedConnection)
	}
	if a.EdgeMismatch != nil {
		cp.EdgeMismatch = boolPtr(*a.EdgeMismatch)
	}
	if a.RegistrationAgeDays != nil {
		cp.RegistrationAgeDays = intPtr(*a.RegistrationAgeDays)
	}
	if a.RecentTransferRisk != nil {
		cp.RecentTransferRisk = boolPtr(*a.RecentTransferRisk)
	}
	if a.ShellISPSuspected != nil {
		cp.ShellISPSuspected = boolPtr(*a.ShellISPSuspected)
	}
	if a.TunnelOverheadMS != nil {
		cp.TunnelOverheadMS = int64Ptr(*a.TunnelOverheadMS)
	}
	if a.TunnelChainRisk != nil {
		cp.TunnelChainRisk = boolPtr(*a.TunnelChainRisk)
	}
	if a.ForumSpamAppears != nil {
		cp.ForumSpamAppears = boolPtr(*a.ForumSpamAppears)
	}
	if a.ForumSpamFrequency != nil {
		cp.ForumSpamFrequency = intPtr(*a.ForumSpamFrequency)
	}
	if a.GreyNoiseNoise != nil {
		cp.GreyNoiseNoise = boolPtr(*a.GreyNoiseNoise)
	}
	if a.GreyNoiseRIOT != nil {
		cp.GreyNoiseRIOT = boolPtr(*a.GreyNoiseRIOT)
	}
	if a.OpenPorts != nil {
		cp.OpenPorts = append([]int{}, a.OpenPorts...)
	}
	if a.DNSBLListed != nil {
		cp.DNSBLListed = append([]string{}, a.DNSBLListed...)
	}
	if a.UpstreamASNs != nil {
		cp.UpstreamASNs = append([]int{}, a.UpstreamASNs...)
	}
	if a.MultiCDNColos != nil {
		cp.MultiCDNColos = append([]string{}, a.MultiCDNColos...)
	}
	if a.OfflineFeedsListed != nil {
		cp.OfflineFeedsListed = append([]string{}, a.OfflineFeedsListed...)
	}
	if a.PlatformChecks != nil {
		cp.PlatformChecks = make(map[string]string, len(a.PlatformChecks))
		for k, v := range a.PlatformChecks {
			cp.PlatformChecks[k] = v
		}
	}
	return &cp
}

func (a *IPAttributes) Validate() error {
	if a == nil {
		return nil
	}
	if a.ASN < 0 || a.AnnouncedASN < 0 || a.CymruASN < 0 ||
		len(a.OpenPorts) > 32 || len(a.DNSBLListed) > 32 ||
		len(a.UpstreamASNs) > 16 || len(a.MultiCDNColos) > 16 ||
		len(a.OfflineFeedsListed) > 32 || len(a.PlatformChecks) > 32 {
		return ErrInvalid
	}
	if a.AbuseScore != nil && (*a.AbuseScore < 0 || *a.AbuseScore > 100) {
		return ErrInvalid
	}
	if a.RiskScore != nil && (*a.RiskScore < 0 || *a.RiskScore > 100) {
		return ErrInvalid
	}
	if a.ScamalyticsScore != nil && (*a.ScamalyticsScore < 0 || *a.ScamalyticsScore > 100) {
		return ErrInvalid
	}
	if a.RegistrationAgeDays != nil && (*a.RegistrationAgeDays < 0 || *a.RegistrationAgeDays > 36500) {
		return ErrInvalid
	}
	if a.TunnelOverheadMS != nil && (*a.TunnelOverheadMS < -60000 || *a.TunnelOverheadMS > 60000) {
		return ErrInvalid
	}
	if a.ForumSpamFrequency != nil && (*a.ForumSpamFrequency < 0 || *a.ForumSpamFrequency > 1000000) {
		return ErrInvalid
	}
	for _, s := range []string{
		a.ASNOrg, a.ASNType, a.ASNCountry, a.ASNRoute,
		a.AnnouncedOrg, a.RPKIStatus, a.PeeringDBType,
		a.CompanyName, a.CompanyType, a.AbuserScore, a.UsageType,
		a.PTRRecord, a.PTRClass,
		a.ProxyType, a.EdgeColo, a.EdgeCountry, a.CloudProvider,
		a.ClaudeRegion, a.OpenAIStatus, a.RedditStatus, a.NetflixStatus, a.NetflixRegion,
		a.ClaudeWebStatus, a.ChatGPTWebStatus, a.YouTubeStatus, a.ScholarStatus,
		a.PerplexityStatus, a.TikTokStatus, a.AmazonStatus,
		a.GeminiStatus, a.GitHubStatus, a.XStatus, a.InstagramStatus,
		a.IPInfoCVStatus, a.CleanIPStatus, a.EtsyStatus, a.AppleStatus, a.WalmartStatus, a.PayPalStatus, a.ShopifyStatus,
	} {
		if len(s) > 160 || !utf8.ValidString(s) || strings.ContainsAny(s, "\r\n\x00") {
			return ErrInvalid
		}
	}
	for _, port := range a.OpenPorts {
		if port < 1 || port > 65535 {
			return ErrInvalid
		}
	}
	for _, up := range a.UpstreamASNs {
		if up < 1 {
			return ErrInvalid
		}
	}
	for _, bl := range a.DNSBLListed {
		if len(bl) < 1 || len(bl) > 160 || !utf8.ValidString(bl) || strings.ContainsAny(bl, "\r\n\x00") {
			return ErrInvalid
		}
	}
	for _, colo := range a.MultiCDNColos {
		if len(colo) < 1 || len(colo) > 32 || !utf8.ValidString(colo) || strings.ContainsAny(colo, "\r\n\x00") {
			return ErrInvalid
		}
	}
	for _, feed := range a.OfflineFeedsListed {
		if len(feed) < 1 || len(feed) > 160 || !utf8.ValidString(feed) || strings.ContainsAny(feed, "\r\n\x00") {
			return ErrInvalid
		}
	}
	for k, v := range a.PlatformChecks {
		if !identifierPattern.MatchString(k) || len(v) < 1 || len(v) > 160 || !utf8.ValidString(v) || strings.ContainsAny(v, "\r\n\x00") {
			return ErrInvalid
		}
	}
	return nil
}

func parseASNNumber(raw any) int {
	switch v := raw.(type) {
	case float64:
		if v > 0 && v <= 4294967295 && v == float64(int(v)) {
			return int(v)
		}
	case string:
		cleaned := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(v)), "AS")
		if n, err := strconv.Atoi(cleaned); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

func parseIPAPIIsAttributes(d map[string]any) (*IPAttributes, string) {
	if d == nil {
		return nil, ""
	}
	var out IPAttributes
	out.Mobile = boolField(d, "is_mobile")

	if asnObj := mapField(d, "asn"); asnObj != nil {
		out.ASN = parseASNNumber(asnObj["asn"])
		org := stringField(asnObj, "org")
		if org == "" {
			org = stringField(asnObj, "descr")
		}
		out.ASNOrg = truncateAttr(org, 160)
		out.ASNType = truncateAttr(strings.ToLower(stringField(asnObj, "type")), 160)
		out.ASNCountry = truncateAttr(strings.ToUpper(stringField(asnObj, "country")), 160)
		out.ASNRoute = truncateAttr(stringField(asnObj, "route"), 160)
		out.AbuserScore = truncateAttr(stringField(asnObj, "abuser_score"), 160)
	}

	if compObj := mapField(d, "company"); compObj != nil {
		out.CompanyName = truncateAttr(stringField(compObj, "name"), 160)
		out.CompanyType = truncateAttr(strings.ToLower(stringField(compObj, "type")), 160)
		if compAbuser := truncateAttr(stringField(compObj, "abuser_score"), 160); compAbuser != "" {
			out.AbuserScore = compAbuser
		}
	}

	if out.ASNType != "" && out.CompanyType != "" {
		dual := out.ASNType == "isp" && out.CompanyType == "isp"
		out.DualISP = &dual
	}

	if out.IsEmpty() {
		return nil, ""
	}

	var parts []string
	if out.ASN > 0 {
		switch {
		case out.ASNType != "" && out.ASNCountry != "":
			parts = append(parts, fmt.Sprintf("asn=AS%d(%s,%s)", out.ASN, out.ASNType, out.ASNCountry))
		case out.ASNType != "":
			parts = append(parts, fmt.Sprintf("asn=AS%d(%s)", out.ASN, out.ASNType))
		case out.ASNCountry != "":
			parts = append(parts, fmt.Sprintf("asn=AS%d(%s)", out.ASN, out.ASNCountry))
		default:
			parts = append(parts, fmt.Sprintf("asn=AS%d", out.ASN))
		}
	}
	if out.CompanyType != "" {
		parts = append(parts, "company="+out.CompanyType)
	}
	if out.DualISP != nil {
		parts = append(parts, "dual_isp="+strconv.FormatBool(*out.DualISP))
	}
	if out.Mobile != nil {
		parts = append(parts, "mobile="+strconv.FormatBool(*out.Mobile))
	}
	return &out, strings.Join(parts, " ")
}

func recordPlatformCheck(out *IPAttributes, key, val string) {
	if out == nil || key == "" || val == "" {
		return
	}
	if out.PlatformChecks == nil {
		out.PlatformChecks = map[string]string{}
	}
	if len(out.PlatformChecks) < 32 {
		out.PlatformChecks[key] = truncateAttr(val, 160)
	}
}

func mergeIPAttributes(parts ...*IPAttributes) *IPAttributes {
	var out IPAttributes
	seenColos := map[string]bool{}
	for _, p := range parts {
		if p == nil {
			continue
		}
		if out.ASN == 0 && p.ASN > 0 {
			out.ASN = p.ASN
		}
		if out.ASNOrg == "" && p.ASNOrg != "" {
			out.ASNOrg = p.ASNOrg
		}
		if out.ASNType == "" && p.ASNType != "" {
			out.ASNType = p.ASNType
		}
		if out.ASNCountry == "" && p.ASNCountry != "" {
			out.ASNCountry = p.ASNCountry
		}
		if out.ASNRoute == "" && p.ASNRoute != "" {
			out.ASNRoute = p.ASNRoute
		}
		if out.AnnouncedASN == 0 && p.AnnouncedASN > 0 {
			out.AnnouncedASN = p.AnnouncedASN
		}
		if out.AnnouncedOrg == "" && p.AnnouncedOrg != "" {
			out.AnnouncedOrg = p.AnnouncedOrg
		}
		if out.RPKIStatus == "" && p.RPKIStatus != "" {
			out.RPKIStatus = p.RPKIStatus
		}
		if out.PeeringDBType == "" && p.PeeringDBType != "" {
			out.PeeringDBType = p.PeeringDBType
		}
		if out.CompanyName == "" && p.CompanyName != "" {
			out.CompanyName = p.CompanyName
		}
		if out.CompanyType == "" && p.CompanyType != "" {
			out.CompanyType = p.CompanyType
		}
		if out.AbuserScore == "" && p.AbuserScore != "" {
			out.AbuserScore = p.AbuserScore
		}
		if out.UsageType == "" && p.UsageType != "" {
			out.UsageType = p.UsageType
		}
		if out.DualISP == nil && p.DualISP != nil {
			out.DualISP = boolPtr(*p.DualISP)
		}
		if out.NativeIP == nil && p.NativeIP != nil {
			out.NativeIP = boolPtr(*p.NativeIP)
		}
		if out.GeofeedPresent == nil && p.GeofeedPresent != nil {
			out.GeofeedPresent = boolPtr(*p.GeofeedPresent)
		}
		if out.Mobile == nil && p.Mobile != nil {
			out.Mobile = boolPtr(*p.Mobile)
		}
		if out.PTRRecord == "" && p.PTRRecord != "" {
			out.PTRRecord = p.PTRRecord
		}
		if out.PTRClass == "" && p.PTRClass != "" {
			out.PTRClass = p.PTRClass
		}
		if out.SpamhausPBL == nil && p.SpamhausPBL != nil {
			out.SpamhausPBL = boolPtr(*p.SpamhausPBL)
		}
		if out.OpenPorts == nil && p.OpenPorts != nil {
			out.OpenPorts = append([]int{}, p.OpenPorts...)
		}
		if out.DNSBLListed == nil && p.DNSBLListed != nil {
			out.DNSBLListed = append([]string{}, p.DNSBLListed...)
		}
		if out.AbuseScore == nil && p.AbuseScore != nil {
			out.AbuseScore = intPtr(*p.AbuseScore)
		}
		if out.RiskScore == nil && p.RiskScore != nil {
			out.RiskScore = intPtr(*p.RiskScore)
		}
		if out.ScamalyticsScore == nil && p.ScamalyticsScore != nil {
			out.ScamalyticsScore = intPtr(*p.ScamalyticsScore)
		}
		if out.SharedConnection == nil && p.SharedConnection != nil {
			out.SharedConnection = boolPtr(*p.SharedConnection)
		}
		if out.ProxyType == "" && p.ProxyType != "" {
			out.ProxyType = p.ProxyType
		}
		if out.EdgeColo == "" && p.EdgeColo != "" {
			out.EdgeColo = p.EdgeColo
		}
		if out.EdgeCountry == "" && p.EdgeCountry != "" {
			out.EdgeCountry = p.EdgeCountry
		}
		if p.EdgeMismatch != nil {
			if out.EdgeMismatch == nil || *p.EdgeMismatch {
				out.EdgeMismatch = boolPtr(*p.EdgeMismatch)
			}
		}
		if out.RegistrationAgeDays == nil && p.RegistrationAgeDays != nil {
			out.RegistrationAgeDays = intPtr(*p.RegistrationAgeDays)
		}
		if out.RecentTransferRisk == nil && p.RecentTransferRisk != nil {
			out.RecentTransferRisk = boolPtr(*p.RecentTransferRisk)
		}
		if out.UpstreamASNs == nil && len(p.UpstreamASNs) > 0 {
			out.UpstreamASNs = append([]int{}, p.UpstreamASNs...)
		}
		if out.ShellISPSuspected == nil && p.ShellISPSuspected != nil {
			out.ShellISPSuspected = boolPtr(*p.ShellISPSuspected)
		}
		if out.CymruASN == 0 && p.CymruASN > 0 {
			out.CymruASN = p.CymruASN
		}
		if out.TunnelOverheadMS == nil && p.TunnelOverheadMS != nil {
			out.TunnelOverheadMS = int64Ptr(*p.TunnelOverheadMS)
		}
		if out.TunnelChainRisk == nil && p.TunnelChainRisk != nil {
			out.TunnelChainRisk = boolPtr(*p.TunnelChainRisk)
		}
		for _, colo := range p.MultiCDNColos {
			if colo != "" && !seenColos[colo] && len(out.MultiCDNColos) < 16 {
				seenColos[colo] = true
				out.MultiCDNColos = append(out.MultiCDNColos, colo)
			}
		}
		if out.OfflineFeedsListed == nil && p.OfflineFeedsListed != nil {
			out.OfflineFeedsListed = append([]string{}, p.OfflineFeedsListed...)
		}
		if out.CloudProvider == "" && p.CloudProvider != "" {
			out.CloudProvider = p.CloudProvider
		}
		if out.ForumSpamAppears == nil && p.ForumSpamAppears != nil {
			out.ForumSpamAppears = boolPtr(*p.ForumSpamAppears)
		}
		if out.ForumSpamFrequency == nil && p.ForumSpamFrequency != nil {
			out.ForumSpamFrequency = intPtr(*p.ForumSpamFrequency)
		}
		if out.GreyNoiseNoise == nil && p.GreyNoiseNoise != nil {
			out.GreyNoiseNoise = boolPtr(*p.GreyNoiseNoise)
		}
		if out.GreyNoiseRIOT == nil && p.GreyNoiseRIOT != nil {
			out.GreyNoiseRIOT = boolPtr(*p.GreyNoiseRIOT)
		}
		if out.ClaudeRegion == "" && p.ClaudeRegion != "" {
			out.ClaudeRegion = p.ClaudeRegion
		}
		if out.OpenAIStatus == "" && p.OpenAIStatus != "" {
			out.OpenAIStatus = p.OpenAIStatus
		}
		if out.RedditStatus == "" && p.RedditStatus != "" {
			out.RedditStatus = p.RedditStatus
		}
		if out.NetflixStatus == "" && p.NetflixStatus != "" {
			out.NetflixStatus = p.NetflixStatus
		}
		if out.NetflixRegion == "" && p.NetflixRegion != "" {
			out.NetflixRegion = p.NetflixRegion
		}
		if out.ClaudeWebStatus == "" && p.ClaudeWebStatus != "" {
			out.ClaudeWebStatus = p.ClaudeWebStatus
		}
		if out.ChatGPTWebStatus == "" && p.ChatGPTWebStatus != "" {
			out.ChatGPTWebStatus = p.ChatGPTWebStatus
		}
		if out.YouTubeStatus == "" && p.YouTubeStatus != "" {
			out.YouTubeStatus = p.YouTubeStatus
		}
		if out.ScholarStatus == "" && p.ScholarStatus != "" {
			out.ScholarStatus = p.ScholarStatus
		}
		if out.PerplexityStatus == "" && p.PerplexityStatus != "" {
			out.PerplexityStatus = p.PerplexityStatus
		}
		if out.TikTokStatus == "" && p.TikTokStatus != "" {
			out.TikTokStatus = p.TikTokStatus
		}
		if out.AmazonStatus == "" && p.AmazonStatus != "" {
			out.AmazonStatus = p.AmazonStatus
		}
		if out.GeminiStatus == "" && p.GeminiStatus != "" {
			out.GeminiStatus = p.GeminiStatus
		}
		if out.GitHubStatus == "" && p.GitHubStatus != "" {
			out.GitHubStatus = p.GitHubStatus
		}
		if out.XStatus == "" && p.XStatus != "" {
			out.XStatus = p.XStatus
		}
		if out.InstagramStatus == "" && p.InstagramStatus != "" {
			out.InstagramStatus = p.InstagramStatus
		}
		if out.IPInfoCVStatus == "" && p.IPInfoCVStatus != "" {
			out.IPInfoCVStatus = p.IPInfoCVStatus
		}
		if out.CleanIPStatus == "" && p.CleanIPStatus != "" {
			out.CleanIPStatus = p.CleanIPStatus
		}
		if out.EtsyStatus == "" && p.EtsyStatus != "" {
			out.EtsyStatus = p.EtsyStatus
		}
		if out.AppleStatus == "" && p.AppleStatus != "" {
			out.AppleStatus = p.AppleStatus
		}
		if out.WalmartStatus == "" && p.WalmartStatus != "" {
			out.WalmartStatus = p.WalmartStatus
		}
		if out.PayPalStatus == "" && p.PayPalStatus != "" {
			out.PayPalStatus = p.PayPalStatus
		}
		if out.ShopifyStatus == "" && p.ShopifyStatus != "" {
			out.ShopifyStatus = p.ShopifyStatus
		}
		for k, v := range p.PlatformChecks {
			if out.PlatformChecks == nil {
				out.PlatformChecks = map[string]string{}
			}
			if _, exists := out.PlatformChecks[k]; !exists && len(out.PlatformChecks) < 32 {
				out.PlatformChecks[k] = v
			}
		}
	}
	if out.ASNType == "" && out.PeeringDBType != "" {
		out.ASNType = asnTypeFromPeeringDB(out.PeeringDBType)
	}
	if out.DualISP == nil && out.ASNType != "" && out.CompanyType != "" {
		out.DualISP = boolPtr(out.ASNType == "isp" && out.CompanyType == "isp")
	}
	if out.RecentTransferRisk == nil && out.RegistrationAgeDays != nil {
		risk := *out.RegistrationAgeDays < 60 && ((out.NativeIP != nil && !*out.NativeIP) || (out.GeofeedPresent != nil && *out.GeofeedPresent))
		out.RecentTransferRisk = boolPtr(risk)
	}
	if out.IsEmpty() {
		return nil
	}
	return &out
}

func parseEvidenceKV(evidence string) map[string]string {
	kv := map[string]string{}
	for _, token := range strings.Fields(evidence) {
		k, v, ok := strings.Cut(token, "=")
		if ok && k != "" {
			kv[k] = v
		}
	}
	return kv
}

// DeriveAttributesFromChecks reconstructs basic IPAttributes from check
// evidence when Result.Attributes was not explicitly stored.
func DeriveAttributesFromChecks(checks []Check) *IPAttributes {
	var out IPAttributes
	redditFromBrowser := false
	for _, c := range checks {
		kv := parseEvidenceKV(c.Evidence)
		switch c.Name {
		case "ipapi-is":
			if rawASN := kv["asn"]; strings.HasPrefix(rawASN, "AS") {
				asnPart := rawASN
				if idx := strings.IndexByte(rawASN, '('); idx > 0 {
					asnPart = rawASN[:idx]
					meta := strings.TrimSuffix(rawASN[idx+1:], ")")
					parts := strings.Split(meta, ",")
					if len(parts) == 2 {
						out.ASNType = truncateAttr(parts[0], 160)
						out.ASNCountry = truncateAttr(parts[1], 160)
					} else if len(parts) == 1 && len(parts[0]) == 2 && strings.ToUpper(parts[0]) == parts[0] {
						out.ASNCountry = truncateAttr(parts[0], 160)
					} else if len(parts) == 1 {
						out.ASNType = truncateAttr(parts[0], 160)
					}
				}
				out.ASN = parseASNNumber(asnPart)
			}
			if v := kv["company"]; v != "" {
				out.CompanyType = truncateAttr(v, 160)
			}
			if v := kv["dual_isp"]; v == "true" || v == "false" {
				out.DualISP = boolPtr(v == "true")
			}
			if v := kv["mobile"]; v == "true" || v == "false" {
				out.Mobile = boolPtr(v == "true")
			}
		case "abuseipdb":
			if c.Risk != nil {
				out.AbuseScore = intPtr(*c.Risk)
			}
		case "scamalytics":
			if c.Risk != nil {
				out.ScamalyticsScore = intPtr(*c.Risk)
				if out.RiskScore == nil {
					out.RiskScore = intPtr(*c.Risk)
				}
			}
		case "ipquery_peering", "ip2location", "ipqs", "ipregistry", "ipdata":
			if v := kv["peeringdb"]; v != "" && v != "none" {
				out.PeeringDBType = truncateAttr(strings.ReplaceAll(v, "_", " "), 160)
			}
			if v := kv["proxy_type"]; v != "" && v != "none" && v != "-" {
				out.ProxyType = truncateAttr(v, 160)
			}
			if v := kv["shared"]; v == "true" || v == "false" {
				out.SharedConnection = boolPtr(v == "true")
			}
			if v := kv["dual_isp"]; (v == "true" || v == "false") && out.DualISP == nil {
				out.DualISP = boolPtr(v == "true")
			}
			if c.Risk != nil && out.RiskScore == nil {
				out.RiskScore = intPtr(*c.Risk)
			}
			if rawASN := kv["asn"]; rawASN != "" && out.ASN == 0 {
				out.ASN = parseASNNumber(rawASN)
			}
		case "rdap_bgp":
			if v := kv["native"]; v == "true" || v == "false" {
				out.NativeIP = boolPtr(v == "true")
			}
			if v := kv["geofeed"]; v == "true" || v == "false" {
				out.GeofeedPresent = boolPtr(v == "true")
			}
			if v := kv["rpki"]; v != "" && v != "none" {
				out.RPKIStatus = truncateAttr(v, 160)
			}
			if v := kv["announced_asn"]; v != "" && v != "none" {
				out.AnnouncedASN = parseASNNumber(v)
			}
		case "bgp_topology":
			if v := kv["reg_age_days"]; v != "" {
				if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 36500 {
					out.RegistrationAgeDays = intPtr(n)
				}
			}
			if v := kv["recent_transfer"]; v == "true" || v == "false" {
				out.RecentTransferRisk = boolPtr(v == "true")
			}
			if v := kv["shell_isp"]; v == "true" || v == "false" {
				out.ShellISPSuspected = boolPtr(v == "true")
			}
			if v := kv["cymru_asn"]; v != "" && v != "none" {
				out.CymruASN = parseASNNumber(v)
			}
			if rawUp := strings.Trim(kv["upstreams"], "[]"); rawUp != "" && rawUp != "none" {
				for _, item := range strings.Split(rawUp, ",") {
					if n := parseASNNumber(item); n > 0 && len(out.UpstreamASNs) < 16 {
						out.UpstreamASNs = append(out.UpstreamASNs, n)
					}
				}
			}
		case "tunnel_netprobe":
			if v := kv["overhead_ms"]; v != "" {
				if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= -60000 && n <= 60000 {
					out.TunnelOverheadMS = int64Ptr(n)
				}
			}
			if v := kv["chain_risk"]; v == "true" || v == "false" {
				out.TunnelChainRisk = boolPtr(v == "true")
			}
			if rawColos := strings.Trim(kv["cdn_colos"], "[]"); rawColos != "" && rawColos != "none" {
				for _, item := range strings.Split(rawColos, ",") {
					if item != "" && len(out.MultiCDNColos) < 16 {
						out.MultiCDNColos = append(out.MultiCDNColos, truncateAttr(item, 32))
					}
				}
			}
		case "offline_intel":
			if v := kv["cloud"]; v != "" && v != "none" {
				out.CloudProvider = truncateAttr(v, 160)
			}
			if v := kv["feeds"]; v == "none" {
				out.OfflineFeedsListed = []string{}
			} else if rawFeeds := strings.Trim(v, "[]"); rawFeeds != "" {
				listed := []string{}
				for _, item := range strings.Split(rawFeeds, ",") {
					if item != "" && len(listed) < 32 {
						listed = append(listed, truncateAttr(item, 160))
					}
				}
				out.OfflineFeedsListed = listed
			}
		case "stopforumspam":
			if v := kv["appears"]; v == "true" || v == "false" {
				out.ForumSpamAppears = boolPtr(v == "true")
			}
			if v := kv["frequency"]; v != "" {
				if n, err := strconv.Atoi(v); err == nil && n >= 0 {
					out.ForumSpamFrequency = intPtr(n)
				}
			}
		case "greynoise":
			if v := kv["noise"]; v == "true" || v == "false" {
				out.GreyNoiseNoise = boolPtr(v == "true")
			}
			if v := kv["riot"]; v == "true" || v == "false" {
				out.GreyNoiseRIOT = boolPtr(v == "true")
			}
		case "shodan_ports":
			if kv["open_ports"] == "none" {
				out.OpenPorts = []int{}
			} else if rawPorts := strings.Trim(kv["ports"], "[]"); rawPorts != "" {
				ports := []int{}
				for _, item := range strings.Split(rawPorts, ",") {
					if p, err := strconv.Atoi(item); err == nil && p >= 1 && p <= 65535 && len(ports) < 32 {
						ports = append(ports, p)
					}
				}
				out.OpenPorts = ports
			}
		case "rdns_dnsbl":
			if v := kv["ptr"]; v != "" && v != "none" {
				out.PTRRecord = truncateAttr(v, 160)
			}
			if v := kv["ptr_class"]; v != "" {
				out.PTRClass = truncateAttr(v, 160)
			}
			if v := kv["dnsbl"]; v == "none" {
				out.DNSBLListed = []string{}
			} else if v == "unverified" {
				out.DNSBLListed = nil
			} else if rawBL := strings.Trim(v, "[]"); rawBL != "" {
				listed := []string{}
				for _, item := range strings.Split(rawBL, ",") {
					if item != "" && len(listed) < 32 {
						listed = append(listed, truncateAttr(item, 160))
					}
				}
				out.DNSBLListed = listed
			}
			if v := kv["pbl"]; v == "true" || v == "false" {
				out.SpamhausPBL = boolPtr(v == "true")
			}
		case "claude_trace":
			if v := kv["loc"]; v != "" && v != "none" {
				out.ClaudeRegion = truncateAttr(v, 160)
			}
			if v := kv["colo"]; v != "" && v != "none" {
				out.EdgeColo = truncateAttr(v, 160)
			}
			if v := kv["colo_country"]; v != "" && v != "none" {
				out.EdgeCountry = truncateAttr(v, 160)
			}
			if v := kv["edge_mismatch"]; v == "true" || v == "false" {
				out.EdgeMismatch = boolPtr(v == "true")
			}
		case "openai_reach":
			if v := kv["openai"]; v != "" {
				out.OpenAIStatus = truncateAttr(v, 160)
			}
		case "reddit_netflix":
			if v := kv["reddit"]; v != "" && !redditFromBrowser {
				out.RedditStatus = truncateAttr(v, 160)
			}
			if v := kv["netflix"]; v != "" {
				out.NetflixStatus = truncateAttr(v, 160)
			}
			if v := kv["netflix_region"]; v != "" && v != "none" {
				out.NetflixRegion = truncateAttr(v, 160)
			}
		case "claude_web":
			if v := kv["claude_web"]; v != "" {
				out.ClaudeWebStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "claude_web", v)
			}
		case "chatgpt_web":
			if v := kv["chatgpt_web"]; v != "" {
				out.ChatGPTWebStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "chatgpt_web", v)
			}
		case "youtube_browser":
			if v := kv["youtube"]; v != "" {
				out.YouTubeStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "youtube", v)
			}
		case "google_scholar":
			if v := kv["scholar"]; v != "" {
				out.ScholarStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "scholar", v)
			}
		case "reddit_browser":
			if v := kv["reddit"]; v != "" {
				out.RedditStatus = truncateAttr(v, 160)
				redditFromBrowser = true
				recordPlatformCheck(&out, "reddit", v)
			}
		case "perplexity_browser":
			if v := kv["perplexity"]; v != "" {
				out.PerplexityStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "perplexity", v)
			}
		case "tiktok_browser":
			if v := kv["tiktok"]; v != "" {
				out.TikTokStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "tiktok", v)
			}
		case "amazon_browser":
			if v := kv["amazon"]; v != "" {
				out.AmazonStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "amazon", v)
			}
		case "gemini_browser":
			if v := kv["gemini"]; v != "" {
				out.GeminiStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "gemini", v)
			}
		case "github_browser":
			if v := kv["github"]; v != "" {
				out.GitHubStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "github", v)
			}
		case "x_browser":
			if v := kv["x"]; v != "" {
				out.XStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "x", v)
			}
		case "instagram_browser":
			if v := kv["instagram"]; v != "" {
				out.InstagramStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "instagram", v)
			}
		case "ipinfo_cv_claude":
			if v := kv["ipinfo_cv"]; v != "" {
				out.IPInfoCVStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "ipinfo_cv", v)
			}
		case "cleanip_claude":
			if v := kv["cleanip"]; v != "" {
				out.CleanIPStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "cleanip", v)
			}
		case "etsy_datadome":
			if v := kv["etsy"]; v != "" {
				out.EtsyStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "etsy", v)
			}
		case "apple_akamai":
			if v := kv["apple"]; v != "" {
				out.AppleStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "apple", v)
			}
		case "walmart_human":
			if v := kv["walmart"]; v != "" {
				out.WalmartStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "walmart", v)
			}
		case "paypal_browser":
			if v := kv["paypal"]; v != "" {
				out.PayPalStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "paypal", v)
			}
		case "shopify_browser":
			if v := kv["shopify"]; v != "" {
				out.ShopifyStatus = truncateAttr(v, 160)
				recordPlatformCheck(&out, "shopify", v)
			}
		}
	}
	if out.ASNType == "" && out.PeeringDBType != "" {
		out.ASNType = asnTypeFromPeeringDB(out.PeeringDBType)
	}
	if out.DualISP == nil && out.ASNType != "" && out.CompanyType != "" {
		out.DualISP = boolPtr(out.ASNType == "isp" && out.CompanyType == "isp")
	}
	if out.IsEmpty() || out.Validate() != nil {
		return nil
	}
	return &out
}

package api

import (
	"encoding/csv"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/moltskin/ai-browser/ipguard/internal/ipacceptance"
)

func csvSafeCell(v string) string {
	if v == "" {
		return ""
	}
	trimmed := strings.TrimLeft(v, " \t\r\n")
	if strings.ContainsAny(v[:1], "=+-@\t\r\n") || (trimmed != "" && strings.ContainsAny(trimmed[:1], "=+-@")) {
		return "'" + v
	}
	return v
}

func formatOptBool(v *bool) string {
	if v == nil {
		return ""
	}
	return strconv.FormatBool(*v)
}

func formatOptInt[T int | int64](v *T) string {
	if v == nil {
		return ""
	}
	return strconv.FormatInt(int64(*v), 10)
}

func formatASN(asn int) string {
	if asn <= 0 {
		return ""
	}
	return "AS" + strconv.Itoa(asn)
}

// joinInspected separates "checked, nothing found" (none) from "not checked".
func joinInspected(items []string) string {
	if items != nil && len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ";")
}

func joinEach[T any](items []T, format func(T) string) string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = format(item)
	}
	return strings.Join(out, ";")
}

// summaryRow never holds nil parts, so columns can read them directly.
type summaryRow struct {
	run        ipacceptance.Run
	candidate  ipacceptance.Candidate
	attrs      ipacceptance.IPAttributes
	assessment *ipacceptance.Assessment
	decision   ipacceptance.Decision
}

func newSummaryRow(run ipacceptance.Run) *summaryRow {
	row := &summaryRow{run: run}
	if run.Candidate != nil {
		row.candidate = *run.Candidate
	}
	if run.Decision != nil {
		row.decision = *run.Decision
	}
	if run.Result == nil {
		return row
	}
	row.assessment = run.Result.Assessment
	attrs := run.Result.Attributes
	if attrs == nil && len(run.Result.Checks) > 0 {
		attrs = ipacceptance.DeriveAttributesFromChecks(run.Result.Checks)
	}
	if attrs != nil {
		row.attrs = *attrs
	}
	return row
}

type summaryColumn struct {
	name  string
	value func(*summaryRow) string
}

var summaryColumns = []summaryColumn{
	{"IP", func(r *summaryRow) string { return r.run.Address }},
	{"run_id", func(r *summaryRow) string { return r.run.ID }},
	{"profile", func(r *summaryRow) string { return r.run.Profile }},
	{"status", func(r *summaryRow) string { return r.run.Status }},
	{"verdict", func(r *summaryRow) string { return r.run.Verdict }},
	{"score", func(r *summaryRow) string {
		if r.assessment == nil || r.assessment.Score == nil {
			return ""
		}
		return strconv.FormatFloat(*r.assessment.Score, 'f', -1, 64)
	}},
	{"coverage", func(r *summaryRow) string {
		if r.assessment == nil {
			return ""
		}
		return strconv.Itoa(r.assessment.Coverage)
	}},
	{"country_code", func(r *summaryRow) string { return r.candidate.CountryCode }},
	{"label", func(r *summaryRow) string { return r.candidate.Label }},
	{"supplier", func(r *summaryRow) string { return r.candidate.Supplier }},
	{"asn", func(r *summaryRow) string { return formatASN(r.attrs.ASN) }},
	{"asn_org", func(r *summaryRow) string { return r.attrs.ASNOrg }},
	{"asn_type", func(r *summaryRow) string { return r.attrs.ASNType }},
	{"peeringdb_type", func(r *summaryRow) string { return r.attrs.PeeringDBType }},
	{"native_or_broadcast", func(r *summaryRow) string {
		switch {
		case r.attrs.NativeIP == nil:
			return ""
		case *r.attrs.NativeIP:
			return "native"
		default:
			return "broadcast"
		}
	}},
	{"dual_isp", func(r *summaryRow) string { return formatOptBool(r.attrs.DualISP) }},
	{"announced_asn", func(r *summaryRow) string { return formatASN(r.attrs.AnnouncedASN) }},
	{"rpki_status", func(r *summaryRow) string { return r.attrs.RPKIStatus }},
	{"registration_age_days", func(r *summaryRow) string { return formatOptInt(r.attrs.RegistrationAgeDays) }},
	{"shell_isp_suspected", func(r *summaryRow) string { return formatOptBool(r.attrs.ShellISPSuspected) }},
	{"upstream_asns", func(r *summaryRow) string { return joinEach(r.attrs.UpstreamASNs, formatASN) }},
	{"ptr_class", func(r *summaryRow) string { return r.attrs.PTRClass }},
	{"ptr_record", func(r *summaryRow) string { return r.attrs.PTRRecord }},
	{"spamhaus_pbl", func(r *summaryRow) string { return formatOptBool(r.attrs.SpamhausPBL) }},
	{"open_ports_count", func(r *summaryRow) string {
		if r.attrs.OpenPorts == nil {
			return ""
		}
		return strconv.Itoa(len(r.attrs.OpenPorts))
	}},
	{"open_ports", func(r *summaryRow) string { return joinEach(r.attrs.OpenPorts, strconv.Itoa) }},
	{"dnsbl_listed", func(r *summaryRow) string { return joinInspected(r.attrs.DNSBLListed) }},
	{"cloud_provider", func(r *summaryRow) string { return r.attrs.CloudProvider }},
	{"offline_feeds_listed", func(r *summaryRow) string { return joinInspected(r.attrs.OfflineFeedsListed) }},
	{"abuse_score", func(r *summaryRow) string { return formatOptInt(r.attrs.AbuseScore) }},
	{"risk_score", func(r *summaryRow) string { return formatOptInt(r.attrs.RiskScore) }},
	{"scamalytics_score", func(r *summaryRow) string { return formatOptInt(r.attrs.ScamalyticsScore) }},
	{"forum_spam_frequency", func(r *summaryRow) string { return formatOptInt(r.attrs.ForumSpamFrequency) }},
	{"proxy_type", func(r *summaryRow) string { return r.attrs.ProxyType }},
	{"shared_connection", func(r *summaryRow) string { return formatOptBool(r.attrs.SharedConnection) }},
	{"edge_colo", func(r *summaryRow) string { return r.attrs.EdgeColo }},
	{"edge_country", func(r *summaryRow) string { return r.attrs.EdgeCountry }},
	{"edge_mismatch", func(r *summaryRow) string { return formatOptBool(r.attrs.EdgeMismatch) }},
	{"multi_cdn_colos", func(r *summaryRow) string { return strings.Join(r.attrs.MultiCDNColos, ";") }},
	{"tunnel_overhead_ms", func(r *summaryRow) string { return formatOptInt(r.attrs.TunnelOverheadMS) }},
	{"tunnel_chain_risk", func(r *summaryRow) string { return formatOptBool(r.attrs.TunnelChainRisk) }},
	{"claude_region", func(r *summaryRow) string { return r.attrs.ClaudeRegion }},
	{"claude_web_status", func(r *summaryRow) string { return r.attrs.ClaudeWebStatus }},
	{"openai_status", func(r *summaryRow) string { return r.attrs.OpenAIStatus }},
	{"chatgpt_web_status", func(r *summaryRow) string { return r.attrs.ChatGPTWebStatus }},
	{"gemini_status", func(r *summaryRow) string { return r.attrs.GeminiStatus }},
	{"reddit_status", func(r *summaryRow) string { return r.attrs.RedditStatus }},
	{"netflix_status", func(r *summaryRow) string { return r.attrs.NetflixStatus }},
	{"netflix_region", func(r *summaryRow) string { return r.attrs.NetflixRegion }},
	{"youtube_status", func(r *summaryRow) string { return r.attrs.YouTubeStatus }},
	{"scholar_status", func(r *summaryRow) string { return r.attrs.ScholarStatus }},
	{"perplexity_status", func(r *summaryRow) string { return r.attrs.PerplexityStatus }},
	{"github_status", func(r *summaryRow) string { return r.attrs.GitHubStatus }},
	{"x_status", func(r *summaryRow) string { return r.attrs.XStatus }},
	{"instagram_status", func(r *summaryRow) string { return r.attrs.InstagramStatus }},
	{"ipinfo_cv_status", func(r *summaryRow) string { return r.attrs.IPInfoCVStatus }},
	{"cleanip_status", func(r *summaryRow) string { return r.attrs.CleanIPStatus }},
	{"tiktok_status", func(r *summaryRow) string { return r.attrs.TikTokStatus }},
	{"etsy_status", func(r *summaryRow) string { return r.attrs.EtsyStatus }},
	{"apple_status", func(r *summaryRow) string { return r.attrs.AppleStatus }},
	{"walmart_status", func(r *summaryRow) string { return r.attrs.WalmartStatus }},
	{"amazon_status", func(r *summaryRow) string { return r.attrs.AmazonStatus }},
	{"paypal_status", func(r *summaryRow) string { return r.attrs.PayPalStatus }},
	{"shopify_status", func(r *summaryRow) string { return r.attrs.ShopifyStatus }},
	{"decision", func(r *summaryRow) string { return r.decision.Decision }},
	{"decision_note", func(r *summaryRow) string { return r.decision.Note }},
	{"finished_at", func(r *summaryRow) string {
		if r.run.FinishedAt == nil {
			return ""
		}
		return r.run.FinishedAt.UTC().Format(time.RFC3339)
	}},
}

func writeSummaryCSV(c *gin.Context, filename string, runs []ipacceptance.Run) {
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", "attachment; filename="+filename)
	writer := csv.NewWriter(c.Writer)
	cells := make([]string, len(summaryColumns))
	for i, column := range summaryColumns {
		cells[i] = column.name
	}
	_ = writer.Write(cells)
	for _, run := range runs {
		row := newSummaryRow(run)
		for i, column := range summaryColumns {
			cells[i] = csvSafeCell(column.value(row))
		}
		_ = writer.Write(cells)
	}
	writer.Flush()
}

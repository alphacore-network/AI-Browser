package ipacceptance

// A link or an advertised database is not an executed technical check.
type SourceReference struct {
	CheckIDs        []string `json:"check_ids,omitempty"`
	Integration     string   `json:"integration"`
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	URL             string   `json:"url"`
	Kind            string   `json:"kind"`
	Metric          string   `json:"metric,omitempty"`
	Note            string   `json:"note"`
	DeclaredSources []string `json:"declared_sources,omitempty"`
}

func SourceReferences() []SourceReference {
	refs := []SourceReference{
		{ID: "ipok", Name: "IPOK", URL: "https://ipok.io/", Kind: "aggregator", Metric: "risk", Note: "Explicitly query the candidate IP and verify the returned address. Higher risk is worse. Automatic homepage self-IP scores are excluded. A score is unavailable unless the provider explicitly permits it; source dates and cache status remain separate.", DeclaredSources: []string{"ip-api.com", "ipapi.is", "proxycheck.io", "AbuseIPDB", "Scamalytics", "StopForumSpam", "IPOK-DB", "IPHub", "vpnapi.io", "IPQS (dormant)"}},
		{ID: "iprisk", Name: "IPRisk", URL: "https://iprisk.top/", Kind: "aggregator", Metric: "cleanliness", Note: "Higher cleanliness is better. Ordinary explicit-IP browser queries retain returned source dates, missing data and quota failures. Paid account API is optional. Advertised sources are not successful observations.", DeclaredSources: []string{"RIR RDAP", "IPinfo", "IP2Location", "RIPEstat", "Spamhaus DROP", "Team Cymru", "proxycheck.io", "ipapi.com", "ipapi.is", "IPsum", "Feodo Tracker", "Scamalytics", "Tor Project", "Shodan InternetDB", "DShield", "Blocklist.de"}},
		{ID: "proxycheck", Name: "proxycheck.io", URL: "https://proxycheck.io/pricing/", Kind: "classifier", Note: "Free account key: 1,000 queries/day. Direct explicit-IP queries retain proxy/hosting flags and location; keys remain private to the worker."},
		{ID: "ipapi-is", Name: "ipapi.is", URL: "https://ipapi.is/", Kind: "classifier", Note: "Free account key: 1,000 queries/day. A missing key remains visible in results and does not count as a clear result."},
		{ID: "ip-api", Name: "ip-api.com", URL: "https://members.ip-api.com/", Kind: "classifier", Note: "Optional Pro API. No paid key is configured; attributable results returned by IPOK remain labelled as aggregator observations. Historical v3 reports retain this check."},
		{ID: "iprisk-environment", Name: "IPRisk browser environment", URL: "https://iprisk.top/env", Kind: "browser_reference", Note: "Requires the actual candidate browser and network route: exit IPv4/IPv6, WebRTC, DNS, timezone/language and browser consistency. Opening this link locally tests the viewer's browser, not the candidate IP."},
		{ID: "iprisk-bot", Name: "@iprisk_top_bot", URL: "https://t.me/iprisk_top_bot", Kind: "reference", Note: "Alternative IPRisk query interface; runtime behavior unverified. Not an independent reputation source."},
		{ID: "iprisk-extension", Name: "IPRisk Sentinel", URL: "https://iprisk.top/extension", Kind: "browser_reference", Note: "Optional installed-browser monitoring of exit, WebRTC and DNS changes. Not installed or continuously running by Inventory; not another independent IP database."},
		{ID: "iprisk-academy", Name: "IPRisk Academy", URL: "https://iprisk.top/academy", Kind: "reference", Note: "Checklist reference for exit stability, IP classification, shared networks, leaks and environment consistency; not a detection result."},
		{ID: "iprisk-proxy", Name: "IPRisk proxy reference", URL: "https://iprisk.top/proxy", Kind: "reference", Note: "Purchasing reference only; returned HTTP 404 during 2026-11-10 review. No independent technical result."},
		{ID: "rdap-bgp", Name: "RIPEstat WHOIS / RDAP & RPKI", URL: "https://stat.ripe.net/", Kind: "registry", Note: "Direct registry WHOIS/RDAP most-specific subnet comparison against GeoIP country, plus prefix-overview and RPKI ROA validation."},
		{ID: "shodan-internetdb", Name: "Shodan InternetDB", URL: "https://internetdb.shodan.io/", Kind: "exposure", Note: "Passive open-port and proxy/VPN/compromised tag lookup on the candidate exit IP."},
		{ID: "rdns-dnsbl", Name: "Reverse DNS & Multi-Source DNSBL", URL: "https://www.spamhaus.org/", Kind: "dnsbl", Note: "PTR hostname classification, Spamhaus ZEN (SBL/XBL listing vs PBL residential signal & open-resolver detection), DroneBL, SpamCop, Barracuda, PSBL and s5h checks."},
		{ID: "ipquery-peering", Name: "IPQuery & PeeringDB", URL: "https://api.ipquery.io/", Kind: "classifier", Metric: "risk", Note: "Keyless IP risk/datacenter/VPN lookup paired with PeeringDB network info_type classification."},
		{ID: "claude-trace", Name: "Claude Edge Trace", URL: "https://claude.ai/cdn-cgi/trace", Kind: "platform_probe", Note: "Passive Cloudflare edge trace through the candidate exit verifying exit consistency, non-WARP route, Claude-supported region and IATA colo continent alignment."},
		{ID: "openai-reach", Name: "OpenAI Edge & Mobile Status", URL: "https://chatgpt.com/cdn-cgi/trace", Kind: "platform_probe", Note: "Passive ChatGPT edge trace and public mobile status endpoint reachability through the candidate exit."},
		{ID: "reddit-netflix", Name: "Reddit & Netflix Risk Control", URL: "https://www.netflix.com/", Kind: "platform_probe", Note: "Passive Reddit network policy check and multi-hop Netflix Originals vs licensed title proxy-detection check."},
		{ID: "abuseipdb", Name: "AbuseIPDB", URL: "https://www.abuseipdb.com/", Kind: "reputation", Metric: "risk", Note: "Optional AbuseIPDB v2 check when IPGUARD_ABUSEIPDB_KEY is configured; populates abuse confidence score and usage type."},
		{ID: "ipinfo", Name: "IPinfo", URL: "https://ipinfo.io/", Kind: "classifier", Note: "Optional IPinfo enrichment when IPGUARD_IPINFO_TOKEN is configured; populates ASN, company and privacy attributes."},
		{ID: "ip2location", Name: "IP2Location.io", URL: "https://www.ip2location.io/", Kind: "classifier", Metric: "risk", Note: "Optional IP2Location.io lookup when IPGUARD_IP2LOCATION_KEY is configured; populates proxy_type, usage_type and fraud score."},
		{ID: "ipqs", Name: "IPQualityScore", URL: "https://www.ipqualityscore.com/", Kind: "reputation", Metric: "risk", Note: "Optional IPQS lookup when IPGUARD_IPQS_KEY is configured; populates fraud score, proxy/VPN/Tor, recent abuse and shared_connection."},
		{ID: "bgp-topology", Name: "RIR RDAP Age, RIPEstat Neighbours & Team Cymru", URL: "https://rdap.org/", Kind: "registry", Note: "Keyless official RIR RDAP registration/reassignment age, RIPEstat ASN upstream transit shell-ISP detection, and Team Cymru DNS BGP origin lookup."},
		{ID: "offline-intel", Name: "In-Memory Cloud & Threat CIDR Store", URL: "https://www.spamhaus.org/drop/", Kind: "reputation", Note: "Sub-millisecond zero-quota CIDR matcher for official major cloud provider ranges and synced Spamhaus DROP / IPsum / Tor threat lists."},
		{ID: "tunnel-netprobe", Name: "Tunnel RTT Delta & Multi-CDN Anycast Triangulation", URL: "https://one.one.one.one/cdn-cgi/trace", Kind: "platform_probe", Note: "Compares proxy entry TCP handshake RTT against egress Anycast edge RTT to detect chained tunnels, and cross-verifies Cloudflare, Fastly, and AWS CloudFront physical IATA POPs."},
		{ID: "stopforumspam", Name: "StopForumSpam", URL: "https://www.stopforumspam.com/", Kind: "reputation", Note: "Keyless registration-abuse and residential-botnet history check."},
		{ID: "greynoise", Name: "GreyNoise Community", URL: "https://www.greynoise.io/", Kind: "exposure", Note: "Optional GreyNoise Community check when IPGUARD_GREYNOISE_KEY is configured; distinguishes internet-wide scanner noise from benign RIOT services."},
		{ID: "ipregistry", Name: "Ipregistry", URL: "https://ipregistry.co/", Kind: "classifier", Note: "Optional Ipregistry lookup when IPGUARD_IPREGISTRY_KEY is configured; provides fine-grained connection.type vs company.type Dual-ISP and cloud/relay detection."},
		{ID: "ipdata", Name: "ipdata.co", URL: "https://ipdata.co/", Kind: "classifier", Note: "Optional ipdata lookup when IPGUARD_IPDATA_KEY is configured; provides ASN type, iCloud Private Relay, datacenter and threat blocklist indicators."},
		{ID: "scamalytics", Name: "Scamalytics", URL: "https://scamalytics.com/", Kind: "reputation", Metric: "risk", Note: "Optional Scamalytics fraud score lookup when IPGUARD_SCAMALYTICS_USER and IPGUARD_SCAMALYTICS_KEY are configured."},
	}
	for i := range refs {
		switch refs[i].ID {
		case "ipok":
			refs[i].Integration = "explicit_browser_or_api"
			refs[i].CheckIDs = []string{"ipok"}
		case "iprisk":
			refs[i].Integration = "explicit_browser_or_api"
			refs[i].CheckIDs = []string{"iprisk"}
		case "proxycheck", "ipapi-is", "ip-api":
			refs[i].Integration = "configured_api"
			refs[i].CheckIDs = []string{refs[i].ID}
		case "iprisk-environment", "iprisk-extension":
			refs[i].Integration = "anonymous_browser_scan"
			refs[i].CheckIDs = []string{"iprisk_environment"}
		case "iprisk-bot":
			refs[i].Integration = "alternative_entry_not_executed"
			refs[i].CheckIDs = []string{"iprisk"}
		case "iprisk-academy":
			refs[i].Integration = "mapped_guidance"
			refs[i].CheckIDs = []string{"exit_before", "exit_after", "proxycheck", "iprisk_environment"}
		case "iprisk-proxy":
			refs[i].Integration = "procurement_reference_404"
			refs[i].CheckIDs = []string{"exit_before", "exit_after", "stripe_api"}
		case "rdap-bgp":
			refs[i].Integration = "public_api"
			refs[i].CheckIDs = []string{"rdap_bgp"}
		case "shodan-internetdb":
			refs[i].Integration = "public_api"
			refs[i].CheckIDs = []string{"shodan_ports"}
		case "ipquery-peering":
			refs[i].Integration = "public_api"
			refs[i].CheckIDs = []string{"ipquery_peering"}
		case "rdns-dnsbl":
			refs[i].Integration = "direct_dns"
			refs[i].CheckIDs = []string{"rdns_dnsbl"}
		case "claude-trace":
			refs[i].Integration = "candidate_exit_probe"
			refs[i].CheckIDs = []string{"claude_trace"}
		case "openai-reach":
			refs[i].Integration = "candidate_exit_probe"
			refs[i].CheckIDs = []string{"openai_reach"}
		case "reddit-netflix":
			refs[i].Integration = "candidate_exit_probe"
			refs[i].CheckIDs = []string{"reddit_netflix"}
		case "abuseipdb", "ipinfo", "ip2location", "ipqs", "greynoise", "ipregistry", "ipdata", "scamalytics":
			refs[i].Integration = "optional_configured_api"
			refs[i].CheckIDs = []string{refs[i].ID}
		case "bgp-topology":
			refs[i].Integration = "public_api"
			refs[i].CheckIDs = []string{"bgp_topology"}
		case "offline-intel":
			refs[i].Integration = "local_cidr_table"
			refs[i].CheckIDs = []string{"offline_intel"}
		case "tunnel-netprobe":
			refs[i].Integration = "candidate_exit_probe"
			refs[i].CheckIDs = []string{"tunnel_netprobe"}
		case "stopforumspam":
			refs[i].Integration = "public_api"
			refs[i].CheckIDs = []string{"stopforumspam"}
		}
	}
	return refs
}

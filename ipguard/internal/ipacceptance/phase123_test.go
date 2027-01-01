package ipacceptance

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type stubTXTResolver struct {
	stubDNSResolver
	txts map[string][]string
}

func (s stubTXTResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := s.txts[name]; ok {
		return v, nil
	}
	return nil, nil
}

func TestPhase1PTRClassificationAndRDAPCarrierGeofeed(t *testing.T) {
	// 1. 4-tier PTR classifier: isp_static, residential_dynamic, bounded pool token, datacenter, custom
	if got := classifyPTRWithContext("static-73-15-20-10.telekom.de", false); got != "isp_static" {
		t.Fatalf("expected static.telekom.de to classify as isp_static, got %s", got)
	}
	if got := classifyPTRWithContext("static.1.2.3.4.isp.example", true); got != "isp_static" {
		t.Fatalf("expected static PTR on PBL to classify as isp_static, got %s", got)
	}
	if got := classifyPTRWithContext("liverpool.corporate.example.com", false); got != "custom" {
		t.Fatalf("expected 'liverpool' substring NOT to trigger residential_dynamic, got %s", got)
	}
	if got := classifyPTRWithContext("pool-71-100-20-5.verizon.net", false); got != "residential_dynamic" {
		t.Fatalf("expected bounded pool- token to classify as residential_dynamic, got %s", got)
	}
	if got := classifyPTRWithContext("node-14.cable-access.example", true); got != "residential_dynamic" {
		t.Fatalf("expected node- PTR with Spamhaus PBL to classify as residential_dynamic, got %s", got)
	}
	if got := classifyPTRWithContext("ec2-54-1-2-3.compute-1.amazonaws.com", false); got != "hosting_static" {
		t.Fatalf("expected aws compute PTR to classify as hosting_static, got %s", got)
	}

	// 2. RPKI-valid native carrier geofeed passes rdap_bgp while unverified geofeed stays review
	base := facts("rdap_bgp", "pass", "")
	chPass, attrPass := evaluateRDAPObservation(base, rdapObservation{
		fetched:      true,
		whoisCountry: "US",
		geofeed:      true,
		announcedASN: 7922,
		announcedOrg: "COMCAST-7922",
		rpkiStatus:   "valid",
	}, "US")
	if chPass.State != "pass" || attrPass == nil || attrPass.NativeIP == nil || !*attrPass.NativeIP || attrPass.GeofeedPresent == nil || !*attrPass.GeofeedPresent {
		t.Fatalf("expected RPKI-valid native carrier geofeed to pass, got check=%+v attr=%+v", chPass, attrPass)
	}

	chReview, _ := evaluateRDAPObservation(base, rdapObservation{
		fetched:      true,
		whoisCountry: "US",
		geofeed:      true,
		announcedASN: 7922,
		rpkiStatus:   "not_found",
	}, "US")
	if chReview.State != "review" || chReview.Reason != "custom_geofeed_declared" {
		t.Fatalf("expected unverified geofeed without valid RPKI to remain review, got %+v", chReview)
	}
}

func TestPhase1L3ConsensusAndQuotaGuardInPublicProfile(t *testing.T) {
	// 1. L3 consensus: ipqs / abuseipdb / ip2location / scamalytics count as explicit clean when passing,
	//    and >= 3 adverse vs 1 clean (>= 3:1 ratio) produces "fail" while preserving ConflictSources!
	f := false
	tr := true
	zero := 0
	checks3v1 := []Check{
		{Name: "ipapi-is", State: "fail", Proxy: &tr},
		{Name: "proxycheck", State: "fail", Hosting: &tr},
		{Name: "ip2location", State: "fail", Proxy: &tr},
		{Name: "ipqs", State: "pass", Proxy: &f, Risk: &zero},
	}
	verdict, conflicts := evaluateL3WithConflicts(Result{Checks: checks3v1}, "8.8.8.8", "US")
	if verdict != "fail" || len(conflicts) == 0 {
		t.Fatalf("expected 3-adverse vs 1-clean consensus to return fail with ConflictSources, got verdict=%s conflicts=%v", verdict, conflicts)
	}

	// Balanced 1-adverse vs 2-clean (abuseipdb + scamalytics) must remain "review" conflict!
	checks1v2 := []Check{
		{Name: "proxycheck", State: "fail", Proxy: &tr},
		{Name: "abuseipdb", State: "pass", Risk: &zero},
		{Name: "scamalytics", State: "pass", Risk: &zero, Proxy: &f},
	}
	verdict2, conflicts2 := evaluateL3WithConflicts(Result{Checks: checks1v2}, "8.8.8.8", "US")
	if verdict2 != "review" || len(conflicts2) == 0 {
		t.Fatalf("expected 1-adverse vs 2-clean conflict to remain review, got verdict=%s conflicts=%v", verdict2, conflicts2)
	}

	// 2. Runner.Execute(PublicProfile) respects ProviderQuotaGuard & triggers cooldown on HTTP 429
	guard := NewProviderQuotaGuard(map[string]ProviderQuotaLimit{
		"abuseipdb":     {PerMinute: 5, PerDay: 5, Cooldown: 10 * time.Minute},
		"stopforumspam": {PerMinute: 1, PerDay: 1, Cooldown: 5 * time.Minute},
	}, time.Now)
	var abuseCalls, sfsCalls atomic.Int32
	r := Runner{
		EnableExtendedProbes: true,
		QuotaGuard:           guard,
		IPAPIIsKey:           "k1",
		ProxyCheckKey:        "k2",
		IPRiskKey:            "k3",
		AbuseIPDBKey:         "ab-key",
		DNSResolver:          stubDNSResolver{},
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				status, body := 200, `{}`
				switch req.URL.Hostname() {
				case "api.abuseipdb.com":
					abuseCalls.Add(1)
					status = 429
				case "api.stopforumspam.org":
					sfsCalls.Add(1)
					body = `{"success":1,"ip":{"appears":0,"frequency":0}}`
				case "api.ipapi.is":
					body = `{"ip":"8.8.8.8","is_proxy":false,"is_datacenter":false,"is_vpn":false,"is_tor":false,"location":{"country_code":"US","city":"NYC","timezone":"America/New_York"}}`
				case "proxycheck.io":
					body = `{"status":"ok","8.8.8.8":{"detections":{"proxy":false,"hosting":false,"vpn":false,"tor":false,"risk":0},"location":{"country_code":"US","city_name":"NYC","timezone":"America/New_York"}}}`
				case "ipwho.is":
					body = `{"success":true,"ip":"8.8.8.8","country_code":"US","city":"NYC","timezone":{"id":"America/New_York"}}`
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}, nil
		},
	}

	_, _ = r.Execute(context.Background(), Work{Address: "8.8.8.8", CountryCode: "US", Profile: PublicProfile})
	if !guard.InCooldown("abuseipdb") {
		t.Fatal("expected HTTP 429 from abuseipdb in PublicProfile to activate ProviderQuotaGuard cooldown")
	}
	res2, _ := r.Execute(context.Background(), Work{Address: "8.8.8.8", CountryCode: "US", Profile: PublicProfile})
	if abuseCalls.Load() != 1 || sfsCalls.Load() != 1 {
		t.Fatalf("expected second PublicProfile run to skip cooled-down abuseipdb and quota-exhausted stopforumspam, got abuse=%d sfs=%d", abuseCalls.Load(), sfsCalls.Load())
	}
	foundQuota := 0
	for _, c := range res2.Checks {
		if (c.Name == "abuseipdb" || c.Name == "stopforumspam") && c.Reason == "provider_quota_exhausted" {
			foundQuota++
		}
	}
	if foundQuota != 2 {
		t.Fatalf("expected both abuseipdb and stopforumspam to report provider_quota_exhausted, got %d", foundQuota)
	}
}

func TestPhase2OfflineIntelBGPTopologyStopForumSpamAndTunnelNetprobe(t *testing.T) {
	// 1. OfflineIntelStore built-in cloud CIDRs + Spamhaus DROP + stamparm/ipsum feed loading
	store := NewDefaultOfflineIntelStore()
	added := store.LoadFeedText("spamhaus_drop", true, `
; Spamhaus DROP sample
198.51.100.0/24 ; SBL999999
# stamparm/ipsum sample (hit count >= 3 loaded, < 3 ignored)
203.0.113.9	5
203.0.113.10	1
threat:tor_exit 185.220.101.7/32
cloud:oracle_custom 140.91.0.0/16
`)
	if added != 4 {
		t.Fatalf("expected 4 valid CIDR/IP entries loaded, got %d", added)
	}

	r := Runner{OfflineStore: store}
	chClean, attrClean := r.probeOfflineIntel("8.8.8.8")
	if chClean.State != "pass" || attrClean == nil || attrClean.CloudProvider != "" || len(attrClean.OfflineFeedsListed) != 0 {
		t.Fatalf("expected 8.8.8.8 to pass offline_intel cleanly, got %+v %+v", chClean, attrClean)
	}
	chCloud, attrCloud := r.probeOfflineIntel("104.16.10.20")
	if chCloud.State != "review" || chCloud.Reason != "known_cloud_cidr" || attrCloud == nil || attrCloud.CloudProvider != "cloudflare" {
		t.Fatalf("expected 104.16.10.20 to match cloudflare CIDR as review, got %+v %+v", chCloud, attrCloud)
	}
	chThreat, attrThreat := r.probeOfflineIntel("203.0.113.9")
	if chThreat.State != "fail" || chThreat.Reason != "offline_threat_feed_listed" || attrThreat == nil || len(attrThreat.OfflineFeedsListed) == 0 {
		t.Fatalf("expected ipsum>=3 IP 203.0.113.9 to fail offline_intel, got %+v %+v", chThreat, attrThreat)
	}
	chLowHit, _ := r.probeOfflineIntel("203.0.113.10")
	if chLowHit.State != "pass" {
		t.Fatalf("expected ipsum hit=1 IP 203.0.113.10 to be ignored, got %+v", chLowHit)
	}

	// 2. BGP Topology: Team Cymru TXT fallback, safe RIR RDAP redirect (<30d recent reassignment), and wholesale-only Shell ISP detection
	recentDate := time.Now().UTC().Add(-7 * 24 * time.Hour).Format(time.RFC3339)
	rTopo := Runner{
		DNSResolver: stubTXTResolver{
			txts: map[string][]string{
				"44.33.22.185.origin.asn.cymru.com": {"9009 | 185.22.33.0/24 | GB | ripencc | 2024-01-01"},
			},
		},
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				hdr := make(http.Header)
				switch req.URL.Hostname() {
				case "rdap.org":
					hdr.Set("Location", "https://rdap.db.ripe.net/ip/185.22.33.44")
					return &http.Response{StatusCode: 302, Header: hdr, Body: io.NopCloser(strings.NewReader(""))}, nil
				case "rdap.db.ripe.net":
					body := `{"events":[{"eventAction":"last changed","eventDate":"` + recentDate + `"}]}`
					return &http.Response{StatusCode: 200, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
				case "stat.ripe.net":
					// Only wholesale hosting transits (Cogent AS174 + Hurricane Electric AS6939) and zero downstream right-neighbours -> Shell ISP!
					body := `{"status":"ok","data":{"neighbours":[{"asn":174,"type":"left"},{"asn":6939,"type":"left"}]}}`
					return &http.Response{StatusCode: 200, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
				case "api.stopforumspam.org":
					if strings.Contains(req.URL.RawQuery, "185.22.33.44") {
						return &http.Response{StatusCode: 200, Header: hdr, Body: io.NopCloser(strings.NewReader(`{"success":1,"ip":{"appears":1,"frequency":25,"confidence":92.5}}`))}, nil
					}
					return &http.Response{StatusCode: 200, Header: hdr, Body: io.NopCloser(strings.NewReader(`{"success":1,"ip":{"appears":1,"frequency":2,"confidence":15.0}}`))}, nil
				default:
					t.Fatalf("unexpected host %s", req.URL.Hostname())
					return nil, nil
				}
			})}, nil
		},
	}

	topoCheck, topoAttr := rTopo.probeBGPTopology(context.Background(), Work{Address: "185.22.33.44"}, 0)
	if topoCheck.State != "review" || topoCheck.Reason != "shell_isp_transit_topology" {
		t.Fatalf("expected shell_isp_transit_topology review, got %+v", topoCheck)
	}
	if topoAttr == nil || topoAttr.CymruASN != 9009 || topoAttr.ShellISPSuspected == nil || !*topoAttr.ShellISPSuspected || topoAttr.RecentTransferRisk == nil || !*topoAttr.RecentTransferRisk || topoAttr.RegistrationAgeDays == nil || *topoAttr.RegistrationAgeDays > 10 {
		t.Fatalf("unexpected BGP topology attributes: %+v", topoAttr)
	}

	// StopForumSpam abuser fail vs history review
	sfsFail, sfsFailAttr := rTopo.probeStopForumSpam(context.Background(), Work{Address: "185.22.33.44"})
	if sfsFail.State != "fail" || sfsFail.Reason != "forum_spam_abuser" || sfsFailAttr == nil || *sfsFailAttr.ForumSpamFrequency != 25 {
		t.Fatalf("expected stopforumspam abuser fail, got %+v %+v", sfsFail, sfsFailAttr)
	}
	sfsRev, _ := rTopo.probeStopForumSpam(context.Background(), Work{Address: "198.51.100.2"})
	if sfsRev.State != "review" || sfsRev.Reason != "forum_spam_history" {
		t.Fatalf("expected stopforumspam low-frequency history review, got %+v", sfsRev)
	}

	// 3. Tunnel Netprobe: physical entry RTT vs tunnel RTT overhead + Multi-CDN Anycast triangulation + Netflix region parsing
	if reg := extractNetflixRegion("https://www.netflix.com/jp-en/title/70143836"); reg != "JP" {
		t.Fatalf("expected Netflix region JP, got %q", reg)
	}
	rTunnel := Runner{
		EntryRTTProbe: func(_ context.Context, _ Endpoint) (int64, bool) {
			return 5, true // 5ms local proxy entry TCP handshake
		},
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				hdr := make(http.Header)
				body := ""
				switch req.URL.Hostname() {
				case "one.one.one.one":
					time.Sleep(245 * time.Millisecond) // >220ms residual overhead over the 5ms entry RTT!
					body = "ip=73.15.20.1\nloc=US\ncolo=IAD\n"
				case "www.redditstatic.com":
					hdr.Set("X-Served-By", "cache-iad-kiad70001-IAD, cache-lax1002-LAX")
				case "d1.awsstatic.com":
					hdr.Set("X-Amz-Cf-Pop", "SEA53-P2")
				}
				return &http.Response{StatusCode: 200, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}, nil
		},
	}
	tunCh, tunAttr := rTunnel.probeTunnelNetprobe(context.Background(), Work{
		Address:     "73.15.20.1",
		CountryCode: "US",
		Endpoint:    Endpoint{Protocol: "socks5h", Host: "1.2.3.4", Port: 1080},
	})
	if tunCh.State != "review" || tunCh.Reason != "chained_tunnel_latency_anomaly" {
		t.Fatalf("expected chained_tunnel_latency_anomaly review, got %+v", tunCh)
	}
	if tunAttr == nil || tunAttr.TunnelChainRisk == nil || !*tunAttr.TunnelChainRisk || len(tunAttr.MultiCDNColos) != 3 {
		t.Fatalf("expected 3 Multi-CDN colos and TunnelChainRisk=true, got %+v", tunAttr)
	}
}

func TestPhase2OptionalIntelProvidersAndDeriveAttributesRoundTrip(t *testing.T) {
	r := Runner{
		GreyNoiseKey:    "gn-secret-key",
		IpregistryKey:   "ipreg-secret-key",
		IPDataKey:       "ipdata-secret-key",
		ScamalyticsKey:  "scam-secret-key",
		ScamalyticsUser: "alphacore",
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				hdr := make(http.Header)
				status, body := 200, `{}`
				switch req.URL.Hostname() {
				case "api.greynoise.io":
					if strings.HasSuffix(req.URL.Path, "/8.8.4.4") {
						status = 404
					} else {
						body = `{"ip":"73.15.20.1","noise":true,"riot":false,"classification":"malicious"}`
					}
				case "api.ipregistry.co":
					body = `{"ip":"73.15.20.1","connection":{"asn":7922,"organization":"Comcast","route":"73.15.20.0/24","type":"isp"},"company":{"name":"Comcast Cable","type":"isp"},"location":{"country":{"code":"US"},"city":"Philadelphia"},"time_zone":{"id":"America/New_York"},"security":{"is_proxy":false,"is_vpn":false,"is_tor":false,"is_tor_exit":false,"is_cloud_provider":false,"is_abuser":false,"is_attacker":false,"is_anonymous":false,"is_relay":false}}`
				case "api.ipdata.co":
					body = `{"ip":"73.15.20.1","country_code":"US","city":"Philadelphia","time_zone":{"name":"America/New_York"},"asn":{"asn":"AS7922","name":"Comcast","route":"73.15.20.0/24","type":"isp"},"threat":{"is_proxy":false,"is_icloud_relay":true,"is_vpn":false,"is_tor":false,"is_datacenter":false,"is_anonymous":true,"is_known_abuser":false,"is_known_attacker":false}}`
				case "api11.scamalytics.com":
					body = `{"status":"ok","ip":"73.15.20.1","score":12,"proxies":{"is_vpn":false,"is_tor_exit_node":false,"is_datacenter":false,"is_public_proxy":false,"is_web_proxy":false,"is_apple_icloud_private_relay":false}}`
				}
				return &http.Response{StatusCode: status, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}, nil
		},
	}

	gn404, gn404Attr := r.probeGreyNoise(context.Background(), Work{Address: "8.8.4.4"})
	if gn404.State != "pass" || gn404Attr == nil || *gn404Attr.GreyNoiseNoise {
		t.Fatalf("expected GreyNoise 404 to be clean pass, got %+v %+v", gn404, gn404Attr)
	}
	gnMal, gnMalAttr := r.probeGreyNoise(context.Background(), Work{Address: "73.15.20.1"})
	if gnMal.State != "fail" || gnMal.Reason != "greynoise_malicious_scanner" || gnMalAttr == nil || !*gnMalAttr.GreyNoiseNoise {
		t.Fatalf("expected GreyNoise malicious scanner fail, got %+v %+v", gnMal, gnMalAttr)
	}

	ipregCh, ipregAttr := r.probeIpregistry(context.Background(), Work{Address: "73.15.20.1"})
	if ipregCh.State != "pass" || ipregAttr == nil || ipregAttr.DualISP == nil || !*ipregAttr.DualISP || ipregAttr.ASN != 7922 {
		t.Fatalf("expected Ipregistry DualISP pass, got %+v %+v", ipregCh, ipregAttr)
	}

	ipdataCh, _ := r.probeIPData(context.Background(), Work{Address: "73.15.20.1"})
	if ipdataCh.State != "fail" || ipdataCh.Proxy == nil || !*ipdataCh.Proxy {
		t.Fatalf("expected ipdata iCloud Private Relay to flag Proxy fail, got %+v", ipdataCh)
	}

	scamCh, scamAttr := r.probeScamalytics(context.Background(), Work{Address: "73.15.20.1"})
	if scamCh.State != "pass" || scamCh.Risk == nil || *scamCh.Risk != 12 || scamAttr == nil || *scamAttr.ScamalyticsScore != 12 {
		t.Fatalf("expected Scamalytics score=12 pass, got %+v %+v", scamCh, scamAttr)
	}

	// Verify DeriveAttributesFromChecks reconstructs all new Phase 2 & Phase 3 fields and validates cleanly
	now := time.Now().UTC()
	checks := []Check{
		{Name: "bgp_topology", State: "review", Reason: "shell_isp_transit_topology", CheckedAt: now, Evidence: "reg_age_days=14 recent_transfer=true shell_isp=true cymru_asn=AS9009 upstreams=[AS174,AS6939]"},
		{Name: "tunnel_netprobe", State: "review", Reason: "chained_tunnel_latency_anomaly", CheckedAt: now, Evidence: "cdn_colos=[CF:IAD,FS:LAX,AWS:SEA] overhead_ms=260 chain_risk=true"},
		{Name: "offline_intel", State: "review", Reason: "known_cloud_cidr", CheckedAt: now, Evidence: "cloud=cloudflare feeds=none"},
		{Name: "stopforumspam", State: "review", Reason: "forum_spam_history", CheckedAt: now, Evidence: "appears=true frequency=3"},
		{Name: "greynoise", State: "review", Reason: "greynoise_background_scanner", CheckedAt: now, Evidence: "noise=true riot=false classification=unknown"},
		{Name: "scamalytics", State: "pass", CheckedAt: now, Risk: scamCh.Risk, Evidence: "scamalytics_score=12"},
		{Name: "reddit_netflix", State: "pass", CheckedAt: now, Evidence: "reddit=allowed netflix=native_unlocked netflix_region=US fastly_colo=IAD"},
		{Name: "etsy_datadome", State: "fail", Reason: "datadome_proxy_blocked", Challenge: true, CheckedAt: now, Evidence: "etsy=datadome_blocked waf_header=datadome"},
		{Name: "apple_akamai", State: "pass", CheckedAt: now, Evidence: "apple=ready"},
		{Name: "walmart_human", State: "fail", Reason: "human_px_challenge", Challenge: true, CheckedAt: now, Evidence: "walmart=px_blocked waf_header=human_px"},
		{Name: "paypal_browser", State: "pass", CheckedAt: now, Evidence: "paypal=ready"},
		{Name: "gemini_browser", State: "pass", CheckedAt: now, Evidence: "gemini=ready"},
		{Name: "github_browser", State: "pass", CheckedAt: now, Evidence: "github=ready"},
		{Name: "x_browser", State: "review", Reason: "x_challenge", Challenge: true, CheckedAt: now, Evidence: "x=challenge"},
		{Name: "instagram_browser", State: "fail", Reason: "instagram_ip_restricted", CheckedAt: now, Evidence: "instagram=blocked"},
		{Name: "cleanip_claude", State: "review", Reason: "cleanip_attention", CheckedAt: now, Evidence: "cleanip=attention score=100 coverage=80"},
	}
	derived := DeriveAttributesFromChecks(checks)
	if derived == nil {
		t.Fatal("expected DeriveAttributesFromChecks to return non-nil attributes")
	}
	if err := derived.Validate(); err != nil {
		t.Fatalf("derived attributes failed Validate(): %v (%+v)", err, derived)
	}
	if derived.RegistrationAgeDays == nil || *derived.RegistrationAgeDays != 14 ||
		derived.ShellISPSuspected == nil || !*derived.ShellISPSuspected ||
		derived.CymruASN != 9009 || len(derived.UpstreamASNs) != 2 ||
		derived.TunnelOverheadMS == nil || *derived.TunnelOverheadMS != 260 ||
		len(derived.MultiCDNColos) != 3 || derived.CloudProvider != "cloudflare" ||
		derived.ForumSpamFrequency == nil || *derived.ForumSpamFrequency != 3 ||
		derived.ScamalyticsScore == nil || *derived.ScamalyticsScore != 12 ||
		derived.NetflixRegion != "US" ||
		derived.EtsyStatus != "datadome_blocked" || derived.AppleStatus != "ready" ||
		derived.WalmartStatus != "px_blocked" || derived.PayPalStatus != "ready" ||
		derived.PlatformChecks["etsy"] != "datadome_blocked" {
		t.Fatalf("DeriveAttributesFromChecks missing expected Phase 2/3 fields: %+v", derived)
	}
}

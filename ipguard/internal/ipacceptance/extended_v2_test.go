package ipacceptance

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moltskin/ai-browser/ipguard/internal/store"
)

func TestIPAttributesCloneValidateMergeAndDeriveContract(t *testing.T) {
	var empty *IPAttributes
	if !empty.IsEmpty() || (&IPAttributes{}).IsEmpty() == false {
		t.Fatal("expected nil and zero IPAttributes to be empty")
	}

	orig := &IPAttributes{
		ASN:              7922,
		AnnouncedASN:     7922,
		AnnouncedOrg:     "COMCAST-7922",
		RPKIStatus:       "valid",
		PeeringDBType:    "Cable/DSL/ISP",
		SpamhausPBL:      boolPtr(true),
		RiskScore:        intPtr(12),
		SharedConnection: boolPtr(false),
		ProxyType:        "RES",
		EdgeColo:         "IAD",
		EdgeCountry:      "US",
		EdgeMismatch:     boolPtr(false),
		ClaudeWebStatus:  "allowed",
		ChatGPTWebStatus: "allowed",
		YouTubeStatus:    "allowed",
		ScholarStatus:    "allowed",
		PerplexityStatus: "allowed",
		TikTokStatus:     "allowed",
		AmazonStatus:     "allowed",
	}
	if orig.IsEmpty() {
		t.Fatal("populated IPAttributes reported empty")
	}
	if err := orig.Validate(); err != nil {
		t.Fatalf("valid IPAttributes rejected: %v", err)
	}
	cloned := orig.Clone()
	*cloned.SpamhausPBL = false
	*cloned.RiskScore = 99
	*cloned.SharedConnection = true
	*cloned.EdgeMismatch = true
	if !*orig.SpamhausPBL || *orig.RiskScore != 12 || *orig.SharedConnection || *orig.EdgeMismatch {
		t.Fatal("Clone shared pointer memory with original IPAttributes")
	}

	// Validate error cases
	for _, bad := range []*IPAttributes{
		{AnnouncedASN: -1},
		{RiskScore: intPtr(-1)},
		{RiskScore: intPtr(101)},
		{RPKIStatus: strings.Repeat("a", 161)},
		{ClaudeWebStatus: "bad\nline"},
		{EdgeColo: "bad\x00null"},
	} {
		if bad.Validate() == nil {
			t.Fatalf("expected invalid IPAttributes to fail Validate: %+v", bad)
		}
	}

	// PeeringDB -> ASNType -> DualISP derivation when ipapi.is is absent
	mergedISP := mergeIPAttributes(
		&IPAttributes{PeeringDBType: "Cable/DSL/ISP"},
		&IPAttributes{CompanyType: "isp"},
	)
	if mergedISP == nil || mergedISP.ASNType != "isp" || mergedISP.DualISP == nil || !*mergedISP.DualISP {
		t.Fatalf("expected PeeringDB Cable/DSL/ISP + company isp -> DualISP=true, got %+v", mergedISP)
	}
	mergedHosting := mergeIPAttributes(
		&IPAttributes{PeeringDBType: "Content"},
		&IPAttributes{CompanyType: "isp"},
	)
	if mergedHosting == nil || mergedHosting.ASNType != "hosting" || mergedHosting.DualISP == nil || *mergedHosting.DualISP {
		t.Fatalf("expected PeeringDB Content -> ASNType=hosting DualISP=false, got %+v", mergedHosting)
	}
	mergedEnt := mergeIPAttributes(&IPAttributes{PeeringDBType: "Enterprise"})
	if mergedEnt == nil || mergedEnt.ASNType != "business" {
		t.Fatalf("expected PeeringDB Enterprise -> business, got %+v", mergedEnt)
	}

	// DeriveAttributesFromChecks across all new tokens & reddit_browser precedence over reddit_netflix
	rScore := 18
	checks := []Check{
		{Name: "reddit_browser", Evidence: "reddit=allowed"},
		{Name: "reddit_netflix", Evidence: "reddit=blocked_network_policy netflix=native_unlocked"},
		{Name: "claude_web", Evidence: "claude_web=allowed"},
		{Name: "chatgpt_web", Evidence: "chatgpt_web=challenged"},
		{Name: "youtube_browser", Evidence: "youtube=allowed"},
		{Name: "google_scholar", Evidence: "scholar=allowed"},
		{Name: "perplexity_browser", Evidence: "perplexity=allowed"},
		{Name: "tiktok_browser", Evidence: "tiktok=region_restricted"},
		{Name: "amazon_browser", Evidence: "amazon=captcha"},
		{Name: "rdns_dnsbl", Evidence: "ptr=host.example ptr_class=residential_dynamic dnsbl=none pbl=true"},
		{Name: "rdap_bgp", Evidence: "whois_country=US geo_country=US native=true geofeed=false announced_asn=AS7922 rpki=valid"},
		{Name: "ipquery_peering", Evidence: "asn=AS7922 peeringdb=Cable/DSL/ISP"},
		{Name: "ip2location", Evidence: "proxy_type=RES usage_type=ISP"},
		{Name: "ipqs", Risk: &rScore, Evidence: "fraud_score=18 shared=true"},
		{Name: "claude_trace", Evidence: "ip=8.8.8.8 loc=US warp=off colo=HKG colo_country=HK edge_mismatch=true"},
	}
	derived := DeriveAttributesFromChecks(checks)
	if derived == nil {
		t.Fatal("DeriveAttributesFromChecks returned nil")
	}
	if derived.RedditStatus != "allowed" || derived.NetflixStatus != "native_unlocked" {
		t.Fatalf("reddit_browser did not override reddit_netflix: %+v", derived)
	}
	if derived.ClaudeWebStatus != "allowed" || derived.ChatGPTWebStatus != "challenged" ||
		derived.YouTubeStatus != "allowed" || derived.ScholarStatus != "allowed" ||
		derived.PerplexityStatus != "allowed" || derived.TikTokStatus != "region_restricted" ||
		derived.AmazonStatus != "captcha" {
		t.Fatalf("extended browser statuses wrong: %+v", derived)
	}
	if derived.SpamhausPBL == nil || !*derived.SpamhausPBL ||
		derived.AnnouncedASN != 7922 || derived.RPKIStatus != "valid" ||
		derived.PeeringDBType != "Cable/DSL/ISP" || derived.ASNType != "isp" ||
		derived.ProxyType != "RES" || derived.SharedConnection == nil || !*derived.SharedConnection ||
		derived.RiskScore == nil || *derived.RiskScore != 18 ||
		derived.EdgeColo != "HKG" || derived.EdgeCountry != "HK" || derived.EdgeMismatch == nil || !*derived.EdgeMismatch {
		t.Fatalf("derived network/risk/edge attributes wrong: %+v", derived)
	}
}

func TestNetflixMultiHopRedirectFollowAndCrossSiteProtection(t *testing.T) {
	proxyEp := Endpoint{Protocol: "socks5h", Host: "9.9.9.9", Port: 1080}

	// Case 1: Hop 1 302 -> /sg/title/70143836, Hop 2 returns 404 (proxy flagged on 2nd hop!)
	rFlagged := Runner{Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
		return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
			hdr := make(http.Header)
			switch {
			case req.URL.Hostname() == "www.reddit.com":
				return &http.Response{StatusCode: 200, Header: hdr, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			case req.URL.Path == "/title/80018499":
				return &http.Response{StatusCode: 200, Header: hdr, Body: io.NopCloser(strings.NewReader("ok"))}, nil
			case req.URL.Path == "/title/70143836":
				hdr.Set("Location", "https://www.netflix.com/sg/title/70143836")
				return &http.Response{StatusCode: 302, Header: hdr, Body: io.NopCloser(strings.NewReader(""))}, nil
			case req.URL.Path == "/sg/title/70143836":
				return &http.Response{StatusCode: 404, Header: hdr, Body: io.NopCloser(strings.NewReader("not found"))}, nil
			default:
				t.Fatalf("unexpected URL requested: %s", req.URL.String())
				return nil, nil
			}
		})}, nil
	}}
	c1, a1 := rFlagged.probeRedditNetflix(context.Background(), Work{Address: "8.8.8.8", Endpoint: proxyEp})
	if c1.State != "review" || a1 == nil || a1.NetflixStatus != "originals_only_proxy_flagged" {
		t.Fatalf("expected 2nd-hop 404 to be detected as originals_only_proxy_flagged, got check=%+v attrs=%+v", c1, a1)
	}

	// Case 2: Two regional hops (/title -> /sg/title -> /sg-en/title -> 200) -> native_unlocked
	rTwoHopOK := Runner{Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
		return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
			hdr := make(http.Header)
			switch req.URL.Path {
			case "/r/technology/about.json", "/title/80018499", "/sg-en/title/70143836":
				return &http.Response{StatusCode: 200, Header: hdr, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			case "/title/70143836":
				hdr.Set("Location", "/sg/title/70143836")
				return &http.Response{StatusCode: 301, Header: hdr, Body: io.NopCloser(strings.NewReader(""))}, nil
			case "/sg/title/70143836":
				hdr.Set("Location", "https://www.netflix.com/sg-en/title/70143836")
				return &http.Response{StatusCode: 307, Header: hdr, Body: io.NopCloser(strings.NewReader(""))}, nil
			default:
				t.Fatalf("unexpected path: %s", req.URL.Path)
				return nil, nil
			}
		})}, nil
	}}
	c2, a2 := rTwoHopOK.probeRedditNetflix(context.Background(), Work{Address: "8.8.8.8", Endpoint: proxyEp})
	if c2.State != "pass" || a2 == nil || a2.NetflixStatus != "native_unlocked" {
		t.Fatalf("expected 2-hop 200 to unlock natively, got check=%+v attrs=%+v", c2, a2)
	}

	// Case 3: Cross-site redirect MUST never be followed
	rCrossSite := Runner{Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
		return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.Hostname() != "www.netflix.com" {
				t.Fatalf("followed cross-site redirect to %s", req.URL.Hostname())
			}
			hdr := make(http.Header)
			hdr.Set("Location", "https://attacker.example/title/70143836")
			return &http.Response{StatusCode: 302, Header: hdr, Body: io.NopCloser(strings.NewReader(""))}, nil
		})}, nil
	}}
	ok, err := rCrossSite.probeNetflixTitle(context.Background(), proxyEp, "https://www.netflix.com/title/70143836")
	if err != nil || ok {
		t.Fatalf("expected cross-site redirect to return false without error, got ok=%v err=%v", ok, err)
	}
}

func TestSpamhausOpenResolverPBLAndParallelMultiDNSBL(t *testing.T) {
	// 1. PBL returns pass + SpamhausPBL=true + pbl=true in Evidence
	rPBL := Runner{
		DNSResolver: stubDNSResolver{
			ptrs:  map[string][]string{"73.15.20.1": {"c-73-15-20-1.hsd1.ca.comcast.net."}},
			hosts: map[string][]string{"1.20.15.73.zen.spamhaus.org": {"127.0.0.11"}},
		},
	}
	cPBL, aPBL := rPBL.probeRDNSDNSBL(context.Background(), Work{Address: "73.15.20.1"})
	if cPBL.State != "pass" || aPBL == nil || aPBL.SpamhausPBL == nil || !*aPBL.SpamhausPBL || !strings.Contains(cPBL.Evidence, "pbl=true") {
		t.Fatalf("expected SpamhausPBL=true on 127.0.0.11, got check=%+v attrs=%+v", cPBL, aPBL)
	}

	// 2. Open resolver error (127.255.255.254) is no answer: review, neither fail nor "not listed"
	rOpen := Runner{
		DNSResolver: stubDNSResolver{
			hosts: map[string][]string{"8.8.8.8.zen.spamhaus.org": {"127.255.255.254"}},
		},
	}
	cOpen, aOpen := rOpen.probeRDNSDNSBL(context.Background(), Work{Address: "8.8.8.8"})
	if cOpen.State != "review" || cOpen.Reason != "dnsbl_lookup_incomplete" || aOpen.DNSBLListed != nil || !strings.Contains(cOpen.Evidence, "spamhaus_query=open_resolver_refused") {
		t.Fatalf("open resolver error misclassified: check=%+v attrs=%+v", cOpen, aOpen)
	}

	// 3. Open-resolver-friendly DNSBLs (SpamCop, Barracuda, PSBL, s5h) flag listed IPs even when Spamhaus is refused
	rMulti := Runner{
		DNSResolver: stubDNSResolver{
			hosts: map[string][]string{
				"4.3.2.1.zen.spamhaus.org":       {"127.255.255.255"},
				"4.3.2.1.bl.spamcop.net":         {"127.0.0.2"},
				"4.3.2.1.b.barracudacentral.org": {"127.0.0.2"},
				"4.3.2.1.psbl.surriel.com":       {"127.0.0.2"},
				"4.3.2.1.all.s5h.net":            {"127.0.0.2"},
			},
		},
	}
	cMulti, aMulti := rMulti.probeRDNSDNSBL(context.Background(), Work{Address: "1.2.3.4"})
	if cMulti.State != "fail" || cMulti.Reason != "dnsbl_listed" || len(aMulti.DNSBLListed) != 4 {
		t.Fatalf("expected 4 open-resolver-friendly DNSBL hits, got check=%+v attrs=%+v", cMulti, aMulti)
	}
}

func TestRDAPMostSpecificSubnetAndRPKIValidation(t *testing.T) {
	r := Runner{
		Factory: func(p Endpoint, _ time.Duration) (*http.Client, error) {
			if p != (Endpoint{}) {
				t.Fatal("rdap_bgp must connect directly")
			}
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				var body string
				switch req.URL.Path {
				case "/data/whois/data.json":
					// Parent /8 is AU, Organisation has no inetnum and country US, most-specific /24 is SG
					body = `{"status":"ok","data":{"records":[` +
						`[{"key":"organisation","value":"ORG-PARENT"},{"key":"country","value":"US"}],` +
						`[{"key":"inetnum","value":"103.0.0.0 - 103.255.255.255"},{"key":"country","value":"AU"}],` +
						`[{"key":"inetnum","value":"103.227.167.0 - 103.227.167.255"},{"key":"country","value":"SG"}],` +
						`[{"key":"cidr","value":"103.227.0.0/16"},{"key":"country","value":"HK"}]` +
						`]}}`
				case "/data/prefix-overview/data.json":
					body = `{"status":"ok","data":{"resource":"103.227.167.0/24","asns":[{"asn":132203,"holder":"SINGTEL-AS-AP"}]}}`
				case "/data/rpki-validation/data.json":
					if req.URL.Query().Get("resource") != "132203" || req.URL.Query().Get("prefix") != "103.227.167.0/24" {
						t.Fatalf("unexpected rpki query: %s", req.URL.RawQuery)
					}
					body = `{"status":"ok","data":{"status":"valid"}}`
				default:
					t.Fatalf("unexpected RIPEstat path: %s", req.URL.Path)
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}, nil
		},
	}

	c, a, _ := r.probeRDAP(context.Background(), Work{Address: "103.227.167.34", CountryCode: "SG"}, "SG")
	if c.State != "pass" || a == nil || a.NativeIP == nil || !*a.NativeIP {
		t.Fatalf("most-specific /24 SG subnet was not chosen over parent AU/US/HK blocks: check=%+v attrs=%+v", c, a)
	}
	if a.AnnouncedASN != 132203 || a.AnnouncedOrg != "SINGTEL-AS-AP" || a.RPKIStatus != "valid" || a.ASNRoute != "103.227.167.0/24" {
		t.Fatalf("RPKI / prefix-overview fields missing: %+v", a)
	}
	if !strings.Contains(c.Evidence, "announced_asn=AS132203") || !strings.Contains(c.Evidence, "rpki=valid") {
		t.Fatalf("expected announced_asn and rpki in Evidence: %s", c.Evidence)
	}
}

func TestIPQueryPeeringIP2LocationAndIPQSProbes(t *testing.T) {
	secret2Loc := "secret_ip2loc_key_999"
	secretIPQS := "secret_ipqs_key_888"

	r := Runner{
		IP2LocationKey: secret2Loc,
		IPQSKey:        secretIPQS,
		Factory: func(p Endpoint, _ time.Duration) (*http.Client, error) {
			if p != (Endpoint{}) {
				t.Fatal("classifier probes must dial directly")
			}
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				var body string
				switch req.URL.Hostname() {
				case "api.ipquery.io":
					body = `{"ip":"73.15.20.1","isp":{"asn":"AS7922","org":"Comcast Cable","isp":"Comcast Cable"},"location":{"country_code":"US","city":"San Jose","timezone":"America/Los_Angeles"},"risk":{"is_mobile":false,"is_vpn":false,"is_tor":false,"is_proxy":false,"is_datacenter":false,"risk_score":10}}`
				case "www.peeringdb.com":
					body = `{"data":[{"info_type":"Cable/DSL/ISP"}]}`
				case "api.ip2location.io":
					if req.URL.Query().Get("key") != secret2Loc {
						t.Fatal("missing ip2location key")
					}
					body = `{"ip":"73.15.20.1","country_code":"US","city_name":"San Jose","asn":"7922","as":"Comcast Cable","is_proxy":false,"proxy_type":"-","usage_type":"ISP","fraud_score":8}`
				case "ipqualityscore.com":
					if !strings.Contains(req.URL.Path, secretIPQS) {
						t.Fatal("missing ipqs key")
					}
					body = `{"success":true,"fraud_score":15,"country_code":"US","city":"San Jose","timezone":"America/Los_Angeles","ASN":7922,"ISP":"Comcast Cable","proxy":false,"vpn":false,"tor":false,"recent_abuse":false,"shared_connection":true,"mobile":false}`
				default:
					t.Fatalf("unexpected host: %s", req.URL.Hostname())
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}, nil
		},
	}

	w := Work{Address: "73.15.20.1", CountryCode: "US"}
	c1, a1 := r.probeIPQueryPeering(context.Background(), w)
	if c1.State != "pass" || a1 == nil || a1.PeeringDBType != "Cable/DSL/ISP" || a1.ASNType != "isp" || a1.CompanyType != "isp" {
		t.Fatalf("probeIPQueryPeering unexpected: check=%+v attrs=%+v", c1, a1)
	}
	mergedNoKey := mergeIPAttributes(a1)
	if mergedNoKey.DualISP == nil || !*mergedNoKey.DualISP {
		t.Fatalf("expected DualISP=true without ipapi.is key via IPQuery+PeeringDB, got %+v", mergedNoKey)
	}

	c2, a2 := r.probeIP2Location(context.Background(), w)
	if c2.State != "pass" || a2 == nil || a2.UsageType != "ISP" || c2.Risk == nil || *c2.Risk != 8 {
		t.Fatalf("probeIP2Location unexpected: check=%+v attrs=%+v", c2, a2)
	}
	if strings.Contains(c2.Evidence, secret2Loc) {
		t.Fatal("ip2location leaked API key in Evidence")
	}

	c3, a3 := r.probeIPQS(context.Background(), w)
	if c3.State != "pass" || a3 == nil || a3.SharedConnection == nil || !*a3.SharedConnection || c3.Risk == nil || *c3.Risk != 15 {
		t.Fatalf("probeIPQS unexpected: check=%+v attrs=%+v", c3, a3)
	}
	if strings.Contains(c3.Evidence, secretIPQS) {
		t.Fatal("ipqs leaked API key in Evidence")
	}

	if err := ValidateResult(Result{Checks: []Check{c1, c2, c3}, Attributes: mergeIPAttributes(a3, a2, a1)}, time.Now()); err != nil {
		t.Fatalf("ValidateResult rejected new probes: %v", err)
	}
}

func TestCloudflareEdgeColoContinentMismatch(t *testing.T) {
	if len(cloudflareColoCountry) < 120 {
		t.Fatalf("expected >=120 Cloudflare IATA colos, got %d", len(cloudflareColoCountry))
	}
	proxyEp := Endpoint{Protocol: "socks5h", Host: "9.9.9.9", Port: 1080}

	cases := []struct {
		colo, loc    string
		wantCountry  string
		wantMismatch bool
	}{
		{"SJC", "US", "US", false},
		{"AMS", "DE", "NL", false}, // intra-Europe Anycast
		{"SIN", "MY", "SG", false}, // intra-Asia Anycast
		{"MRS", "EG", "FR", false}, // Mediterranean subsea cable Anycast overflow
		{"MIA", "CO", "US", false}, // Northern South America -> Miami Anycast overflow
		{"HKG", "US", "HK", true},  // US GeoIP routed into Hong Kong edge -> mismatch!
		{"SIN", "US", "SG", true},  // US GeoIP routed into Singapore edge -> mismatch!
		{"NRT", "GB", "JP", true},  // UK GeoIP routed into Tokyo edge -> mismatch!
	}

	for _, tc := range cases {
		r := Runner{Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(_ *http.Request) (*http.Response, error) {
				trace := "ip=8.8.8.8\nloc=" + tc.loc + "\ncolo=" + tc.colo + "\nwarp=off\ntls=TLSv1.3\nhttp=http/2\n"
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(trace))}, nil
			})}, nil
		}}
		c, a := r.probeClaudeTrace(context.Background(), Work{Address: "8.8.8.8", Endpoint: proxyEp})
		if c.State != "pass" || a == nil || a.EdgeColo != tc.colo || a.EdgeCountry != tc.wantCountry || a.EdgeMismatch == nil || *a.EdgeMismatch != tc.wantMismatch {
			t.Fatalf("colo=%s loc=%s: got check=%+v attrs=%+v, want country=%s mismatch=%v", tc.colo, tc.loc, c, a, tc.wantCountry, tc.wantMismatch)
		}
	}
}

func TestExtendedBrowserChildHelper(t *testing.T) {
	mode := os.Args[len(os.Args)-1]
	if mode != "extended-browser-13-checks" && mode != "browser-stderr-fail" {
		return
	}
	var payload Work
	_ = json.NewDecoder(os.Stdin).Decode(&payload)

	// Write >8KB of noisy stderr including a sensitive password, bearer token, and CF Access credentials to test bounded 4KB truncation + redaction.
	_, _ = os.Stderr.WriteString("warn proxy=socks5://user:superSecretPass123@9.9.9.9:1080 auth=Bearer tok_abc123456 cf_id=cf_access_id_secret99 cf_sec=cf_access_secret_val88 " + strings.Repeat("X", 8192) + "\n")
	if mode == "browser-stderr-fail" {
		os.Exit(9)
	}

	now := time.Now().UTC()
	envSignals := make([]EnvironmentSignal, 0, len(environmentSignals))
	for _, s := range environmentSignals {
		envSignals = append(envSignals, EnvironmentSignal{Name: s, State: "pass"})
	}
	res := BrowserResult{
		Checks: []Check{
			{Name: "google_browser", State: "pass", SearchResults: 6, CheckedAt: now},
			{Name: "google_region", State: "pass", CountryCode: "US", CheckedAt: now},
			{
				Name:      "iprisk_environment",
				State:     "pass",
				CheckedAt: now,
				Environment: &BrowserEnvironment{
					TargetIP: "8.8.8.8",
					ExitIP:   "8.8.8.8",
					PageURL:  environmentPageURL,
					Timezone: "America/New_York",
					Language: "en-US",
					Signals:  envSignals,
				},
			},
			{
				Name:      "stripe_checkout",
				State:     "pass",
				CheckedAt: now,
				Checkout:  &CheckoutEvidence{Origin: "https://js.stripe.com", PaymentFormReady: true, CardFieldsReady: true, TestMode: true},
			},
			{Name: "claude_web", State: "pass", CheckedAt: now, Evidence: "claude_web=allowed"},
			{Name: "chatgpt_web", State: "pass", CheckedAt: now, Evidence: "chatgpt_web=allowed"},
			{Name: "youtube_browser", State: "pass", CheckedAt: now, Evidence: "youtube=allowed"},
			{Name: "google_scholar", State: "pass", CheckedAt: now, Evidence: "scholar=allowed"},
			{Name: "reddit_browser", State: "pass", CheckedAt: now, Evidence: "reddit=allowed"},
			{Name: "perplexity_browser", State: "pass", CheckedAt: now, Evidence: "perplexity=allowed"},
			{Name: "tiktok_browser", State: "review", Reason: "tiktok_challenge", CheckedAt: now, Evidence: "tiktok=challenged"},
			{Name: "amazon_browser", State: "pass", CheckedAt: now, Evidence: "amazon=allowed"},
			{Name: "gemini_browser", State: "pass", CheckedAt: now, Evidence: "gemini=ready"},
			{Name: "github_browser", State: "pass", CheckedAt: now, Evidence: "github=ready"},
			{Name: "x_browser", State: "pass", CheckedAt: now, Evidence: "x=ready"},
			{Name: "instagram_browser", State: "pass", CheckedAt: now, Evidence: "instagram=ready"},
			{Name: "ipinfo_cv_claude", State: "review", Reason: "ipinfo_cv_verification_pending", CheckedAt: now, Evidence: "ipinfo_cv=unverified ip=165.49.237.71"},
			{Name: "cleanip_claude", State: "review", Reason: "cleanip_attention", CheckedAt: now, Evidence: "cleanip=attention score=100 coverage=80"},
			{Name: "etsy_datadome", State: "pass", CheckedAt: now, Evidence: "etsy=ready"},
			{Name: "apple_akamai", State: "pass", CheckedAt: now, Evidence: "apple=ready"},
			{Name: "walmart_human", State: "pass", CheckedAt: now, Evidence: "walmart=ready"},
			{Name: "paypal_browser", State: "pass", CheckedAt: now, Evidence: "paypal=ready"},
			{Name: "shopify_browser", State: "pass", CheckedAt: now, Evidence: "shopify=ready"},
		},
	}
	// Attach all 22 allowed screenshots
	for _, spec := range BrowserCheckSpecs() {
		if spec.ArtifactAllowed {
			res.Artifacts = append(res.Artifacts, testArtifact(t, spec.Name))
		}
	}
	out := json.NewEncoder(os.Stdout)
	for _, c := range res.Checks {
		_ = out.Encode(map[string]any{"check": c})
	}
	for _, a := range res.Artifacts {
		_ = out.Encode(map[string]any{"artifact": a})
	}
	os.Exit(0)
}

func TestBrowserExtendedChecksBridgeAllowlistFirstPartyEnvAndStderrSanitization(t *testing.T) {
	// 1. Bridge allowlist allows all 17 extended platforms + multi-WAF challenge hosts + international Google ccTLDs and blocks spoofing/private hosts.
	for _, allowed := range []string{
		"challenges.cloudflare.com", "one.one.one.one",
		"www.google.com.vn", "www.google.ie", "consent.google.com.tr", "consent.google.co.jp",
		"claude.ai", "www.anthropic.com",
		"chatgpt.com", "cdn.oaistatic.com", "files.oaiusercontent.com", "openai.com", "auth.openai.com", "chat.openai.com",
		"www.youtube.com", "i.ytimg.com", "rr1.googlevideo.com", "yt3.ggpht.com",
		"scholar.google.com",
		"www.reddit.com", "v.redd.it", "www.redditstatic.com", "styles.redditmedia.com",
		"www.perplexity.ai", "pplx.ai", "cdn.pplx.ai",
		"www.tiktok.com", "sf16.tiktokcdn.com", "p16.tiktokcdn-us.com", "sf16.ttwstatic.com",
		"www.amazon.com", "images-na.ssl-images-amazon.com", "m.media-amazon.com",
		"gemini.google.com", "github.com", "github.githubassets.com",
		"x.com", "abs.twimg.com", "www.instagram.com", "static.cdninstagram.com",
		"ipinfo.cv", "api.cleanip.io", "static.cleanipcdn.com", "claudeusercontent.com", "www.etsy.com", "geo.captcha-delivery.com", "js.datadome.co",
		"www.apple.com", "store.storeimages.cdn-apple.com",
		"www.walmart.com", "client.px-cloud.net", "www.paypal.com", "www.paypalobjects.com",
		"www.shopify.com", "accounts.shopify.com", "cdn.shopify.com", "shopifycdn.com", "hcaptcha.com",
		"client-api.arkoselabs.com",
	} {
		if !browserHost(allowed) {
			t.Fatalf("expected browserHost to allow %s", allowed)
		}
	}
	for _, blocked := range []string{
		"localhost", "127.0.0.1", "10.0.0.1", "192.168.1.1",
		"claude.ai.evil.invalid", "fakechatgpt.com", "fakeopenai.com", "pplx.ai.evil.invalid", "evilamazon.com", "evilshopify.com",
	} {
		if browserHost(blocked) {
			t.Fatalf("expected browserHost to block %s ", blocked)
		}
	}

	// 2. Only the public scan page is accepted as the source of an environment result
	validEnv := BrowserEnvironment{
		TargetIP: "8.8.8.8",
		ExitIP:   "8.8.8.8",
		PageURL:  environmentPageURL,
		Signals: []EnvironmentSignal{
			{Name: "routing", State: "pass"}, {Name: "webrtc", State: "pass"},
			{Name: "dns", State: "pass"}, {Name: "timezone", State: "pass"},
			{Name: "language", State: "pass"}, {Name: "browser", State: "pass"},
		},
	}
	if err := validEnv.Validate(); err != nil {
		t.Fatalf("expected the scan page to validate: %v", err)
	}
	for _, badURL := range []string{
		"", "http://iprisk.top/env", "https://iprisk.top/env?x=1", "https://iprisk.top.evil.example/env",
	} {
		bad := validEnv
		bad.PageURL = badURL
		if bad.Validate() == nil {
			t.Fatalf("expected invalid PageURL %s to be rejected", badURL)
		}
	}

	// 3. Subprocess stderr bounded 4KB + credential sanitization on failure (never enters Evidence!)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	rFail := Runner{
		BrowserCommand: []string{executable, "-test.run=^TestExtendedBrowserChildHelper$", "--", "browser-stderr-fail"},
		IPQSKey:        "cf_access_id_secret99",
		ScamalyticsKey: "cf_access_secret_val88",
	}
	failRes := rFail.browser(context.Background(), Work{
		Address:  "8.8.8.8",
		Endpoint: Endpoint{Protocol: "socks5h", Host: "9.9.9.9", Port: 1080, Username: "user", Password: "superSecretPass123"},
	})
	for _, ch := range failRes.Checks {
		if ch.Evidence != "" || ch.Reason != "browser_process_failed" {
			t.Fatalf("failed browser check leaked stderr or wrong reason: %+v", ch)
		}
	}
	logged := logBuf.String()
	for _, secret := range []string{"superSecretPass123", "tok_abc123456", "cf_access_id_secret99", "cf_access_secret_val88"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("stderr log leaked secret %q: %s", secret, logged)
		}
	}
	if len(logged) > 4500 {
		t.Fatalf("stderr log was not bounded to 4KB: len=%d", len(logged))
	}

	// 4. Full Runner.Execute with 13 browser checks + 12 screenshots + reddit_browser overriding HTTP reddit_netflix 403
	rFull := Runner{
		EnableExtendedProbes: true,
		IPAPIIsKey:           "is-key",
		ProxyCheckKey:        "pc-key",
		IPOKPauseReason:      "paused",
		BrowserCommand:       []string{executable, "-test.run=^TestExtendedBrowserChildHelper$", "--", "extended-browser-13-checks"},
		DNSResolver:          stubDNSResolver{},
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				status, body := 200, `{}`
				switch req.URL.Hostname() {
				case "api.ipify.org":
					body = `{"ip":"8.8.8.8"}`
				case "api.ipapi.is":
					body = `{"ip":"8.8.8.8","is_proxy":false,"is_datacenter":false,"is_vpn":false,"is_tor":false,"location":{"country_code":"US","city":"New York","timezone":"America/New_York"}}`
				case "proxycheck.io":
					body = `{"status":"ok","8.8.8.8":{"detections":{"proxy":false,"hosting":false,"vpn":false,"tor":false,"risk":0},"location":{"country_code":"US","city_name":"New York","timezone":"America/New_York"}}}`
				case "ipwho.is":
					body = `{"success":true,"ip":"8.8.8.8","country_code":"US","city":"New York","timezone":{"id":"America/New_York"}}`
				case "api.stripe.com", "internetdb.shodan.io":
					status = 404
				case "www.reddit.com":
					// Simulate Go TLS false-negative 403 that reddit_browser ("allowed") must override!
					status = 403
				case "www.netflix.com":
					status = 200
				case "claude.ai", "chatgpt.com":
					body = "ip=8.8.8.8\nloc=US\ncolo=IAD\nwarp=off\n"
				case "ios.chat.openai.com":
					body = `{"status":"normal"}`
				case "api.ipquery.io":
					body = `{"ip":"8.8.8.8","isp":{"asn":"AS7922","org":"Comcast"},"location":{"country_code":"US"},"risk":{"is_proxy":false,"is_datacenter":false,"risk_score":0}}`
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}, nil
		},
	}

	res, arts := rFull.Execute(context.Background(), Work{
		Address:     "8.8.8.8",
		CountryCode: "US",
		Profile:     Profile,
		Endpoint:    Endpoint{Protocol: "socks5h", Host: "9.9.9.9", Port: 1080},
	})
	if len(arts) != 22 {
		t.Fatalf("expected 22 browser artifacts, got %d", len(arts))
	}
	if res.Attributes == nil || res.Attributes.RedditStatus != "allowed" || res.Attributes.ClaudeWebStatus != "allowed" || res.Attributes.TikTokStatus != "challenged" || res.Attributes.AmazonStatus != "allowed" || res.Attributes.EtsyStatus != "ready" || res.Attributes.AppleStatus != "ready" || res.Attributes.WalmartStatus != "ready" || res.Attributes.PayPalStatus != "ready" || res.Attributes.ShopifyStatus != "ready" {
		t.Fatalf("expected browser attributes merged and reddit_browser overriding HTTP 403, got %+v", res.Attributes)
	}

	// Verify Service.Complete + Service.Artifact accepts and serves all 22 screenshots
	ctx := context.Background()
	svc := newTestService(t)
	it := testItem("8.8.8.8")
	it.CountryCode = "US"
	if _, err := svc.Import(ctx, []ImportItem{it}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "ext-browser-22"}, 1); err != nil {
		t.Fatal(err)
	}
	work, err := svc.Claim(ctx)
	if err != nil || work == nil {
		t.Fatalf("claim failed: %v", err)
	}
	if err := svc.Complete(ctx, work.RunID, work.Lease, res, arts); err != nil {
		t.Fatalf("Complete rejected 23 browser checks / 22 artifacts: %v", err)
	}
	for _, name := range []string{"google_browser", "iprisk_environment", "claude_web", "chatgpt_web", "amazon_browser", "etsy_datadome", "apple_akamai", "walmart_human", "paypal_browser", "shopify_browser"} {
		pngBytes, hash, err := svc.Artifact(ctx, work.RunID, name)
		if err != nil || len(pngBytes) == 0 || hash == "" {
			t.Fatalf("failed to load stored artifact %s: err=%v", name, err)
		}
	}
	if _, _, err := svc.Artifact(ctx, work.RunID, "google_region"); err != ErrInvalid {
		t.Fatalf("expected google_region artifact name to remain disallowed, got %v", err)
	}
}

func TestSQLiteConcurrentClaimAndJoinedBatchRecentList(t *testing.T) {
	t.Setenv("IPGUARD_MAX_CONCURRENT_RUNS", "2")
	db, err := store.Open(filepath.Join(t.TempDir(), "conc.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cipher, err := NewAESGCMCipher("test-encryption-key")
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(db)
	svc.Cipher = cipher
	svc.FingerprintKey = "0123456789abcdef0123456789abcdef"
	svc.WorkerToken = "worker-token-0123456789abcdef0123456789"
	if svc.MaxConcurrentRuns != 2 {
		t.Fatalf("expected NewService to read IPGUARD_MAX_CONCURRENT_RUNS=2, got %d", svc.MaxConcurrentRuns)
	}

	ctx := context.Background()
	items := []ImportItem{testItem("8.8.8.8"), testItem("8.8.9.9"), testItem("9.9.9.9")}
	if _, err := svc.Import(ctx, items); err != nil {
		t.Fatal(err)
	}
	batch, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8", "8.8.9.9", "9.9.9.9"}, IdempotencyKey: "conc-b1"}, 1)
	if err != nil || len(batch.Runs) != 3 {
		t.Fatalf("create failed: %+v %v", batch, err)
	}

	w1, err := svc.Claim(ctx)
	if err != nil || w1 == nil {
		t.Fatalf("claim 1 failed: %v", err)
	}
	w2, err := svc.Claim(ctx)
	if err != nil || w2 == nil || w2.RunID == w1.RunID {
		t.Fatalf("claim 2 failed under MaxConcurrentRuns=2: w1=%+v w2=%+v err=%v", w1, w2, err)
	}
	w3, err := svc.Claim(ctx)
	if err != nil || w3 != nil {
		t.Fatalf("claim 3 should be blocked at MaxConcurrentRuns=2, got %+v %v", w3, err)
	}

	// Complete w1, add Decision, then verify Batch / Recent / History single LEFT JOIN returns Current + Decision accurately.
	resForW1 := goodResult()
	for i := range resForW1.Checks {
		if resForW1.Checks[i].ExitIP == "8.8.8.8" {
			resForW1.Checks[i].ExitIP = w1.Address
		}
		if resForW1.Checks[i].Report != nil {
			resForW1.Checks[i].Report.TargetIP = w1.Address
		}
		if resForW1.Checks[i].Environment != nil {
			resForW1.Checks[i].Environment.TargetIP = w1.Address
			resForW1.Checks[i].Environment.ExitIP = w1.Address
		}
	}
	arts := []Artifact{testArtifact(t, "google_browser"), testArtifact(t, "stripe_checkout")}
	if err := svc.Complete(ctx, w1.RunID, w1.Lease, resForW1, arts); err != nil {
		t.Fatalf("complete w1: %v", err)
	}
	if _, err := svc.Decide(ctx, w1.RunID, DecisionRequest{Decision: "accepted", Note: "verified residential"}, 7); err != nil {
		t.Fatalf("decide w1: %v", err)
	}

	loadedBatch, err := svc.Batch(ctx, batch.ID)
	if err != nil || len(loadedBatch.Runs) != 3 {
		t.Fatalf("Batch LEFT JOIN failed: %+v %v", loadedBatch, err)
	}
	recent, err := svc.Recent(ctx, nil)
	if err != nil || len(recent) != 3 {
		t.Fatalf("Recent LEFT JOIN failed: %+v %v", recent, err)
	}
	var sawCompleted bool
	for _, r := range recent {
		if r.ID == w1.RunID {
			sawCompleted = true
			if !r.Current || r.Decision == nil || r.Decision.Decision != "accepted" || r.Decision.ActorID != 7 {
				t.Fatalf("joined run missing Current or Decision: %+v (decision=%+v)", r, r.Decision)
			}
		}
	}
	if !sawCompleted {
		t.Fatal("completed run missing from Recent")
	}

	// Re-import w1's address with a new endpoint and verify LEFT JOIN marks old run Current=false.
	updated := testItem(w1.Address)
	updated.Endpoint.Port = 2080
	if _, err := svc.Import(ctx, []ImportItem{updated}); err != nil {
		t.Fatal(err)
	}
	hist, err := svc.History(ctx, w1.Address)
	if err != nil || len(hist) != 1 || hist[0].Current {
		t.Fatalf("expected old run Current=false after endpoint change, got %+v %v", hist, err)
	}
}

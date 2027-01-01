package ipacceptance

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/moltskin/ai-browser/ipguard/internal/pkg/httpclient"
)

type stubDNSResolver struct {
	ptrs  map[string][]string
	hosts map[string][]string
}

func (s stubDNSResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if v, ok := s.ptrs[addr]; ok && len(v) > 0 {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func (s stubDNSResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if v, ok := s.hosts[strings.ToLower(host)]; ok && len(v) > 0 {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func TestRDAPBGPDetectsNativeBroadcastAndGeofeed(t *testing.T) {
	makeRunner := func(country, remark string) Runner {
		return Runner{
			Factory: func(p Endpoint, _ time.Duration) (*http.Client, error) {
				if p != (Endpoint{}) {
					t.Fatalf("rdap_bgp should query directly, got endpoint %+v", p)
				}
				return &http.Client{Transport: acceptanceTransport(func(_ *http.Request) (*http.Response, error) {
					body := `{"status":"ok","data":{"records":[[{"key":"country","value":"` + country + `"},{"key":"remarks","value":"` + remark + `"}]],"irr_records":[[{"key":"route","value":"8.8.8.0/24"}]]}}`
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
				})}, nil
			},
		}
	}

	// Native IP without custom geofeed -> pass
	r1 := makeRunner("SG", "regular allocation")
	c1, a1, _ := r1.probeRDAP(context.Background(), Work{Address: "8.8.8.8", CountryCode: "SG"}, "SG")
	if c1.State != "pass" || a1 == nil || a1.NativeIP == nil || !*a1.NativeIP || a1.GeofeedPresent == nil || *a1.GeofeedPresent || a1.ASNRoute != "8.8.8.0/24" {
		t.Fatalf("expected native pass, got check=%+v attrs=%+v", c1, a1)
	}

	// Broadcast IP (WHOIS US vs GeoIP SG) -> review broadcast_ip_detected
	r2 := makeRunner("US", "regular allocation")
	c2, a2, _ := r2.probeRDAP(context.Background(), Work{Address: "8.8.8.8", CountryCode: "SG"}, "SG")
	if c2.State != "review" || c2.Reason != "broadcast_ip_detected" || a2 == nil || a2.NativeIP == nil || *a2.NativeIP {
		t.Fatalf("expected broadcast review, got check=%+v attrs=%+v", c2, a2)
	}

	// Custom geofeed remark -> review custom_geofeed_declared
	r3 := makeRunner("SG", "Geofeed: https://isp.example/geofeed.csv")
	c3, a3, _ := r3.probeRDAP(context.Background(), Work{Address: "8.8.8.8", CountryCode: "SG"}, "SG")
	if c3.State != "review" || c3.Reason != "custom_geofeed_declared" || a3 == nil || a3.GeofeedPresent == nil || !*a3.GeofeedPresent {
		t.Fatalf("expected custom_geofeed_declared review, got check=%+v attrs=%+v", c3, a3)
	}
}

func TestShodanPortsClassifiesCleanServerAndProxyExposures(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		body      string
		wantState string
		wantRsn   string
		wantPorts int
	}{
		{"404_clean", 404, `{"detail":"No information available"}`, "pass", "", 0},
		{"200_empty", 200, `{"ip":"8.8.8.8","ports":[],"tags":[]}`, "pass", "", 0},
		{"200_server_ports", 200, `{"ip":"8.8.8.8","ports":[443,80],"tags":["cloud"]}`, "review", "exposed_server_ports", 2},
		{"200_proxy_port", 200, `{"ip":"8.8.8.8","ports":[1080,443],"tags":[]}`, "fail", "exposed_proxy_service", 2},
		{"200_vpn_tag", 200, `{"ip":"8.8.8.8","ports":[443],"tags":["VPN"]}`, "fail", "exposed_proxy_service", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Runner{Factory: func(p Endpoint, _ time.Duration) (*http.Client, error) {
				if p != (Endpoint{}) {
					t.Fatal("shodan_ports must use direct endpoint")
				}
				return &http.Client{Transport: acceptanceTransport(func(_ *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body))}, nil
				})}, nil
			}}
			c, a := r.probeShodan(context.Background(), Work{Address: "8.8.8.8"})
			if c.State != tc.wantState || c.Reason != tc.wantRsn {
				t.Fatalf("got state=%s reason=%s, want %s/%s", c.State, c.Reason, tc.wantState, tc.wantRsn)
			}
			if a == nil || a.OpenPorts == nil || len(a.OpenPorts) != tc.wantPorts {
				t.Fatalf("unexpected open ports: %+v", a)
			}
		})
	}
}

func TestRDNSDNSBLIgnoresSpamhausPBLAndFlagsSBLAndDroneBL(t *testing.T) {
	// Residential IP listed only in Spamhaus PBL (127.0.0.10 / 127.0.0.11) MUST pass!
	rClean := Runner{
		DNSResolver: stubDNSResolver{
			ptrs: map[string][]string{"73.15.20.1": {"c-73-15-20-1.hsd1.ca.comcast.net."}},
			hosts: map[string][]string{
				"1.20.15.73.zen.spamhaus.org": {"127.0.0.10", "127.0.0.11"},
			},
		},
	}
	c, a := rClean.probeRDNSDNSBL(context.Background(), Work{Address: "73.15.20.1"})
	if c.State != "pass" || a == nil || a.PTRClass != "residential_dynamic" || len(a.DNSBLListed) != 0 {
		t.Fatalf("Spamhaus PBL falsely failed residential IP: check=%+v attrs=%+v", c, a)
	}

	// Hosting IP listed in Spamhaus XBL (127.0.0.4) and DroneBL (127.0.0.8) MUST fail!
	rListed := Runner{
		DNSResolver: stubDNSResolver{
			ptrs: map[string][]string{"54.1.2.3": {"ec2-54-1-2-3.compute-1.amazonaws.com."}},
			hosts: map[string][]string{
				"3.2.1.54.zen.spamhaus.org":  {"127.0.0.4"},
				"3.2.1.54.dnsbl.dronebl.org": {"127.0.0.8"},
			},
		},
	}
	c2, a2 := rListed.probeRDNSDNSBL(context.Background(), Work{Address: "54.1.2.3"})
	if c2.State != "fail" || c2.Reason != "dnsbl_listed" || a2 == nil || a2.PTRClass != "hosting_static" || len(a2.DNSBLListed) != 2 {
		t.Fatalf("expected SBL/DroneBL fail, got check=%+v attrs=%+v", c2, a2)
	}

	if classifyPTR("") != "empty" || classifyPTR("dns.google") != "custom" {
		t.Fatal("PTR classification failed for empty or custom")
	}
}

func TestClaudeTraceAndOpenAIReachAndRedditNetflixProbes(t *testing.T) {
	proxyEp := Endpoint{Protocol: "socks5", Host: "9.9.9.9", Port: 1080}

	// Claude trace: supported, unsupported (CN), warp, exit mismatch
	for _, tc := range []struct {
		name, trace, wantState, wantReason, wantLoc string
	}{
		{"supported_sg", "ip=8.8.8.8\nloc=SG\nwarp=off\ntls=TLSv1.3\nhttp=http/2\n", "pass", "", "SG"},
		{"unsupported_cn", "ip=8.8.8.8\nloc=CN\nwarp=off\ntls=TLSv1.3\nhttp=http/2\n", "fail", "claude_region_unsupported", "CN"},
		{"warp_on", "ip=8.8.8.8\nloc=US\nwarp=on\ntls=TLSv1.3\nhttp=http/2\n", "fail", "cloudflare_warp_detected", "US"},
		{"exit_changed", "ip=1.1.1.1\nloc=US\nwarp=off\ntls=TLSv1.3\nhttp=http/2\n", "fail", "exit_changed", "US"},
	} {
		t.Run("claude_"+tc.name, func(t *testing.T) {
			r := Runner{Factory: func(p Endpoint, _ time.Duration) (*http.Client, error) {
				if p != proxyEp {
					t.Fatal("claude_trace must dial through candidate proxy")
				}
				return &http.Client{Transport: acceptanceTransport(func(_ *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.trace))}, nil
				})}, nil
			}}
			c, a := r.probeClaudeTrace(context.Background(), Work{Address: "8.8.8.8", Endpoint: proxyEp})
			if c.State != tc.wantState || c.Reason != tc.wantReason || a == nil || a.ClaudeRegion != tc.wantLoc {
				t.Fatalf("claude_trace got check=%+v attrs=%+v", c, a)
			}
		})
	}

	// OpenAI reach: unlocked vs 403 blocked
	for _, tc := range []struct {
		apiStatus                  int
		apiBody, wantState, wantOA string
	}{
		{200, `{"status":"normal"}`, "pass", "unlocked"},
		{403, `{"error":{"code":"unsupported_country_region_territory"}}`, "review", "blocked"},
	} {
		r := Runner{Factory: func(p Endpoint, _ time.Duration) (*http.Client, error) {
			if p != proxyEp {
				t.Fatal("openai_reach must dial through candidate proxy")
			}
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Hostname() == "chatgpt.com" {
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ip=8.8.8.8\nloc=US\nwarp=off\n"))}, nil
				}
				return &http.Response{StatusCode: tc.apiStatus, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.apiBody))}, nil
			})}, nil
		}}
		c, a := r.probeOpenAIReach(context.Background(), Work{Address: "8.8.8.8", Endpoint: proxyEp})
		if c.State != tc.wantState || a == nil || a.OpenAIStatus != tc.wantOA {
			t.Fatalf("openai_reach got check=%+v attrs=%+v", c, a)
		}
	}

	// Reddit & Netflix: native unlocked vs originals-only proxy flagged
	for _, tc := range []struct {
		redditCode, origCode, licCode int
		licLocation                   string
		wantState, wantReddit, wantNF string
	}{
		{200, 200, 302, "https://www.netflix.com/sg/title/70143836", "pass", "allowed", "native_unlocked"},
		{200, 200, 302, "https://www.netflix.com/notfound?q=70143836", "review", "allowed", "originals_only_proxy_flagged"},
		{403, 404, 404, "", "review", "blocked_network_policy", "blocked"},
	} {
		r := Runner{Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				hdr := make(http.Header)
				status := 200
				switch {
				case req.URL.Hostname() == "www.reddit.com":
					status = tc.redditCode
				case strings.HasSuffix(req.URL.Path, "/80018499"):
					status = tc.origCode
				case strings.HasSuffix(req.URL.Path, "/70143836"):
					status = tc.licCode
					if tc.licLocation != "" {
						hdr.Set("Location", tc.licLocation)
					}
				}
				return &http.Response{StatusCode: status, Header: hdr, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			})}, nil
		}}
		c, a := r.probeRedditNetflix(context.Background(), Work{Address: "8.8.8.8", Endpoint: proxyEp})
		if c.State != tc.wantState || a == nil || a.RedditStatus != tc.wantReddit || a.NetflixStatus != tc.wantNF {
			t.Fatalf("reddit_netflix got check=%+v attrs=%+v", c, a)
		}
	}
}

func TestFullExecuteAggregatesExtendedAttributesConcurrentlyAndPreserves14CheckScore(t *testing.T) {
	var mu sync.Mutex
	seenHosts := map[string]int{}

	r := Runner{
		EnableExtendedProbes: true,
		IPAPIIsKey:           "is-key",
		ProxyCheckKey:        "pc-key",
		AbuseIPDBKey:         "abuse-key",
		IPInfoToken:          "ipinfo-token",
		IPOKPauseReason:      "paused",
		DNSResolver: stubDNSResolver{
			ptrs:  map[string][]string{"8.8.8.8": {"c-8-8-8-8.hsd1.ca.comcast.net."}},
			hosts: map[string][]string{"8.8.8.8.zen.spamhaus.org": {"127.0.0.10"}},
		},
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				mu.Lock()
				seenHosts[req.URL.Hostname()]++
				mu.Unlock()
				status, body := 200, `{}`
				switch req.URL.Hostname() {
				case "api.ipify.org":
					body = `{"ip":"8.8.8.8"}`
				case "api.ipapi.is":
					body = `{"ip":"8.8.8.8","is_mobile":false,"is_crawler":false,"is_proxy":false,"is_datacenter":false,"is_vpn":false,"is_tor":false,"is_abuser":false,"asn":{"asn":7922,"org":"Comcast Cable","type":"isp","country":"us","route":"8.8.8.0/24","abuser_score":"0.0004 (Very Low)"},"company":{"name":"Comcast Cable","type":"isp","abuser_score":"0.0005 (Very Low)"},"location":{"country_code":"US","city":"New York","timezone":"America/New_York"}}`
				case "proxycheck.io":
					body = `{"status":"ok","8.8.8.8":{"detections":{"proxy":false,"hosting":false,"vpn":false,"tor":false,"anonymous":false,"compromised":false,"scraper":false,"risk":0},"location":{"country_code":"US","city_name":"New York","timezone":"America/New_York"}}}`
				case "ipwho.is":
					body = `{"success":true,"ip":"8.8.8.8","country_code":"US","city":"New York","timezone":{"id":"America/New_York"}}`
				case "api.stripe.com":
					status = 404
				case "stat.ripe.net":
					body = `{"status":"ok","data":{"records":[[{"key":"country","value":"US"}]]}}`
				case "internetdb.shodan.io":
					status = 404
				case "claude.ai", "chatgpt.com":
					body = "ip=8.8.8.8\nloc=US\nwarp=off\ntls=TLSv1.3\nhttp=http/2\n"
				case "ios.chat.openai.com":
					body = `{"status":"normal"}`
				case "www.reddit.com":
					body = `{"kind":"t5"}`
				case "www.netflix.com":
					status = 200
				case "api.abuseipdb.com":
					body = `{"data":{"ipAddress":"8.8.8.8","abuseConfidenceScore":3,"usageType":"Fixed Line ISP","isTor":false,"totalReports":1}}`
				case "ipinfo.io":
					body = `{"ip":"8.8.8.8","org":"AS7922 Comcast Cable"}`
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}, nil
		},
	}

	res, _ := r.Execute(context.Background(), Work{
		Address:     "8.8.8.8",
		CountryCode: "US",
		Profile:     Profile,
		Endpoint:    Endpoint{Protocol: "socks5", Host: "9.9.9.9", Port: 1080},
	})

	if err := ValidateResult(res, time.Now()); err != nil {
		t.Fatalf("ValidateResult rejected extended result: %v", err)
	}
	if res.Attributes == nil {
		t.Fatal("expected Result.Attributes to be populated")
	}
	a := res.Attributes
	if a.ASN != 7922 || a.ASNType != "isp" || a.CompanyType != "isp" || a.DualISP == nil || !*a.DualISP {
		t.Fatalf("DualISP / ASN attributes wrong: %+v", a)
	}
	if a.NativeIP == nil || !*a.NativeIP || a.GeofeedPresent == nil || *a.GeofeedPresent {
		t.Fatalf("RDAP attributes wrong: %+v", a)
	}
	if a.OpenPorts == nil || len(a.OpenPorts) != 0 {
		t.Fatalf("expected non-nil empty OpenPorts slice on Shodan 404, got %+v", a.OpenPorts)
	}
	if a.PTRClass != "residential_dynamic" || a.AbuseScore == nil || *a.AbuseScore != 3 || a.UsageType != "Fixed Line ISP" {
		t.Fatalf("RDNS / AbuseIPDB attributes wrong: %+v", a)
	}
	if a.ClaudeRegion != "US" || a.OpenAIStatus != "unlocked" || a.RedditStatus != "allowed" || a.NetflixStatus != "native_unlocked" {
		t.Fatalf("platform attributes wrong: %+v", a)
	}

	assessment := Assess(res.Checks, "8.8.8.8", time.Now())
	if assessment.TotalChecks != 12 {
		t.Fatalf("TotalChecks changed from 12 to %d", assessment.TotalChecks)
	}

	// Verify SQLite Complete + Run round-trip preserves Result.Attributes (including empty OpenPorts slice).
	ctx := context.Background()
	svc := newTestService(t)
	item := testItem("8.8.8.8")
	item.CountryCode = "US"
	if _, err := svc.Import(ctx, []ImportItem{item}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "ext-b1"}, 1); err != nil {
		t.Fatal(err)
	}
	work, err := svc.Claim(ctx)
	if err != nil || work == nil {
		t.Fatalf("claim: %v", err)
	}
	if err := svc.Complete(ctx, work.RunID, work.Lease, res, nil); err != nil {
		t.Fatalf("Complete failed: %v", err)
	}
	storedRun, err := svc.Run(ctx, work.RunID)
	if err != nil || storedRun.Result == nil || storedRun.Result.Attributes == nil {
		t.Fatalf("stored attributes lost: %+v %v", storedRun, err)
	}
	if storedRun.Result.Attributes.OpenPorts == nil || len(storedRun.Result.Attributes.OpenPorts) != 0 || storedRun.Result.Attributes.ASN != 7922 {
		t.Fatalf("round-trip attributes corrupted: %+v", storedRun.Result.Attributes)
	}
}

func TestWebRTCObservationScoringAndCollectorIPRedaction(t *testing.T) {
	t.Setenv("IP_ACCEPTANCE_REPUTATION_EXIT_IP", "198.51.100.77")

	// Case 1: WebRTC failed WITHOUT WebRTCIPs -> observation value MUST be "fail", NEVER e.ExitIP!
	rFailNoIPs := goodResult()
	for i := range rFailNoIPs.Checks {
		if rFailNoIPs.Checks[i].Name == "iprisk_environment" {
			rFailNoIPs.Checks[i].State = "fail"
			for j := range rFailNoIPs.Checks[i].Environment.Signals {
				if rFailNoIPs.Checks[i].Environment.Signals[j].Name == "webrtc" {
					rFailNoIPs.Checks[i].Environment.Signals[j].State = "fail"
					rFailNoIPs.Checks[i].Environment.Signals[j].Reason = "webrtc_leak_detected"
				}
			}
		}
	}
	a1 := Assess(rFailNoIPs.Checks, "8.8.8.8", time.Now())
	var webrtcVal string
	for _, d := range a1.Dimensions {
		if d.Name == "environment" {
			for _, item := range d.Items {
				if item.Name == "environment_webrtc" && len(item.Observations) > 0 {
					webrtcVal = item.Observations[0].Value
				}
			}
		}
	}
	if webrtcVal != "fail" {
		t.Fatalf("webrtc failure without WebRTCIPs falsely reported %q instead of 'fail'", webrtcVal)
	}

	// Case 2: WebRTC pass without WebRTCIPs -> "no_leak"
	aPass := Assess(goodResult().Checks, "8.8.8.8", time.Now())
	for _, d := range aPass.Dimensions {
		if d.Name == "environment" {
			for _, item := range d.Items {
				if item.Name == "environment_webrtc" && item.Observations[0].Value != "no_leak" {
					t.Fatalf("expected 'no_leak', got %q", item.Observations[0].Value)
				}
			}
		}
	}

	// Case 3: Complete redacts collector exit IP in both Evidence and WebRTCIPs
	ctx := context.Background()
	svc := newTestService(t)
	if _, err := svc.Import(ctx, []ImportItem{testItem("8.8.8.8")}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "webrtc-redact"}, 1); err != nil {
		t.Fatal(err)
	}
	work, err := svc.Claim(ctx)
	if err != nil || work == nil {
		t.Fatal(err)
	}
	res := goodResult()
	for i := range res.Checks {
		if res.Checks[i].Name == "iprisk_environment" {
			res.Checks[i].State = "fail"
			res.Checks[i].Evidence = "leaked host 198.51.100.77"
			res.Checks[i].Environment.WebRTCIPs = []string{"198.51.100.77", "8.8.8.8"}
			for j := range res.Checks[i].Environment.Signals {
				if res.Checks[i].Environment.Signals[j].Name == "webrtc" {
					res.Checks[i].Environment.Signals[j].State = "fail"
					res.Checks[i].Environment.Signals[j].Reason = "webrtc_leak_detected"
				}
			}
		}
	}
	artifacts := []Artifact{testArtifact(t, "google_browser"), testArtifact(t, "stripe_checkout")}
	if err := svc.Complete(ctx, work.RunID, work.Lease, res, artifacts); err != nil {
		t.Fatalf("Complete failed: %v", err)
	}
	stored, err := svc.Run(ctx, work.RunID)
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range stored.Result.Checks {
		if strings.Contains(ch.Evidence, "198.51.100.77") {
			t.Fatalf("collector host IP leaked in Evidence: %q", ch.Evidence)
		}
		if ch.Environment != nil {
			if strings.Join(ch.Environment.WebRTCIPs, ",") != "collector_host_redacted,8.8.8.8" {
				t.Fatalf("unexpected redacted WebRTCIPs: %v", ch.Environment.WebRTCIPs)
			}
		}
	}
}

func TestExpandedBrowserHostAllowlistAndHTTPClientEviction(t *testing.T) {
	for _, host := range []string{
		"www.google.co.uk", "google.de", "www.google.fr", "www.google.ca",
		"www.google.com.au", "www.google.co.za", "www.google.com.tw", "www.google.com.hk",
		"www.google.co.kr", "www.google.nl", "www.google.it", "www.google.es",
		"www.google.ch", "www.google.se", "www.google.co.in", "www.google.com.br",
	} {
		if !browserHost(host) {
			t.Fatalf("expected international Google domain %s to be allowed", host)
		}
	}

	opts := httpclient.Options{
		ProxyURL:           "socks5://8.8.8.8:1080",
		Timeout:            12 * time.Second,
		ValidateResolvedIP: true,
	}
	c1, err := httpclient.GetClient(opts)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := httpclient.GetClient(opts)
	if err != nil || c1 != c2 {
		t.Fatal("expected cached client before eviction")
	}
	httpclient.EvictProxyClients("socks5h://8.8.8.8:1080")
	c3, err := httpclient.GetClient(opts)
	if err != nil || c3 == c1 {
		t.Fatal("expected new client instance after EvictProxyClients")
	}
	httpclient.EvictProxyClients("socks5://8.8.8.8:1080")

	// Pipe "|" in ProxyURL and uppercase SOCKS5:// scheme must also cache and evict cleanly.
	pipeOpts := httpclient.Options{
		ProxyURL:           "SOCKS5://user:pass@8.8.8.8:1080/?k=a|b",
		Timeout:            12 * time.Second,
		ValidateResolvedIP: true,
	}
	p1, err := httpclient.GetClient(pipeOpts)
	if err != nil {
		t.Fatalf("SOCKS5 uppercase failed: %v", err)
	}
	httpclient.EvictProxyClients("socks5h://user:pass@8.8.8.8:1080/?k=a|b")
	p2, err := httpclient.GetClient(pipeOpts)
	if err != nil || p2 == p1 {
		t.Fatal("expected client with '|' in ProxyURL and uppercase SOCKS5 to evict cleanly")
	}
	httpclient.EvictProxyClients("SOCKS5://user:pass@8.8.8.8:1080/?k=a|b")
}

func TestUTF8SafeTruncateAttrAndCaseOrderRoundTrip(t *testing.T) {
	// 54 3-byte CJK runes = 162 bytes; byte slicing at 160 would split rune #54 in half!
	cjk := strings.Repeat("網路", 30) // 60 runes = 180 bytes
	got := truncateAttr(cjk, 160)
	if len(got) > 160 || !utf8.ValidString(got) {
		t.Fatalf("truncateAttr produced invalid UTF-8 or >160 bytes: len=%d valid=%v", len(got), utf8.ValidString(got))
	}

	// Uppercase expansion before truncation: 'ȿ' (2 bytes) uppercases to 'Ȿ' (3 bytes).
	expanding := strings.Repeat("ȿ", 90)
	attrs, _ := parseIPAPIIsAttributes(map[string]any{
		"asn":     map[string]any{"asn": float64(12345), "org": cjk, "country": expanding, "type": cjk},
		"company": map[string]any{"name": cjk, "type": cjk},
	})
	if attrs == nil || attrs.Validate() != nil {
		t.Fatalf("initial attributes invalid: %+v", attrs)
	}
	raw, err := json.Marshal(attrs)
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip IPAttributes
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatal(err)
	}
	if err := roundTrip.Validate(); err != nil {
		t.Fatalf("JSON round-trip expanded UTF-8 beyond 160 bytes: %v (%+v)", err, roundTrip)
	}
}

func TestGeoSanitizationBeforeAdverseEarlyReturn(t *testing.T) {
	longCity := strings.Repeat("東京市", 45) // >100 bytes multi-byte UTF-8
	longTZ := strings.Repeat("Asia/Tokyo_", 15)
	r := Runner{
		IPAPIIsKey: "fixture",
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				body := `{"ip":"8.8.8.8","is_proxy":true,"is_datacenter":true,"location":{"country_code":"invalid_country","city":"` + longCity + `","timezone":"` + longTZ + `"}}`
				if req.URL.Hostname() == "ipwho.is" {
					body = `{"success":true,"ip":"8.8.8.8","country_code":"jp","city":"` + longCity + `","timezone":{"id":"` + longTZ + `"}}`
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}, nil
		},
	}

	adverse := r.classification(context.Background(), Work{Address: "8.8.8.8", CountryCode: "JP"}, "ipapi-is")
	if adverse.State != "fail" || adverse.CountryCode != "" || len(adverse.City) > 100 || !utf8.ValidString(adverse.City) || len(adverse.Timezone) > 100 {
		t.Fatalf("unsanitized geo fields leaked on adverse early return: %+v", adverse)
	}
	loc := r.location(context.Background(), Work{Address: "8.8.8.8", CountryCode: "JP"})
	if loc.State != "pass" || loc.CountryCode != "JP" || len(loc.City) > 100 || !utf8.ValidString(loc.City) || len(loc.Timezone) > 100 {
		t.Fatalf("unsanitized geo fields on location: %+v", loc)
	}
	if err := ValidateResult(Result{Checks: []Check{adverse, loc}}, time.Now()); err != nil {
		t.Fatalf("ValidateResult rejected sanitized checks: %v", err)
	}
}

func TestDualStackIPv6TraceAndCoreVerdictIsolation(t *testing.T) {
	proxyEp := Endpoint{Protocol: "socks5", Host: "9.9.9.9", Port: 1080}
	r := Runner{
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				if strings.HasSuffix(req.URL.Path, "/cdn-cgi/trace") {
					return &http.Response{
						StatusCode: 200,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader("ip=2606:4700::6810:1234\nloc=SG\nwarp=off\ntls=TLSv1.3\nhttp=http/2\n")),
					}, nil
				}
				return &http.Response{
					StatusCode: 200,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"status":"normal"}`)),
				}, nil
			})}, nil
		},
	}

	cClaude, aClaude := r.probeClaudeTrace(context.Background(), Work{Address: "8.8.8.8", Endpoint: proxyEp})
	if cClaude.State != "pass" || cClaude.ExitIP != "" || aClaude == nil || aClaude.ClaudeRegion != "SG" || !strings.Contains(cClaude.Evidence, "ip=2606:4700::6810:1234") {
		t.Fatalf("dual-stack IPv6 claude_trace falsely failed: check=%+v attrs=%+v", cClaude, aClaude)
	}

	cOpenAI, aOpenAI := r.probeOpenAIReach(context.Background(), Work{Address: "8.8.8.8", Endpoint: proxyEp})
	if cOpenAI.State != "pass" || cOpenAI.ExitIP != "" || aOpenAI == nil || aOpenAI.OpenAIStatus != "unlocked" {
		t.Fatalf("dual-stack IPv6 openai_reach falsely failed: check=%+v attrs=%+v", cOpenAI, aOpenAI)
	}

	// Verify supplementary check ExitIP or CountryCode cannot cause Run.Verdict to contradict the core Assessment.
	full := goodResult()
	now := time.Now().UTC()
	full.Checks = append(full.Checks,
		Check{Name: "claude_trace", State: "fail", Reason: "exit_changed", ExitIP: "1.1.1.1", CheckedAt: now},
		Check{Name: "ipinfo", State: "pass", CountryCode: "US", CheckedAt: now},
	)
	if got := Evaluate(full, "8.8.8.8", "SG"); got != "pass" {
		t.Fatalf("supplementary probe overrode core verdict: got %s, want pass", got)
	}
}

func TestWorkerRedactionShortCredentialsAndUnavailableProbes(t *testing.T) {
	t.Setenv("IP_ACCEPTANCE_REPUTATION_EXIT_IP", "198.51.100.88")

	// 1. Worker-side Runner.Execute redacts collector exit IP before leaving worker.
	r := Runner{
		IPAPIIsKey: "fixture",
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Hostname() == "api.ipapi.is" {
					body := `{"ip":"8.8.8.8","is_proxy":false,"is_datacenter":false,"is_vpn":false,"is_tor":false,"asn":{"asn":15169,"org":"Test","type":"isp","country":"SG"},"company":{"name":"Test","type":"isp_198.51.100.88"},"location":{"country_code":"SG"}}`
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
				}
				return nil, errors.New("offline")
			})}, nil
		},
	}
	pubRes, _ := r.Execute(context.Background(), Work{Address: "8.8.8.8", Profile: PublicProfile})
	sawRedacted := false
	for _, ch := range pubRes.Checks {
		if strings.Contains(ch.Evidence, "198.51.100.88") {
			t.Fatalf("worker failed to redact collector exit IP: %q", ch.Evidence)
		}
		if strings.Contains(ch.Evidence, "[redacted]") {
			sawRedacted = true
		}
	}
	if !sawRedacted {
		t.Fatal("expected worker-side [redacted] marker in Check.Evidence")
	}

	// 2. probeRedditNetflix sets platform_probe_unavailable when both endpoints fail transport.
	cUnavail, _ := r.probeRedditNetflix(context.Background(), Work{Address: "8.8.8.8"})
	if cUnavail.State != "review" || cUnavail.Reason != "platform_probe_unavailable" {
		t.Fatalf("expected platform_probe_unavailable, got %+v", cUnavail)
	}

	// 3. Short 1-char credentials ("u"/"p") do NOT corrupt Evidence, and >=4-char secret expansion stays <= 4096 bytes.
	ctx := context.Background()
	svc := newTestService(t)
	item := testItem("8.8.8.8") // has Username: "u", Password: "p"
	item.Endpoint.Password = "secr"
	if _, err := svc.Import(ctx, []ImportItem{item}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "short-cred-b1"}, 1); err != nil {
		t.Fatal(err)
	}
	work, err := svc.Claim(ctx)
	if err != nil || work == nil {
		t.Fatal(err)
	}
	res := goodResult()
	res.Checks[0].Evidence = "pure_status_ok " + strings.Repeat("secr", 950) // 3815 bytes -> expands >4096 if unbounded!
	artifacts := []Artifact{testArtifact(t, "google_browser"), testArtifact(t, "stripe_checkout")}
	if err := svc.Complete(ctx, work.RunID, work.Lease, res, artifacts); err != nil {
		t.Fatalf("Complete failed: %v", err)
	}
	stored, err := svc.Run(ctx, work.RunID)
	if err != nil {
		t.Fatal(err)
	}
	ev := stored.Result.Checks[0].Evidence
	if !strings.HasPrefix(ev, "pure_status_ok ") {
		t.Fatalf("1-char username 'u' corrupted normal words in Evidence: %q", ev[:min(len(ev), 40)])
	}
	if len(ev) > 4096 || stored.Verdict != "pass" {
		t.Fatalf("redaction expansion exceeded 4096 bytes or broke verdict: len=%d verdict=%s", len(ev), stored.Verdict)
	}

	// 4. browserBridge refuses hosts outside the allowlist.
	bridgeURL, stop, err := browserBridge(ctx, Work{
		Address:  "8.8.8.8",
		Endpoint: Endpoint{Protocol: "http", Host: "9.9.9.9", Port: 8080},
	}, nil)
	if err != nil {
		t.Fatalf("browserBridge failed: %v", err)
	}
	defer stop()
	req, _ := http.NewRequest(http.MethodConnect, bridgeURL, nil)
	req.Host = "evil.example:443"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("bridge request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 from bridge for disallowed host, got %d", resp.StatusCode)
	}
}

func TestPublicProfileConcurrentDirectExtendedProbesAndEvaluation(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	r := Runner{
		EnableExtendedProbes: true,
		IPAPIIsKey:           "is-key",
		ProxyCheckKey:        "pc-key",
		IPRiskKey:            "iprisk-key",
		AbuseIPDBKey:         "abuse-key",
		IPInfoToken:          "ipinfo-token",
		DNSResolver: stubDNSResolver{
			ptrs:  map[string][]string{"8.8.8.8": {"c-8-8-8-8.hsd1.ca.comcast.net."}},
			hosts: map[string][]string{"8.8.8.8.zen.spamhaus.org": {"127.0.0.10"}},
		},
		Factory: func(ep Endpoint, _ time.Duration) (*http.Client, error) {
			if ep != (Endpoint{}) {
				t.Fatalf("PublicProfile must NEVER dial candidate proxy endpoint: %+v", ep)
			}
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				status, body := 200, `{}`
				switch req.URL.Hostname() {
				case "api.ipapi.is":
					body = `{"ip":"8.8.8.8","is_mobile":false,"is_crawler":false,"is_proxy":false,"is_datacenter":false,"is_vpn":false,"is_tor":false,"is_abuser":false,"asn":{"asn":7922,"org":"Comcast","type":"isp","country":"us"},"company":{"name":"Comcast","type":"isp"},"location":{"country_code":"US","city":"New York","timezone":"America/New_York"}}`
				case "proxycheck.io":
					body = `{"status":"ok","8.8.8.8":{"detections":{"proxy":false,"hosting":false,"vpn":false,"tor":false,"risk":0},"location":{"country_code":"US","city_name":"New York","timezone":"America/New_York"}}}`
				case "ipwho.is":
					body = `{"success":true,"ip":"8.8.8.8","country_code":"US","city":"New York","timezone":{"id":"America/New_York"}}`
				case "ipok.io":
					body = `{"apiVersion":"1","geo":{"ip":"8.8.8.8"},"risk":5,"riskAssessment":{"status":"current","scoreAvailable":true,"assessedAt":"` + now + `"},"sources":[{"source":"proxycheck.io","observedAt":"` + now + `","flags":{"proxy":false,"hosting":false}}]}`
				case "iprisk.top":
					body = `{"success":true,"data":{"ip":"8.8.8.8","score":95,"cleanliness_level":"high","checked_at":"` + now + `","proxy":false,"hosting":false,"country_code":"US","city":"New York"}}`
				case "stat.ripe.net":
					switch req.URL.Path {
					case "/data/prefix-overview/data.json":
						body = `{"status":"ok","data":{"resource":"8.8.8.0/24","asns":[{"asn":7922,"holder":"COMCAST-7922"}]}}`
					case "/data/rpki-validation/data.json":
						body = `{"status":"ok","data":{"status":"valid"}}`
					case "/data/asn-neighbours/data.json":
						body = `{"status":"ok","data":{"neighbours":[{"asn":3356,"type":"left","power":120},{"asn":1299,"type":"left","power":90}]}}`
					default:
						// RPKI-valid native carrier geofeed should pass rdap_bgp cleanly!
						body = `{"status":"ok","data":{"records":[[{"key":"country","value":"US"},{"key":"remarks","value":"Geofeed: https://example.com/feed.csv"}]]}}`
					}
				case "rdap.org":
					body = `{"events":[{"eventAction":"registration","eventDate":"2012-05-10T00:00:00Z"}]}`
				case "api.stopforumspam.org":
					body = `{"success":1,"ip":{"appears":0,"frequency":0}}`
				case "api.ipquery.io":
					body = `{"ip":"8.8.8.8","isp":{"asn":"AS7922","org":"Comcast","isp":"Comcast"},"location":{"country_code":"US","city":"New York","timezone":"America/New_York"},"risk":{"is_mobile":false,"is_vpn":false,"is_tor":false,"is_proxy":false,"is_datacenter":false,"risk_score":0}}`
				case "www.peeringdb.com":
					body = `{"data":[{"info_type":"Cable/DSL/ISP"}]}`
				case "internetdb.shodan.io":
					// Open port 443 triggers review on shodan_ports, which must NOT degrade clean 5-check public verdict!
					body = `{"ip":"8.8.8.8","ports":[443],"tags":["cloud"]}`
				case "api.abuseipdb.com":
					body = `{"data":{"ipAddress":"8.8.8.8","abuseConfidenceScore":0,"usageType":"Fixed Line ISP","isTor":false,"totalReports":0}}`
				case "ipinfo.io":
					body = `{"ip":"8.8.8.8","org":"AS7922 Comcast"}`
				default:
					t.Fatalf("PublicProfile contacted proxy-bound or unexpected host: %s", req.URL.Hostname())
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}, nil
		},
	}

	res, artifacts := r.Execute(context.Background(), Work{
		Address:     "8.8.8.8",
		CountryCode: "US",
		Profile:     PublicProfile,
		Endpoint:    Endpoint{Protocol: "socks5", Host: "9.9.9.9", Port: 1080, Username: "u", Password: "p"},
	})
	if len(artifacts) != 0 || len(res.Checks) != 14 {
		t.Fatalf("expected 14 public+direct extended checks and 0 artifacts, got checks=%d", len(res.Checks))
	}
	if err := ValidateResult(res, time.Now()); err != nil {
		t.Fatalf("ValidateResult failed: %v", err)
	}
	if err := validatePublicResult(res); err != nil {
		t.Fatalf("validatePublicResult failed: %v", err)
	}
	if res.Attributes == nil || res.Attributes.DualISP == nil || !*res.Attributes.DualISP || res.Attributes.GeofeedPresent == nil || !*res.Attributes.GeofeedPresent || res.Attributes.PTRClass != "residential_dynamic" || len(res.Attributes.OpenPorts) != 1 || res.Attributes.RegistrationAgeDays == nil || res.Attributes.ForumSpamAppears == nil || len(res.Attributes.UpstreamASNs) != 2 {
		t.Fatalf("expected enriched PublicProfile attributes, got %+v", res.Attributes)
	}
	if got := EvaluateProfile(res, "8.8.8.8", "US", PublicProfile); got != "pass" {
		t.Fatalf("supplementary extended review checks degraded clean public verdict to %s", got)
	}

	// Verify end-to-end Service.Create(Mode: "public") -> Claim -> Complete -> Run
	ctx := context.Background()
	svc := newTestService(t)
	item := testItem("8.8.8.8")
	item.CountryCode = "US"
	if _, err := svc.Import(ctx, []ImportItem{item}); err != nil {
		t.Fatal(err)
	}
	batch, err := svc.Create(ctx, CreateRequest{Mode: "public", Addresses: []string{"8.8.8.8"}, IdempotencyKey: "pub-e2e-1"}, 1)
	if err != nil || len(batch.Runs) != 1 || batch.Runs[0].Profile != PublicProfile {
		t.Fatalf("Create mode=public failed: %+v %v", batch, err)
	}
	work, err := svc.Claim(ctx)
	if err != nil || work == nil || work.Profile != PublicProfile || work.Endpoint != (Endpoint{}) {
		t.Fatalf("PublicProfile claim leaked endpoint or wrong profile: %+v %v", work, err)
	}
	if err := svc.Complete(ctx, work.RunID, work.Lease, res, []Artifact{testArtifact(t, "google_browser")}); err != ErrInvalid {
		t.Fatalf("expected PublicProfile Complete to reject browser artifacts, got %v", err)
	}
	if err := svc.Complete(ctx, work.RunID, work.Lease, res, nil); err != nil {
		t.Fatalf("Complete PublicProfile failed: %v", err)
	}
	completed, err := svc.Run(ctx, work.RunID)
	if err != nil || completed.Verdict != "pass" || completed.Result == nil || completed.Result.Attributes == nil || completed.Result.Attributes.ASN != 7922 {
		t.Fatalf("completed PublicProfile run wrong: %+v %v", completed, err)
	}

	// Verify that an extended check with State == "fail" (e.g. exposed_proxy_service or dnsbl_listed) DOES fail evaluatePublic!
	for i := range res.Checks {
		if res.Checks[i].Name == "shodan_ports" {
			res.Checks[i].State = "fail"
			res.Checks[i].Reason = "exposed_proxy_service"
		}
	}
	if got := EvaluateProfile(res, "8.8.8.8", "US", PublicProfile); got != "fail" {
		t.Fatalf("expected extended fail check to fail evaluatePublic, got %s", got)
	}
}

func TestCreateBatchDoesNotMixDifferentActiveProfiles(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	if _, err := svc.Import(ctx, []ImportItem{testItem("8.8.8.8")}); err != nil {
		t.Fatal(err)
	}

	// Queue a light run first.
	lightBatch, err := svc.Create(ctx, CreateRequest{Mode: "light", Addresses: []string{"8.8.8.8"}, IdempotencyKey: "active-light-1"}, 1)
	if err != nil || len(lightBatch.Runs) != 1 || lightBatch.Runs[0].Profile != LightProfile {
		t.Fatalf("create light batch failed: %+v %v", lightBatch, err)
	}

	// Requesting light again while still queued MUST reuse the active light run.
	lightReuse, err := svc.Create(ctx, CreateRequest{Mode: "light", Addresses: []string{"8.8.8.8"}, IdempotencyKey: "active-light-2"}, 1)
	if err != nil || len(lightReuse.Runs) != 1 || lightReuse.Runs[0].ID != lightBatch.Runs[0].ID {
		t.Fatalf("same-profile active reuse failed: %+v %v", lightReuse, err)
	}

	// Requesting public or full while light is still queued MUST return ErrConflict (never linking light run into public/full batch!).
	for _, mode := range []string{"public", "full"} {
		if _, err := svc.Create(ctx, CreateRequest{Mode: mode, Addresses: []string{"8.8.8.8"}, IdempotencyKey: "conflict-" + mode}, 1); !errors.Is(err, ErrConflict) {
			t.Fatalf("expected ErrConflict when active light run exists and %s requested, got %v", mode, err)
		}
	}

	// Once the active light run is cancelled/completed, creating a public batch succeeds with PublicProfile!
	if err := svc.Cancel(ctx, lightBatch.Runs[0].ID); err != nil {
		t.Fatal(err)
	}
	pubBatch, err := svc.Create(ctx, CreateRequest{Mode: "public", Addresses: []string{"8.8.8.8"}, IdempotencyKey: "after-light-public"}, 1)
	if err != nil || len(pubBatch.Runs) != 1 || pubBatch.Runs[0].Profile != PublicProfile || pubBatch.Runs[0].ID == lightBatch.Runs[0].ID {
		t.Fatalf("expected new PublicProfile run after light finished, got %+v %v", pubBatch, err)
	}
}

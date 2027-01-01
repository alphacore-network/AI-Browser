package ipacceptance

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTieredClaimConcurrency110L1TasksAlongsideSingleBrowserRun(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t) // defaults: BrowserConcurrency=1, L1Concurrency=8, TierConcurrency=4

	items := make([]ImportItem, 0, 112)
	for i := 1; i <= 112; i++ {
		addr := fmt.Sprintf("45.33.50.%d", i)
		items = append(items, testItem(addr))
	}
	if _, err := svc.Import(ctx, items); err != nil {
		t.Fatalf("import 112 items: %v", err)
	}

	// Queue 2 heavy full-browser runs on .1 and .2
	if _, err := svc.Create(ctx, CreateRequest{Mode: "full", Addresses: []string{"45.33.50.1", "45.33.50.2"}, IdempotencyKey: "full-2"}, 1); err != nil {
		t.Fatalf("create full runs: %v", err)
	}
	// Claim 1 full-browser run -> leaves 1 full-browser run running and 1 queued
	browserWork, err := svc.Claim(ctx)
	if err != nil || browserWork == nil || browserWork.Profile != Profile {
		t.Fatalf("expected to claim 1st browser run, got %+v %v", browserWork, err)
	}
	// A 2nd Claim BEFORE any L1 tasks exist MUST return nil (BrowserConcurrency=1 preserved!)
	if blockedBrowser, err := svc.Claim(ctx); err != nil || blockedBrowser != nil {
		t.Fatalf("2nd browser claim should be blocked by BrowserConcurrency=1, got %+v %v", blockedBrowser, err)
	}

	// Now trigger 110 L1 heartbeat runs (>= 100!) on .3 .. .112 while the browser run is STILL running!
	l1Addrs := make([]string, 0, 110)
	for i := 3; i <= 112; i++ {
		l1Addrs = append(l1Addrs, fmt.Sprintf("45.33.50.%d", i))
	}
	trig, err := svc.TriggerSchedule(ctx, ScheduleTriggerRequest{Tier: "L1", Addresses: l1Addrs}, 1)
	if err != nil || trig.Queued != 110 {
		t.Fatalf("TriggerSchedule 110 L1 runs failed: %+v %v", trig, err)
	}

	// Concurrently call Claim() 12 times while browserWork is still active:
	// Exactly 8 L1 tasks MUST be claimed in parallel, and none may claim the 2nd browser run!
	claimedInitial := make([]*Work, 0, 8)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w, cErr := svc.Claim(ctx)
			if cErr != nil {
				t.Errorf("concurrent claim error: %v", cErr)
				return
			}
			if w != nil {
				mu.Lock()
				claimedInitial = append(claimedInitial, w)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if len(claimedInitial) != 8 {
		t.Fatalf("expected 8 parallel L1 claims alongside 1 active browser run, got %d", len(claimedInitial))
	}
	for _, w := range claimedInitial {
		if w.Profile != L1Profile || w.Tier != "L1" {
			t.Fatalf("expected L1Profile work, got %+v", w)
		}
	}

	// Complete the 8 initial L1 tasks, then drain the remaining 102 L1 tasks across 8 worker goroutines.
	runner := Runner{
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Hostname() {
				case "api.ipify.org":
					// Return matching IP stored in header or generic valid flow; here use per-work runner below
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ip":"45.33.50.3"}`))}, nil
				case "www.gstatic.com":
					return &http.Response{StatusCode: 204, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
				default:
					t.Errorf("unexpected host during L1 drain: %s", req.URL.Hostname())
					return nil, ErrInvalid
				}
			})}, nil
		},
	}
	_ = runner

	completeL1 := func(w *Work) {
		now := time.Now().UTC()
		res := Result{
			Tier:    "L1",
			Network: &NetworkMetrics{RTTMS: 12, RTTP50MS: 12, RTTP95MS: 12, PacketLossPct: 0},
			Checks: []Check{
				{Name: "exit_before", State: "pass", ExitIP: w.Address, CheckedAt: now},
				{Name: "generate_204", State: "pass", HTTPStatus: 204, DurationMS: 12, CheckedAt: now},
			},
		}
		if err := svc.Complete(ctx, w.RunID, w.Lease, res, nil); err != nil {
			t.Errorf("complete L1 %s: %v", w.RunID, err)
		}
	}

	var completedL1 atomic.Int32
	for _, w := range claimedInitial {
		completeL1(w)
		completedL1.Add(1)
	}

	var drainWG sync.WaitGroup
	for g := 0; g < 8; g++ {
		drainWG.Add(1)
		go func() {
			defer drainWG.Done()
			for {
				w, cErr := svc.Claim(ctx)
				if cErr != nil {
					t.Errorf("drain claim: %v", cErr)
					return
				}
				if w == nil {
					return
				}
				if w.Profile != L1Profile {
					t.Errorf("claimed non-L1 profile while browser slot busy: %s", w.Profile)
					return
				}
				completeL1(w)
				completedL1.Add(1)
			}
		}()
	}
	drainWG.Wait()

	if completedL1.Load() != 110 {
		t.Fatalf("expected all 110 L1 tasks completed without waiting for browser task, got %d", completedL1.Load())
	}
}

func TestL1HeartbeatExecutionZeroReputationCallsExitMismatchAndIPv6Leak(t *testing.T) {
	proxyEp := Endpoint{Protocol: "socks5", Host: "9.9.9.9", Port: 1080}
	var contacted sync.Map

	r := Runner{
		Factory: func(ep Endpoint, _ time.Duration) (*http.Client, error) {
			if ep != proxyEp {
				t.Fatalf("L1 must dial through candidate proxy endpoint, got %+v", ep)
			}
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				contacted.Store(req.URL.Hostname(), true)
				switch req.URL.Hostname() {
				case "api.ipify.org":
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ip":"8.8.8.8"}`))}, nil
				case "www.gstatic.com":
					return &http.Response{StatusCode: 204, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
				default:
					t.Fatalf("L1 contacted third-party or unexpected host: %s", req.URL.Hostname())
					return nil, nil
				}
			})}, nil
		},
	}

	t0 := time.Now()
	res, arts := r.Execute(context.Background(), Work{
		Address:  "8.8.8.8",
		Profile:  L1Profile,
		Tier:     "L1",
		Endpoint: proxyEp,
	})
	elapsed := time.Since(t0)
	if elapsed >= 2*time.Second {
		t.Fatalf("L1 single IP took %v, want < 2s", elapsed)
	}
	if len(arts) != 0 || res.PlatformVerdict != "pass" || EvaluateProfile(res, "8.8.8.8", "US", L1Profile) != "pass" {
		t.Fatalf("L1 clean run did not pass: %+v", res)
	}
	if res.Network == nil || res.Network.RTTMS <= 0 || res.Network.PacketLossPct != 0 {
		t.Fatalf("L1 missing Network RTT metrics: %+v", res.Network)
	}
	for _, forbidden := range []string{"api.ipapi.is", "proxycheck.io", "ipwho.is", "ipok.io", "iprisk.top", "api.ipquery.io"} {
		if _, hit := contacted.Load(forbidden); hit {
			t.Fatalf("L1 contacted reputation source %s", forbidden)
		}
	}

	// Exit mismatch -> fail (exit_changed)
	resMismatch, _ := r.Execute(context.Background(), Work{
		Address:  "8.8.4.4", // differs from returned 8.8.8.8
		Profile:  L1Profile,
		Endpoint: proxyEp,
	})
	if EvaluateProfile(resMismatch, "8.8.4.4", "US", L1Profile) != "fail" || resMismatch.Checks[0].Reason != "exit_changed" || resMismatch.Network == nil || resMismatch.Network.ExitChanges != 1 {
		t.Fatalf("expected L1 exit mismatch to fail with exit_changed, got %+v", resMismatch)
	}

	// Optional IPv6 shared egress leak check -> review (ipv6_shared_egress_risk)
	rV6 := Runner{
		EnableIPv6LeakCheck: true,
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Hostname() {
				case "api.ipify.org":
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ip":"8.8.8.8"}`))}, nil
				case "api64.ipify.org":
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ip":"2001:4860:4860::8888"}`))}, nil
				case "www.gstatic.com":
					return &http.Response{StatusCode: 204, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
				default:
					return nil, ErrInvalid
				}
			})}, nil
		},
	}
	resV6, _ := rV6.Execute(context.Background(), Work{Address: "8.8.8.8", Profile: L1Profile, Endpoint: proxyEp})
	if resV6.Network == nil || !resV6.Network.IPv6Leak || resV6.Network.IPv6Exit != "2001:4860:4860::8888" || EvaluateProfile(resV6, "8.8.8.8", "US", L1Profile) != "review" {
		t.Fatalf("expected IPv6 dual-stack exit to flag ipv6_shared_egress_risk review, got %+v (net=%+v)", resV6, resV6.Network)
	}
}

func TestL2SubnetRotatingSampler252Candidates(t *testing.T) {
	cands := make([]Candidate, 0, 252)
	for oct := 2; oct <= 253; oct++ {
		cands = append(cands, Candidate{Address: fmt.Sprintf("89.208.248.%d", oct)})
	}
	for _, perSubnet := range []int{3, 4, 5} {
		subs0, p0 := SampleSubnets(cands, perSubnet, 0)
		_, p1 := SampleSubnets(cands, perSubnet, 1)
		if len(subs0) != 1 || subs0[0] != "89.208.248.0/24" || len(p0) != perSubnet || len(p1) != perSubnet {
			t.Fatalf("perSubnet=%d: unexpected sample shape subs=%v p0=%v", perSubnet, subs0, p0)
		}
		set0 := map[string]bool{}
		for _, ip := range p0 {
			if set0[ip] {
				t.Fatalf("duplicate IP %s in round 0", ip)
			}
			set0[ip] = true
		}
		for _, ip := range p1 {
			if set0[ip] {
				t.Fatalf("round 1 did not rotate away from round 0 IP %s (p0=%v p1=%v)", ip, p0, p1)
			}
		}
	}
}

func TestClassifyDNSExitFourCategoriesAndL2NonSubstitutableTargets(t *testing.T) {
	// 1. All 4 DNS classification levels
	if obs := ClassifyDNSExit("198.51.100.10", "45.33.32.5", "US", 7922, "198.51.100.10", "US", 15169); obs.Category != DNSCategoryClientLeak {
		t.Fatalf("expected dns_client_leak on matching worker IP, got %+v", obs)
	}
	if obs := ClassifyDNSExit("198.51.100.10", "45.33.32.5", "US", 7922, "198.51.100.88", "US", 15169); obs.Category != DNSCategoryClientLeak {
		t.Fatalf("expected dns_client_leak on matching worker /24, got %+v", obs)
	}
	if obs := ClassifyDNSExit("198.51.100.10", "103.227.167.34", "SG", 4773, "74.125.73.83", "HK", 15169); obs.Category != DNSCategoryCrossRegion {
		t.Fatalf("expected dns_cross_region (SG egress vs HK resolver), got %+v", obs)
	}
	if obs := ClassifyDNSExit("198.51.100.10", "103.227.167.34", "SG", 4773, "172.217.194.1", "SG", 15169); obs.Category != DNSCategorySameCountryOtherNetwork {
		t.Fatalf("expected dns_same_country_other_network (SG AS4773 vs SG Google AS15169), got %+v", obs)
	}
	if obs := ClassifyDNSExit("198.51.100.10", "103.227.167.34", "SG", 4773, "103.227.167.1", "SG", 4773); obs.Category != DNSCategoryOK {
		t.Fatalf("expected dns_ok (same country & same ASN), got %+v", obs)
	}

	// 2. L2 execution: target_google succeeds (204), target_stripe fails (403) -> target_stripe stays fail & overall verdict is fail!
	var sawEDNSSubdomain atomic.Bool
	proxyEp := Endpoint{Protocol: "socks5h", Host: "9.9.9.9", Port: 1080}
	r := Runner{
		WorkerExitIP: "198.51.100.10",
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				status, body := 200, `{}`
				host := req.URL.Hostname()
				switch {
				case host == "api.ipify.org":
					body = `{"ip":"8.8.8.8"}`
				case host == "www.google.com" || host == "www.gstatic.com":
					status = 204
				case host == "api.stripe.com":
					// Stripe fails with 403 while Google succeeds!
					status = 403
				case host == "edns.ip-api.com" || strings.HasSuffix(host, ".edns.ip-api.com"):
					if sub := strings.TrimSuffix(host, ".edns.ip-api.com"); len(sub) == 32 && sub != host {
						sawEDNSSubdomain.Store(true)
					}
					body = `{"dns":{"ip":"8.8.8.1"}}`
				case host == "api.ipquery.io":
					body = `{"ip":"` + strings.TrimPrefix(req.URL.Path, "/") + `","isp":{"asn":"AS15169"},"location":{"country_code":"US"}}`
				case host == "stat.ripe.net":
					body = `{"status":"ok","data":{"resource":"8.8.8.0/24","announced":true,"asns":[{"asn":15169}]}}`
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}, nil
		},
	}

	res, _ := r.Execute(context.Background(), Work{Address: "8.8.8.8", CountryCode: "US", Profile: L2Profile, Endpoint: proxyEp})
	if !sawEDNSSubdomain.Load() {
		t.Fatal("expected probeDNSExit to use random 32-hex subdomain on .edns.ip-api.com to bypass DNS caching")
	}
	if err := ValidateResult(res, time.Now()); err != nil {
		t.Fatalf("ValidateResult rejected L2 result: %v", err)
	}
	var sawGooglePass, sawStripeFail bool
	for _, ch := range res.Checks {
		if ch.Name == "target_google" && ch.State == "pass" {
			sawGooglePass = true
		}
		if ch.Name == "target_stripe" && ch.State == "fail" {
			sawStripeFail = true
		}
	}
	if !sawGooglePass || !sawStripeFail {
		t.Fatalf("expected target_google=pass and target_stripe=fail as independent checks, got %+v", res.Checks)
	}
	if got := EvaluateProfile(res, "8.8.8.8", "US", L2Profile); got == "pass" || got != "fail" {
		t.Fatalf("failed target_stripe was masked by target_google: verdict=%s", got)
	}
	if res.DNS == nil || res.DNS.Category != DNSCategoryOK || res.Network == nil || res.Network.BGPVisible == nil || !*res.Network.BGPVisible || res.Network.BGPOriginASN != 15169 {
		t.Fatalf("expected L2 DNS=dns_ok and BGPVisible=true AS15169, got dns=%+v net=%+v", res.DNS, res.Network)
	}
}

func TestL3ProviderQuotaGuardCooldownAndConflictSourcesReview(t *testing.T) {
	now := time.Now().UTC()
	var ipapiHits, proxycheckHits atomic.Int32

	guard := NewProviderQuotaGuard(map[string]ProviderQuotaLimit{
		"ipapi-is":   {PerMinute: 1, PerDay: 1, Cooldown: 10 * time.Minute},
		"proxycheck": {PerMinute: 10, PerDay: 10, Cooldown: 10 * time.Minute},
	}, func() time.Time { return now })

	r := Runner{
		EnableExtendedProbes: true,
		IPAPIIsKey:           "is-key",
		ProxyCheckKey:        "pc-key",
		IPOKPauseReason:      "paused",
		QuotaGuard:           guard,
		DNSResolver:          stubDNSResolver{},
		Factory: func(ep Endpoint, _ time.Duration) (*http.Client, error) {
			if ep != (Endpoint{}) {
				t.Fatal("L3 must never dial candidate proxy")
			}
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				status, body := 200, `{}`
				switch req.URL.Hostname() {
				case "api.ipapi.is":
					ipapiHits.Add(1)
					// Single database flags hosting=true while proxycheck & ipquery say clean!
					body = `{"ip":"8.8.8.8","is_proxy":false,"is_datacenter":true,"is_vpn":false,"is_tor":false,"location":{"country_code":"US"}}`
				case "proxycheck.io":
					cnt := proxycheckHits.Add(1)
					if cnt == 2 {
						// Simulate 429 rate-limit on 2nd run to trigger cooldown!
						status = 429
					} else {
						body = `{"status":"ok","8.8.8.8":{"detections":{"proxy":false,"hosting":false,"vpn":false,"tor":false,"risk":0},"location":{"country_code":"US"}}}`
					}
				case "ipwho.is":
					body = `{"success":true,"ip":"8.8.8.8","country_code":"US"}`
				case "api.ipquery.io":
					body = `{"ip":"8.8.8.8","isp":{"asn":"AS7922","org":"Comcast"},"location":{"country_code":"US"},"risk":{"is_proxy":false,"is_datacenter":false,"is_vpn":false,"is_tor":false,"risk_score":5}}`
				case "www.peeringdb.com":
					body = `{"data":[{"info_type":"Cable/DSL/ISP"}]}`
				case "stat.ripe.net":
					body = `{"status":"ok","data":{"records":[[{"key":"country","value":"US"}]]}}`
				case "internetdb.shodan.io":
					status = 404
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}, nil
		},
	}

	// Run 1: ipapi-is says hosting=true, while proxycheck & ipquery_peering explicitly say hosting=false && proxy=false
	// -> MUST output "review" (not "fail"!) with ConflictSources and raw Sources!
	res1, _ := r.Execute(context.Background(), Work{Address: "8.8.8.8", CountryCode: "US", Profile: L3Profile})
	if err := ValidateResult(res1, time.Now()); err != nil {
		t.Fatalf("ValidateResult rejected L3 result: %v", err)
	}
	if res1.PlatformVerdict != "review" || len(res1.ConflictSources) < 2 || len(res1.Sources) == 0 {
		t.Fatalf("expected multi-DB disagreement to yield review + ConflictSources + raw Sources, got verdict=%s conflicts=%v sources=%d",
			res1.PlatformVerdict, res1.ConflictSources, len(res1.Sources))
	}

	// Run 2: ipapi-is daily quota (1) is exhausted -> 0 new hits to ipapi-is & Reason=="provider_quota_exhausted";
	// proxycheck returns 429 -> enters cooldown!
	res2, _ := r.Execute(context.Background(), Work{Address: "8.8.8.8", CountryCode: "US", Profile: L3Profile})
	if ipapiHits.Load() != 1 {
		t.Fatalf("expected QuotaGuard to prevent 2nd request to ipapi-is, hits=%d", ipapiHits.Load())
	}
	var sawQuotaExhausted bool
	for _, ch := range res2.Checks {
		if ch.Name == "ipapi-is" && ch.State == "review" && ch.Reason == "provider_quota_exhausted" {
			sawQuotaExhausted = true
		}
	}
	if !sawQuotaExhausted || !guard.InCooldown("proxycheck") {
		t.Fatalf("expected ipapi-is quota_exhausted and proxycheck in 429 cooldown: checks=%+v", res2.Checks)
	}

	// Run 3: proxycheck is in cooldown -> 0 additional hits to proxycheck!
	_, _ = r.Execute(context.Background(), Work{Address: "8.8.8.8", CountryCode: "US", Profile: L3Profile})
	if proxycheckHits.Load() != 2 {
		t.Fatalf("expected cooldown to block 3rd request to proxycheck, hits=%d", proxycheckHits.Load())
	}
}

func TestMultiBusinessLineClaudeAPIProfile(t *testing.T) {
	// Same candidate executed on General L3 line vs Claude/Anthropic API line produces distinct check sets!
	proxyEp := Endpoint{Protocol: "socks5h", Host: "9.9.9.9", Port: 1080}
	r := Runner{
		IPAPIIsKey:      "is-key",
		IPOKPauseReason: "paused",
		Factory: func(_ Endpoint, _ time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Hostname() {
				case "api.ipify.org":
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ip":"8.8.8.8"}`))}, nil
				case "api.anthropic.com":
					return &http.Response{StatusCode: 404, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"type":"error","error":{"type":"not_found_error"}}`))}, nil
				case "claude.ai":
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ip=8.8.8.8\nloc=US\ncolo=IAD\nwarp=off\n"))}, nil
				case "api.ipapi.is":
					// Even if ipapi.is considers this a datacenter IP, Claude API profile must NOT query or fail on residential DBs!
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ip":"8.8.8.8","is_proxy":false,"is_datacenter":true,"is_vpn":false,"is_tor":false,"location":{"country_code":"US"}}`))}, nil
				case "proxycheck.io":
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"status":"ok","8.8.8.8":{"detections":{"proxy":false,"hosting":true},"location":{"country_code":"US"}}}`))}, nil
				case "ipwho.is":
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"success":true,"ip":"8.8.8.8","country_code":"US"}`))}, nil
				default:
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`))}, nil
				}
			})}, nil
		},
	}

	l3Res, _ := r.Execute(context.Background(), Work{Address: "8.8.8.8", CountryCode: "US", Profile: L3Profile, BusinessLine: "general"})
	claudeRes, _ := r.Execute(context.Background(), Work{Address: "8.8.8.8", CountryCode: "US", Profile: ClaudeAPIProfile, BusinessLine: "claude-api", Endpoint: proxyEp})

	if l3Res.PlatformVerdict != "fail" {
		t.Fatalf("expected datacenter IP on general L3 residential check to fail, got %s", l3Res.PlatformVerdict)
	}
	claudeChecks := map[string]Check{}
	for _, ch := range claudeRes.Checks {
		claudeChecks[ch.Name] = ch
	}
	for _, mustHave := range []string{"exit_before", "anthropic_api_reach", "claude_trace", "exit_after"} {
		if _, ok := claudeChecks[mustHave]; !ok {
			t.Fatalf("ClaudeAPIProfile missing check %s: %+v", mustHave, claudeRes.Checks)
		}
	}
	if _, hasResidential := claudeChecks["ipapi-is"]; hasResidential {
		t.Fatal("ClaudeAPIProfile unexpectedly queried residential reputation provider ipapi-is")
	}
	if claudeChecks["anthropic_api_reach"].State != "pass" || claudeChecks["claude_trace"].State != "pass" {
		t.Fatalf("expected anthropic_api_reach and claude_trace to pass on clean datacenter API exit: %+v", claudeChecks)
	}
	if err := ValidateResult(claudeRes, time.Now()); err != nil {
		t.Fatalf("ValidateResult rejected the ClaudeAPI result: %v", err)
	}
	if got := EvaluateProfile(claudeRes, "8.8.8.8", "US", ClaudeAPIProfile); got != "pass" {
		t.Fatalf("expected ClaudeAPIProfile to pass, got %s", got)
	}
}

func TestPerEntryConcurrencyLimiter(t *testing.T) {
	// 1. EntryLimiter caps simultaneous in-flight probes per entry_ip:entry_port
	lim := NewEntryLimiter(2, 1000)
	ep := Endpoint{Protocol: "socks5h", Host: "9.9.9.9", Port: 45190}
	var current, peak atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := lim.Acquire(context.Background(), ep)
			if err != nil {
				t.Errorf("Acquire failed: %v", err)
				return
			}
			defer rel()
			cur := current.Add(1)
			for {
				old := peak.Load()
				if cur <= old || peak.CompareAndSwap(old, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			current.Add(-1)
		}()
	}
	wg.Wait()
	if peak.Load() > 2 {
		t.Fatalf("EntryLimiter exceeded maxConcurrency=2: peak=%d", peak.Load())
	}
}

func TestL3ScheduleTriggerSubnetSamplingVsExplicitSingleIP(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)

	items := make([]ImportItem, 0, 252)
	for i := 2; i <= 253; i++ {
		addr := fmt.Sprintf("89.208.248.%d", i)
		items = append(items, testItem(addr))
	}
	if _, err := svc.Import(ctx, items); err != nil {
		t.Fatalf("import 252 items: %v", err)
	}

	// 1. Default L3 trigger samples 3 IPs per /24 (not all 252!)
	resp0, err := svc.TriggerSchedule(ctx, ScheduleTriggerRequest{Tier: "L3"}, 1)
	if err != nil {
		t.Fatalf("TriggerSchedule L3 round 0 failed: %v", err)
	}
	if resp0.Candidates != 252 || resp0.Selected != 3 || resp0.Queued != 3 || resp0.Subnets != 1 {
		t.Fatalf("expected L3 default /24 sample of 3 IPs, got %+v", resp0)
	}

	// 2. Next L3 trigger rotates to 3 DIFFERENT IPs in the same /24
	resp1, err := svc.TriggerSchedule(ctx, ScheduleTriggerRequest{Tier: "L3"}, 1)
	if err != nil {
		t.Fatalf("TriggerSchedule L3 round 1 failed: %v", err)
	}
	if resp1.Selected != 3 || resp1.Queued != 3 {
		t.Fatalf("expected L3 rotated /24 sample of 3 new IPs, got %+v", resp1)
	}
	b0, _ := svc.Batch(ctx, resp0.BatchID)
	b1, _ := svc.Batch(ctx, resp1.BatchID)
	round0IPs := map[string]bool{}
	for _, run := range b0.Runs {
		round0IPs[run.Address] = true
	}
	for _, run := range b1.Runs {
		if round0IPs[run.Address] {
			t.Fatalf("expected L3 round 1 to rotate away from round 0 IPs, overlapped on %s", run.Address)
		}
	}

	// 3. Explicit SampleSize=5 on L3 samples 5 IPs
	resp2, err := svc.TriggerSchedule(ctx, ScheduleTriggerRequest{Tier: "L3", SampleSize: 5}, 1)
	if err != nil {
		t.Fatalf("TriggerSchedule L3 sample_size=5 failed: %v", err)
	}
	if resp2.Selected != 5 || resp2.Queued != 5 {
		t.Fatalf("expected L3 sample_size=5 to sample 5 IPs, got %+v", resp2)
	}

	// 4. Explicit single IP Addresses (without SampleSize) inspects that exact IP
	explicitIP := "89.208.248.240"
	respSingle, err := svc.TriggerSchedule(ctx, ScheduleTriggerRequest{Tier: "L3", Addresses: []string{explicitIP}}, 1)
	if err != nil {
		t.Fatalf("TriggerSchedule L3 explicit single IP failed: %v", err)
	}
	if respSingle.Selected != 1 || respSingle.Queued != 1 {
		t.Fatalf("expected explicit single IP L3 trigger to queue 1 run, got %+v", respSingle)
	}
	b, err := svc.Batch(ctx, respSingle.BatchID)
	if err != nil || len(b.Runs) != 1 || b.Runs[0].Address != explicitIP {
		t.Fatalf("expected batch run for %s, got %+v err=%v", explicitIP, b, err)
	}
}

func TestConcurrentRunnerExecuteSharesEntryLimiterInstance(t *testing.T) {
	ep := Endpoint{Protocol: "socks5h", Host: "9.9.9.9", Port: 45190}

	for _, tc := range []struct {
		name  string
		build func(inFlight, peak *atomic.Int32) Runner
	}{
		{
			name: "explicit_EntryLimiter",
			build: func(inFlight, peak *atomic.Int32) Runner {
				return Runner{
					EntryLimiter: NewEntryLimiter(2, 2000),
					Factory:      mockThrottledL1Factory(inFlight, peak),
				}
			},
		},
		{
			name: "field_configured_EntryMaxConcurrency_copied_by_value",
			build: func(inFlight, peak *atomic.Int32) Runner {
				return Runner{
					EntryMaxConcurrency: 2,
					EntryRPS:            2000,
					Factory:             mockThrottledL1Factory(inFlight, peak),
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var inFlightExecs, peakExecs atomic.Int32
			// Track concurrent active Execute() bodies holding the entry slot (each Execute fires 2 requests concurrently).
			var activeSlots, peakSlots atomic.Int32
			baseRunner := tc.build(&inFlightExecs, &peakExecs)
			origFactory := baseRunner.Factory
			baseRunner.Factory = func(p Endpoint, d time.Duration) (*http.Client, error) {
				c, err := origFactory(p, d)
				if err != nil {
					return nil, err
				}
				return c, nil
			}
			// Wrap Factory so exit_before (1 per Execute) measures concurrent Execute slots on the entry.
			baseRunner.Factory = func(_ Endpoint, _ time.Duration) (*http.Client, error) {
				return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
					if req.URL.Hostname() == "api.ipify.org" {
						cur := activeSlots.Add(1)
						for {
							old := peakSlots.Load()
							if cur <= old || peakSlots.CompareAndSwap(old, cur) {
								break
							}
						}
						time.Sleep(25 * time.Millisecond)
						activeSlots.Add(-1)
						return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ip":"8.8.8.8"}`))}, nil
					}
					return &http.Response{StatusCode: 204, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
				})}, nil
			}

			var wg sync.WaitGroup
			for i := 0; i < 10; i++ {
				wg.Add(1)
				// Copy Runner by value (matching cmd/worker/main.go runNextTask signature)
				runnerCopy := baseRunner
				go func() {
					defer wg.Done()
					res, _ := runnerCopy.Execute(context.Background(), Work{
						Address:  "8.8.8.8",
						Profile:  L1Profile,
						Endpoint: ep,
					})
					if res.PlatformVerdict != "pass" {
						t.Errorf("expected pass, got %+v", res)
					}
				}()
			}
			wg.Wait()
			if peakSlots.Load() > 2 || peakSlots.Load() < 1 {
				t.Fatalf("expected concurrent entry executions to be capped at 2, got peak=%d", peakSlots.Load())
			}
		})
	}
}

func mockThrottledL1Factory(_, _ *atomic.Int32) func(Endpoint, time.Duration) (*http.Client, error) {
	return func(_ Endpoint, _ time.Duration) (*http.Client, error) {
		return &http.Client{}, nil
	}
}

func TestSocks5UpgradesToSocks5hAndNeverFallsBackDirectOnProxyFailure(t *testing.T) {
	// 1. Unit check: proxyURLForEndpoint always upgrades socks5 -> socks5h
	rawEp := Endpoint{Protocol: "socks5", Host: "9.9.9.9", Port: 45190, Username: "u1", Password: "p1"}
	if gotURL := proxyURLForEndpoint(rawEp); !strings.HasPrefix(gotURL, "socks5h://") {
		t.Fatalf("expected proxyURLForEndpoint to upgrade socks5 to socks5h://, got %s", gotURL)
	}

	// 2. Spin up a local mock SOCKS5 server that records ATYP (must be 0x03 domain name = socks5h remote DNS)
	//    and returns SOCKS5 failure 0x01 (general server failure) to verify zero direct fallback.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	defer ln.Close()
	tcpAddr := ln.Addr().(*net.TCPAddr)

	var domainConnectCount, rawIPConnectCount atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 260)
				// Greeting: VER, NMETHODS, METHODS...
				if _, err := io.ReadFull(c, buf[:2]); err != nil {
					return
				}
				nMethods := int(buf[1])
				if nMethods > 0 {
					if _, err := io.ReadFull(c, buf[:nMethods]); err != nil {
						return
					}
				}
				// Select NO AUTH (0x00)
				_, _ = c.Write([]byte{0x05, 0x00})

				// Connect request: VER, CMD, RSV, ATYP
				if _, err := io.ReadFull(c, buf[:4]); err != nil {
					return
				}
				switch buf[3] {
				case 0x03: // Domain name (socks5h remote DNS!)
					domainConnectCount.Add(1)
					if _, err := io.ReadFull(c, buf[:1]); err == nil {
						dlen := int(buf[0])
						_, _ = io.ReadFull(c, buf[:dlen+2])
					}
				case 0x01, 0x04: // IPv4 or IPv6 pre-resolved locally (would indicate local DNS leak)
					rawIPConnectCount.Add(1)
				}
				// Reply 0x01: general SOCKS server failure
				_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			}(conn)
		}
	}()

	t.Setenv("IP_ACCEPTANCE_MANAGED_ENDPOINTS", fmt.Sprintf("socks5://127.0.0.1:%d", tcpAddr.Port))
	managedSocks5 := Endpoint{
		Protocol: "socks5", // deliberately "socks5" (not "socks5h") to verify automatic upgrade!
		Host:     "127.0.0.1",
		Port:     tcpAddr.Port,
		Managed:  true,
	}

	// 3. candidateDial (bridge.go) must send domain name over SOCKS5 without resolving locally
	if conn, dialErr := candidateDial(context.Background(), managedSocks5, "nonexistent-remote-dns-only.invalid:443"); dialErr == nil {
		_ = conn.Close()
		t.Fatal("expected candidateDial to fail when SOCKS5 proxy returns 0x01")
	}
	if domainConnectCount.Load() < 1 || rawIPConnectCount.Load() != 0 {
		t.Fatalf("expected candidateDial to upgrade socks5->socks5h (ATYP=0x03 domain), got domain=%d rawIP=%d",
			domainConnectCount.Load(), rawIPConnectCount.Load())
	}

	// 4. Runner.Execute (L1Profile, Factory == nil) must also use socks5h (ATYP=0x03) and NEVER fall back to direct!
	beforeDomains := domainConnectCount.Load()
	realRunner := Runner{
		EntryLimiter: NewEntryLimiter(4, 1000),
	}
	l1Res, _ := realRunner.Execute(context.Background(), Work{
		Address:  "8.8.8.8",
		Profile:  L1Profile,
		Endpoint: managedSocks5,
	})
	if domainConnectCount.Load() <= beforeDomains || rawIPConnectCount.Load() != 0 {
		t.Fatalf("expected Runner L1 to connect via socks5h remote DNS (ATYP=0x03), got domain=%d (before=%d) rawIP=%d",
			domainConnectCount.Load(), beforeDomains, rawIPConnectCount.Load())
	}
	if l1Res.PlatformVerdict != "fail" || len(l1Res.Checks) == 0 || l1Res.Checks[0].State != "fail" {
		t.Fatalf("expected L1 to fail cleanly on SOCKS5 proxy error without direct fallback, got %+v", l1Res)
	}
}

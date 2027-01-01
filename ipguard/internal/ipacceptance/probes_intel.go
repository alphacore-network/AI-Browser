package ipacceptance

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TXTResolver is an optional extension to DNSResolver supporting Team Cymru
// BGP Origin ASN TXT lookups without requiring changes to simple mock resolvers.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// ---- Offline In-Memory CIDR Intelligence Store (0ms / 0-Quota) ----

type cidrEntry struct {
	prefix   netip.Prefix
	label    string
	isThreat bool
}

// OfflineIntelStore matches candidate IPs against authoritative cloud provider
// ranges and synced threat blocklists (Spamhaus DROP, IPsum, Tor Exit) in <0.05ms.
type OfflineIntelStore struct {
	mu      sync.RWMutex
	entries []cidrEntry
}

var defaultCloudCIDRs = []struct {
	cidr  string
	cloud string
}{
	{"104.16.0.0/12", "cloudflare"},
	{"172.64.0.0/13", "cloudflare"},
	{"162.158.0.0/15", "cloudflare"},
	{"3.0.0.0/9", "aws"},
	{"18.128.0.0/9", "aws"},
	{"52.0.0.0/11", "aws"},
	{"54.64.0.0/11", "aws"},
	{"34.64.0.0/10", "google_cloud"},
	{"35.184.0.0/13", "google_cloud"},
	{"35.192.0.0/12", "google_cloud"},
	{"20.0.0.0/11", "azure"},
	{"20.64.0.0/10", "azure"},
	{"129.146.0.0/16", "oracle_cloud"},
	{"132.145.0.0/16", "oracle_cloud"},
	{"159.65.0.0/16", "digitalocean"},
	{"167.99.0.0/16", "digitalocean"},
	{"167.172.0.0/16", "digitalocean"},
	{"95.216.0.0/16", "hetzner"},
	{"116.203.0.0/16", "hetzner"},
	{"51.38.0.0/16", "ovh"},
	{"51.68.0.0/16", "ovh"},
	{"45.76.0.0/16", "vultr"},
	{"149.28.0.0/16", "vultr"},
}

func NewDefaultOfflineIntelStore() *OfflineIntelStore {
	s := &OfflineIntelStore{}
	s.resetToBuiltins()
	if feedPath := strings.TrimSpace(os.Getenv("IPGUARD_OFFLINE_FEEDS_FILE")); feedPath != "" {
		if err := s.LoadFeedFile(feedPath); err != nil {
			log.Printf("offline intel feed not loaded, using built-in ranges only: %v", err)
		}
	}
	return s
}

func (s *OfflineIntelStore) resetToBuiltins() {
	entries := make([]cidrEntry, 0, len(defaultCloudCIDRs))
	for _, item := range defaultCloudCIDRs {
		if pfx, err := netip.ParsePrefix(item.cidr); err == nil {
			entries = append(entries, cidrEntry{prefix: pfx, label: item.cloud, isThreat: false})
		}
	}
	s.mu.Lock()
	s.entries = entries
	s.mu.Unlock()
}

// LoadFeedText parses lines in the format:
//   - "1.2.3.0/24 ; SBL123" (Spamhaus DROP)
//   - "1.2.3.4\t5" (stamparm/ipsum tab-separated IP + hit count >= 3)
//   - "cloud:aws 3.5.140.0/22" or "threat:tor_exit 185.220.101.1/32"
func (s *OfflineIntelStore) LoadFeedText(defaultTag string, isThreat bool, content string) int {
	if s == nil {
		return 0
	}
	tag := evidenceToken(defaultTag)
	if tag == "none" {
		tag = "custom_feed"
	}
	var added []cidrEntry
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if semi := strings.IndexByte(line, ';'); semi > 0 {
			line = strings.TrimSpace(line[:semi])
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		entryTag := tag
		entryThreat := isThreat
		rawTarget := fields[0]
		if strings.HasPrefix(fields[0], "cloud:") && len(fields) >= 2 {
			entryTag = evidenceToken(strings.TrimPrefix(fields[0], "cloud:"))
			entryThreat = false
			rawTarget = fields[1]
		} else if strings.HasPrefix(fields[0], "threat:") && len(fields) >= 2 {
			entryTag = evidenceToken(strings.TrimPrefix(fields[0], "threat:"))
			entryThreat = true
			rawTarget = fields[1]
		} else if len(fields) == 2 {
			// stamparm/ipsum format: "<ip> <count>" — only admit high-confidence >= 3 list hits
			if hits, err := strconv.Atoi(fields[1]); err == nil && hits < 3 {
				continue
			}
		}
		if pfx, err := netip.ParsePrefix(rawTarget); err == nil {
			added = append(added, cidrEntry{prefix: pfx, label: truncateAttr(entryTag, 64), isThreat: entryThreat})
		} else if addr, err := netip.ParseAddr(rawTarget); err == nil && addr.Is4() {
			added = append(added, cidrEntry{prefix: netip.PrefixFrom(addr, 32), label: truncateAttr(entryTag, 64), isThreat: entryThreat})
		}
		if len(added) >= 200000 {
			break
		}
	}
	if len(added) == 0 {
		return 0
	}
	s.mu.Lock()
	s.entries = append(s.entries, added...)
	s.mu.Unlock()
	return len(added)
}

func (s *OfflineIntelStore) LoadFeedFile(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	s.LoadFeedText("local_feed", true, string(b))
	return nil
}

func (s *OfflineIntelStore) Match(rawIP string) (cloud string, threats []string) {
	if s == nil {
		return "", nil
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return "", nil
	}
	seenThreat := map[string]bool{}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.entries {
		if e.prefix.Contains(addr) {
			if e.isThreat {
				if !seenThreat[e.label] && len(threats) < 16 {
					seenThreat[e.label] = true
					threats = append(threats, e.label)
				}
			} else if cloud == "" {
				cloud = e.label
			}
		}
	}
	return cloud, threats
}

var defaultOfflineIntelStore = NewDefaultOfflineIntelStore()

func (r *Runner) activeOfflineStore() *OfflineIntelStore {
	if r.OfflineStore != nil {
		return r.OfflineStore
	}
	return defaultOfflineIntelStore
}

func (r *Runner) probeOfflineIntel(address string) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("offline_intel", "pass", "")
	store := r.activeOfflineStore()
	cloud, threats := store.Match(address)
	c.DurationMS = time.Since(start).Milliseconds()
	if threats == nil {
		threats = []string{}
	}
	attrs := &IPAttributes{
		CloudProvider:      cloud,
		OfflineFeedsListed: threats,
	}
	feedsEv := "none"
	if len(threats) > 0 {
		c.State = "fail"
		c.Reason = "offline_threat_feed_listed"
		c.Abuser = boolPtr(true)
		feedsEv = "[" + strings.Join(threats, ",") + "]"
	} else if cloud != "" {
		c.State = "review"
		c.Reason = "known_cloud_cidr"
	}
	c.Evidence = fmt.Sprintf("cloud=%s feeds=%s", orNone(cloud), feedsEv)
	return c, attrs
}

// ---- BGP Upstream Topology, RIR Official RDAP Age & Team Cymru DNS ----

// Known wholesale datacenter / proxy transit providers frequently used as sole
// upstreams by shell/fake "ISP" ASNs that have zero downstream customers.
var wholesaleHostingTransitASNs = map[int]bool{
	174:    true, // Cogent
	6939:   true, // Hurricane Electric
	9009:   true, // M247
	16276:  true, // OVH
	20473:  true, // Choopa / Vultr
	21859:  true, // Zenlayer
	24940:  true, // Hetzner
	40676:  true, // Psychz
	60068:  true, // Datacamp / CDN77
	60781:  true, // Leaseweb
	8100:   true, // QuadraNet
	46562:  true, // Performive / Total Server Solutions
	53667:  true, // FranTech / BuyVM
	206092: true, // IPXO / wholesale leasing
}

func lookupTeamCymruASN(ctx context.Context, resolver DNSResolver, rawIP string) int {
	tr, ok := resolver.(TXTResolver)
	if !ok || tr == nil {
		return 0
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil || !addr.Is4() {
		return 0
	}
	b := addr.As4()
	q := fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", b[3], b[2], b[1], b[0])
	subCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	txts, err := tr.LookupTXT(subCtx, q)
	if err != nil {
		return 0
	}
	for _, txt := range txts {
		// Example TXT: "7922 | 73.15.20.0/24 | US | arin | 2005-09-16"
		parts := strings.Split(txt, "|")
		if len(parts) >= 1 {
			fields := strings.Fields(parts[0])
			if len(fields) > 0 {
				if asn := parseASNNumber(fields[0]); asn > 0 {
					return asn
				}
			}
		}
	}
	return 0
}

func parseRDAPRegistrationAgeDays(d map[string]any, now time.Time) *int {
	if d == nil {
		return nil
	}
	events, ok := d["events"].([]any)
	if !ok || len(events) == 0 {
		return nil
	}
	var latestChange time.Time
	for _, item := range events {
		ev, _ := item.(map[string]any)
		if ev == nil {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(stringField(ev, "eventAction")))
		switch action {
		case "last changed", "registration", "reassignment", "transfer":
			rawDate := strings.TrimSpace(stringField(ev, "eventDate"))
			if t, err := time.Parse(time.RFC3339, rawDate); err == nil && !t.After(now.Add(24*time.Hour)) {
				if t.After(latestChange) {
					latestChange = t
				}
			}
		}
	}
	if latestChange.IsZero() {
		return nil
	}
	days := int(now.Sub(latestChange).Hours() / 24)
	if days < 0 {
		days = 0
	}
	if days > 36500 {
		days = 36500
	}
	return intPtr(days)
}

func (r *Runner) probeBGPTopology(ctx context.Context, w Work, targetASN int) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("bgp_topology", "pass", "")
	now := time.Now().UTC()

	cymruASN := lookupTeamCymruASN(ctx, r.dnsResolver(), w.Address)
	if targetASN <= 0 && cymruASN > 0 {
		targetASN = cymruASN
	}

	var regAgeDays *int
	rdapFetched := false
	rdapCtx, rdapCancel := context.WithTimeout(ctx, 6*time.Second)
	rdapBody, rdapStatus, _, rdapErr := r.requestText(rdapCtx, Endpoint{}, "https://rdap.org/ip/"+url.PathEscape(w.Address), map[string]string{"Accept": "application/rdap+json, application/json"}, 128*1024)
	rdapCancel()
	if rdapErr == nil && isRedirectStatus(rdapStatus) {
		// Follow one HTTPS RIR RDAP redirect safely (e.g. rdap.org -> rdap.arin.net / rdap.apnic.net / rdap.db.ripe.net)
		rdapBody, rdapStatus = r.followSafeRDAPRedirect(ctx, w.Address)
	}
	if rdapStatus == http.StatusOK && rdapBody != "" {
		var rdapMap map[string]any
		if json.Unmarshal([]byte(rdapBody), &rdapMap) == nil {
			rdapFetched = true
			regAgeDays = parseRDAPRegistrationAgeDays(rdapMap, now)
		}
	}

	var upstreams []int
	var shellISP *bool
	neighFetched := false
	if targetASN > 0 {
		upstreams, shellISP, neighFetched = r.asnNeighbours(ctx, targetASN)
	}

	c.DurationMS = time.Since(start).Milliseconds()
	if !rdapFetched && !neighFetched && cymruASN == 0 {
		c.State = "review"
		c.Reason = "topology_unavailable"
		return c, nil
	}

	attrs := &IPAttributes{
		RegistrationAgeDays: regAgeDays,
		UpstreamASNs:        upstreams,
		ShellISPSuspected:   shellISP,
		CymruASN:            cymruASN,
	}
	if regAgeDays != nil && *regAgeDays < 30 {
		attrs.RecentTransferRisk = boolPtr(true)
	}

	switch {
	case shellISP != nil && *shellISP:
		c.State = "review"
		c.Reason = "shell_isp_transit_topology"
	case regAgeDays != nil && *regAgeDays < 30:
		c.State = "review"
		c.Reason = "recent_rir_reassignment"
	default:
		c.State = "pass"
		c.Reason = ""
	}

	var ev []string
	if regAgeDays != nil {
		ev = append(ev, fmt.Sprintf("reg_age_days=%d", *regAgeDays))
	}
	if attrs.RecentTransferRisk != nil {
		ev = append(ev, "recent_transfer="+strconv.FormatBool(*attrs.RecentTransferRisk))
	}
	if shellISP != nil {
		ev = append(ev, "shell_isp="+strconv.FormatBool(*shellISP))
	}
	if cymruASN > 0 {
		ev = append(ev, fmt.Sprintf("cymru_asn=AS%d", cymruASN))
	}
	if len(upstreams) > 0 {
		parts := make([]string, len(upstreams))
		for i, u := range upstreams {
			parts[i] = fmt.Sprintf("AS%d", u)
		}
		ev = append(ev, "upstreams=["+strings.Join(parts, ",")+"]")
	}
	if len(ev) == 0 {
		ev = append(ev, "topology=checked")
	}
	c.Evidence = strings.Join(ev, " ")
	return c, attrs
}

// asnNeighbours reads an ASN's upstreams from RIPEstat, at most eight of them.
// An ASN without customers whose upstreams all sell hosting transit looks like a
// shell ISP; without any upstream that stays unknown.
func (r *Runner) asnNeighbours(ctx context.Context, asn int) (upstreams []int, shellISP *bool, fetched bool) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	resp, status, err := r.getJSON(ctx, Endpoint{}, "https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS"+strconv.Itoa(asn))
	if err != nil || status != http.StatusOK {
		return nil, nil, false
	}
	neighbours, ok := mapField(resp, "data")["neighbours"].([]any)
	if !ok {
		return nil, nil, false
	}
	customers, allWholesale := 0, true
	for _, item := range neighbours {
		nb, _ := item.(map[string]any)
		n := parseASNNumber(nb["asn"])
		if n <= 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(stringField(nb, "type"))) {
		case "left":
			if !slices.Contains(upstreams, n) {
				upstreams = append(upstreams, n)
				allWholesale = allWholesale && wholesaleHostingTransitASNs[n]
			}
		case "right":
			customers++
		}
	}
	if len(upstreams) == 0 {
		return nil, nil, true
	}
	sort.Ints(upstreams)
	return upstreams[:min(len(upstreams), 8)], boolPtr(allWholesale && customers == 0), true
}

func (r *Runner) enrichBGPNeighbours(ctx context.Context, targetASN int, ch *Check, attrsPtr **IPAttributes) {
	upstreams, shellISP, _ := r.asnNeighbours(ctx, targetASN)
	if shellISP == nil {
		return
	}
	allWholesale := *shellISP
	if *attrsPtr == nil {
		*attrsPtr = &IPAttributes{}
	}
	(*attrsPtr).UpstreamASNs = upstreams
	(*attrsPtr).ShellISPSuspected = shellISP

	if allWholesale && ch.State == "pass" {
		ch.State = "review"
		ch.Reason = "shell_isp_transit_topology"
	}
	parts := make([]string, len(upstreams))
	for i, u := range upstreams {
		parts[i] = fmt.Sprintf("AS%d", u)
	}
	if ch.Evidence == "" || ch.Evidence == "topology=checked" {
		ch.Evidence = fmt.Sprintf("shell_isp=%t upstreams=[%s]", allWholesale, strings.Join(parts, ","))
	} else {
		if !strings.Contains(ch.Evidence, "shell_isp=") {
			ch.Evidence += fmt.Sprintf(" shell_isp=%t", allWholesale)
		}
		if !strings.Contains(ch.Evidence, "upstreams=") {
			ch.Evidence += " upstreams=[" + strings.Join(parts, ",") + "]"
		}
	}
}

func isAllowedRDAPHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, root := range []string{"rdap.org", "arin.net", "ripe.net", "apnic.net", "lacnic.net", "afrinic.net", "nic.br", "twnic.tw", "jpnic.or.jp"} {
		if host == root || strings.HasSuffix(host, "."+root) {
			return true
		}
	}
	return false
}

func (r *Runner) followSafeRDAPRedirect(ctx context.Context, address string) (string, int) {
	subCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	_, status, headers, err := r.requestText(subCtx, Endpoint{}, "https://rdap.org/ip/"+url.PathEscape(address), map[string]string{"Accept": "application/rdap+json, application/json"}, 4096)
	if err != nil || !isRedirectStatus(status) || headers == nil {
		return "", 0
	}
	loc := strings.TrimSpace(headers.Get("Location"))
	u, err := url.Parse(loc)
	if err != nil || u.Scheme != "https" || u.User != nil || !isAllowedRDAPHost(u.Hostname()) {
		return "", 0
	}
	body, status2, _, err2 := r.requestText(subCtx, Endpoint{}, u.String(), map[string]string{"Accept": "application/rdap+json, application/json"}, 128*1024)
	if err2 != nil {
		return "", 0
	}
	return body, status2
}

// ---- Keyless StopForumSpam Registration / Proxy-Abuse History ----

func (r *Runner) probeStopForumSpam(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("stopforumspam", "review", "provider_unavailable")
	subCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	target := "https://api.stopforumspam.org/api?ip=" + url.QueryEscape(w.Address) + "&json"
	d, status, err := r.getJSON(subCtx, Endpoint{}, target)
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = status
	if status == http.StatusTooManyRequests {
		c.Reason = "provider_rate_limited"
		return c, nil
	}
	if err != nil || status != http.StatusOK || d == nil {
		return c, nil
	}
	if succ, ok := d["success"].(float64); ok && succ != 1 {
		return c, nil
	}
	if succB, ok := d["success"].(bool); ok && !succB {
		return c, nil
	}
	ipObj := mapField(d, "ip")
	if ipObj == nil {
		c.Reason = "provider_fields_missing"
		return c, nil
	}

	appears := false
	switch v := ipObj["appears"].(type) {
	case float64:
		appears = v > 0
	case bool:
		appears = v
	}
	freq := 0
	if vf, ok := ipObj["frequency"].(float64); ok && vf >= 0 && vf <= 1000000 {
		freq = int(vf)
	}
	conf := 0.0
	if vc, ok := ipObj["confidence"].(float64); ok && !math.IsNaN(vc) && vc >= 0 {
		conf = vc
	}

	switch {
	case appears && (freq >= 10 || conf >= 75):
		c.State = "fail"
		c.Reason = "forum_spam_abuser"
		c.Abuser = boolPtr(true)
	case appears:
		c.State = "review"
		c.Reason = "forum_spam_history"
	default:
		c.State = "pass"
		c.Reason = ""
	}
	c.Evidence = fmt.Sprintf("appears=%t frequency=%d", appears, freq)
	return c, &IPAttributes{
		ForumSpamAppears:   boolPtr(appears),
		ForumSpamFrequency: intPtr(freq),
	}
}

// ---- Physical Tunnel RTT Delta & Multi-CDN Anycast Edge Triangulation ----

func extractFastlyIATA(headers http.Header) string {
	if headers == nil {
		return ""
	}
	raw := strings.TrimSpace(headers.Get("X-Served-By"))
	if raw == "" {
		return ""
	}
	// Multi-shield format: "cache-iad-kiad7000025-IAD, cache-lax10623-LAX" -> take last edge POP
	parts := strings.Split(raw, ",")
	last := strings.TrimSpace(parts[len(parts)-1])
	if idx := strings.LastIndexByte(last, '-'); idx >= 0 && idx+4 == len(last) {
		code := strings.ToUpper(last[idx+1:])
		if _, known := cloudflareColoCountry[code]; known {
			return code
		}
	}
	return ""
}

func extractCloudFrontIATA(headers http.Header) string {
	if headers == nil {
		return ""
	}
	raw := strings.ToUpper(strings.TrimSpace(headers.Get("X-Amz-Cf-Pop")))
	if len(raw) >= 3 {
		code := raw[:3]
		if _, known := cloudflareColoCountry[code]; known {
			return code
		}
	}
	return ""
}

func extractNetflixRegion(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u == nil {
		return ""
	}
	segments := strings.Split(strings.Trim(u.Path, "/"), "/")
	// e.g. /sg/title/70143836 or /sg-en/title/70143836
	if len(segments) >= 2 && segments[1] == "title" {
		first := segments[0]
		if len(first) == 2 {
			cc := strings.ToUpper(first)
			if countryPattern.MatchString(cc) {
				return cc
			}
		} else if len(first) >= 5 && first[2] == '-' {
			cc := strings.ToUpper(first[:2])
			if countryPattern.MatchString(cc) {
				return cc
			}
		}
	}
	return ""
}

func (r *Runner) measureEntryTCPHandshakeMS(ctx context.Context, ep Endpoint) (int64, bool) {
	if r.EntryRTTProbe != nil {
		return r.EntryRTTProbe(ctx, ep)
	}
	if r.Factory != nil || ep.Host == "" || ep.Port <= 0 {
		return 0, false
	}
	subCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	d := net.Dialer{Timeout: 2500 * time.Millisecond}
	t0 := time.Now()
	conn, err := d.DialContext(subCtx, "tcp", net.JoinHostPort(ep.Host, itoa(ep.Port)))
	if err != nil {
		return 0, false
	}
	elapsed := time.Since(t0).Milliseconds()
	_ = conn.Close()
	if elapsed < 1 {
		elapsed = 1
	}
	return elapsed, true
}

func (r *Runner) probeTunnelNetprobe(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("tunnel_netprobe", "review", "tunnel_probe_unavailable")
	subCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	var (
		entryMS    int64
		hasEntryMS bool
		cfBody     string
		cfStatus   int
		cfTunnelMS int64
		cfErr      error
		awsHeaders http.Header
		fastlyHdrs http.Header
	)

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		entryMS, hasEntryMS = r.measureEntryTCPHandshakeMS(subCtx, w.Endpoint)
	}()
	go func() {
		defer wg.Done()
		// The fastest of five requests is the path itself; anything above it is jitter.
		for i := 0; i < 5; i++ {
			client, err := r.client(subCtx, w.Endpoint, 8*time.Second) // paces each request
			if err != nil {
				if i == 0 {
					cfErr = err
				}
				return
			}
			timedCtx, sinceSent := timeRequest(subCtx)
			body, status, _, err := fetchText(timedCtx, client, "https://one.one.one.one/cdn-cgi/trace", nil, 8*1024)
			ms := sinceSent()
			if i == 0 {
				cfBody, cfStatus, cfErr, cfTunnelMS = body, status, err, ms
			}
			if err != nil || status != http.StatusOK {
				break
			}
			cfTunnelMS = min(cfTunnelMS, ms)
		}
	}()
	go func() {
		defer wg.Done()
		_, _, awsHeaders, _ = r.requestText(subCtx, w.Endpoint, "https://d1.awsstatic.com/favicon.ico", nil, 512)
	}()
	go func() {
		defer wg.Done()
		_, _, fastlyHdrs, _ = r.requestText(subCtx, w.Endpoint, "https://www.redditstatic.com/favicon.ico", nil, 512)
	}()
	wg.Wait()
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = cfStatus

	var colos []string
	var coloCodes []string
	loc := strings.ToUpper(strings.TrimSpace(w.CountryCode))

	if cfErr == nil && cfStatus == http.StatusOK {
		kv := parseCFTrace(cfBody)
		if loc == "" && countryPattern.MatchString(strings.ToUpper(kv["loc"])) {
			loc = strings.ToUpper(kv["loc"])
		}
		if colo := strings.ToUpper(strings.TrimSpace(kv["colo"])); colo != "" {
			if _, ok := cloudflareColoCountry[colo]; ok {
				colos = append(colos, "CF:"+colo)
				coloCodes = append(coloCodes, colo)
			}
		}
	}
	if fsColo := extractFastlyIATA(fastlyHdrs); fsColo != "" {
		colos = append(colos, "FS:"+fsColo)
		coloCodes = append(coloCodes, fsColo)
	}
	if awsColo := extractCloudFrontIATA(awsHeaders); awsColo != "" {
		colos = append(colos, "AWS:"+awsColo)
		coloCodes = append(coloCodes, awsColo)
	}

	if len(colos) == 0 && !hasEntryMS {
		if w.BridgedRelay {
			c.State = "pass"
			c.Reason = ""
			c.Evidence = "advisory=true; bridged_relay=true"
		}
		return c, nil
	}

	var attrs IPAttributes
	attrs.MultiCDNColos = colos

	mismatchCount := 0
	sameCountryEdge := false
	for _, code := range coloCodes {
		_, edgeCC, mm := evaluateCloudflareEdge(code, loc)
		if edgeCC != "" && edgeCC == loc {
			sameCountryEdge = true
		}
		if mm != nil && *mm {
			mismatchCount++
		}
	}
	if mismatchCount >= 2 || (mismatchCount >= 1 && len(coloCodes) == 1) {
		attrs.EdgeMismatch = boolPtr(true)
	}

	// Tunnel forwarding overhead: once connected, a request takes one round trip to the entry
	// plus whatever lies behind it.
	if hasEntryMS && cfErr == nil && cfStatus == http.StatusOK && cfTunnelMS > 0 {
		overhead := cfTunnelMS - entryMS
		if overhead < 0 {
			overhead = 0
		}
		attrs.TunnelOverheadMS = int64Ptr(overhead)
		// When the Anycast POP is in the same country as the claimed IP, >220ms residual
		// tunnel overhead indicates multi-hop proxy chaining / remote residential backhaul.
		chainRisk := !w.BridgedRelay && sameCountryEdge && overhead >= 220
		attrs.TunnelChainRisk = boolPtr(chainRisk)
	}

	switch {
	case w.BridgedRelay:
		c.State = "pass"
		c.Reason = ""
	case mismatchCount >= 2:
		c.State = "review"
		c.Reason = "multi_cdn_continent_mismatch"
	case attrs.TunnelChainRisk != nil && *attrs.TunnelChainRisk:
		c.State = "review"
		c.Reason = "chained_tunnel_latency_anomaly"
	default:
		c.State = "pass"
		c.Reason = ""
	}

	var ev []string
	if w.BridgedRelay {
		ev = append(ev, "advisory=true; bridged_relay=true")
	}
	if len(colos) > 0 {
		ev = append(ev, "cdn_colos=["+strings.Join(colos, ",")+"]")
	} else {
		ev = append(ev, "cdn_colos=none")
	}
	if attrs.TunnelOverheadMS != nil {
		ev = append(ev, fmt.Sprintf("overhead_ms=%d", *attrs.TunnelOverheadMS))
	}
	if attrs.TunnelChainRisk != nil {
		ev = append(ev, "chain_risk="+strconv.FormatBool(*attrs.TunnelChainRisk))
	}
	c.Evidence = strings.Join(ev, " ")
	if attrs.IsEmpty() {
		return c, nil
	}
	return c, &attrs
}

// ---- Optional Configured Intelligence Providers (GreyNoise / Ipregistry / ipdata / Scamalytics) ----

func (r *Runner) probeGreyNoise(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("greynoise", "review", "provider_unavailable")
	if r.GreyNoiseKey == "" {
		c.Reason = "provider_key_not_configured"
		return c, nil
	}
	target := "https://api.greynoise.io/v3/community/" + url.PathEscape(w.Address)
	body, status, _, err := r.requestText(ctx, Endpoint{}, target, map[string]string{
		"key":    r.GreyNoiseKey,
		"Accept": "application/json",
	}, 64*1024)
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = status
	if status == http.StatusNotFound {
		// GreyNoise Community returns 404 when IP has neither internet-wide scan noise nor RIOT presence -> clean!
		c.State = "pass"
		c.Reason = ""
		c.Evidence = "noise=false riot=false"
		return c, &IPAttributes{GreyNoiseNoise: boolPtr(false), GreyNoiseRIOT: boolPtr(false)}
	}
	if status == http.StatusTooManyRequests {
		c.Reason = "provider_rate_limited"
		return c, nil
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		c.Reason = "provider_access_denied"
		return c, nil
	}
	if err != nil || status != http.StatusOK {
		return c, nil
	}
	var d map[string]any
	if json.Unmarshal([]byte(body), &d) != nil {
		c.Reason = "provider_response_invalid"
		return c, nil
	}
	if ipStr := stringField(d, "ip"); ipStr != "" && ipStr != w.Address {
		c.Reason = "provider_target_mismatch"
		return c, nil
	}
	noise := boolField(d, "noise")
	riot := boolField(d, "riot")
	classification := strings.ToLower(strings.TrimSpace(stringField(d, "classification")))
	switch {
	case classification == "malicious":
		c.State = "fail"
		c.Reason = "greynoise_malicious_scanner"
		c.Compromised = boolPtr(true)
	case noise != nil && *noise && (riot == nil || !*riot):
		c.State = "review"
		c.Reason = "greynoise_background_scanner"
	default:
		c.State = "pass"
		c.Reason = ""
	}
	nVal := noise != nil && *noise
	rVal := riot != nil && *riot
	c.Evidence = fmt.Sprintf("noise=%t riot=%t classification=%s", nVal, rVal, orNone(classification))
	return c, &IPAttributes{GreyNoiseNoise: boolPtr(nVal), GreyNoiseRIOT: boolPtr(rVal)}
}

func (r *Runner) probeIpregistry(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("ipregistry", "review", "provider_unavailable")
	if r.IpregistryKey == "" {
		c.Reason = "provider_key_not_configured"
		return c, nil
	}
	target := "https://api.ipregistry.co/" + url.PathEscape(w.Address) + "?key=" + url.QueryEscape(r.IpregistryKey)
	body, status, _, err := r.requestText(ctx, Endpoint{}, target, map[string]string{"Accept": "application/json"}, 128*1024)
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = status
	if status == http.StatusTooManyRequests {
		c.Reason = "provider_rate_limited"
		return c, nil
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		c.Reason = "provider_access_denied"
		return c, nil
	}
	if err != nil || status != http.StatusOK {
		return c, nil
	}
	var d map[string]any
	if json.Unmarshal([]byte(body), &d) != nil {
		c.Reason = "provider_response_invalid"
		return c, nil
	}
	if stringField(d, "ip") != w.Address {
		c.Reason = "provider_target_mismatch"
		return c, nil
	}

	var attrs IPAttributes
	if conn := mapField(d, "connection"); conn != nil {
		attrs.ASN = parseASNNumber(conn["asn"])
		attrs.ASNOrg = truncateAttr(stringField(conn, "organization"), 160)
		attrs.ASNRoute = truncateAttr(stringField(conn, "route"), 160)
		attrs.ASNType = truncateAttr(strings.ToLower(stringField(conn, "type")), 160)
	}
	if comp := mapField(d, "company"); comp != nil {
		attrs.CompanyName = truncateAttr(stringField(comp, "name"), 160)
		attrs.CompanyType = truncateAttr(strings.ToLower(stringField(comp, "type")), 160)
	}
	if attrs.ASNType != "" && attrs.CompanyType != "" {
		attrs.DualISP = boolPtr(attrs.ASNType == "isp" && attrs.CompanyType == "isp")
	}
	if carrier := mapField(d, "carrier"); carrier != nil && stringField(carrier, "name") != "" {
		attrs.Mobile = boolPtr(true)
	}
	if loc := mapField(d, "location"); loc != nil {
		if countryObj := mapField(loc, "country"); countryObj != nil {
			c.CountryCode = stringField(countryObj, "code")
		}
		c.City = stringField(loc, "city")
	}
	if tz := mapField(d, "time_zone"); tz != nil {
		c.Timezone = stringField(tz, "id")
	}
	sanitizeCheckGeo(&c)

	sec := mapField(d, "security")
	if sec == nil {
		c.Reason = "provider_fields_missing"
		return c, nil
	}
	c.Proxy = boolField(sec, "is_proxy")
	c.VPN = boolField(sec, "is_vpn")
	c.Tor = boolField(sec, "is_tor")
	mergePositiveFlag(&c.Tor, boolField(sec, "is_tor_exit"))
	c.Hosting = boolField(sec, "is_cloud_provider")
	if attrs.ASNType == "hosting" || attrs.CompanyType == "hosting" {
		c.Hosting = boolPtr(true)
	}
	c.Abuser = boolField(sec, "is_abuser")
	mergePositiveFlag(&c.Abuser, boolField(sec, "is_attacker"))
	c.Anonymous = boolField(sec, "is_anonymous")
	mergePositiveFlag(&c.Proxy, boolField(sec, "is_relay"))

	if adverseClassification(c) {
		c.State = "fail"
		c.Reason = "proxy_or_hosting_flag"
	} else {
		c.State = "pass"
		c.Reason = ""
	}
	var ev []string
	if attrs.ASN > 0 {
		ev = append(ev, fmt.Sprintf("asn=AS%d", attrs.ASN))
	}
	if attrs.DualISP != nil {
		ev = append(ev, "dual_isp="+strconv.FormatBool(*attrs.DualISP))
	}
	c.Evidence = strings.Join(ev, " ")
	if attrs.IsEmpty() {
		return c, nil
	}
	return c, &attrs
}

func (r *Runner) probeIPData(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("ipdata", "review", "provider_unavailable")
	if r.IPDataKey == "" {
		c.Reason = "provider_key_not_configured"
		return c, nil
	}
	target := "https://api.ipdata.co/" + url.PathEscape(w.Address) + "?api-key=" + url.QueryEscape(r.IPDataKey)
	body, status, _, err := r.requestText(ctx, Endpoint{}, target, map[string]string{"Accept": "application/json"}, 128*1024)
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = status
	if status == http.StatusTooManyRequests {
		c.Reason = "provider_rate_limited"
		return c, nil
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		c.Reason = "provider_access_denied"
		return c, nil
	}
	if err != nil || status != http.StatusOK {
		return c, nil
	}
	var d map[string]any
	if json.Unmarshal([]byte(body), &d) != nil {
		c.Reason = "provider_response_invalid"
		return c, nil
	}
	if stringField(d, "ip") != w.Address {
		c.Reason = "provider_target_mismatch"
		return c, nil
	}
	var attrs IPAttributes
	if asnObj := mapField(d, "asn"); asnObj != nil {
		attrs.ASN = parseASNNumber(asnObj["asn"])
		attrs.ASNOrg = truncateAttr(stringField(asnObj, "name"), 160)
		attrs.ASNRoute = truncateAttr(stringField(asnObj, "route"), 160)
		attrs.ASNType = truncateAttr(strings.ToLower(stringField(asnObj, "type")), 160)
	}
	c.CountryCode = stringField(d, "country_code")
	c.City = stringField(d, "city")
	if tz := mapField(d, "time_zone"); tz != nil {
		c.Timezone = stringField(tz, "name")
	}
	sanitizeCheckGeo(&c)

	threat := mapField(d, "threat")
	if threat == nil {
		c.Reason = "provider_fields_missing"
		return c, nil
	}
	c.Proxy = boolField(threat, "is_proxy")
	mergePositiveFlag(&c.Proxy, boolField(threat, "is_icloud_relay"))
	c.VPN = boolField(threat, "is_vpn")
	c.Tor = boolField(threat, "is_tor")
	c.Hosting = boolField(threat, "is_datacenter")
	c.Anonymous = boolField(threat, "is_anonymous")
	c.Abuser = boolField(threat, "is_known_abuser")
	mergePositiveFlag(&c.Abuser, boolField(threat, "is_known_attacker"))

	if adverseClassification(c) {
		c.State = "fail"
		c.Reason = "proxy_or_hosting_flag"
	} else {
		c.State = "pass"
		c.Reason = ""
	}
	if attrs.ASN > 0 {
		c.Evidence = fmt.Sprintf("asn=AS%d", attrs.ASN)
	}
	if attrs.IsEmpty() {
		return c, nil
	}
	return c, &attrs
}

func (r *Runner) probeScamalytics(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("scamalytics", "review", "provider_unavailable")
	if r.ScamalyticsKey == "" || r.ScamalyticsUser == "" || !identifierPattern.MatchString(r.ScamalyticsUser) {
		c.Reason = "provider_key_not_configured"
		return c, nil
	}
	target := "https://api11.scamalytics.com/" + url.PathEscape(r.ScamalyticsUser) + "/?key=" + url.QueryEscape(r.ScamalyticsKey) + "&ip=" + url.QueryEscape(w.Address)
	body, status, _, err := r.requestText(ctx, Endpoint{}, target, map[string]string{"Accept": "application/json"}, 128*1024)
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = status
	if status == http.StatusTooManyRequests {
		c.Reason = "provider_rate_limited"
		return c, nil
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		c.Reason = "provider_access_denied"
		return c, nil
	}
	if err != nil || status != http.StatusOK {
		return c, nil
	}
	var d map[string]any
	if json.Unmarshal([]byte(body), &d) != nil {
		c.Reason = "provider_response_invalid"
		return c, nil
	}
	if st := strings.ToLower(stringField(d, "status")); st != "" && st != "ok" {
		c.Reason = "provider_access_denied"
		return c, nil
	}
	if ipStr := stringField(d, "ip"); ipStr != "" && ipStr != w.Address {
		c.Reason = "provider_target_mismatch"
		return c, nil
	}

	var score *int
	switch v := d["score"].(type) {
	case float64:
		if !math.IsNaN(v) && v >= 0 && v <= 100 {
			s := int(math.Round(v))
			score = &s
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 && n <= 100 {
			score = &n
		}
	}
	if score == nil {
		c.Reason = "provider_fields_missing"
		return c, nil
	}
	c.Risk = score
	if proxies := mapField(d, "proxies"); proxies != nil {
		c.VPN = boolField(proxies, "is_vpn")
		c.Tor = boolField(proxies, "is_tor_exit_node")
		c.Hosting = boolField(proxies, "is_datacenter")
		c.Proxy = boolField(proxies, "is_public_proxy")
		mergePositiveFlag(&c.Proxy, boolField(proxies, "is_web_proxy"), boolField(proxies, "is_apple_icloud_private_relay"))
	}

	switch {
	case adverseClassification(c) || *score >= 75:
		c.State = "fail"
		c.Reason = "proxy_or_hosting_flag"
	case *score >= 30:
		c.State = "review"
		c.Reason = "elevated_risk_score"
	default:
		c.State = "pass"
		c.Reason = ""
	}
	c.Evidence = fmt.Sprintf("scamalytics_score=%d", *score)
	return c, &IPAttributes{
		ScamalyticsScore: intPtr(*score),
		RiskScore:        intPtr(*score),
	}
}

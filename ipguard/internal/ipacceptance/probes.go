package ipacceptance

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DNSResolver abstracts reverse-DNS and DNSBL lookups for deterministic unit tests.
type DNSResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

func (r *Runner) dnsResolver() DNSResolver {
	if r.DNSResolver != nil {
		return r.DNSResolver
	}
	return net.DefaultResolver
}

func (r *Runner) lookupDNSBL(ctx context.Context, name, zone string) ([]string, error) {
	if r.DNSResolver != nil {
		return r.DNSResolver.LookupHost(ctx, name)
	}
	return directDNSBL.lookup(ctx, name, zone)
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func evidenceToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "none"
	}
	return strings.Join(strings.Fields(s), "_")
}

func (r *Runner) requestText(ctx context.Context, p Endpoint, target string, headers map[string]string, maxBytes int64) (string, int, http.Header, error) {
	c, err := r.client(ctx, p, 12*time.Second)
	if err != nil {
		return "", 0, nil, err
	}
	return fetchText(ctx, c, target, headers, maxBytes)
}

// timeRequest reports milliseconds since the request was last written, so connection setup
// (TCP, SOCKS and TLS handshakes) is not counted as latency.
func timeRequest(ctx context.Context) (context.Context, func() int64) {
	var sent atomic.Pointer[time.Time]
	mark := func() { now := time.Now(); sent.Store(&now) }
	mark()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { mark() },
	})
	return ctx, func() int64 { return max(1, time.Since(*sent.Load()).Milliseconds()) }
}

func fetchText(ctx context.Context, c *http.Client, target string, headers map[string]string, maxBytes int64) (string, int, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", 0, nil, err
	}
	req.Header.Set("User-Agent", "ipguard-ip-acceptance/2")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", resp.StatusCode, resp.Header, err
	}
	if int64(len(b)) > maxBytes {
		b = b[:maxBytes]
	}
	return string(b), resp.StatusCode, resp.Header, nil
}

func parseCFTrace(body string) map[string]string {
	kv := make(map[string]string)
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && k != "" {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return kv
}

func parseWHOISRangeSize(val string) uint64 {
	val = strings.TrimSpace(val)
	if val == "" {
		return math.MaxUint64
	}
	if left, right, ok := strings.Cut(val, "-"); ok {
		startIP, err1 := netip.ParseAddr(strings.TrimSpace(left))
		endIP, err2 := netip.ParseAddr(strings.TrimSpace(right))
		if err1 == nil && err2 == nil && startIP.Is4() && endIP.Is4() {
			s4, e4 := startIP.As4(), endIP.As4()
			sNum := binary.BigEndian.Uint32(s4[:])
			eNum := binary.BigEndian.Uint32(e4[:])
			if eNum >= sNum {
				return uint64(eNum-sNum) + 1
			}
		}
	}
	best := uint64(math.MaxUint64)
	for _, part := range strings.Split(val, ",") {
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		pfx, err := netip.ParsePrefix(fields[0])
		if err != nil {
			continue
		}
		bits := pfx.Bits()
		var sz uint64
		if pfx.Addr().Is4() && bits >= 0 && bits <= 32 {
			sz = uint64(1) << uint(32-bits)
		} else if pfx.Addr().Is6() && bits >= 0 && bits <= 128 {
			sz = (uint64(1) << 33) + uint64(128-bits)
		} else {
			continue
		}
		if sz < best {
			best = sz
		}
	}
	return best
}

type rdapObservation struct {
	fetched      bool
	whoisCountry string
	geofeed      bool
	route        string
	announcedASN int
	announcedOrg string
	rpkiStatus   string
}

func evaluateRDAPObservation(c Check, obs rdapObservation, refCountry string) (Check, *IPAttributes) {
	if !obs.fetched {
		return c, nil
	}
	attrs := &IPAttributes{
		GeofeedPresent: boolPtr(obs.geofeed),
		ASNRoute:       obs.route,
		AnnouncedASN:   obs.announcedASN,
		AnnouncedOrg:   obs.announcedOrg,
		RPKIStatus:     obs.rpkiStatus,
	}
	appendBGP := func(ev string) string {
		if obs.announcedASN > 0 {
			ev += fmt.Sprintf(" announced_asn=AS%d", obs.announcedASN)
		}
		if obs.rpkiStatus != "" {
			ev += " rpki=" + evidenceToken(obs.rpkiStatus)
		}
		return ev
	}
	refCountry = strings.ToUpper(strings.TrimSpace(refCountry))
	if obs.whoisCountry != "" && refCountry != "" {
		native := strings.EqualFold(obs.whoisCountry, refCountry)
		attrs.NativeIP = boolPtr(native)
		verifiedCarrierGeofeed := native && obs.geofeed && obs.announcedASN > 0 && obs.rpkiStatus == "valid"
		switch {
		case !native:
			c.State = "review"
			c.Reason = "broadcast_ip_detected"
		case obs.geofeed && !verifiedCarrierGeofeed:
			c.State = "review"
			c.Reason = "custom_geofeed_declared"
		default:
			c.State = "pass"
			c.Reason = ""
		}
		c.Evidence = appendBGP(fmt.Sprintf("whois_country=%s geo_country=%s native=%t geofeed=%t", obs.whoisCountry, refCountry, native, obs.geofeed))
		return c, attrs
	}
	if obs.geofeed {
		c.State = "review"
		c.Reason = "custom_geofeed_declared"
		c.Evidence = appendBGP(fmt.Sprintf("whois_country=%s geo_country=%s geofeed=true", orNone(obs.whoisCountry), orNone(refCountry)))
		return c, attrs
	}
	c.State = "review"
	c.Reason = "whois_country_unverified"
	c.Evidence = appendBGP(fmt.Sprintf("whois_country=%s geo_country=%s geofeed=false", orNone(obs.whoisCountry), orNone(refCountry)))
	return c, attrs
}

func (r *Runner) probeRDAP(ctx context.Context, w Work, observedCountry string) (Check, *IPAttributes, rdapObservation) {
	start := time.Now()
	c := facts("rdap_bgp", "review", "rdap_unavailable")
	target := "https://stat.ripe.net/data/whois/data.json?resource=" + url.QueryEscape(w.Address)
	d, status, err := r.getJSON(ctx, Endpoint{}, target)
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = status
	if status == http.StatusTooManyRequests {
		c.Reason = "provider_rate_limited"
		return c, nil, rdapObservation{}
	}
	if err != nil {
		return c, nil, rdapObservation{}
	}

	data := mapField(d, "data")
	var obs rdapObservation
	obs.fetched = true
	bestCountrySize := uint64(math.MaxUint64)
	bestRouteSize := uint64(math.MaxUint64)

	scanRecords := func(raw any) {
		blocks, _ := raw.([]any)
		for _, rec := range blocks {
			entries, _ := rec.([]any)
			blockSize := uint64(math.MaxUint64)
			var blockCountries []string
			var blockRoutes []string
			for _, item := range entries {
				entry, _ := item.(map[string]any)
				key := strings.ToLower(strings.TrimSpace(stringField(entry, "key")))
				val := strings.TrimSpace(stringField(entry, "value"))
				if key == "" || val == "" {
					continue
				}
				switch key {
				case "inetnum", "netrange", "cidr", "inet6num":
					if sz := parseWHOISRangeSize(val); sz < blockSize {
						blockSize = sz
					}
				case "country":
					fields := strings.Fields(strings.ToUpper(val))
					if len(fields) > 0 && countryPattern.MatchString(fields[0]) {
						blockCountries = append(blockCountries, fields[0])
					}
				case "geofeed":
					obs.geofeed = true
				case "remarks", "comment", "descr":
					lower := strings.ToLower(val)
					if strings.Contains(lower, "geofeed:") || strings.HasPrefix(lower, "geofeed ") {
						obs.geofeed = true
					}
				case "route", "route6":
					if sz := parseWHOISRangeSize(val); sz < blockSize {
						blockSize = sz
					}
					blockRoutes = append(blockRoutes, truncateAttr(val, 160))
				}
			}
			for _, cc := range blockCountries {
				isPlaceholder := cc == "EU" || cc == "ZZ"
				bestIsPlaceholder := obs.whoisCountry == "EU" || obs.whoisCountry == "ZZ"
				if obs.whoisCountry == "" || (bestIsPlaceholder && !isPlaceholder) || (isPlaceholder == bestIsPlaceholder && blockSize < bestCountrySize) {
					obs.whoisCountry = cc
					bestCountrySize = blockSize
				}
			}
			for _, rt := range blockRoutes {
				if obs.route == "" || blockSize < bestRouteSize {
					obs.route = rt
					bestRouteSize = blockSize
				}
			}
		}
	}
	if data != nil {
		scanRecords(data["records"])
		scanRecords(data["irr_records"])
	}

	// Best-effort RIPEstat prefix-overview & RPKI validation (never degrades WHOIS result on error).
	poTarget := "https://stat.ripe.net/data/prefix-overview/data.json?resource=" + url.QueryEscape(w.Address)
	if poResp, _, poErr := r.getJSON(ctx, Endpoint{}, poTarget); poErr == nil && poResp != nil {
		if poData := mapField(poResp, "data"); poData != nil {
			prefix := truncateAttr(strings.TrimSpace(stringField(poData, "resource")), 160)
			if obs.route == "" && strings.Contains(prefix, "/") {
				obs.route = prefix
			}
			if rawASNs, ok := poData["asns"].([]any); ok && len(rawASNs) > 0 {
				if firstASN, ok := rawASNs[0].(map[string]any); ok && firstASN != nil {
					obs.announcedASN = parseASNNumber(firstASN["asn"])
					obs.announcedOrg = truncateAttr(stringField(firstASN, "holder"), 160)
				}
			}
			if obs.announcedASN > 0 && prefix != "" {
				rpkiTarget := "https://stat.ripe.net/data/rpki-validation/data.json?resource=" +
					url.QueryEscape(strconv.Itoa(obs.announcedASN)) + "&prefix=" + url.QueryEscape(prefix)
				if rpkiResp, _, rpkiErr := r.getJSON(ctx, Endpoint{}, rpkiTarget); rpkiErr == nil && rpkiResp != nil {
					if rpkiData := mapField(rpkiResp, "data"); rpkiData != nil {
						rawStatus := strings.ToLower(strings.TrimSpace(stringField(rpkiData, "status")))
						obs.rpkiStatus = truncateAttr(strings.ReplaceAll(rawStatus, " ", "_"), 160)
					}
				}
			}
		}
	}
	c.DurationMS = time.Since(start).Milliseconds()

	refCountry := observedCountry
	if refCountry == "" {
		refCountry = w.CountryCode
	}
	c, attrs := evaluateRDAPObservation(c, obs, refCountry)
	return c, attrs, obs
}

var shodanAdverseTags = map[string]bool{
	"vpn":         true,
	"proxy":       true,
	"tor":         true,
	"compromised": true,
}

var shodanProxyPorts = map[int]bool{
	1080:  true,
	3128:  true,
	8118:  true,
	54321: true,
}

func (r *Runner) probeShodan(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("shodan_ports", "review", "shodan_unavailable")
	target := "https://internetdb.shodan.io/" + url.PathEscape(w.Address)
	body, status, _, err := r.requestText(ctx, Endpoint{}, target, map[string]string{"Accept": "application/json"}, 128*1024)
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = status
	if err != nil {
		return c, nil
	}
	if status == http.StatusNotFound {
		c.State = "pass"
		c.Reason = ""
		c.Evidence = "open_ports=none"
		return c, &IPAttributes{OpenPorts: []int{}}
	}
	if status == http.StatusTooManyRequests {
		c.Reason = "provider_rate_limited"
		return c, nil
	}
	if status != http.StatusOK {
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

	portSet := map[int]bool{}
	hasProxyPort := false
	if rawPorts, ok := d["ports"].([]any); ok {
		for _, item := range rawPorts {
			if vf, ok := item.(float64); ok && vf >= 1 && vf <= 65535 && vf == float64(int(vf)) {
				p := int(vf)
				portSet[p] = true
				if shodanProxyPorts[p] {
					hasProxyPort = true
				}
			}
		}
	}
	ports := make([]int, 0, len(portSet))
	for p := range portSet {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	boundedPorts := ports
	if len(boundedPorts) > 32 {
		boundedPorts = boundedPorts[:32]
	}

	var tags []string
	hasAdverseTag := false
	if rawTags, ok := d["tags"].([]any); ok {
		for _, item := range rawTags {
			if s, ok := item.(string); ok {
				tag := strings.ToLower(strings.TrimSpace(s))
				if tag == "" {
					continue
				}
				if shodanAdverseTags[tag] {
					hasAdverseTag = true
				}
				if len(tags) < 16 {
					tags = append(tags, truncateAttr(tag, 32))
				}
			}
		}
	}

	switch {
	case hasAdverseTag || hasProxyPort:
		c.State = "fail"
		c.Reason = "exposed_proxy_service"
	case len(ports) > 0:
		c.State = "review"
		c.Reason = "exposed_server_ports"
	default:
		c.State = "pass"
		c.Reason = ""
	}

	if len(boundedPorts) == 0 && len(tags) == 0 {
		c.Evidence = "open_ports=none"
	} else {
		portStrs := make([]string, len(boundedPorts))
		for i, p := range boundedPorts {
			portStrs[i] = strconv.Itoa(p)
		}
		c.Evidence = "ports=[" + strings.Join(portStrs, ",") + "]"
		if len(tags) > 0 {
			c.Evidence += " tags=[" + strings.Join(tags, ",") + "]"
		}
	}
	return c, &IPAttributes{OpenPorts: boundedPorts}
}

func hasBoundedPTRToken(ptr, token string) bool {
	idx := 0
	for {
		pos := strings.Index(ptr[idx:], token)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(token)
		leftOK := start == 0 || ptr[start-1] == '.' || ptr[start-1] == '-'
		rightOK := end == len(ptr) || ptr[end] == '.' || ptr[end] == '-' || (ptr[end] >= '0' && ptr[end] <= '9')
		if leftOK && rightOK {
			return true
		}
		idx = start + 1
	}
}

func classifyPTR(ptr string) string {
	return classifyPTRWithContext(ptr, false)
}

func classifyPTRWithContext(ptr string, isPBL bool) string {
	ptr = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ptr), "."))
	if ptr == "" {
		return "empty"
	}
	for _, kw := range []string{
		"amazonaws.com", "googleusercontent.com", "cloudfront.net",
		"digitalocean", "vultr", "linode", "hetzner", "your-server.de",
		"contabo", "ovh.", "kimsufi", "soyoustart", "choopa", "leaseweb",
		"datapacket", "m247", "psychz", "quadranet", "sharktech", "multacom",
		"hostinger", "rackspace", "softlayer", "akamaitechnologies",
		"cloudapp.azure", "oraclecloud", "alibabacloud", "tencentcloud",
		"scaleway", "kamatera", "upcloud", "datacamp", "cdn77",
		"datacenter", "hosting", "dedicated", "vps",
	} {
		if strings.Contains(ptr, kw) {
			return "hosting_static"
		}
	}

	hasDynamicToken := hasBoundedPTRToken(ptr, "pool") || hasBoundedPTRToken(ptr, "dyn")
	if !hasDynamicToken {
		for _, kw := range []string{
			"dynamic", "dhcp", "pppoe",
			"dsl", "adsl", "vdsl", "cable", "docsis", "fios", "ftth", "fiber",
			"broadband", "residential", ".res.", "cpe", "subscriber", "hsd1.",
		} {
			if strings.Contains(ptr, kw) {
				hasDynamicToken = true
				break
			}
		}
	}

	hasTelecomDomain := false
	for _, kw := range []string{
		"comcast.net", "rr.com", "sbcglobal.net", "ameritech.net",
		"bellsouth.net", "verizon.net", "cox.net", "charter.com",
		"optonline.net", "btcentralplus.com", "virginm.net", "sky.com",
		"t-ipconnect.de", "telekom.de", "vodafone", "wanadoo.fr", "proxad.net", "orange.fr",
		"ocn.ne.jp", "bbtec.net", "infoweb.ne.jp", "plala.or.jp", "so-net.ne.jp", "mesh.ad.jp", "enabler.ne.jp",
		"hinet.net", "viettel.vn", "vnpt.vn", "totbb.net", "3bb.co.th",
		"telkom.net.id", "tm.net.my", "pldt.net", "tpgi.com.au", "telstra.net", "optusnet.com.au",
	} {
		if strings.Contains(ptr, kw) {
			hasTelecomDomain = true
			break
		}
	}

	hasStaticKw := strings.Contains(ptr, "static")
	if hasDynamicToken {
		return "residential_dynamic"
	}
	if hasTelecomDomain {
		if hasStaticKw {
			return "isp_static"
		}
		return "residential_dynamic"
	}
	if isPBL {
		if hasStaticKw {
			return "isp_static"
		}
		if strings.Contains(ptr, "node.") || strings.Contains(ptr, "node-") {
			return "residential_dynamic"
		}
	}
	for _, kw := range []string{
		"static", "server", "srv.", "srv-", "node.", "node-",
	} {
		if strings.Contains(ptr, kw) {
			return "hosting_static"
		}
	}
	return "custom"
}

func isSpamhausSBLXBL(respIP string) bool {
	switch strings.TrimSpace(respIP) {
	case "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.7":
		return true
	default:
		return false
	}
}

func isSpamhausPBL(respIP string) bool {
	switch strings.TrimSpace(respIP) {
	case "127.0.0.10", "127.0.0.11":
		return true
	default:
		return false
	}
}

func isSpamhausOpenResolverError(respIP string) bool {
	switch strings.TrimSpace(respIP) {
	case "127.255.255.252", "127.255.255.253", "127.255.255.254", "127.255.255.255":
		return true
	default:
		return false
	}
}

func isDroneBLListed(respIP string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(respIP))
	if err != nil || !addr.Is4() {
		return false
	}
	b := addr.As4()
	return b[0] == 127 && b[1] == 0 && b[2] == 0 && b[3] >= 2 && b[3] <= 254
}

func isStandardDNSBL127002(respIP string) bool {
	return strings.TrimSpace(respIP) == "127.0.0.2"
}

func (r *Runner) probeRDNSDNSBL(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("rdns_dnsbl", "pass", "")
	dnsCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	resolver := r.dnsResolver()
	ptr := ""
	if names, err := resolver.LookupAddr(dnsCtx, w.Address); err == nil {
		for _, name := range names {
			cleaned := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
			if cleaned != "" {
				ptr = truncateAttr(cleaned, 160)
				break
			}
		}
	}
	ptrClass := classifyPTR(ptr)

	listed, unanswered := []string{}, []string{}
	var spamhausPBL *bool
	openResolverRefused := false

	if addr, err := netip.ParseAddr(w.Address); err == nil && addr.Is4() {
		b := addr.As4()
		rev := fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])

		type dnsblSpec struct {
			zone  string
			match func(string) bool
		}
		specs := []dnsblSpec{
			{zone: "zen.spamhaus.org", match: isSpamhausSBLXBL},
			{zone: "dnsbl.dronebl.org", match: isDroneBLListed},
			{zone: "bl.spamcop.net", match: isStandardDNSBL127002},
			{zone: "b.barracudacentral.org", match: isStandardDNSBL127002},
			{zone: "psbl.surriel.com", match: isStandardDNSBL127002},
			{zone: "all.s5h.net", match: isStandardDNSBL127002},
		}
		hits, failed := make([]bool, len(specs)), make([]bool, len(specs))
		var pblHit, spamhausRefused bool
		var wg sync.WaitGroup
		wg.Add(len(specs))
		for i, sp := range specs {
			go func(idx int, spec dnsblSpec) {
				defer wg.Done()
				addrs, lookupErr := r.lookupDNSBL(dnsCtx, rev+"."+spec.zone, spec.zone)
				if lookupErr != nil {
					// Only NXDOMAIN means "not listed"; anything else is no answer.
					var dnsErr *net.DNSError
					failed[idx] = !errors.As(lookupErr, &dnsErr) || !dnsErr.IsNotFound
					return
				}
				for _, a := range addrs {
					if spec.match(a) {
						hits[idx] = true
					}
					if idx == 0 {
						if isSpamhausPBL(a) {
							pblHit = true
						}
						if isSpamhausOpenResolverError(a) {
							spamhausRefused, failed[idx] = true, true
						}
					}
				}
			}(i, sp)
		}
		wg.Wait()

		for i, sp := range specs {
			if hits[i] {
				listed = append(listed, sp.zone)
			}
			if failed[i] {
				unanswered = append(unanswered, sp.zone)
			}
		}
		if pblHit {
			spamhausPBL = boolPtr(true)
			ptrClass = classifyPTRWithContext(ptr, true)
		}
		openResolverRefused = spamhausRefused
	}

	c.DurationMS = time.Since(start).Milliseconds()
	dnsblEv := "none"
	if len(listed) > 0 {
		c.State = "fail"
		c.Reason = "dnsbl_listed"
		dnsblEv = "[" + strings.Join(listed, ",") + "]"
	} else if len(unanswered) > 0 {
		c.State = "review"
		c.Reason = "dnsbl_lookup_incomplete"
		dnsblEv = "unverified"
		listed = nil
	}
	c.Evidence = fmt.Sprintf("ptr=%s ptr_class=%s dnsbl=%s", orNone(ptr), ptrClass, dnsblEv)
	if spamhausPBL != nil && *spamhausPBL {
		c.Evidence += " pbl=true"
	}
	if len(unanswered) > 0 {
		c.Evidence += " dnsbl_unanswered=[" + strings.Join(unanswered, ",") + "]"
	}
	if openResolverRefused {
		c.Evidence += " spamhaus_query=open_resolver_refused"
	}
	return c, &IPAttributes{
		PTRRecord:   ptr,
		PTRClass:    ptrClass,
		SpamhausPBL: spamhausPBL,
		DNSBLListed: listed,
	}
}

func (r *Runner) probeClaudeTrace(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("claude_trace", "review", "claude_trace_unavailable")
	body, status, _, err := r.requestText(ctx, w.Endpoint, "https://claude.ai/cdn-cgi/trace", nil, 16*1024)
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = status
	if err != nil {
		return c, nil
	}
	if status == http.StatusForbidden {
		c.Reason = "claude_trace_blocked"
		return c, nil
	}
	if status != http.StatusOK {
		return c, nil
	}

	kv := parseCFTrace(body)
	ip := truncateAttr(kv["ip"], 64)
	loc := truncateAttr(strings.ToUpper(kv["loc"]), 16)
	warp := truncateAttr(strings.ToLower(kv["warp"]), 16)
	tlsVer := truncateAttr(kv["tls"], 32)
	httpVer := truncateAttr(kv["http"], 32)
	edgeColo, edgeCountry, edgeMismatch := evaluateCloudflareEdge(kv["colo"], loc)

	parsedIP, parseErr := netip.ParseAddr(ip)
	if ip == "" || parseErr != nil {
		c.Reason = "claude_trace_invalid"
		return c, nil
	}
	if parsedIP.Is4() {
		c.ExitIP = ip
	}
	attrs := &IPAttributes{
		ClaudeRegion: loc,
		EdgeColo:     edgeColo,
		EdgeCountry:  edgeCountry,
		EdgeMismatch: edgeMismatch,
	}
	c.Evidence = fmt.Sprintf("ip=%s loc=%s warp=%s tls=%s http=%s", ip, orNone(loc), orNone(warp), orNone(tlsVer), orNone(httpVer))
	if edgeColo != "" {
		c.Evidence += " colo=" + edgeColo
	}
	if edgeCountry != "" {
		c.Evidence += " colo_country=" + edgeCountry
	}
	if edgeMismatch != nil {
		c.Evidence += " edge_mismatch=" + strconv.FormatBool(*edgeMismatch)
	}

	switch {
	case parsedIP.Is4() && ip != w.Address:
		c.State = "fail"
		c.Reason = "exit_changed"
	case warp != "" && warp != "off":
		c.State = "fail"
		c.Reason = "cloudflare_warp_detected"
	case claudeRegionNeedsEvidence(loc):
		c.State = "review"
		c.Reason = "claude_region_unverified"
	case !slices.Contains(claudeSupportedRegionCodes, loc):
		c.State = "fail"
		c.Reason = "claude_region_unsupported"
	default:
		c.State = "pass"
		c.Reason = ""
	}
	return c, attrs
}

func (r *Runner) probeOpenAIReach(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("openai_reach", "review", "openai_trace_unavailable")
	traceBody, traceStatus, _, err := r.requestText(ctx, w.Endpoint, "https://chatgpt.com/cdn-cgi/trace", nil, 16*1024)
	c.HTTPStatus = traceStatus
	if err != nil || traceStatus != http.StatusOK {
		c.DurationMS = time.Since(start).Milliseconds()
		return c, nil
	}

	kv := parseCFTrace(traceBody)
	ip := truncateAttr(kv["ip"], 64)
	loc := truncateAttr(strings.ToUpper(kv["loc"]), 16)
	warp := truncateAttr(strings.ToLower(kv["warp"]), 16)
	parsedIP, parseErr := netip.ParseAddr(ip)
	if ip == "" || parseErr != nil {
		c.DurationMS = time.Since(start).Milliseconds()
		c.Reason = "openai_trace_invalid"
		return c, nil
	}
	if parsedIP.Is4() {
		c.ExitIP = ip
		if ip != w.Address {
			c.DurationMS = time.Since(start).Milliseconds()
			c.State = "fail"
			c.Reason = "exit_changed"
			c.Evidence = fmt.Sprintf("ip=%s loc=%s warp=%s openai=exit_mismatch", ip, orNone(loc), orNone(warp))
			return c, &IPAttributes{OpenAIStatus: "blocked"}
		}
	}
	if warp != "" && warp != "off" {
		c.DurationMS = time.Since(start).Milliseconds()
		c.State = "fail"
		c.Reason = "cloudflare_warp_detected"
		c.Evidence = fmt.Sprintf("ip=%s loc=%s warp=%s openai=warp_detected", ip, orNone(loc), warp)
		return c, &IPAttributes{OpenAIStatus: "blocked"}
	}

	statusBody, apiStatus, _, err := r.requestText(ctx, w.Endpoint, "https://ios.chat.openai.com/public-api/mobile/server_status/v1", map[string]string{"Accept": "application/json"}, 64*1024)
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = apiStatus
	if err != nil {
		c.Reason = "openai_status_unavailable"
		c.Evidence = fmt.Sprintf("ip=%s loc=%s warp=%s openai=unavailable", ip, orNone(loc), orNone(warp))
		return c, &IPAttributes{OpenAIStatus: "unavailable"}
	}

	lowerBody := strings.ToLower(statusBody)
	unsupportedCountry := strings.Contains(lowerBody, "unsupported_country")
	var openaiStatus string
	switch {
	case apiStatus == http.StatusOK && !unsupportedCountry:
		openaiStatus = "unlocked"
		c.State = "pass"
		c.Reason = ""
	case apiStatus == http.StatusForbidden || apiStatus == http.StatusUnauthorized || apiStatus == http.StatusUnavailableForLegalReasons || unsupportedCountry:
		openaiStatus = "blocked"
		c.State = "review"
		c.Reason = "openai_access_restricted"
	case apiStatus == http.StatusTooManyRequests:
		openaiStatus = "rate_limited"
		c.State = "review"
		c.Reason = "provider_rate_limited"
	default:
		openaiStatus = "unavailable"
		c.State = "review"
		c.Reason = "openai_status_unavailable"
	}

	c.Evidence = fmt.Sprintf("ip=%s loc=%s warp=%s openai=%s http_status=%d", ip, orNone(loc), orNone(warp), openaiStatus, apiStatus)
	return c, &IPAttributes{OpenAIStatus: openaiStatus}
}

func isNetflixHTTPSHost(u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "www.netflix.com" || strings.HasSuffix(host, ".netflix.com")
}

func isRedirectStatus(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func (r *Runner) probeNetflixTitle(ctx context.Context, p Endpoint, initialURL string) (bool, error) {
	ok, _, err := r.probeNetflixTitleWithRegion(ctx, p, initialURL)
	return ok, err
}

func (r *Runner) probeNetflixTitleWithRegion(ctx context.Context, p Endpoint, initialURL string) (bool, string, error) {
	currentURL := initialURL
	region := ""
	for hop := 0; hop <= 2; hop++ {
		if reg := extractNetflixRegion(currentURL); reg != "" {
			region = reg
		}
		_, status, headers, err := r.requestText(ctx, p, currentURL, nil, 8*1024)
		if err != nil {
			return false, region, err
		}
		if status == http.StatusOK {
			return true, region, nil
		}
		if status == http.StatusNotFound || status == http.StatusForbidden {
			return false, region, nil
		}
		if !isRedirectStatus(status) {
			return false, region, nil
		}
		loc := ""
		if headers != nil {
			loc = strings.TrimSpace(headers.Get("Location"))
		}
		if loc == "" || strings.Contains(strings.ToLower(loc), "notfound") {
			return false, region, nil
		}
		baseU, err1 := url.Parse(currentURL)
		refU, err2 := url.Parse(loc)
		if err1 != nil || err2 != nil {
			return false, region, nil
		}
		nextU := baseU.ResolveReference(refU)
		if !isNetflixHTTPSHost(nextU) {
			return false, region, nil
		}
		if reg := extractNetflixRegion(nextU.String()); reg != "" {
			region = reg
		}
		nextURL := nextU.String()
		if nextURL == currentURL {
			return true, region, nil
		}
		if hop == 2 {
			return false, region, nil
		}
		currentURL = nextURL
	}
	return false, region, nil
}

func (r *Runner) probeRedditNetflix(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("reddit_netflix", "review", "platform_risk_flagged")

	_, redditHTTP, redditHdrs, redditErr := r.requestText(ctx, w.Endpoint, "https://www.reddit.com/r/technology/about.json", map[string]string{"Accept": "application/json"}, 8*1024)
	redditStatus := "unavailable"
	if redditErr == nil {
		c.HTTPStatus = redditHTTP
		switch redditHTTP {
		case http.StatusOK:
			redditStatus = "allowed"
		case http.StatusForbidden, http.StatusUnauthorized, http.StatusUnavailableForLegalReasons:
			redditStatus = "blocked_network_policy"
		case http.StatusTooManyRequests:
			redditStatus = "rate_limited"
		}
	}
	fastlyColo := extractFastlyIATA(redditHdrs)

	origOK, origRegion, nfOrigErr := r.probeNetflixTitleWithRegion(ctx, w.Endpoint, "https://www.netflix.com/title/80018499")
	licOK, licRegion, nfLicErr := r.probeNetflixTitleWithRegion(ctx, w.Endpoint, "https://www.netflix.com/title/70143836")
	c.DurationMS = time.Since(start).Milliseconds()

	netflixRegion := licRegion
	if netflixRegion == "" {
		netflixRegion = origRegion
	}
	netflixStatus := "unavailable"
	if nfOrigErr == nil && nfLicErr == nil {
		switch {
		case origOK && licOK:
			netflixStatus = "native_unlocked"
		case origOK && !licOK:
			netflixStatus = "originals_only_proxy_flagged"
			netflixRegion = ""
		default:
			netflixStatus = "blocked"
			netflixRegion = ""
		}
	}

	switch {
	case redditStatus == "allowed" && netflixStatus == "native_unlocked":
		c.State = "pass"
		c.Reason = ""
	case redditStatus == "unavailable" && netflixStatus == "unavailable":
		c.State = "review"
		c.Reason = "platform_probe_unavailable"
	default:
		c.State = "review"
		c.Reason = "platform_risk_flagged"
	}
	c.Evidence = fmt.Sprintf("reddit=%s netflix=%s", redditStatus, netflixStatus)
	if netflixRegion != "" {
		c.Evidence += " netflix_region=" + netflixRegion
	}
	out := &IPAttributes{
		RedditStatus:  redditStatus,
		NetflixStatus: netflixStatus,
		NetflixRegion: netflixRegion,
	}
	if fastlyColo != "" {
		out.MultiCDNColos = []string{"FS:" + fastlyColo}
	}
	return c, out
}

func (r *Runner) probeIPQueryPeering(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("ipquery_peering", "review", "provider_unavailable")
	target := "https://api.ipquery.io/" + url.PathEscape(w.Address)
	body, status, _, err := r.requestText(ctx, Endpoint{}, target, map[string]string{"Accept": "application/json"}, 128*1024)
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = status
	if status == http.StatusTooManyRequests {
		c.Reason = "provider_rate_limited"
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
	if ispObj := mapField(d, "isp"); ispObj != nil {
		attrs.ASN = parseASNNumber(ispObj["asn"])
		org := truncateAttr(stringField(ispObj, "org"), 160)
		ispName := truncateAttr(stringField(ispObj, "isp"), 160)
		if org != "" {
			attrs.ASNOrg = org
		} else if ispName != "" {
			attrs.ASNOrg = ispName
		}
		if ispName != "" {
			attrs.CompanyName = ispName
		} else if org != "" {
			attrs.CompanyName = org
		}
	}
	if locObj := mapField(d, "location"); locObj != nil {
		c.CountryCode = stringField(locObj, "country_code")
		c.City = stringField(locObj, "city")
		c.Timezone = stringField(locObj, "timezone")
	}
	sanitizeCheckGeo(&c)

	riskObj := mapField(d, "risk")
	if riskObj == nil {
		c.Reason = "provider_fields_missing"
		return c, nil
	}
	attrs.Mobile = boolField(riskObj, "is_mobile")
	c.VPN = boolField(riskObj, "is_vpn")
	c.Tor = boolField(riskObj, "is_tor")
	c.Proxy = boolField(riskObj, "is_proxy")
	c.Hosting = boolField(riskObj, "is_datacenter")
	if rf, ok := riskObj["risk_score"].(float64); ok && !math.IsNaN(rf) && !math.IsInf(rf, 0) && rf >= 0 && rf <= 100 {
		score := int(math.Round(rf))
		c.Risk = &score
		attrs.RiskScore = intPtr(score)
	}

	// Best-effort PeeringDB network classification by ASN.
	if attrs.ASN > 0 {
		pdbURL := "https://www.peeringdb.com/api/net?asn=" + strconv.Itoa(attrs.ASN)
		if pdbResp, _, pdbErr := r.getJSON(ctx, Endpoint{}, pdbURL); pdbErr == nil && pdbResp != nil {
			if rows, ok := pdbResp["data"].([]any); ok && len(rows) > 0 {
				if net0, ok := rows[0].(map[string]any); ok && net0 != nil {
					if infoType := truncateAttr(stringField(net0, "info_type"), 160); infoType != "" {
						attrs.PeeringDBType = infoType
					}
				}
			}
		}
	}
	c.DurationMS = time.Since(start).Milliseconds()

	derivedType := asnTypeFromPeeringDB(attrs.PeeringDBType)
	if attrs.ASNType == "" && derivedType != "" {
		attrs.ASNType = derivedType
	}
	if attrs.CompanyType == "" {
		if c.Hosting != nil && *c.Hosting {
			attrs.CompanyType = "hosting"
		} else if c.Hosting != nil && !*c.Hosting && derivedType != "" {
			attrs.CompanyType = derivedType
		}
	}

	switch {
	case adverseClassification(c) || (c.Risk != nil && *c.Risk >= 75):
		c.State = "fail"
		c.Reason = "proxy_or_hosting_flag"
	case c.Risk != nil && *c.Risk >= 50:
		c.State = "review"
		c.Reason = "elevated_risk_score"
	default:
		c.State = "pass"
		c.Reason = ""
	}

	var ev []string
	if attrs.ASN > 0 {
		ev = append(ev, fmt.Sprintf("asn=AS%d", attrs.ASN))
	}
	if c.Risk != nil {
		ev = append(ev, fmt.Sprintf("risk_score=%d", *c.Risk))
	}
	if attrs.PeeringDBType != "" {
		ev = append(ev, "peeringdb="+evidenceToken(attrs.PeeringDBType))
	}
	c.Evidence = strings.Join(ev, " ")
	if attrs.IsEmpty() {
		return c, nil
	}
	return c, &attrs
}

func companyTypeFromUsageType(usage string) string {
	u := strings.ToLower(strings.TrimSpace(usage))
	switch {
	case u == "":
		return ""
	case u == "isp" || u == "mob" || u == "isp/mob" || strings.Contains(u, "fixed line isp") || strings.Contains(u, "mobile isp"):
		return "isp"
	case u == "dch" || u == "cdn" || strings.Contains(u, "data center") || strings.Contains(u, "web hosting"):
		return "hosting"
	case u == "com" || strings.Contains(u, "commercial"):
		return "business"
	case u == "edu" || strings.Contains(u, "university") || strings.Contains(u, "college"):
		return "education"
	case u == "gov" || u == "mil" || strings.Contains(u, "government"):
		return "government"
	default:
		return ""
	}
}

func (r *Runner) probeIP2Location(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("ip2location", "review", "provider_unavailable")
	if r.IP2LocationKey == "" {
		c.Reason = "provider_key_not_configured"
		return c, nil
	}
	target := "https://api.ip2location.io/?key=" + url.QueryEscape(r.IP2LocationKey) + "&ip=" + url.QueryEscape(w.Address)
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
	if errObj := mapField(d, "error"); errObj != nil {
		c.Reason = "provider_access_denied"
		return c, nil
	}
	if stringField(d, "ip") != w.Address {
		c.Reason = "provider_target_mismatch"
		return c, nil
	}

	var attrs IPAttributes
	if n := parseASNNumber(d["asn"]); n > 0 {
		attrs.ASN = n
	}
	if asName := truncateAttr(stringField(d, "as"), 160); asName != "" && asName != "-" {
		attrs.ASNOrg = asName
	}
	c.CountryCode = stringField(d, "country_code")
	c.City = stringField(d, "city_name")
	sanitizeCheckGeo(&c)

	c.Proxy = boolField(d, "is_proxy")
	proxyType := strings.TrimSpace(stringField(d, "proxy_type"))
	if proxyType == "-" {
		proxyType = ""
	}
	usageType := strings.TrimSpace(stringField(d, "usage_type"))
	if usageType == "-" {
		usageType = ""
	}
	if proxyObj := mapField(d, "proxy"); proxyObj != nil {
		if proxyType == "" {
			if pt := strings.TrimSpace(stringField(proxyObj, "proxy_type")); pt != "-" {
				proxyType = pt
			}
		}
		if usageType == "" {
			if ut := strings.TrimSpace(stringField(proxyObj, "usage_type")); ut != "-" {
				usageType = ut
			}
		}
		mergePositiveFlag(&c.VPN, boolField(proxyObj, "is_vpn"))
		mergePositiveFlag(&c.Tor, boolField(proxyObj, "is_tor"))
		mergePositiveFlag(&c.Hosting, boolField(proxyObj, "is_data_center"))
		mergePositiveFlag(&c.Scraper, boolField(proxyObj, "is_web_crawler"))
		mergePositiveFlag(&c.Compromised, boolField(proxyObj, "is_botnet"))
		mergePositiveFlag(&c.Abuser, boolField(proxyObj, "is_spammer"))
	}

	switch strings.ToUpper(proxyType) {
	case "VPN":
		c.VPN = boolPtr(true)
	case "TOR":
		c.Tor = boolPtr(true)
	case "DCH":
		c.Hosting = boolPtr(true)
	case "SES":
		c.Scraper = boolPtr(true)
	case "PUB", "WEB", "RES":
		c.Proxy = boolPtr(true)
	}
	if ct := companyTypeFromUsageType(usageType); ct != "" {
		attrs.CompanyType = ct
		if ct == "hosting" {
			c.Hosting = boolPtr(true)
		} else if c.Hosting == nil {
			c.Hosting = boolPtr(false)
		}
	}
	if proxyType != "" {
		attrs.ProxyType = truncateAttr(proxyType, 160)
	}
	if usageType != "" {
		attrs.UsageType = truncateAttr(usageType, 160)
	}
	if fs, ok := d["fraud_score"].(float64); ok && !math.IsNaN(fs) && !math.IsInf(fs, 0) && fs >= 0 && fs <= 100 {
		score := int(math.Round(fs))
		c.Risk = &score
		attrs.RiskScore = intPtr(score)
	}

	if c.Proxy == nil && c.Risk == nil && proxyType == "" && usageType == "" {
		c.Reason = "provider_fields_missing"
		return c, nil
	}

	switch {
	case adverseClassification(c) || (c.Risk != nil && *c.Risk >= 75):
		c.State = "fail"
		c.Reason = "proxy_or_hosting_flag"
	case c.Risk != nil && *c.Risk >= 50:
		c.State = "review"
		c.Reason = "elevated_risk_score"
	default:
		c.State = "pass"
		c.Reason = ""
	}

	ev := []string{
		"proxy_type=" + evidenceToken(attrs.ProxyType),
		"usage_type=" + evidenceToken(attrs.UsageType),
	}
	if c.Risk != nil {
		ev = append(ev, fmt.Sprintf("fraud_score=%d", *c.Risk))
	}
	c.Evidence = strings.Join(ev, " ")
	if attrs.IsEmpty() {
		return c, nil
	}
	return c, &attrs
}

func (r *Runner) probeIPQS(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("ipqs", "review", "provider_unavailable")
	if r.IPQSKey == "" {
		c.Reason = "provider_key_not_configured"
		return c, nil
	}
	target := "https://ipqualityscore.com/api/json/ip/" + url.PathEscape(r.IPQSKey) + "/" + url.PathEscape(w.Address) + "?strictness=0"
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
	if succ, ok := d["success"].(bool); ok && !succ {
		msg := strings.ToLower(stringField(d, "message"))
		switch {
		case strings.Contains(msg, "exceeded") || strings.Contains(msg, "quota") || strings.Contains(msg, "limit"):
			c.Reason = "provider_rate_limited"
		case strings.Contains(msg, "key") || strings.Contains(msg, "unauthorized") || strings.Contains(msg, "invalid"):
			c.Reason = "provider_access_denied"
		default:
			c.Reason = "provider_check_incomplete"
		}
		return c, nil
	}
	if ipStr := stringField(d, "ip"); ipStr != "" && ipStr != w.Address {
		c.Reason = "provider_target_mismatch"
		return c, nil
	}

	var attrs IPAttributes
	if fs, ok := d["fraud_score"].(float64); ok && !math.IsNaN(fs) && !math.IsInf(fs, 0) && fs >= 0 && fs <= 100 {
		score := int(math.Round(fs))
		c.Risk = &score
		attrs.RiskScore = intPtr(score)
	}
	c.Proxy = boolField(d, "proxy")
	c.VPN = boolField(d, "vpn")
	mergePositiveFlag(&c.VPN, boolField(d, "active_vpn"))
	c.Tor = boolField(d, "tor")
	mergePositiveFlag(&c.Tor, boolField(d, "active_tor"))
	c.Abuser = boolField(d, "recent_abuse")
	sharedConn := boolField(d, "shared_connection")
	attrs.SharedConnection = sharedConn
	if m := boolField(d, "mobile"); m != nil {
		attrs.Mobile = m
	}
	if n := parseASNNumber(d["ASN"]); n > 0 {
		attrs.ASN = n
	}
	if isp := truncateAttr(stringField(d, "ISP"), 160); isp != "" {
		attrs.ASNOrg = isp
	}
	c.CountryCode = stringField(d, "country_code")
	c.City = stringField(d, "city")
	c.Timezone = stringField(d, "timezone")
	sanitizeCheckGeo(&c)

	if c.Risk == nil && c.Proxy == nil && c.VPN == nil && c.Tor == nil {
		c.Reason = "provider_fields_missing"
		return c, nil
	}

	switch {
	case adverseClassification(c) || (c.Risk != nil && *c.Risk >= 75):
		c.State = "fail"
		c.Reason = "proxy_or_hosting_flag"
	case c.Risk != nil && *c.Risk >= 50:
		c.State = "review"
		c.Reason = "elevated_risk_score"
	default:
		c.State = "pass"
		c.Reason = ""
	}

	var ev []string
	if c.Risk != nil {
		ev = append(ev, fmt.Sprintf("fraud_score=%d", *c.Risk))
	}
	if sharedConn != nil {
		ev = append(ev, "shared="+strconv.FormatBool(*sharedConn))
	}
	if c.Abuser != nil {
		ev = append(ev, "recent_abuse="+strconv.FormatBool(*c.Abuser))
	}
	c.Evidence = strings.Join(ev, " ")
	if attrs.IsEmpty() {
		return c, nil
	}
	return c, &attrs
}

func (r *Runner) probeAbuseIPDB(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("abuseipdb", "review", "provider_unavailable")
	if r.AbuseIPDBKey == "" {
		c.Reason = "provider_key_not_configured"
		return c, nil
	}
	target := "https://api.abuseipdb.com/api/v2/check?ipAddress=" + url.QueryEscape(w.Address) + "&maxAgeInDays=90"
	body, status, _, err := r.requestText(ctx, Endpoint{}, target, map[string]string{
		"Key":    r.AbuseIPDBKey,
		"Accept": "application/json",
	}, 128*1024)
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
	data := mapField(d, "data")
	if data == nil || stringField(data, "ipAddress") != w.Address {
		c.Reason = "provider_target_mismatch"
		return c, nil
	}

	scoreFloat, ok := data["abuseConfidenceScore"].(float64)
	if !ok || scoreFloat < 0 || scoreFloat > 100 || scoreFloat != float64(int(scoreFloat)) {
		c.Reason = "provider_fields_missing"
		return c, nil
	}
	score := int(scoreFloat)
	c.Risk = &score
	c.Tor = boolField(data, "isTor")
	usageType := truncateAttr(stringField(data, "usageType"), 160)
	totalReports, _ := data["totalReports"].(float64)

	switch {
	case (c.Tor != nil && *c.Tor) || score >= 50:
		c.State = "fail"
		c.Reason = "abuse_confidence_high"
	case score >= 15:
		c.State = "review"
		c.Reason = "abuse_reports_present"
	default:
		c.State = "pass"
		c.Reason = ""
	}
	c.Evidence = fmt.Sprintf("abuse_score=%d total_reports=%d usage_type=%s", score, int(totalReports), orNone(usageType))
	return c, &IPAttributes{
		AbuseScore: intPtr(score),
		UsageType:  usageType,
	}
}

func (r *Runner) probeIPInfo(ctx context.Context, w Work) (Check, *IPAttributes) {
	start := time.Now()
	c := facts("ipinfo", "review", "provider_unavailable")
	if r.IPInfoToken == "" {
		c.Reason = "provider_key_not_configured"
		return c, nil
	}
	target := "https://ipinfo.io/" + url.PathEscape(w.Address) + "/json"
	body, status, _, err := r.requestText(ctx, Endpoint{}, target, map[string]string{
		"Authorization": "Bearer " + r.IPInfoToken,
		"Accept":        "application/json",
	}, 128*1024)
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
	if org := strings.TrimSpace(stringField(d, "org")); org != "" {
		if strings.HasPrefix(strings.ToUpper(org), "AS") {
			asnPart, orgName, _ := strings.Cut(org, " ")
			attrs.ASN = parseASNNumber(asnPart)
			attrs.ASNOrg = truncateAttr(orgName, 160)
		} else {
			attrs.ASNOrg = truncateAttr(org, 160)
		}
	}
	if asnObj := mapField(d, "asn"); asnObj != nil {
		if n := parseASNNumber(asnObj["asn"]); n > 0 {
			attrs.ASN = n
		}
		if name := truncateAttr(stringField(asnObj, "name"), 160); name != "" {
			attrs.ASNOrg = name
		}
		if route := truncateAttr(stringField(asnObj, "route"), 160); route != "" {
			attrs.ASNRoute = route
		}
		if t := truncateAttr(strings.ToLower(stringField(asnObj, "type")), 160); t != "" {
			attrs.ASNType = t
		}
	}
	if compObj := mapField(d, "company"); compObj != nil {
		if name := truncateAttr(stringField(compObj, "name"), 160); name != "" {
			attrs.CompanyName = name
		}
		if t := truncateAttr(strings.ToLower(stringField(compObj, "type")), 160); t != "" {
			attrs.CompanyType = t
			if attrs.UsageType == "" {
				attrs.UsageType = t
			}
		}
	}
	if carrierObj := mapField(d, "carrier"); carrierObj != nil && stringField(carrierObj, "name") != "" {
		attrs.Mobile = boolPtr(true)
	}
	if privObj := mapField(d, "privacy"); privObj != nil {
		c.VPN = boolField(privObj, "vpn")
		c.Proxy = boolField(privObj, "proxy")
		c.Tor = boolField(privObj, "tor")
		c.Hosting = boolField(privObj, "hosting")
	}

	if adverseClassification(c) {
		c.State = "fail"
		c.Reason = "proxy_or_hosting_flag"
	} else {
		c.State = "pass"
		c.Reason = ""
	}
	if attrs.ASN > 0 {
		c.Evidence = fmt.Sprintf("asn=AS%d org=%s", attrs.ASN, orNone(attrs.ASNOrg))
	} else if attrs.ASNOrg != "" {
		c.Evidence = "org=" + attrs.ASNOrg
	}
	if attrs.IsEmpty() {
		return c, nil
	}
	return c, &attrs
}

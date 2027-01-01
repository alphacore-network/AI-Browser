package ipacceptance

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

func ipv4Slash24(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !addr.Is4() {
		return "", false
	}
	b := addr.As4()
	return fmt.Sprintf("%d.%d.%d", b[0], b[1], b[2]), true
}

// ClassifyDNSExit classifies the proxy's effective DNS resolver exit into:
//   - dns_client_leak: resolver matches the client/worker IP or subnet (not egress), or is private/loopback
//   - dns_cross_region: resolver country differs from egress country
//   - dns_same_country_other_network: resolver country matches egress country, different ASN (e.g. local public DNS)
//   - dns_ok: resolver country AND ASN match the egress IP
//   - dns_unverified: resolver IP or country metadata unavailable
func ClassifyDNSExit(clientIP, egressIP, egressCountry string, egressASN int, resolverIP, resolverCountry string, resolverASN int) DNSObservation {
	clientIP = strings.TrimSpace(clientIP)
	egressIP = strings.TrimSpace(egressIP)
	resolverIP = strings.TrimSpace(resolverIP)
	egressCC := strings.ToUpper(strings.TrimSpace(egressCountry))
	resolverCC := strings.ToUpper(strings.TrimSpace(resolverCountry))

	obs := DNSObservation{
		Category:        DNSCategoryUnverified,
		ResolverIP:      resolverIP,
		ResolverASN:     resolverASN,
		ResolverCountry: resolverCC,
		EgressCountry:   egressCC,
		EgressASN:       egressASN,
	}
	if resolverIP == "" {
		return obs
	}
	resAddr, err := netip.ParseAddr(resolverIP)
	if err == nil && resAddr.Is4() && !PublicIP(resolverIP) {
		obs.Category = DNSCategoryClientLeak
		return obs
	}
	if clientIP != "" && clientIP != egressIP {
		if resolverIP == clientIP {
			obs.Category = DNSCategoryClientLeak
			return obs
		}
		clientPfx, okC := ipv4Slash24(clientIP)
		resPfx, okR := ipv4Slash24(resolverIP)
		egressPfx, _ := ipv4Slash24(egressIP)
		if okC && okR && clientPfx == resPfx && clientPfx != egressPfx {
			obs.Category = DNSCategoryClientLeak
			return obs
		}
	}
	if resolverCC == "" || egressCC == "" {
		return obs
	}
	if resolverCC != egressCC {
		obs.Category = DNSCategoryCrossRegion
		return obs
	}
	if egressASN > 0 && resolverASN > 0 {
		if resolverASN == egressASN {
			obs.Category = DNSCategoryOK
		} else {
			obs.Category = DNSCategorySameCountryOtherNetwork
		}
		return obs
	}
	resPfx, okR := ipv4Slash24(resolverIP)
	egressPfx, okE := ipv4Slash24(egressIP)
	if resolverIP == egressIP || (okR && okE && resPfx == egressPfx) {
		obs.Category = DNSCategoryOK
		return obs
	}
	obs.Category = DNSCategorySameCountryOtherNetwork
	return obs
}

func (r *Runner) lookupDirectCountryASN(ctx context.Context, ip string) (country string, asn int) {
	if !PublicIP(ip) {
		return "", 0
	}
	subCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	d, status, err := r.getJSON(subCtx, Endpoint{}, "https://api.ipquery.io/"+url.PathEscape(ip))
	if err == nil && status == http.StatusOK && d != nil {
		if loc := mapField(d, "location"); loc != nil {
			cc := strings.ToUpper(strings.TrimSpace(stringField(loc, "country_code")))
			if countryPattern.MatchString(cc) {
				country = cc
			}
		}
		if isp := mapField(d, "isp"); isp != nil {
			asn = parseASNNumber(isp["asn"])
		}
		if country != "" && asn > 0 {
			return country, asn
		}
	}
	d2, status2, err2 := r.getJSON(subCtx, Endpoint{}, "https://ipwho.is/"+url.PathEscape(ip))
	if err2 == nil && status2 == http.StatusOK && d2 != nil && d2["success"] == true {
		cc := strings.ToUpper(strings.TrimSpace(stringField(d2, "country_code")))
		if country == "" && countryPattern.MatchString(cc) {
			country = cc
		}
		if conn := mapField(d2, "connection"); conn != nil && asn == 0 {
			asn = parseASNNumber(conn["asn"])
		}
	}
	return country, asn
}

func randomHex32() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%032x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func (r *Runner) probeDNSExit(ctx context.Context, w Work) (Check, *DNSObservation) {
	start := time.Now()
	c := facts("dns_exit", "review", "dns_unverified")
	probeURL := strings.TrimSpace(r.DNSProbeURL)
	if probeURL == "" {
		probeURL = "https://" + randomHex32() + ".edns.ip-api.com/json"
	}
	subCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	body, status, _, err := r.requestText(subCtx, w.Endpoint, probeURL, map[string]string{"Accept": "application/json"}, 16*1024)
	c.DurationMS = time.Since(start).Milliseconds()
	c.HTTPStatus = status
	if err != nil || status != http.StatusOK {
		obs := &DNSObservation{Category: DNSCategoryUnverified}
		c.Evidence = "category=dns_unverified"
		return c, obs
	}
	var d map[string]any
	if json.Unmarshal([]byte(body), &d) != nil {
		obs := &DNSObservation{Category: DNSCategoryUnverified}
		c.Reason = "dns_response_invalid"
		c.Evidence = "category=dns_unverified"
		return c, obs
	}
	dnsObj := mapField(d, "dns")
	resolverIP := ""
	if dnsObj != nil {
		resolverIP = strings.TrimSpace(stringField(dnsObj, "ip"))
	}
	if resolverIP == "" {
		resolverIP = strings.TrimSpace(stringField(d, "resolver_ip"))
	}

	var egressCC, resolverCC string
	var egressASN, resolverASN int
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		egressCC, egressASN = r.lookupDirectCountryASN(ctx, w.Address)
		if egressCC == "" && countryPattern.MatchString(w.CountryCode) {
			egressCC = w.CountryCode
		}
	}()
	go func() {
		defer wg.Done()
		if resolverIP != "" {
			resolverCC, resolverASN = r.lookupDirectCountryASN(ctx, resolverIP)
		}
	}()
	wg.Wait()

	workerIP := strings.TrimSpace(r.WorkerExitIP)
	if workerIP == "" {
		workerIP = strings.TrimSpace(os.Getenv("IP_ACCEPTANCE_REPUTATION_EXIT_IP"))
	}
	obs := ClassifyDNSExit(workerIP, w.Address, egressCC, egressASN, resolverIP, resolverCC, resolverASN)
	if workerIP != "" && obs.ResolverIP == workerIP {
		obs.ResolverIP = "worker_host_redacted"
	}

	switch obs.Category {
	case DNSCategoryClientLeak:
		c.State = "fail"
		c.Reason = "dns_client_leak"
	case DNSCategoryCrossRegion:
		c.State = "review"
		c.Reason = "dns_cross_region"
	case DNSCategorySameCountryOtherNetwork, DNSCategoryOK:
		c.State = "pass"
		c.Reason = ""
	default:
		c.State = "review"
		c.Reason = "dns_unverified"
	}
	c.Evidence = fmt.Sprintf(
		"category=%s resolver_ip=%s resolver_country=%s resolver_asn=%d egress_country=%s egress_asn=%d",
		obs.Category, orNone(obs.ResolverIP), orNone(obs.ResolverCountry), obs.ResolverASN, orNone(obs.EgressCountry), obs.EgressASN,
	)
	return c, &obs
}

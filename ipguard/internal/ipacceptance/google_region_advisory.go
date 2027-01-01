package ipacceptance

import (
	"slices"
	"strings"
	"time"
)

const googleRegionAdvisoryReason = "google_service_region_differs_between_supported_regions"

// ISO codes for the countries listed in Anthropic's Supported Regions Policy
// effective 2026-11-12 (https://www.anthropic.com/legal/supported-regions).
// Only codes that can be verified from a country-level observation qualify.
// Ukraine and dependent territories require more specific location evidence.
var claudeSupportedRegionCodes = strings.Fields(`
AD AE AG AL AM AO AR AT AU AZ BA BB BD BE BF BG BH BI BJ BN BO BR BS BT BW BZ
CA CD CF CG CH CI CL CM CO CR CV CY CZ DE DJ DK DM DO DZ EC EE EG ER ES ET
FI FJ FM FR GA GB GD GE GH GM GN GQ GR GT GW GY HN HR HT HU ID IE IL IN IQ IS IT
JM JO JP KE KG KH KI KM KN KR KW KZ LA LB LC LI LK LR LS LT LU LV LY
MA MC MD ME MG MH MK ML MN MR MT MU MV MW MX MY MZ NA NE NG NI NL NO NP NR NZ
OM PA PE PG PH PK PL PS PT PW PY QA RO RS RW SA SB SC SD SE SG SI SK SL SM SN SO SR SS ST SV SZ
TD TG TH TJ TL TM TN TO TR TT TV TW TZ UG US UY UZ VA VC VN VU WS ZA ZM ZW`)

// Ukraine is supported except for some regions, and dependent territories of
// supported countries have codes of their own. A country code settles neither.
var claudeUnsettledRegionCodes = strings.Fields(`
UA
AS GU MP PR UM VI
AX BL BV FO GF GL GP MF MQ NC PF PM RE SJ TF WF YT
AW BQ CW SX
AI BM FK GG GI GS IM IO JE KY MS PN SH TC VG
CC CK CX HM NF NU TK`)

// claudeRegionNeedsEvidence reports a location that is missing ("" or
// Cloudflare's XX) or not settled by its country code.
func claudeRegionNeedsEvidence(loc string) bool {
	return loc == "" || loc == "XX" || slices.Contains(claudeUnsettledRegionCodes, loc)
}

// Google Terms reports the locale used to serve Google products. Its mismatch
// can be advisory only when recent observations establish a stable exit and
// independent location evidence agrees on a Claude-supported country.
func googleRegionAdvisory(latest map[string]Check, address string, now time.Time) bool {
	google := latest["google_region"]
	if address == "" || google.State != "fail" || google.Reason != "google_country_disagreement" ||
		google.ExitIP != "" && google.ExitIP != address ||
		!currentSource(&google.CheckedAt, now) || !slices.Contains(claudeSupportedRegionCodes, google.CountryCode) {
		return false
	}
	for _, name := range []string{"exit_before", "exit_after"} {
		c := latest[name]
		if c.State != "pass" || c.ExitIP != address || !currentSource(&c.CheckedAt, now) {
			return false
		}
	}
	countries, _, _ := locationObservations(latest, now)
	if len(countries) != 1 {
		return false
	}
	for country := range countries {
		if country == google.CountryCode || !slices.Contains(claudeSupportedRegionCodes, country) {
			return false
		}
	}
	count := 0
	for _, name := range []string{"ipwho", "ipapi-is", "proxycheck", "ip-api"} {
		c := latest[name]
		if c.State == "pass" && countries[c.CountryCode] && currentSource(&c.CheckedAt, now) && (c.ExitIP == "" || c.ExitIP == address) {
			count++
		}
	}
	return count >= 2
}

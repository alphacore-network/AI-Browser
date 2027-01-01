package ipacceptance

import "strings"

// cloudflareColoCountry maps 220+ global Cloudflare edge datacenter IATA codes
// to ISO-3166-1 alpha-2 country codes.
var cloudflareColoCountry = map[string]string{
	// North America - United States
	"LAX": "US", "SJC": "US", "SFO": "US", "SMF": "US", "SAN": "US", "LAS": "US",
	"PHX": "US", "SEA": "US", "PDX": "US", "SLC": "US", "DEN": "US", "ABQ": "US",
	"DFW": "US", "IAH": "US", "AUS": "US", "SAT": "US", "MCI": "US", "STL": "US",
	"MSP": "US", "ORD": "US", "IND": "US", "CMH": "US", "CLE": "US", "DTW": "US",
	"MKE": "US", "MEM": "US", "BNA": "US", "ATL": "US", "CLT": "US", "RDU": "US",
	"RIC": "US", "ORF": "US", "IAD": "US", "DCA": "US", "BWI": "US", "PHL": "US",
	"EWR": "US", "JFK": "US", "LGA": "US", "BOS": "US", "BUF": "US", "PIT": "US",
	"MIA": "US", "FLL": "US", "TPA": "US", "MCO": "US", "JAX": "US", "MSY": "US",
	"OKC": "US", "OMA": "US", "HNL": "US", "ANC": "US", "BOI": "US", "GEG": "US",
	"FSD": "US", "TLH": "US", "CHS": "US", "GSO": "US", "BDL": "US",
	// North America - Canada, Mexico, Central America & Caribbean
	"YYZ": "CA", "YVR": "CA", "YUL": "CA", "YYC": "CA", "YOW": "CA", "YWG": "CA",
	"YHZ": "CA", "YXE": "CA",
	"MEX": "MX", "QRO": "MX", "GDL": "MX", "MTY": "MX",
	"PTY": "PA", "SJO": "CR", "GUA": "GT", "SAL": "SV", "TGU": "HN", "MGA": "NI",
	"SJU": "PR", "SDQ": "DO", "KIN": "JM", "CUR": "CW", "BGI": "BB", "POS": "TT",
	"GND": "GD", "STI": "DO",

	// South America
	"GRU": "BR", "GIG": "BR", "BSB": "BR", "CNF": "BR", "CWB": "BR", "POA": "BR",
	"REC": "BR", "FOR": "BR", "SSA": "BR", "BEL": "BR", "MAO": "BR", "VCP": "BR",
	"FLN": "BR", "GYN": "BR", "NVT": "BR", "UDI": "BR", "RAO": "BR", "SJP": "BR",
	"EZE": "AR", "COR": "AR", "NQN": "AR",
	"SCL": "CL", "ARI": "CL",
	"BOG": "CO", "MDE": "CO", "CLO": "CO", "BAQ": "CO",
	"LIM": "PE", "UIO": "EC", "GYE": "EC", "MVD": "UY", "ASU": "PY", "LPB": "BO",
	"PBM": "SR", "GEO": "GY",

	// Europe
	"LHR": "GB", "MAN": "GB", "EDI": "GB", "LGW": "GB", "BHX": "GB",
	"DUB": "IE", "ORK": "IE",
	"FRA": "DE", "MUC": "DE", "DUS": "DE", "BER": "DE", "TXL": "DE", "HAM": "DE",
	"STR": "DE", "HAJ": "DE",
	"CDG": "FR", "MRS": "FR", "LYS": "FR", "BOD": "FR", "NTE": "FR", "TLS": "FR",
	"ORY": "FR",
	"AMS": "NL", "BRU": "BE", "LUX": "LU",
	"ZRH": "CH", "GVA": "CH", "VIE": "AT",
	"MAD": "ES", "BCN": "ES", "VLC": "ES", "AGP": "ES",
	"LIS": "PT", "OPO": "PT",
	"MXP": "IT", "FCO": "IT", "PMO": "IT", "LIN": "IT", "NAP": "IT",
	"ARN": "SE", "GOT": "SE", "OSL": "NO", "SVG": "NO", "CPH": "DK", "HEL": "FI",
	"KEF": "IS",
	"WAW": "PL", "KRK": "PL", "PRG": "CZ", "BTS": "SK", "BUD": "HU",
	"OTP": "RO", "CLJ": "RO", "SOF": "BG", "ATH": "GR", "SKG": "GR",
	"ZAG": "HR", "BEG": "RS", "LJU": "SI", "SJJ": "BA", "TGD": "ME",
	"TLL": "EE", "RIX": "LV", "VNO": "LT",
	"KBP": "UA", "KIV": "MD", "TIA": "AL", "SKP": "MK", "LCA": "CY", "MLA": "MT",
	"IST": "TR", "ADB": "TR", "ESB": "TR",

	// Asia & Middle East
	"SIN": "SG",
	"NRT": "JP", "HND": "JP", "KIX": "JP", "ITM": "JP", "NGO": "JP", "FUK": "JP",
	"OKA": "JP", "CTS": "JP",
	"TPE": "TW", "KHH": "TW",
	"HKG": "HK", "MFM": "MO",
	"ICN": "KR", "GMP": "KR", "PUS": "KR",
	"BOM": "IN", "DEL": "IN", "MAA": "IN", "BLR": "IN", "HYD": "IN", "CCU": "IN",
	"AMD": "IN", "COK": "IN", "NAG": "IN", "PAT": "IN", "KNU": "IN", "IXC": "IN",
	"BKK": "TH", "CNX": "TH", "URT": "TH",
	"SGN": "VN", "HAN": "VN", "DAD": "VN",
	"CGK": "ID", "SUB": "ID", "DPS": "ID", "JOG": "ID",
	"KUL": "MY", "JHB": "MY", "PEN": "MY",
	"MNL": "PH", "CEB": "PH", "CRK": "PH",
	"PNH": "KH", "VTE": "LA", "RGN": "MM", "BWN": "BN",
	"DAC": "BD", "CGP": "BD", "CMB": "LK", "KTM": "NP", "PBH": "BT",
	"KHI": "PK", "LHE": "PK", "ISB": "PK",
	"MLE": "MV", "ULN": "MN", "ALA": "KZ", "NQZ": "KZ", "TAS": "UZ", "FRU": "KG",
	"TBS": "GE", "EVN": "AM", "GYD": "AZ",
	"DXB": "AE", "AUH": "AE", "DOH": "QA", "RUH": "SA", "JED": "SA", "DMM": "SA",
	"KWI": "KW", "BAH": "BH", "MCT": "OM", "AMM": "JO", "BEY": "LB",
	"TLV": "IL", "HFA": "IL", "BGW": "IQ", "EBL": "IQ", "BSR": "IQ",
	"SHA": "CN", "PVG": "CN", "PEK": "CN", "PKX": "CN", "CAN": "CN", "SZX": "CN",
	"CTU": "CN", "CKG": "CN", "HGH": "CN", "NKG": "CN", "WUH": "CN", "XIY": "CN",
	"TSN": "CN", "TAO": "CN", "XMN": "CN", "FOC": "CN",

	// Oceania
	"SYD": "AU", "MEL": "AU", "BNE": "AU", "PER": "AU", "ADL": "AU", "CBR": "AU",
	"HBA": "AU",
	"AKL": "NZ", "CHC": "NZ", "WLG": "NZ",
	"GUM": "GU", "SUV": "FJ", "NAN": "FJ", "NOU": "NC", "PPT": "PF",

	// Africa
	"JNB": "ZA", "CPT": "ZA", "DUR": "ZA",
	"CAI": "EG", "CMN": "MA", "TUN": "TN", "ALG": "DZ",
	"LOS": "NG", "ABV": "NG", "NBO": "KE", "MBA": "KE", "ACC": "GH", "DKR": "SN",
	"ABJ": "CI", "DAR": "TZ", "EBB": "UG", "KGL": "RW", "ADD": "ET", "LAD": "AO",
	"MPM": "MZ", "HRE": "ZW", "MRU": "MU", "RUN": "RE", "TNR": "MG", "GBE": "BW",
	"WDH": "NA", "LUN": "ZM", "LLW": "MW", "OUA": "BF", "FIH": "CD", "JIB": "DJ",
}

// countryContinent maps ISO-3166-1 alpha-2 country codes to continent codes:
// NA (North/Central America & Caribbean), SA (South America), EU (Europe),
// AS (Asia & Middle East), OC (Oceania), AF (Africa).
var countryContinent = map[string]string{
	// North & Central America / Caribbean
	"AG": "NA", "AI": "NA", "AW": "NA", "BB": "NA", "BL": "NA", "BM": "NA",
	"BQ": "NA", "BS": "NA", "BZ": "NA", "CA": "NA", "CR": "NA", "CU": "NA",
	"CW": "NA", "DM": "NA", "DO": "NA", "GD": "NA", "GL": "NA", "GP": "NA",
	"GT": "NA", "HN": "NA", "HT": "NA", "JM": "NA", "KN": "NA", "KY": "NA",
	"LC": "NA", "MF": "NA", "MQ": "NA", "MS": "NA", "MX": "NA", "NI": "NA",
	"PA": "NA", "PM": "NA", "PR": "NA", "SV": "NA", "SX": "NA", "TC": "NA",
	"TT": "NA", "US": "NA", "VC": "NA", "VG": "NA", "VI": "NA",
	// South America
	"AR": "SA", "BO": "SA", "BR": "SA", "CL": "SA", "CO": "SA", "EC": "SA",
	"FK": "SA", "GF": "SA", "GY": "SA", "PE": "SA", "PY": "SA", "SR": "SA",
	"UY": "SA", "VE": "SA",
	// Europe
	"AD": "EU", "AL": "EU", "AT": "EU", "AX": "EU", "BA": "EU", "BE": "EU",
	"BG": "EU", "BY": "EU", "CH": "EU", "CY": "EU", "CZ": "EU", "DE": "EU",
	"DK": "EU", "EE": "EU", "ES": "EU", "FI": "EU", "FO": "EU", "FR": "EU",
	"GB": "EU", "GG": "EU", "GI": "EU", "GR": "EU", "HR": "EU", "HU": "EU",
	"IE": "EU", "IM": "EU", "IS": "EU", "IT": "EU", "JE": "EU", "LI": "EU",
	"LT": "EU", "LU": "EU", "LV": "EU", "MC": "EU", "MD": "EU", "ME": "EU",
	"MK": "EU", "MT": "EU", "NL": "EU", "NO": "EU", "PL": "EU", "PT": "EU",
	"RO": "EU", "RS": "EU", "RU": "EU", "SE": "EU", "SI": "EU", "SJ": "EU",
	"SK": "EU", "SM": "EU", "TR": "EU", "UA": "EU", "VA": "EU", "XK": "EU",
	// Asia & Middle East
	"AE": "AS", "AF": "AS", "AM": "AS", "AZ": "AS", "BD": "AS", "BH": "AS",
	"BN": "AS", "BT": "AS", "CN": "AS", "GE": "AS", "HK": "AS", "ID": "AS",
	"IL": "AS", "IN": "AS", "IQ": "AS", "IR": "AS", "JO": "AS", "JP": "AS",
	"KG": "AS", "KH": "AS", "KP": "AS", "KR": "AS", "KW": "AS", "KZ": "AS",
	"LA": "AS", "LB": "AS", "LK": "AS", "MM": "AS", "MN": "AS", "MO": "AS",
	"MV": "AS", "MY": "AS", "NP": "AS", "OM": "AS", "PH": "AS", "PK": "AS",
	"PS": "AS", "QA": "AS", "SA": "AS", "SG": "AS", "SY": "AS", "TH": "AS",
	"TJ": "AS", "TL": "AS", "TM": "AS", "TW": "AS", "UZ": "AS", "VN": "AS",
	"YE": "AS",
	// Oceania
	"AS": "OC", "AU": "OC", "CK": "OC", "FJ": "OC", "FM": "OC", "GU": "OC",
	"KI": "OC", "MH": "OC", "MP": "OC", "NC": "OC", "NF": "OC", "NR": "OC",
	"NU": "OC", "NZ": "OC", "PF": "OC", "PG": "OC", "PN": "OC", "PW": "OC",
	"SB": "OC", "TK": "OC", "TO": "OC", "TV": "OC", "VU": "OC", "WF": "OC",
	"WS": "OC",
	// Africa
	"AO": "AF", "BF": "AF", "BI": "AF", "BJ": "AF", "BW": "AF", "CD": "AF",
	"CF": "AF", "CG": "AF", "CI": "AF", "CM": "AF", "CV": "AF", "DJ": "AF",
	"DZ": "AF", "EG": "AF", "EH": "AF", "ER": "AF", "ET": "AF", "GA": "AF",
	"GH": "AF", "GM": "AF", "GN": "AF", "GQ": "AF", "GW": "AF", "KE": "AF",
	"KM": "AF", "LR": "AF", "LS": "AF", "LY": "AF", "MA": "AF", "MG": "AF",
	"ML": "AF", "MR": "AF", "MU": "AF", "MW": "AF", "MZ": "AF", "NA": "AF",
	"NE": "AF", "NG": "AF", "RE": "AF", "RW": "AF", "SC": "AF", "SD": "AF",
	"SH": "AF", "SL": "AF", "SN": "AF", "SO": "AF", "SS": "AF", "ST": "AF",
	"SZ": "AF", "TD": "AF", "TG": "AF", "TN": "AF", "TZ": "AF", "UG": "AF",
	"YT": "AF", "ZA": "AF", "ZM": "AF", "ZW": "AF",
}

func isAdjacentAnycastOverflow(loc, locCont, coloCode, edgeCountry, edgeCont string) bool {
	// Mediterranean / Levant / Caucasus subsea cables peer directly in Marseille/Frankfurt/Milan/Athens.
	isMedOrCaucasus := func(cc string) bool {
		switch cc {
		case "EG", "MA", "TN", "DZ", "LY", "IL", "PS", "LB", "JO", "GE", "AM", "AZ":
			return true
		default:
			return false
		}
	}
	if (isMedOrCaucasus(loc) && edgeCont == "EU") || (locCont == "EU" && isMedOrCaucasus(edgeCountry)) {
		return true
	}
	// Northern South America frequently peers via Miami (MIA) / San Juan (SJU) on free/pro Anycast tiers.
	switch loc {
	case "CO", "VE", "EC", "GY", "SR":
		if coloCode == "MIA" || coloCode == "FLL" || coloCode == "SJU" {
			return true
		}
	}
	return false
}

// evaluateCloudflareEdge resolves a Cloudflare cdn-cgi/trace colo airport code
// to its physical country and detects cross-continent tunnel anomalies against loc.
func evaluateCloudflareEdge(rawColo, rawLoc string) (edgeColo, edgeCountry string, mismatch *bool) {
	edgeColo = truncateAttr(strings.ToUpper(strings.TrimSpace(rawColo)), 16)
	if edgeColo == "" {
		return "", "", nil
	}
	edgeCountry = cloudflareColoCountry[edgeColo]
	loc := strings.ToUpper(strings.TrimSpace(rawLoc))
	if edgeCountry == "" || !countryPattern.MatchString(loc) {
		return edgeColo, edgeCountry, nil
	}
	if loc == edgeCountry {
		return edgeColo, edgeCountry, boolPtr(false)
	}
	locCont := countryContinent[loc]
	edgeCont := countryContinent[edgeCountry]
	if locCont == "" || edgeCont == "" {
		return edgeColo, edgeCountry, nil
	}
	if locCont == edgeCont || isAdjacentAnycastOverflow(loc, locCont, edgeColo, edgeCountry, edgeCont) {
		return edgeColo, edgeCountry, boolPtr(false)
	}
	return edgeColo, edgeCountry, boolPtr(true)
}

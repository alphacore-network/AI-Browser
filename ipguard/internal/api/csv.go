package api

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/moltskin/ai-browser/ipguard/internal/ipacceptance"
)

func truncateCSVField(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ToValidUTF8(s, ""))
	if len(s) <= maxLen {
		return s
	}
	end := 0
	for i, r := range s {
		next := i + utf8.RuneLen(r)
		if next > maxLen {
			break
		}
		end = next
	}
	return strings.TrimSpace(s[:end])
}

// ParseCSV 解析匯入候選 IP 的 CSV。
//
// 支援三種格式：
//  1. 供應商 6 欄嚴格格式：username,password,entry_ip,entry_port,egress_ip,socks5_url（強制一致性與公網校驗）
//  2. 標準欄位：address,label,supplier,country_code,batch,protocol,host,port,username,password
//  3. S5 連結欄位：address,label,supplier,country_code,batch,link
//     其中 link 為 socks5://user:pass@host:port（或 socks5h://）
//
// 第一列必須是標頭（大小寫不敏感）。錯誤訊息絕不包含 password 或完整 socks5_url。
func ParseCSV(r io.Reader) ([]ipacceptance.ImportItem, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	rows, err := cr.ReadAll()
	if err != nil {
		return nil, errors.New("invalid csv syntax")
	}
	if len(rows) < 2 {
		return nil, errors.New("csv has no data rows")
	}
	idx := map[string]int{}
	for i, name := range rows[0] {
		cleaned := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, "\ufeff")))
		idx[cleaned] = i
	}
	hasCol := func(key string) bool {
		_, ok := idx[key]
		return ok
	}
	get := func(row []string, key string) string {
		i, ok := idx[key]
		if !ok || i >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[i])
	}
	firstNonEmpty := func(vals ...string) string {
		for _, v := range vals {
			if v != "" {
				return v
			}
		}
		return ""
	}

	isStrictSupplier6Col := hasCol("username") && hasCol("password") &&
		hasCol("entry_ip") && hasCol("entry_port") &&
		hasCol("egress_ip") && hasCol("socks5_url")

	if isStrictSupplier6Col {
		seenEgress := make(map[string]int, len(rows)-1)
		var items []ipacceptance.ImportItem
		for lineNo, row := range rows[1:] {
			if len(row) == 0 || strings.TrimSpace(strings.Join(row, "")) == "" {
				continue
			}
			csvRowNum := lineNo + 2
			rawPort := get(row, "entry_port")
			if rawPort == "" {
				return nil, fmt.Errorf("row %d (entry_port): entry_port is required", csvRowNum)
			}
			ep, egress, vErr := ipacceptance.ValidateSupplierEndpoint(ipacceptance.SupplierEndpointInput{
				Username:   get(row, "username"),
				Password:   get(row, "password"),
				EntryIP:    get(row, "entry_ip"),
				EntryPortS: rawPort,
				EgressIP:   get(row, "egress_ip"),
				Socks5URL:  get(row, "socks5_url"),
			}, seenEgress, csvRowNum)
			if vErr != nil {
				return nil, fmt.Errorf("row %d (%s): %s", csvRowNum, vErr.Field, vErr.Message)
			}
			label := get(row, "label")
			if label == "" {
				label = truncateCSVField(ep.Username, 100)
			}
			epCopy := ep
			items = append(items, ipacceptance.ImportItem{
				Address:      egress,
				Label:        label,
				Supplier:     get(row, "supplier"),
				CountryCode:  strings.ToUpper(get(row, "country_code")),
				Batch:        get(row, "batch"),
				ExternalID:   get(row, "external_id"),
				BusinessLine: get(row, "business_line"),
				Endpoint:     &epCopy,
			})
		}
		if len(items) == 0 {
			return nil, errors.New("csv has no data rows")
		}
		return items, nil
	}

	hasAddrCol := hasCol("address") || hasCol("egress_ip") || hasCol("exit_ip")
	var items []ipacceptance.ImportItem
	for lineNo, row := range rows[1:] {
		if len(row) == 0 || strings.TrimSpace(strings.Join(row, "")) == "" {
			continue
		}
		addr := firstNonEmpty(get(row, "address"), get(row, "egress_ip"), get(row, "exit_ip"))
		label := get(row, "label")
		if label == "" {
			label = truncateCSVField(get(row, "username"), 100)
		}
		item := ipacceptance.ImportItem{
			Address:      addr,
			Label:        label,
			Supplier:     get(row, "supplier"),
			CountryCode:  strings.ToUpper(get(row, "country_code")),
			Batch:        get(row, "batch"),
			ExternalID:   get(row, "external_id"),
			BusinessLine: get(row, "business_line"),
		}
		link := firstNonEmpty(
			get(row, "link"),
			get(row, "s5"),
			get(row, "endpoint"),
			get(row, "socks5_url"),
			get(row, "proxy_url"),
		)
		var ep ipacceptance.Endpoint
		if link != "" {
			parsed, err := ParseLink(link)
			if err != nil {
				return nil, fmt.Errorf("row %d: %w", lineNo+2, err)
			}
			if parsed.Username == "" && get(row, "username") != "" {
				parsed.Username = get(row, "username")
				parsed.Password = get(row, "password")
			}
			ep = parsed
		} else {
			host := firstNonEmpty(get(row, "host"), get(row, "entry_ip"))
			portStr := firstNonEmpty(get(row, "port"), get(row, "entry_port"))
			port, err := strconv.Atoi(portStr)
			if err != nil {
				return nil, fmt.Errorf("row %d: invalid port", lineNo+2)
			}
			proto := strings.ToLower(get(row, "protocol"))
			if proto == "" && get(row, "entry_ip") != "" {
				proto = "socks5h"
			}
			ep = ipacceptance.Endpoint{
				Protocol: proto,
				Host:     host,
				Port:     port,
				Username: get(row, "username"),
				Password: get(row, "password"),
			}
		}
		item.Endpoint = &ep
		if !hasAddrCol && item.Address == "" && ep.Host != "" {
			item.Address = ep.Host
		}
		items = append(items, item)
	}
	return items, nil
}

// ParseLink 解析 socks5://user:pass@host:port 或 http://host:port（絕不在錯誤中洩漏原始連結）。
func ParseLink(raw string) (ipacceptance.Endpoint, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return ipacceptance.Endpoint{}, errors.New("invalid link")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "socks5", "socks5h":
		scheme = "socks5h"
	case "http", "https":
	default:
		return ipacceptance.Endpoint{}, errors.New("unsupported scheme")
	}
	host := u.Hostname()
	portStr := u.Port()
	if host == "" || portStr == "" {
		return ipacceptance.Endpoint{}, errors.New("link missing host or port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return ipacceptance.Endpoint{}, errors.New("invalid port")
	}
	ep := ipacceptance.Endpoint{Protocol: scheme, Host: host, Port: port}
	if u.User != nil {
		ep.Username = u.User.Username()
		ep.Password, _ = u.User.Password()
	}
	if net.ParseIP(host) == nil {
		return ipacceptance.Endpoint{}, errors.New("host must be an IP address")
	}
	return ep, nil
}

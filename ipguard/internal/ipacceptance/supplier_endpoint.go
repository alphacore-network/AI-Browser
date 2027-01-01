package ipacceptance

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

type SupplierEndpointInput struct {
	Username   string
	Password   string
	EntryIP    string
	EntryPort  int
	EntryPortS string // optional raw string for CSV port error specificity
	EgressIP   string
	Socks5URL  string
}

type SupplierValidationError struct {
	Field   string
	Message string
}

func (e *SupplierValidationError) Error() string {
	if e == nil {
		return ""
	}
	return e.Field + ": " + e.Message
}

// ValidateSupplierEndpoint strictly validates the 6 supplier fields and verifies
// exact consistency between (username, password, entry_ip, entry_port) and socks5_url.
// Error messages never contain passwords or raw socks5_url values.
func ValidateSupplierEndpoint(in SupplierEndpointInput, seenEgress map[string]int, rowOrIdx int) (Endpoint, string, *SupplierValidationError) {
	egress := strings.TrimSpace(in.EgressIP)
	if egress == "" {
		return Endpoint{}, "", &SupplierValidationError{Field: "egress_ip", Message: "egress_ip is required"}
	}
	if !PublicIP(egress) {
		return Endpoint{}, egress, &SupplierValidationError{Field: "egress_ip", Message: "egress_ip must be a valid public IPv4 address"}
	}
	if seenEgress != nil {
		if firstRow, dup := seenEgress[egress]; dup {
			return Endpoint{}, egress, &SupplierValidationError{
				Field:   "egress_ip",
				Message: fmt.Sprintf("duplicate egress_ip %s in batch (conflicts with item %d)", egress, firstRow),
			}
		}
	}

	entryIP := strings.TrimSpace(in.EntryIP)
	if entryIP == "" {
		return Endpoint{}, egress, &SupplierValidationError{Field: "entry_ip", Message: "entry_ip is required"}
	}
	if !PublicIP(entryIP) {
		return Endpoint{}, egress, &SupplierValidationError{Field: "entry_ip", Message: "entry_ip must be a valid public IPv4 address"}
	}

	entryPort := in.EntryPort
	if in.EntryPortS != "" {
		p, err := strconv.Atoi(strings.TrimSpace(in.EntryPortS))
		if err != nil {
			return Endpoint{}, egress, &SupplierValidationError{Field: "entry_port", Message: "entry_port must be an integer between 1 and 65535"}
		}
		entryPort = p
	}
	if entryPort < 1 || entryPort > 65535 {
		return Endpoint{}, egress, &SupplierValidationError{Field: "entry_port", Message: "entry_port must be between 1 and 65535"}
	}

	user := strings.TrimSpace(in.Username)
	if user == "" || len(user) > 256 || strings.ContainsAny(user, "\r\n\x00") {
		return Endpoint{}, egress, &SupplierValidationError{Field: "username", Message: "username is required and must be <= 256 valid characters"}
	}
	pass := strings.TrimSpace(in.Password)
	if pass == "" || len(pass) > 512 || strings.ContainsAny(pass, "\r\n\x00") {
		return Endpoint{}, egress, &SupplierValidationError{Field: "password", Message: "password is required and must be <= 512 valid characters"}
	}

	rawURL := strings.TrimSpace(in.Socks5URL)
	if rawURL == "" {
		return Endpoint{}, egress, &SupplierValidationError{Field: "socks5_url", Message: "socks5_url is required"}
	}
	u, err := url.Parse(rawURL)
	if err != nil || u == nil {
		return Endpoint{}, egress, &SupplierValidationError{Field: "socks5_url", Message: "socks5_url has invalid URL syntax"}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "socks5" && scheme != "socks5h" {
		return Endpoint{}, egress, &SupplierValidationError{Field: "socks5_url", Message: "socks5_url scheme must be socks5 or socks5h"}
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return Endpoint{}, egress, &SupplierValidationError{Field: "socks5_url", Message: "socks5_url must not include path, query, or fragment"}
	}
	urlHost := u.Hostname()
	urlPortStr := u.Port()
	if urlHost == "" || urlPortStr == "" {
		return Endpoint{}, egress, &SupplierValidationError{Field: "socks5_url", Message: "socks5_url missing host or port"}
	}
	urlPort, err := strconv.Atoi(urlPortStr)
	if err != nil {
		return Endpoint{}, egress, &SupplierValidationError{Field: "socks5_url", Message: "socks5_url has invalid port"}
	}
	if u.User == nil {
		return Endpoint{}, egress, &SupplierValidationError{Field: "socks5_url", Message: "socks5_url missing credentials"}
	}
	urlUser := u.User.Username()
	urlPass, hasPass := u.User.Password()
	if !hasPass {
		return Endpoint{}, egress, &SupplierValidationError{Field: "socks5_url", Message: "socks5_url missing password"}
	}
	if urlHost != entryIP {
		return Endpoint{}, egress, &SupplierValidationError{Field: "socks5_url", Message: "socks5_url host does not match entry_ip"}
	}
	if urlPort != entryPort {
		return Endpoint{}, egress, &SupplierValidationError{Field: "socks5_url", Message: "socks5_url port does not match entry_port"}
	}
	if urlUser != user {
		return Endpoint{}, egress, &SupplierValidationError{Field: "socks5_url", Message: "socks5_url username does not match username"}
	}
	if urlPass != pass {
		return Endpoint{}, egress, &SupplierValidationError{Field: "socks5_url", Message: "socks5_url password does not match password"}
	}

	ep := Endpoint{
		Protocol: "socks5h",
		Host:     entryIP,
		Port:     entryPort,
		Username: user,
		Password: pass,
	}
	if ep.Validate() != nil {
		return Endpoint{}, egress, &SupplierValidationError{Field: "entry_ip", Message: "endpoint validation failed"}
	}
	if seenEgress != nil {
		seenEgress[egress] = rowOrIdx
	}
	return ep, egress, nil
}

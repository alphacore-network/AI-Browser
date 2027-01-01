package ipacceptance

import "testing"

func TestManagedEndpointNeedsServerAllowlistAndCannotBeSupplierInput(t *testing.T) {
	t.Setenv("IP_ACCEPTANCE_MANAGED_ENDPOINTS", "socks5://home-egress:1055")
	endpoint := Endpoint{Protocol: "socks5", Host: "home-egress", Port: 1055}
	if endpoint.Validate() == nil {
		t.Fatal("supplier endpoint accepted a private transport name")
	}
	endpoint.Managed = true
	if err := endpoint.Validate(); err != nil {
		t.Fatalf("registered allowlisted endpoint refused: %v", err)
	}
	item := ImportItem{Address: "8.8.8.8", CountryCode: "TZ", Endpoint: &endpoint}
	if item.Validate() == nil {
		t.Fatal("supplier input could grant itself managed transport authority")
	}
	endpoint.Host = "other-internal-service"
	if endpoint.Validate() == nil {
		t.Fatal("managed endpoint escaped the server allowlist")
	}
	endpoint.Host = "home-egress"
	endpoint.Protocol = "http"
	if endpoint.Validate() == nil {
		t.Fatal("managed endpoint changed its approved protocol")
	}
}

func TestManagedTransportAuthorityChangesCandidateFingerprint(t *testing.T) {
	c := Candidate{Address: "8.8.8.8", CountryCode: "TZ", Endpoint: Endpoint{Protocol: "http", Host: "8.8.4.4", Port: 1055}}
	before := Fingerprint(c)
	c.Endpoint.Managed = true
	if before == Fingerprint(c) {
		t.Fatal("a changed endpoint trust scope reused acceptance evidence")
	}
}

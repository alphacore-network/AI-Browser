package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/moltskin/ai-browser/ipguard/internal/ipacceptance"
	"github.com/moltskin/ai-browser/ipguard/internal/store"
)

func newTestServer(t *testing.T) (*Server, *gin.Engine) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, err := store.Open(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cipher, err := ipacceptance.NewAESGCMCipher("test-encryption-key")
	if err != nil {
		t.Fatal(err)
	}
	svc := ipacceptance.NewService(db)
	svc.Cipher = cipher
	svc.FingerprintKey = "0123456789abcdef0123456789abcdef"
	svc.WorkerToken = "worker-token-0123456789abcdef0123456789"
	s := &Server{Svc: svc, AdminToken: "admin-token"}
	r := gin.New()
	s.Register(r)
	return s, r
}

func TestAdminRoutesRejectEmptyOrWrongAdminToken(t *testing.T) {
	s, r := newTestServer(t)

	// Missing bearer header -> 401
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/ip-inventory/info", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing bearer status = %d, want 401", w.Code)
	}

	// Wrong token -> 401
	reqWrong := httptest.NewRequest(http.MethodGet, "/api/v1/ip-inventory/info", nil)
	reqWrong.Header.Set("Authorization", "Bearer wrong-token")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, reqWrong)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", w.Code)
	}

	// Valid token -> 200
	reqValid := httptest.NewRequest(http.MethodGet, "/api/v1/ip-inventory/info", nil)
	reqValid.Header.Set("Authorization", "Bearer admin-token")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, reqValid)
	if w.Code != http.StatusOK {
		t.Fatalf("valid token status = %d, want 200", w.Code)
	}

	// Empty AdminToken -> fail-closed 401 even without header or with empty bearer
	s.AdminToken = ""
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/ip-inventory/info", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("empty AdminToken without header status = %d, want 401", w.Code)
	}

	reqEmptyBearer := httptest.NewRequest(http.MethodGet, "/api/v1/ip-inventory/info", nil)
	reqEmptyBearer.Header.Set("Authorization", "Bearer ")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, reqEmptyBearer)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("empty AdminToken with empty bearer status = %d, want 401", w.Code)
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/ip-inventory/candidates", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("empty AdminToken on /candidates status = %d, want 401", w.Code)
	}
}

func TestSupplierCSVFormatBulkImportOnlyAndPublicMode(t *testing.T) {
	// 1. Parse strict 6-column supplier CSV and verify exact socks5_url / egress_ip checks.
	supplierCSV := "\ufeffusername,password,entry_ip,entry_port,egress_ip,socks5_url\n" +
		"sup_user_001,secr_pass_001,9.9.9.9,45190,8.8.8.8,socks5://sup_user_001:secr_pass_001@9.9.9.9:45190\n" +
		"sup_user_002,secr_pass_002,9.9.9.9,45190,8.8.4.4,socks5h://sup_user_002:secr_pass_002@9.9.9.9:45190\n"

	items, err := ParseCSV(strings.NewReader(supplierCSV))
	if err != nil || len(items) != 2 {
		t.Fatalf("ParseCSV failed: items=%+v err=%v", items, err)
	}
	for idx, wantEgress := range []string{"8.8.8.8", "8.8.4.4"} {
		it := items[idx]
		wantUser := fmt.Sprintf("sup_user_%03d", idx+1)
		if it.Address != wantEgress || it.Label != wantUser || it.Endpoint == nil {
			t.Fatalf("row %d wrong item: %+v", idx, it)
		}
		if it.Endpoint.Host != "9.9.9.9" || it.Endpoint.Port != 45190 || it.Endpoint.Protocol != "socks5h" || it.Endpoint.Username != wantUser {
			t.Fatalf("row %d wrong endpoint: %+v", idx, it.Endpoint)
		}
		if err := it.Validate(); err != nil {
			t.Fatalf("row %d failed Validate: %v", idx, err)
		}
	}

	// Empty egress_ip when 6-column header is present MUST immediately fail ParseCSV with row & field (never falling back to entry_ip).
	if _, err := ParseCSV(strings.NewReader("username,password,entry_ip,entry_port,egress_ip,socks5_url\nu1,p1,9.9.9.9,45190,,socks5://u1:p1@9.9.9.9:45190\n")); err == nil || !strings.Contains(err.Error(), "row 2") || !strings.Contains(err.Error(), "egress_ip") {
		t.Fatalf("expected missing egress_ip to fail strict 6-col ParseCSV with row & egress_ip, got %v", err)
	}

	// 2. Bulk 253-row supplier CSV with mode=import_only succeeds (200 OK), whereas mode=full rejects (>50).
	var bulk strings.Builder
	bulk.WriteString("username,password,entry_ip,entry_port,egress_ip,socks5_url\n")
	for i := 1; i <= 253; i++ {
		egress := fmt.Sprintf("45.33.32.%d", i)
		user := fmt.Sprintf("acct_%03d", i)
		fmt.Fprintf(&bulk, "%s,pass_%03d,9.9.9.9,45190,%s,socks5://%s:pass_%03d@9.9.9.9:45190\n", user, i, egress, user, i)
	}

	_, r := newTestServer(t)

	// mode=full with 253 rows -> 400 Bad Request
	formFull := url.Values{"mode": {"full"}, "csv": {bulk.String()}, "idempotency_key": {"bulk-full-253"}}
	reqFull := httptest.NewRequest(http.MethodPost, "/api/v1/ip-inventory/import-csv", strings.NewReader(formFull.Encode()))
	reqFull.Header.Set("Authorization", "Bearer admin-token")
	reqFull.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wFull := httptest.NewRecorder()
	r.ServeHTTP(wFull, reqFull)
	if wFull.Code != http.StatusBadRequest {
		t.Fatalf("253-row mode=full status = %d, want 400", wFull.Code)
	}

	// mode=import_only with 253 rows -> 200 OK with imported=253, runs=[]
	formOnly := url.Values{"mode": {"import_only"}, "csv": {bulk.String()}}
	reqOnly := httptest.NewRequest(http.MethodPost, "/api/v1/ip-inventory/import-csv", strings.NewReader(formOnly.Encode()))
	reqOnly.Header.Set("Authorization", "Bearer admin-token")
	reqOnly.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wOnly := httptest.NewRecorder()
	r.ServeHTTP(wOnly, reqOnly)
	if wOnly.Code != http.StatusOK {
		t.Fatalf("253-row mode=import_only status = %d, body = %s", wOnly.Code, wOnly.Body.String())
	}
	var envOnly struct {
		Data struct {
			Imported  int                `json:"imported"`
			Addresses []string           `json:"addresses"`
			Runs      []ipacceptance.Run `json:"runs"`
		} `json:"data"`
	}
	if err := json.Unmarshal(wOnly.Body.Bytes(), &envOnly); err != nil {
		t.Fatal(err)
	}
	if envOnly.Data.Imported != 253 || len(envOnly.Data.Addresses) != 253 || envOnly.Data.Runs == nil || len(envOnly.Data.Runs) != 0 {
		t.Fatalf("unexpected import_only payload: imported=%d runs=%v", envOnly.Data.Imported, envOnly.Data.Runs)
	}

	// 3. Create mode=public runs on imported candidates -> 202 Accepted with profile=public-reputation-v1
	pubBody := `{"mode":"public","addresses":["45.33.32.1","45.33.32.2"],"idempotency_key":"pub-batch-1"}`
	reqPub := httptest.NewRequest(http.MethodPost, "/api/v1/ip-inventory/runs", strings.NewReader(pubBody))
	reqPub.Header.Set("Authorization", "Bearer admin-token")
	reqPub.Header.Set("Content-Type", "application/json")
	wPub := httptest.NewRecorder()
	r.ServeHTTP(wPub, reqPub)
	if wPub.Code != http.StatusAccepted {
		t.Fatalf("mode=public runs status = %d, body = %s", wPub.Code, wPub.Body.String())
	}
	var envPub struct {
		Data ipacceptance.Batch `json:"data"`
	}
	if err := json.Unmarshal(wPub.Body.Bytes(), &envPub); err != nil {
		t.Fatal(err)
	}
	if len(envPub.Data.Runs) != 2 || envPub.Data.Runs[0].Profile != ipacceptance.PublicProfile {
		t.Fatalf("expected PublicProfile runs, got %+v", envPub.Data)
	}
}

func TestSummaryCSVExportAndFormulaInjectionProtection(t *testing.T) {
	s, r := newTestServer(t)
	ctx := context.Background()

	ep := ipacceptance.Endpoint{Protocol: "socks5h", Host: "9.9.9.9", Port: 1080}
	_, err := s.Svc.Import(ctx, []ipacceptance.ImportItem{{
		Address:     "8.8.8.8",
		Label:       "=CMD|' /C calc'!A0",
		Supplier:    "@malicious-supplier",
		CountryCode: "US",
		Endpoint:    &ep,
	}})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	batch, err := s.Svc.Create(ctx, ipacceptance.CreateRequest{
		Mode:           "public",
		Addresses:      []string{"8.8.8.8"},
		IdempotencyKey: "sum-csv-b1",
	}, 1)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	work, err := s.Svc.Claim(ctx)
	if err != nil || work == nil {
		t.Fatalf("claim: %v", err)
	}
	now := time.Now().UTC()
	no := false
	score := 95.0
	riskZero := 0
	tBool := true
	fBool := false
	abuse := 4
	risk := 12
	res := ipacceptance.Result{
		Attributes: &ipacceptance.IPAttributes{
			ASN:              7922,
			ASNOrg:           "+ComcastFormula",
			ASNType:          "isp",
			PeeringDBType:    "Cable/DSL/ISP",
			NativeIP:         &tBool,
			DualISP:          &tBool,
			AnnouncedASN:     7922,
			RPKIStatus:       "valid",
			PTRClass:         "residential_dynamic",
			PTRRecord:        "c-8-8-8-8.hsd1.ca.comcast.net",
			SpamhausPBL:      &tBool,
			OpenPorts:        []int{80, 443},
			DNSBLListed:      []string{},
			AbuseScore:       &abuse,
			RiskScore:        &risk,
			ProxyType:        "RES",
			SharedConnection: &fBool,
			EdgeColo:         "IAD",
			EdgeCountry:      "US",
			EdgeMismatch:     &fBool,
			ClaudeRegion:     "US",
			ClaudeWebStatus:  "allowed",
			OpenAIStatus:     "unlocked",
			ChatGPTWebStatus: "allowed",
			RedditStatus:     "allowed",
			NetflixStatus:    "native_unlocked",
			YouTubeStatus:    "allowed",
			ScholarStatus:    "allowed",
			PerplexityStatus: "allowed",
			TikTokStatus:     "allowed",
			AmazonStatus:     "allowed",
		},
		Checks: []ipacceptance.Check{
			{Name: "ipapi-is", State: "pass", Proxy: &no, Hosting: &no, VPN: &no, Tor: &no, CountryCode: "US", CheckedAt: now},
			{Name: "proxycheck", State: "pass", Proxy: &no, Hosting: &no, Risk: &riskZero, CountryCode: "US", CheckedAt: now},
			{Name: "ipwho", State: "pass", CountryCode: "US", CheckedAt: now},
			{Name: "ipok", State: "pass", Proxy: &no, Hosting: &no, CheckedAt: now, Report: &ipacceptance.ReputationReport{TargetIP: "8.8.8.8", QueryMode: "explicit_ip", Metric: "risk", Level: "current", Score: &score, ScoreAvailable: true, ObservedAt: &now}},
			{Name: "iprisk", State: "pass", Proxy: &no, Hosting: &no, CheckedAt: now, Report: &ipacceptance.ReputationReport{TargetIP: "8.8.8.8", QueryMode: "explicit_ip", Metric: "cleanliness", Level: "high", Score: &score, ScoreAvailable: true, ObservedAt: &now}},
		},
	}
	// ipok risk=5 so needsReview is false
	ipokScore := 5.0
	res.Checks[3].Report.Score = &ipokScore
	if err := s.Svc.Complete(ctx, work.RunID, work.Lease, res, nil); err != nil {
		t.Fatalf("complete: %v", err)
	}

	// 1. Original ?format=csv stays per-check (1 header + 5 check rows = 6 rows)
	reqLegacy := httptest.NewRequest(http.MethodGet, "/api/v1/ip-inventory/batches/"+batch.ID+"?format=csv", nil)
	reqLegacy.Header.Set("Authorization", "Bearer admin-token")
	wLegacy := httptest.NewRecorder()
	r.ServeHTTP(wLegacy, reqLegacy)
	if wLegacy.Code != http.StatusOK {
		t.Fatalf("legacy csv status = %d", wLegacy.Code)
	}
	legacyRows, err := csv.NewReader(strings.NewReader(wLegacy.Body.String())).ReadAll()
	if err != nil || len(legacyRows) != 6 || legacyRows[0][4] != "check" {
		t.Fatalf("legacy ?format=csv regressed: rows=%d err=%v", len(legacyRows), err)
	}

	// 2. Both /batches/:batch?format=summary_csv and /recent?format=summary_csv return 1 summary row per run with formula escaping
	for _, path := range []string{
		"/api/v1/ip-inventory/batches/" + batch.ID + "?format=summary_csv",
		"/api/v1/ip-inventory/recent?format=summary_csv",
	} {
		reqSum := httptest.NewRequest(http.MethodGet, path, nil)
		reqSum.Header.Set("Authorization", "Bearer admin-token")
		wSum := httptest.NewRecorder()
		r.ServeHTTP(wSum, reqSum)
		if wSum.Code != http.StatusOK || !strings.HasPrefix(wSum.Header().Get("Content-Type"), "text/csv") {
			t.Fatalf("%s status=%d ct=%q", path, wSum.Code, wSum.Header().Get("Content-Type"))
		}
		rows, err := csv.NewReader(strings.NewReader(wSum.Body.String())).ReadAll()
		if err != nil || len(rows) != 2 {
			t.Fatalf("%s expected 2 rows (header + 1 run), got %d err=%v", path, len(rows), err)
		}
		colIdx := map[string]int{}
		for i, h := range rows[0] {
			colIdx[h] = i
		}
		row := rows[1]
		if row[colIdx["IP"]] != "8.8.8.8" ||
			row[colIdx["verdict"]] != "pass" ||
			row[colIdx["asn"]] != "AS7922" ||
			row[colIdx["peeringdb_type"]] != "Cable/DSL/ISP" ||
			row[colIdx["native_or_broadcast"]] != "native" ||
			row[colIdx["dual_isp"]] != "true" ||
			row[colIdx["rpki_status"]] != "valid" ||
			row[colIdx["ptr_class"]] != "residential_dynamic" ||
			row[colIdx["spamhaus_pbl"]] != "true" ||
			row[colIdx["open_ports_count"]] != "2" ||
			row[colIdx["dnsbl_listed"]] != "none" ||
			row[colIdx["abuse_score"]] != "4" ||
			row[colIdx["risk_score"]] != "12" ||
			row[colIdx["edge_colo"]] != "IAD" ||
			row[colIdx["claude_web_status"]] != "allowed" ||
			row[colIdx["chatgpt_web_status"]] != "allowed" ||
			row[colIdx["youtube_status"]] != "allowed" ||
			row[colIdx["scholar_status"]] != "allowed" ||
			row[colIdx["perplexity_status"]] != "allowed" ||
			row[colIdx["tiktok_status"]] != "allowed" ||
			row[colIdx["amazon_status"]] != "allowed" {
			t.Fatalf("%s summary CSV values mismatch: %v", path, row)
		}
		// Formula injection escaping checks
		if !strings.HasPrefix(row[colIdx["label"]], "'=") || !strings.HasPrefix(row[colIdx["supplier"]], "'@") || !strings.HasPrefix(row[colIdx["asn_org"]], "'+") {
			t.Fatalf("%s failed to escape formula prefixes: label=%q supplier=%q asn_org=%q", path, row[colIdx["label"]], row[colIdx["supplier"]], row[colIdx["asn_org"]])
		}
	}
}

func TestRunListQuotaAndConflictRoutes(t *testing.T) {
	s, r := newTestServer(t)
	do := func(method, path, token, body string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	endpoint := ipacceptance.Endpoint{Protocol: "socks5h", Host: "9.9.9.9", Port: 1080}
	if _, err := s.Svc.Import(context.Background(), []ipacceptance.ImportItem{{Address: "8.8.8.8", Endpoint: &endpoint}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Svc.Create(context.Background(), ipacceptance.CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "a", Mode: "light"}, 1); err != nil {
		t.Fatal(err)
	}
	if code, body := do("GET", "/api/v1/ip-inventory/runs?limit=10", s.AdminToken, ""); code != 200 || !strings.Contains(body, `"total":1`) || !strings.Contains(body, `"queued":1`) {
		t.Fatalf("%d %s", code, body)
	}
	for _, query := range []string{"limit=0", "limit=x", "offset=-1"} {
		if code, _ := do("GET", "/api/v1/ip-inventory/runs?"+query, s.AdminToken, ""); code != 400 {
			t.Errorf("%s: %d", query, code)
		}
	}
	code, body := do("POST", "/api/v1/ip-inventory/runs", s.AdminToken, `{"addresses":["8.8.8.8"],"idempotency_key":"b","mode":"full"}`)
	if code != 409 || !strings.Contains(body, `"address":"8.8.8.8"`) || !strings.Contains(body, "other_run_active") {
		t.Fatalf("%d %s", code, body)
	}
	const quota = "/api/v1/ip-acceptance-worker/quota"
	if code, _ := do("POST", quota, s.AdminToken, `{"provider":"ipqs"}`); code != 401 {
		t.Fatalf("admin token reached the worker API: %d", code)
	}
	if code, body := do("POST", quota, s.Svc.WorkerToken, `{"provider":"ipqs"}`); code != 200 || !strings.Contains(body, `"allowed":true`) {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ := do("POST", quota, s.Svc.WorkerToken, `{"provider":"ipqs","cooldown":true}`); code != 200 {
		t.Fatal(code)
	}
	if code, body := do("POST", quota, s.Svc.WorkerToken, `{"provider":"ipqs"}`); code != 200 || !strings.Contains(body, `"allowed":false`) {
		t.Fatalf("%d %s", code, body)
	}
}

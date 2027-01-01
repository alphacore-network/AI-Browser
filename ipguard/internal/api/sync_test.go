package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/moltskin/ai-browser/ipguard/internal/ipacceptance"
)

func TestInsecureLoopbackModeOnlyPermitsLocalLoopbackRequests(t *testing.T) {
	s, r := newTestServer(t)
	s.AdminToken = ""
	s.AllowInsecureLoopback = true

	// Loopback caller -> 200 OK
	reqLocal := httptest.NewRequest(http.MethodGet, "/api/v1/ip-inventory/candidates", nil)
	reqLocal.RemoteAddr = "127.0.0.1:51234"
	wLocal := httptest.NewRecorder()
	r.ServeHTTP(wLocal, reqLocal)
	if wLocal.Code != http.StatusOK {
		t.Fatalf("loopback request under AllowInsecureLoopback status=%d, want 200", wLocal.Code)
	}

	// Non-loopback caller (even forging X-Forwarded-For / X-Real-IP: 127.0.0.1) -> 401 Unauthorized
	reqRemote := httptest.NewRequest(http.MethodGet, "/api/v1/ip-inventory/candidates", nil)
	reqRemote.RemoteAddr = "203.0.113.50:51234"
	reqRemote.Header.Set("X-Forwarded-For", "127.0.0.1")
	reqRemote.Header.Set("X-Real-IP", "127.0.0.1")
	wRemote := httptest.NewRecorder()
	r.ServeHTTP(wRemote, reqRemote)
	if wRemote.Code != http.StatusUnauthorized {
		t.Fatalf("non-loopback request with forged loopback headers status=%d, want 401", wRemote.Code)
	}
}

func TestStrict6ColumnCSVValidationAndPasswordRedaction(t *testing.T) {
	const hdr = "username,password,entry_ip,entry_port,egress_ip,socks5_url\n"

	// 1. 3-row sample (including egress_ip == entry_ip and shared entry_ip:entry_port)
	csv3 := hdr +
		"u_001,secPass_A1,45.33.32.10,45190,45.33.32.10,socks5://u_001:secPass_A1@45.33.32.10:45190\n" +
		"u_002,secPass_A2,45.33.32.10,45190,45.33.32.11,socks5://u_002:secPass_A2@45.33.32.10:45190\n" +
		"u_003,secPass_A3,45.33.32.10,45190,45.33.32.12,socks5h://u_003:secPass_A3@45.33.32.10:45190\n"
	items3, err := ParseCSV(strings.NewReader(csv3))
	if err != nil || len(items3) != 3 {
		t.Fatalf("3-row 6-col CSV failed: items=%d err=%v", len(items3), err)
	}
	for i, wantAddr := range []string{"45.33.32.10", "45.33.32.11", "45.33.32.12"} {
		if items3[i].Address != wantAddr || items3[i].Endpoint.Protocol != "socks5h" || items3[i].Endpoint.Host != "45.33.32.10" {
			t.Fatalf("row %d parsed wrong: %+v ep=%+v", i, items3[i], items3[i].Endpoint)
		}
	}

	// 2. 252-row /24 sharing a single entry_ip:entry_port
	var b252 strings.Builder
	b252.WriteString(hdr)
	for oct := 2; oct <= 253; oct++ {
		u := fmt.Sprintf("sub_u_%03d", oct)
		p := fmt.Sprintf("sub_p_%03d", oct)
		egress := fmt.Sprintf("89.208.248.%d", oct)
		fmt.Fprintf(&b252, "%s,%s,89.208.248.1,30000,%s,socks5://%s:%s@89.208.248.1:30000\n", u, p, egress, u, p)
	}
	items252, err := ParseCSV(strings.NewReader(b252.String()))
	if err != nil || len(items252) != 252 {
		t.Fatalf("252-row /24 CSV failed: len=%d err=%v", len(items252), err)
	}

	// 3. Strict validation error cases: verify exact row number, field name, and ZERO secret leakage!
	secretPass := "UltraSecretPassword_NeverLeak_98765"
	badCases := []struct {
		name      string
		csv       string
		wantRow   string
		wantField string
	}{
		{
			name:      "empty_egress_ip",
			csv:       hdr + "u1," + secretPass + ",9.9.9.9,1080,,socks5://u1:" + secretPass + "@9.9.9.9:1080\n",
			wantRow:   "row 2",
			wantField: "egress_ip",
		},
		{
			name:      "private_egress_ip",
			csv:       hdr + "u1," + secretPass + ",9.9.9.9,1080,10.0.0.8,socks5://u1:" + secretPass + "@9.9.9.9:1080\n",
			wantRow:   "row 2",
			wantField: "egress_ip",
		},
		{
			name: "duplicate_egress_ip",
			csv: hdr +
				"u1," + secretPass + ",9.9.9.9,1080,8.8.8.8,socks5://u1:" + secretPass + "@9.9.9.9:1080\n" +
				"u2," + secretPass + ",9.9.9.9,1080,8.8.8.8,socks5://u2:" + secretPass + "@9.9.9.9:1080\n",
			wantRow:   "row 3",
			wantField: "egress_ip",
		},
		{
			name:      "missing_socks5_url",
			csv:       hdr + "u1," + secretPass + ",9.9.9.9,1080,8.8.8.8,\n",
			wantRow:   "row 2",
			wantField: "socks5_url",
		},
		{
			name:      "socks5_url_host_mismatch",
			csv:       hdr + "u1," + secretPass + ",9.9.9.9,1080,8.8.8.8,socks5://u1:" + secretPass + "@1.1.1.1:1080\n",
			wantRow:   "row 2",
			wantField: "socks5_url",
		},
		{
			name:      "socks5_url_port_mismatch",
			csv:       hdr + "u1," + secretPass + ",9.9.9.9,1080,8.8.8.8,socks5://u1:" + secretPass + "@9.9.9.9:2080\n",
			wantRow:   "row 2",
			wantField: "socks5_url",
		},
		{
			name:      "socks5_url_user_mismatch",
			csv:       hdr + "u1," + secretPass + ",9.9.9.9,1080,8.8.8.8,socks5://wrong_user:" + secretPass + "@9.9.9.9:1080\n",
			wantRow:   "row 2",
			wantField: "socks5_url",
		},
		{
			name:      "socks5_url_pass_mismatch",
			csv:       hdr + "u1," + secretPass + ",9.9.9.9,1080,8.8.8.8,socks5://u1:other_" + secretPass + "@9.9.9.9:1080\n",
			wantRow:   "row 2",
			wantField: "socks5_url",
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseCSV(strings.NewReader(tc.csv))
			if err == nil {
				t.Fatalf("expected %s to fail validation", tc.name)
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.wantRow) || !strings.Contains(msg, tc.wantField) {
				t.Fatalf("error %q missing expected %q or %q", msg, tc.wantRow, tc.wantField)
			}
			if strings.Contains(msg, secretPass) || strings.Contains(msg, "socks5://") {
				t.Fatalf("error message leaked password or socks5_url: %q", msg)
			}
		})
	}

	// 4. Legacy CSV Format 1 and Format 2 remain backward compatible
	legacy1 := "address,label,supplier,country_code,batch,protocol,host,port,username,password\n8.8.8.8,lbl,sup,SG,b1,socks5,9.9.9.9,1080,u,p\n"
	if out, err := ParseCSV(strings.NewReader(legacy1)); err != nil || len(out) != 1 || out[0].Address != "8.8.8.8" {
		t.Fatalf("legacy format 1 broken: %+v %v", out, err)
	}
	legacy2 := "address,label,supplier,country_code,batch,link\n8.8.8.8,lbl,sup,SG,b1,socks5://u:p@9.9.9.9:1080\n"
	if out, err := ParseCSV(strings.NewReader(legacy2)); err != nil || len(out) != 1 || out[0].Endpoint.Protocol != "socks5h" {
		t.Fatalf("legacy format 2 broken: %+v %v", out, err)
	}
}

func TestBulkSyncEndpointIdempotencyDryRunPartialAnd5000Candidates(t *testing.T) {
	_, r := newTestServer(t)
	secretPrefix := "SyncSecretPass_NoEcho_"

	makeSyncItems := func(n int) []ipacceptance.SyncItem {
		items := make([]ipacceptance.SyncItem, 0, n)
		for i := 0; i < n; i++ {
			sub := 32 + (i / 250)
			oct := 2 + (i % 250)
			egress := fmt.Sprintf("45.33.%d.%d", sub, oct)
			u := fmt.Sprintf("plat_u_%04d", i)
			p := fmt.Sprintf("%s%04d", secretPrefix, i)
			items = append(items, ipacceptance.SyncItem{
				Username:   u,
				Password:   p,
				EntryIP:    "9.9.9.9",
				EntryPort:  45190,
				EgressIP:   egress,
				Socks5URL:  fmt.Sprintf("socks5://%s:%s@9.9.9.9:45190", u, p),
				ExternalID: fmt.Sprintf("ext-%04d", i),
				Label:      u,
			})
		}
		return items
	}

	doSync := func(req ipacceptance.SyncRequest) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(req)
		httpReq := httptest.NewRequest(http.MethodPost, "/api/v1/ip-inventory/sync", bytes.NewReader(raw))
		httpReq.Header.Set("Authorization", "Bearer admin-token")
		httpReq.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httpReq)
		return w
	}

	items1100 := makeSyncItems(1100)

	// 1. dry_run=true does NOT write to DB and does NOT consume idempotency_key
	wDry := doSync(ipacceptance.SyncRequest{
		Source:         "proxy-platform",
		Supplier:       "isp-a",
		CountryCode:    "US",
		Batch:          "sync-batch-1100",
		BusinessLine:   "general",
		IdempotencyKey: "sync-key-1100",
		Mode:           "sync_only",
		DryRun:         true,
		Items:          items1100,
	})
	if wDry.Code != http.StatusOK {
		t.Fatalf("dry_run status=%d body=%s", wDry.Code, wDry.Body.String())
	}
	if strings.Contains(wDry.Body.String(), secretPrefix) || strings.Contains(wDry.Body.String(), "socks5://") {
		t.Fatal("dry_run response leaked password or socks5_url")
	}

	// Verify DB is still empty after dry_run
	reqCands := httptest.NewRequest(http.MethodGet, "/api/v1/ip-inventory/candidates", nil)
	reqCands.Header.Set("Authorization", "Bearer admin-token")
	wEmpty := httptest.NewRecorder()
	r.ServeHTTP(wEmpty, reqCands)
	var candsEnv struct {
		Data []ipacceptance.Candidate `json:"data"`
	}
	_ = json.Unmarshal(wEmpty.Body.Bytes(), &candsEnv)
	if len(candsEnv.Data) != 0 {
		t.Fatalf("dry_run wrote %d candidates to DB", len(candsEnv.Data))
	}

	// 2. Live sync of 1100 items (>= 1000) with mode=sync_only -> creates 1100 candidates, 0 runs!
	wLive := doSync(ipacceptance.SyncRequest{
		Source:         "proxy-platform",
		Supplier:       "isp-a",
		CountryCode:    "US",
		Batch:          "sync-batch-1100",
		BusinessLine:   "general",
		IdempotencyKey: "sync-key-1100",
		Mode:           "sync_only",
		Items:          items1100,
	})
	if wLive.Code != http.StatusOK {
		t.Fatalf("live 1100 sync status=%d body=%s", wLive.Code, wLive.Body.String())
	}
	if strings.Contains(wLive.Body.String(), secretPrefix) || strings.Contains(wLive.Body.String(), "socks5://") {
		t.Fatal("sync response leaked password or socks5_url")
	}
	var syncEnv struct {
		Data ipacceptance.SyncResponse `json:"data"`
	}
	if err := json.Unmarshal(wLive.Body.Bytes(), &syncEnv); err != nil {
		t.Fatal(err)
	}
	if syncEnv.Data.Created != 1100 || syncEnv.Data.QueuedRuns != 0 || len(syncEnv.Data.BatchIDs) != 0 {
		t.Fatalf("unexpected 1100 sync counts: %+v", syncEnv.Data)
	}

	// 3. Idempotent replay with identical key & payload -> 200 OK with Idempotent=true
	wReplay := doSync(ipacceptance.SyncRequest{
		Source:         "proxy-platform",
		Supplier:       "isp-a",
		CountryCode:    "US",
		Batch:          "sync-batch-1100",
		BusinessLine:   "general",
		IdempotencyKey: "sync-key-1100",
		Mode:           "sync_only",
		Items:          items1100,
	})
	if wReplay.Code != http.StatusOK {
		t.Fatalf("replay status=%d", wReplay.Code)
	}
	var replayEnv struct {
		Data ipacceptance.SyncResponse `json:"data"`
	}
	_ = json.Unmarshal(wReplay.Body.Bytes(), &replayEnv)
	if !replayEnv.Data.Idempotent || replayEnv.Data.SyncID != syncEnv.Data.SyncID {
		t.Fatalf("expected idempotent replay of same sync_id, got %+v", replayEnv.Data)
	}

	// 4. Same idempotency_key with different payload -> 409 Conflict
	wConflict := doSync(ipacceptance.SyncRequest{
		Source:         "proxy-platform",
		Supplier:       "isp-b-different",
		CountryCode:    "US",
		Batch:          "sync-batch-1100",
		BusinessLine:   "general",
		IdempotencyKey: "sync-key-1100",
		Mode:           "sync_only",
		Items:          items1100[:10],
	})
	if wConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on altered payload with same idempotency_key, got %d", wConflict.Code)
	}

	// 5. GET /candidates returns all 1100 items (no 500 truncation!) + supports subnet filter + zero secrets
	reqAllCands := httptest.NewRequest(http.MethodGet, "/api/v1/ip-inventory/candidates", nil)
	reqAllCands.Header.Set("Authorization", "Bearer admin-token")
	wAllCands := httptest.NewRecorder()
	r.ServeHTTP(wAllCands, reqAllCands)
	if strings.Contains(wAllCands.Body.String(), secretPrefix) {
		t.Fatal("/candidates leaked password")
	}
	_ = json.Unmarshal(wAllCands.Body.Bytes(), &candsEnv)
	if len(candsEnv.Data) != 1100 || candsEnv.Data[0].ExternalID == "" || candsEnv.Data[0].BusinessLine != "general" {
		t.Fatalf("expected 1100 candidates with external_id & business_line, got len=%d first=%+v", len(candsEnv.Data), candsEnv.Data[0])
	}

	reqSubnet := httptest.NewRequest(http.MethodGet, "/api/v1/ip-inventory/candidates?subnet=45.33.32.0/24", nil)
	reqSubnet.Header.Set("Authorization", "Bearer admin-token")
	wSubnet := httptest.NewRecorder()
	r.ServeHTTP(wSubnet, reqSubnet)
	var subEnv struct {
		Data []ipacceptance.Candidate `json:"data"`
	}
	_ = json.Unmarshal(wSubnet.Body.Bytes(), &subEnv)
	if len(subEnv.Data) != 250 {
		t.Fatalf("expected 250 candidates in 45.33.32.0/24, got %d", len(subEnv.Data))
	}

	// 6. Incremental update: 1 rotated credential (updated), 1 unchanged, 1 new (created)
	mutated := make([]ipacceptance.SyncItem, 3)
	mutated[0] = items1100[0] // unchanged
	mutated[1] = items1100[1]
	mutated[1].Password = secretPrefix + "rotated_9999"
	mutated[1].Socks5URL = fmt.Sprintf("socks5://%s:%s@9.9.9.9:45190", mutated[1].Username, mutated[1].Password)
	mutated[2] = ipacceptance.SyncItem{
		Username:   "brand_new_u",
		Password:   secretPrefix + "brand_new",
		EntryIP:    "9.9.9.9",
		EntryPort:  45190,
		EgressIP:   "45.33.40.2",
		Socks5URL:  "socks5://brand_new_u:" + secretPrefix + "brand_new@9.9.9.9:45190",
		ExternalID: "ext-new",
	}
	wInc := doSync(ipacceptance.SyncRequest{
		Source:         "proxy-platform",
		Supplier:       "isp-a",
		CountryCode:    "US",
		Batch:          "sync-batch-1100",
		BusinessLine:   "general",
		IdempotencyKey: "sync-key-inc-1",
		Mode:           "sync_only",
		Items:          mutated,
	})
	if wInc.Code != http.StatusOK {
		t.Fatalf("incremental sync failed: %d %s", wInc.Code, wInc.Body.String())
	}
	var incEnv struct {
		Data ipacceptance.SyncResponse `json:"data"`
	}
	_ = json.Unmarshal(wInc.Body.Bytes(), &incEnv)
	if incEnv.Data.Unchanged != 1 || incEnv.Data.Updated != 1 || incEnv.Data.Created != 1 || incEnv.Data.Results[1].Revision != 2 {
		t.Fatalf("unexpected incremental diff: %+v", incEnv.Data)
	}

	// 7. allow_partial=false rejects entire batch on 1 invalid item (400) vs allow_partial=true commits valid items (200)
	mixed := []ipacceptance.SyncItem{
		{
			Username:  "partial_ok",
			Password:  secretPrefix + "partial_ok",
			EntryIP:   "9.9.9.9",
			EntryPort: 45190,
			EgressIP:  "45.33.41.2",
			Socks5URL: "socks5://partial_ok:" + secretPrefix + "partial_ok@9.9.9.9:45190",
		},
		{
			Username:  "partial_bad",
			Password:  secretPrefix + "partial_bad",
			EntryIP:   "9.9.9.9",
			EntryPort: 45190,
			EgressIP:  "10.0.0.9", // invalid private egress_ip
			Socks5URL: "socks5://partial_bad:" + secretPrefix + "partial_bad@9.9.9.9:45190",
		},
	}
	wStrictReject := doSync(ipacceptance.SyncRequest{
		IdempotencyKey: "sync-partial-strict",
		AllowPartial:   false,
		Items:          mixed,
	})
	if wStrictReject.Code != http.StatusBadRequest || strings.Contains(wStrictReject.Body.String(), secretPrefix) {
		t.Fatalf("expected 400 without secret leak on allow_partial=false, got code=%d body=%s", wStrictReject.Code, wStrictReject.Body.String())
	}

	wAllowPartial := doSync(ipacceptance.SyncRequest{
		IdempotencyKey: "sync-partial-ok",
		AllowPartial:   true,
		Items:          mixed,
	})
	if wAllowPartial.Code != http.StatusOK || strings.Contains(wAllowPartial.Body.String(), secretPrefix) {
		t.Fatalf("expected 200 on allow_partial=true, got code=%d body=%s", wAllowPartial.Code, wAllowPartial.Body.String())
	}
	var partEnv struct {
		Data ipacceptance.SyncResponse `json:"data"`
	}
	_ = json.Unmarshal(wAllowPartial.Body.Bytes(), &partEnv)
	if partEnv.Data.Created != 1 || partEnv.Data.Rejected != 1 || partEnv.Data.Results[1].Field != "egress_ip" {
		t.Fatalf("unexpected allow_partial results: %+v", partEnv.Data)
	}

	// 8. Schedule trigger endpoint queues L2 /24 sampled runs & L1 full subnet runs (>50 without limit error)
	trigBody := `{"tier":"L2","subnet":"45.33.32.0/24","sample_size":4}`
	reqTrig := httptest.NewRequest(http.MethodPost, "/api/v1/ip-inventory/schedule/trigger", strings.NewReader(trigBody))
	reqTrig.Header.Set("Authorization", "Bearer admin-token")
	reqTrig.Header.Set("Content-Type", "application/json")
	wTrig := httptest.NewRecorder()
	r.ServeHTTP(wTrig, reqTrig)
	if wTrig.Code != http.StatusAccepted {
		t.Fatalf("schedule/trigger L2 status=%d body=%s", wTrig.Code, wTrig.Body.String())
	}
	var trigEnv struct {
		Data ipacceptance.ScheduleTriggerResponse `json:"data"`
	}
	_ = json.Unmarshal(wTrig.Body.Bytes(), &trigEnv)
	if trigEnv.Data.Candidates != 250 || trigEnv.Data.Selected != 4 || trigEnv.Data.Queued != 4 {
		t.Fatalf("expected 4 sampled L2 runs out of 250 in /24, got %+v", trigEnv.Data)
	}
}

func TestImportCSV757RowsImportOnlyAndSyncReplacementForFingerprintConsistency(t *testing.T) {
	s, r := newTestServer(t)

	// 1. Upload 757-row (>500) 6-column CSV via /import-csv mode=import_only -> must succeed under MaxImportBatch=5000!
	var csv757 strings.Builder
	csv757.WriteString("username,password,entry_ip,entry_port,egress_ip,socks5_url\n")
	for i := 0; i < 757; i++ {
		sub := 60 + (i / 250)
		oct := 2 + (i % 250)
		egress := fmt.Sprintf("45.33.%d.%d", sub, oct)
		u := fmt.Sprintf("csv757_u_%04d", i)
		p := fmt.Sprintf("csv757_p_%04d", i)
		fmt.Fprintf(&csv757, "%s,%s,9.9.9.9,45190,%s,socks5://%s:%s@9.9.9.9:45190\n", u, p, egress, u, p)
	}
	formBody := "mode=import_only&csv=" + strings.ReplaceAll(strings.ReplaceAll(csv757.String(), "&", "%26"), "+", "%2B")
	reqCSV := httptest.NewRequest(http.MethodPost, "/api/v1/ip-inventory/import-csv", strings.NewReader(formBody))
	reqCSV.Header.Set("Authorization", "Bearer admin-token")
	reqCSV.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wCSV := httptest.NewRecorder()
	r.ServeHTTP(wCSV, reqCSV)
	if wCSV.Code != http.StatusOK {
		t.Fatalf("757-row import_only CSV failed: status=%d body=%s", wCSV.Code, wCSV.Body.String())
	}
	var csvEnv struct {
		Data struct {
			Imported int `json:"imported"`
		} `json:"data"`
	}
	_ = json.Unmarshal(wCSV.Body.Bytes(), &csvEnv)
	if csvEnv.Data.Imported != 757 {
		t.Fatalf("expected imported=757, got %d", csvEnv.Data.Imported)
	}

	// 2. Import a candidate WITH ReplacementFor, update it via /sync, then POST /runs (Create) MUST succeed without 409!
	epOrig := ipacceptance.Endpoint{Protocol: "socks5h", Host: "9.9.9.9", Port: 1080, Username: "rep_u1", Password: "rep_p1_old"}
	if _, err := s.Svc.Import(reqCSV.Context(), []ipacceptance.ImportItem{{
		Address:        "8.8.8.8",
		Label:          "before-sync",
		Supplier:       "sup-rep",
		CountryCode:    "US",
		ReplacementFor: "1.1.1.1",
		Endpoint:       &epOrig,
	}}); err != nil {
		t.Fatalf("Import with ReplacementFor failed: %v", err)
	}

	syncPayload, _ := json.Marshal(ipacceptance.SyncRequest{
		Supplier:       "sup-rep",
		CountryCode:    "US",
		IdempotencyKey: "sync-preserve-replacement-1",
		Mode:           "sync_only",
		Items: []ipacceptance.SyncItem{{
			Username:  "rep_u1",
			Password:  "rep_p1_rotated",
			EntryIP:   "9.9.9.9",
			EntryPort: 1080,
			EgressIP:  "8.8.8.8",
			Socks5URL: "socks5://rep_u1:rep_p1_rotated@9.9.9.9:1080",
			Label:     "after-sync",
		}},
	})
	reqSync := httptest.NewRequest(http.MethodPost, "/api/v1/ip-inventory/sync", bytes.NewReader(syncPayload))
	reqSync.Header.Set("Authorization", "Bearer admin-token")
	reqSync.Header.Set("Content-Type", "application/json")
	wSync := httptest.NewRecorder()
	r.ServeHTTP(wSync, reqSync)
	if wSync.Code != http.StatusOK {
		t.Fatalf("sync update failed: %d %s", wSync.Code, wSync.Body.String())
	}

	// Now POST /api/v1/ip-inventory/runs on 8.8.8.8 MUST succeed (202 Accepted), never 409 Conflict!
	runBody := `{"mode":"l1","addresses":["8.8.8.8"],"idempotency_key":"run-after-replacement-sync-1"}`
	reqRun := httptest.NewRequest(http.MethodPost, "/api/v1/ip-inventory/runs", strings.NewReader(runBody))
	reqRun.Header.Set("Authorization", "Bearer admin-token")
	reqRun.Header.Set("Content-Type", "application/json")
	wRun := httptest.NewRecorder()
	r.ServeHTTP(wRun, reqRun)
	if wRun.Code != http.StatusAccepted {
		t.Fatalf("Create after Sync on candidate with ReplacementFor failed with status=%d body=%s", wRun.Code, wRun.Body.String())
	}
}

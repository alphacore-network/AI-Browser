package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/moltskin/ai-browser/ipguard/internal/ipacceptance"
)

type bearerTransport string

func (b bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(req)
}

func TestMCPTools(t *testing.T) {
	s, _ := newTestServer(t)
	s.APIToken = "api-token-0123456789abcdef0123456789"
	exit := "8.8.8.8"
	s.Svc.DetectExit = func(context.Context, ipacceptance.Endpoint) (string, error) {
		if exit == "" {
			return "", ipacceptance.ErrProxyUnreachable
		}
		return exit, nil
	}
	var logs bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logs)
	r := gin.New()
	r.Use(gin.LoggerWithWriter(&logs))
	s.Register(r)
	web := httptest.NewServer(r)
	defer web.Close()
	ctx := context.Background()

	connect := func() *mcp.ClientSession {
		t.Helper()
		session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint: web.URL + "/mcp", HTTPClient: &http.Client{Transport: bearerTransport(s.APIToken)},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return session
	}
	session := connect()
	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 3 {
		t.Fatalf("%v %+v", err, tools)
	}
	call := func(name string, args map[string]any, wantError bool) string {
		t.Helper()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		text := res.Content[0].(*mcp.TextContent).Text
		if res.IsError != wantError {
			t.Fatalf("%s: isError=%v: %s", name, res.IsError, text)
		}
		if strings.Contains(text, "hunter2") || strings.Contains(text, "acct-7") {
			t.Fatalf("%s exposed the credentials: %s", name, text)
		}
		return text
	}
	read := func(text string, into any) {
		t.Helper()
		if err := json.Unmarshal([]byte(text), into); err != nil {
			t.Fatalf("%v: %s", err, text)
		}
	}
	const proxy = "socks5h://acct-7:hunter2@9.9.9.9:1080"

	for _, bad := range []map[string]any{
		{}, {"proxy": map[string]any{"password": "hunter2"}}, {"proxy": proxy, "unknown": "hunter2"},
		{"proxy": "ftp://acct-7:hunter2@9.9.9.9:1"}, {"proxy": "socks5h://acct-7:hunter2@10.0.0.1:1080"}, {"proxy": proxy, "mode": "nope"},
	} {
		call("submit_proxy_test", bad, true)
	}
	exit = ""
	if text := call("submit_proxy_test", map[string]any{"proxy": proxy}, true); !strings.Contains(text, "did not connect") {
		t.Fatal(text)
	}
	exit = "8.8.8.8"

	var submitted submittedTest
	read(call("submit_proxy_test", map[string]any{"proxy": proxy}, false), &submitted)
	if submitted.TaskID == "" || submitted.Status != "queued" || submitted.Mode != "overview" || submitted.Address != exit || submitted.Reused {
		t.Fatalf("%+v", submitted)
	}
	get := map[string]any{"task_id": submitted.TaskID}
	var report toolReport
	read(call("get_proxy_test", get, false), &report)
	if report.Status != "queued" || report.Network != nil {
		t.Fatalf("%+v", report)
	}

	// A waiting call answers as soon as the worker reports.
	work, err := s.Svc.Claim(ctx)
	if err != nil || work == nil || work.Profile != ipacceptance.OverviewProfile || work.Endpoint.Password != "hunter2" {
		t.Fatalf("%v %+v", err, work)
	}
	now := time.Now().UTC()
	yes, no, score := true, false, 91.0
	check := func(name, state, reason string) ipacceptance.Check {
		return ipacceptance.Check{Name: name, State: state, Reason: reason, CheckedAt: now}
	}
	iprisk := check("iprisk", "pass", "")
	iprisk.Proxy, iprisk.Hosting, iprisk.VPN = &no, &no, &no
	iprisk.Report = &ipacceptance.ReputationReport{TargetIP: exit, QueryMode: "explicit_ip", Metric: "cleanliness", Level: "high", Score: &score, ScoreAvailable: true, ObservedAt: &now}
	exitCheck, generate := check("exit_before", "pass", ""), check("generate_204", "review", "packet_loss_detected")
	exitCheck.ExitIP, generate.Evidence = exit, "user acct-7 password hunter2"
	done := make(chan error, 1)
	go func() {
		time.Sleep(300 * time.Millisecond)
		done <- s.Svc.Complete(ctx, work.RunID, work.Lease, ipacceptance.Result{
			Network:    &ipacceptance.NetworkMetrics{RTTMS: 120, PacketLossPct: 33.33, BGPVisible: &yes},
			DNS:        &ipacceptance.DNSObservation{Category: ipacceptance.DNSCategoryOK},
			Attributes: &ipacceptance.IPAttributes{ASN: 15169},
			Checks: []ipacceptance.Check{
				exitCheck, check("target_google", "pass", ""), check("target_stripe", "pass", ""), check("dns_exit", "pass", ""),
				check("bgp_visibility", "pass", ""), generate, iprisk, check("ipok", "review", "provider_queue_timeout"),
			},
		}, nil)
	}()
	started := time.Now()
	get["wait_seconds"] = 25
	report = toolReport{}
	read(call("get_proxy_test", get, false), &report)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if time.Since(started) > 5*time.Second || report.Status != "completed" || report.Verdict != "review" || report.Network == nil || report.Network.RTTMS != 120 ||
		report.DNS == nil || report.Attributes == nil || report.Attributes.ASN != 15169 || report.Result != nil ||
		report.IPRisk == nil || report.IPRisk.Score == nil || *report.IPRisk.Score != score || report.IPOK == nil || report.IPOK.Reason != "provider_queue_timeout" || len(report.Issues) != 2 {
		t.Fatalf("%+v", report)
	}
	get["detail"] = true
	read(call("get_proxy_test", get, false), &report)
	if report.Result == nil || len(report.Result.Checks) != 8 {
		t.Fatalf("%+v", report.Result)
	}
	read(call("submit_proxy_test", map[string]any{"proxy": proxy}, false), &submitted)
	if !submitted.Reused || submitted.TaskID != report.TaskID {
		t.Fatalf("%+v", submitted)
	}

	// A refused test names the task to read instead.
	read(call("submit_proxy_test", map[string]any{"proxy": proxy, "mode": "light"}, false), &submitted)
	if err := s.Svc.Cancel(ctx, submitted.TaskID); err != nil {
		t.Fatal(err)
	}
	if text := call("submit_proxy_test", map[string]any{"proxy": proxy, "mode": "light"}, true); !strings.Contains(text, submitted.TaskID) {
		t.Fatal(text)
	}

	call("get_proxy_test", map[string]any{"task_id": "unknown"}, true)
	call("list_proxy_tests", map[string]any{"limit": -1}, true)
	var page struct {
		Tasks []toolTask
		Total int
	}
	// Nothing is kept per connection: a new one reads the same tasks.
	session.Close()
	session = connect()
	defer session.Close()
	read(call("list_proxy_tests", map[string]any{"address": exit}, false), &page)
	if page.Total != 2 || len(page.Tasks) != 2 || page.Tasks[1].TaskID != report.TaskID || page.Tasks[1].Verdict != "review" {
		t.Fatalf("%+v", page)
	}

	if !strings.Contains(logs.String(), "/mcp") || strings.Contains(logs.String(), "hunter2") {
		t.Fatal(logs.String())
	}
}

func TestMCPRefusesOtherCallers(t *testing.T) {
	s, r := newTestServer(t)
	s.APIToken = "api-token-0123456789abcdef0123456789"
	const ping = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	post := func(token, origin, body string) int {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	for _, tc := range []struct {
		name, token, origin, body string
		want                      int
	}{
		{"no token", "", "", ping, 401},
		{"wrong token", "wrong", "", ping, 401},
		{"worker token", s.Svc.WorkerToken, "", ping, 401},
		{"API token", s.APIToken, "", ping, 200},
		{"admin token", s.AdminToken, "", ping, 200},
		{"other site", s.APIToken, "https://evil.example", ping, 403},
		{"large body", s.APIToken, "", ping + strings.Repeat(" ", maxTestRequestBytes), 413},
	} {
		if got := post(tc.token, tc.origin, tc.body); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}

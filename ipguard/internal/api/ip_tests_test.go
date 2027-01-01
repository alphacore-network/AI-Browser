package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/moltskin/ai-browser/ipguard/internal/ipacceptance"
)

func TestSubmitAndQueryTests(t *testing.T) {
	s, r := newTestServer(t)
	s.APIToken = "api-token-0123456789abcdef0123456789"
	exit := "8.8.8.8"
	s.Svc.DetectExit = func(context.Context, ipacceptance.Endpoint) (string, error) {
		if exit == "" {
			return "", ipacceptance.ErrProxyUnreachable
		}
		return exit, nil
	}
	type reply struct {
		Error string
		Data  struct {
			ipacceptance.TestReport
			Reused bool
			Tasks  []ipacceptance.TestReport
			Total  int
		}
	}
	call := func(method, path, token, body string, want int) reply {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, want, w.Body)
		}
		for _, secret := range []string{"hunter2", "acct-7"} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatalf("%s %s exposed %s: %s", method, path, secret, w.Body)
			}
		}
		var out reply
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const tests = "/api/v1/ip-tests"
	const proxy = `{"proxy":"socks5h://acct-7:hunter2@9.9.9.9:1080","mode":"light"`

	// The API token opens only these routes; the worker token opens none of them.
	call("GET", tests, "wrong", "", 401)
	call("GET", tests, s.Svc.WorkerToken, "", 401)
	call("GET", "/api/v1/ip-inventory/candidates", s.APIToken, "", 401)
	call("GET", tests, s.AdminToken, "", 200)

	for _, bad := range []string{
		`{`, `{}`, `{"proxy":"ftp://acct-7:hunter2@9.9.9.9:1"}`, `{"proxy":"socks5://acct-7:hunter2@proxy.example:1080"}`,
		`{"proxy":"socks5://acct-7:hunter2@10.0.0.1:1080"}`, `{"proxy":"socks5://acct-7:hunter2@9.9.9.9:1080","mode":"nope"}`,
	} {
		call("POST", tests, s.APIToken, bad, 400)
	}
	exit = ""
	if got := call("POST", tests, s.APIToken, proxy+"}", 422); got.Error != "IP_ACCEPTANCE_PROXY_UNREACHABLE" {
		t.Fatal(got.Error)
	}
	exit = "8.8.8.8"

	// A known candidate keeps its details, also when its proxy changes.
	old := ipacceptance.Endpoint{Protocol: "socks5h", Host: "9.9.9.8", Port: 1080}
	if _, err := s.Svc.Import(context.Background(), []ipacceptance.ImportItem{{Address: exit, Label: "acct-7", Supplier: "sup", CountryCode: "SG", Batch: "b1", Endpoint: &old}}); err != nil {
		t.Fatal(err)
	}
	created := call("POST", tests, s.APIToken, proxy+"}", 202).Data
	if created.TaskID == "" || created.Status != "queued" || created.Address != exit || created.Mode != "light" || created.Reused {
		t.Fatalf("%+v", created)
	}
	known, err := s.Svc.Candidates(context.Background())
	if err != nil || len(known) != 1 || known[0].Label != "acct-7" || known[0].Supplier != "sup" || known[0].CountryCode != "SG" || known[0].Batch != "b1" || known[0].Revision != 2 {
		t.Fatalf("%v %+v", err, known)
	}
	if again := call("POST", tests, s.APIToken, proxy+"}", 202).Data; again.TaskID != created.TaskID || !again.Reused {
		t.Fatalf("an active test was not reused: %+v", again)
	}
	if got := call("GET", tests+"/"+created.TaskID, s.APIToken, "", 200).Data; got.Status != "queued" || got.Summary != nil || got.Result != nil {
		t.Fatalf("%+v", got)
	}

	work, err := s.Svc.Claim(context.Background())
	if err != nil || work == nil || work.RunID != created.TaskID || work.Endpoint.Password != "hunter2" {
		t.Fatalf("%v %+v", err, work)
	}
	now := time.Now().UTC()
	if err := s.Svc.Complete(context.Background(), work.RunID, work.Lease, ipacceptance.Result{Checks: []ipacceptance.Check{
		{Name: "exit_before", State: "pass", ExitIP: exit, CheckedAt: now},
		{Name: "stripe_api", State: "fail", Reason: "stripe_blocked", CheckedAt: now},
		{Name: "exit_after", State: "pass", ExitIP: exit, CheckedAt: now},
	}}, nil); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got := call("GET", tests+"/"+created.TaskID, s.APIToken, "", 200).Data
		if got.Status != "completed" || got.Verdict != "fail" || got.Summary == nil || *got.Summary != (ipacceptance.TestSummary{Total: 3, Pass: 2, Fail: 1}) ||
			len(got.Issues) != 1 || got.Issues[0].Reason != "stripe_blocked" || got.Result == nil || len(got.Result.Checks) != 3 || got.FinishedAt == nil {
			t.Fatalf("%+v", got)
		}
	}
	if again := call("POST", tests, s.APIToken, proxy+"}", 202).Data; again.TaskID != created.TaskID || again.Status != "completed" || !again.Reused {
		t.Fatalf("a recent result was not reused: %+v", again)
	}
	call("POST", tests, s.APIToken, proxy+`,"force":true}`, 409)

	// History holds the submitted tests only.
	if _, err := s.Svc.Create(context.Background(), ipacceptance.CreateRequest{Addresses: []string{exit}, IdempotencyKey: "manual", Mode: "l1"}, 1); err != nil {
		t.Fatal(err)
	}
	page := call("GET", tests+"?address="+exit, s.APIToken, "", 200).Data
	if page.Total != 1 || len(page.Tasks) != 1 || page.Tasks[0].TaskID != created.TaskID || page.Tasks[0].Summary.Total != 3 || page.Tasks[0].Result != nil {
		t.Fatalf("%+v", page)
	}
	if page := call("GET", tests+"?address=1.1.1.1", s.APIToken, "", 200).Data; page.Total != 0 || len(page.Tasks) != 0 {
		t.Fatalf("%+v", page)
	}
	call("GET", tests+"?address=x", s.APIToken, "", 400)
	call("GET", tests+"?limit=0", s.APIToken, "", 400)
	call("GET", tests+"/unknown", s.APIToken, "", 404)
}

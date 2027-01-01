package ipacceptance

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSchedulerRunsEveryIntervalAndSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	if _, err := svc.Import(ctx, []ImportItem{testItem("8.8.8.8")}); err != nil {
		t.Fatal(err)
	}
	l1 := SchedulerConfig{}.tiers()[0]
	runs := func() (n int) {
		if err := svc.db.QueryRow("SELECT COUNT(*) FROM ip_runs WHERE tier='L1'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	tick := func(at time.Time, want int) {
		t.Helper()
		if err := svc.runTierIfDue(ctx, l1, at); err != nil {
			t.Fatal(err)
		}
		if got := runs(); got != want {
			t.Fatalf("at %s: %d L1 runs, want %d", at, got, want)
		}
	}
	now := time.Now().UTC()
	tick(now, 0) // first activation only stores the due time
	restarted := NewService(svc.db)
	restarted.Cipher, restarted.FingerprintKey, restarted.WorkerToken = svc.Cipher, svc.FingerprintKey, svc.WorkerToken
	svc = restarted
	tick(now.Add(l1.interval-time.Minute), 0)
	if _, err := svc.db.Exec("UPDATE ip_schedules SET next_run_at=? WHERE tier='L1'", ts(now)); err != nil {
		t.Fatal(err)
	}
	tick(now, 1)
	// The run finishes shortly after its sweep, i.e. less than one interval
	// before the next sweep. That sweep must still queue a new run.
	if _, err := svc.db.Exec("UPDATE ip_runs SET status='completed',verdict='pass',finished_at=?", ts(now.Add(-l1.interval+time.Minute))); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.db.Exec("UPDATE ip_schedules SET next_run_at=? WHERE tier='L1'", ts(now)); err != nil {
		t.Fatal(err)
	}
	tick(now, 2)
}

func TestSamplingRoundSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	if _, err := svc.Import(ctx, []ImportItem{testItem("8.8.8.8")}); err != nil {
		t.Fatal(err)
	}
	for want := 0; want < 3; want++ {
		fresh := NewService(svc.db)
		fresh.Cipher, fresh.FingerprintKey, fresh.WorkerToken = svc.Cipher, svc.FingerprintKey, svc.WorkerToken
		resp, err := fresh.TriggerSchedule(ctx, ScheduleTriggerRequest{Tier: "L2"}, 1)
		if err != nil || resp.Round != want {
			t.Fatalf("round = %d err=%v, want %d", resp.Round, err, want)
		}
	}
}

func TestUndecryptableCandidateDoesNotBlockTheQueue(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	if _, err := svc.Import(ctx, []ImportItem{testItem("8.8.8.8"), testItem("1.1.1.1")}); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"8.8.8.8", "1.1.1.1"} {
		if _, err := svc.Create(ctx, CreateRequest{Addresses: []string{addr}, IdempotencyKey: "k-" + addr, Mode: "l1"}, 1); err != nil {
			t.Fatal(err)
		}
	}
	other, _ := NewAESGCMCipher("a-different-key")
	sealed, _ := other.Encrypt("{}")
	if _, err := svc.db.Exec("UPDATE ip_candidates SET endpoint=? WHERE address='8.8.8.8'", sealed); err != nil {
		t.Fatal(err)
	}
	work, err := svc.Claim(ctx)
	if err != nil || work == nil || work.Address != "1.1.1.1" {
		t.Fatalf("queue stayed blocked: work=%+v err=%v", work, err)
	}
	history, err := svc.History(ctx, "8.8.8.8")
	if err != nil || len(history) != 1 || history[0].Status != "cancelled" || history[0].Result.Checks[0].Reason != "candidate_decrypt_failed" {
		t.Fatalf("failure was not recorded: %+v %v", history, err)
	}
}

func TestPurgeArtifactsKeepsRecentAndDecidedEvidence(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	now := time.Now().UTC()
	for id, finished := range map[string]time.Time{"old": now.Add(-48 * time.Hour), "decided": now.Add(-48 * time.Hour), "recent": now} {
		if _, err := svc.db.Exec(`INSERT INTO ip_runs(id,batch_id,address,revision,fingerprint,profile,candidate,status,created_at,finished_at) VALUES(?,'b','8.8.8.8',1,'f',?,'{}','completed',?,?)`, id, Profile, ts(finished), ts(finished)); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.db.Exec("INSERT INTO ip_artifacts(run_id,name,sha256,content) VALUES(?,'google_browser','h',x'00')", id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.db.Exec("INSERT INTO ip_decisions(id,run_id,address,decision,actor_id,created_at) VALUES('d','decided','8.8.8.8','accepted','1',?)", ts(now)); err != nil {
		t.Fatal(err)
	}
	if n, err := svc.PurgeArtifacts(ctx, now.Add(-24*time.Hour)); err != nil || n != 1 {
		t.Fatalf("purged %d err=%v, want 1", n, err)
	}
	if _, _, err := svc.Artifact(ctx, "old", "google_browser"); err != ErrNotFound {
		t.Fatalf("old artifact still present: %v", err)
	}
}

func TestEntryLimiterPacesEveryProxiedRequest(t *testing.T) {
	var requests atomic.Int32
	r := Runner{
		EntryLimiter: NewEntryLimiter(4, 50),
		Factory: func(Endpoint, time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(*http.Request) (*http.Response, error) {
				requests.Add(1)
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok"))}, nil
			})}, nil
		},
	}
	entry := Endpoint{Protocol: "socks5h", Host: "9.9.9.9", Port: 1080}
	start := time.Now()
	for range 6 {
		if _, _, _, err := r.requestText(context.Background(), entry, "https://example.com/", nil, 16); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); requests.Load() != 6 || elapsed < 100*time.Millisecond {
		t.Fatalf("%d requests in %s exceeded 50 rps", requests.Load(), elapsed)
	}
	start = time.Now()
	for range 6 {
		_, _, _, _ = r.requestText(context.Background(), Endpoint{}, "https://example.com/", nil, 16)
	}
	if elapsed := time.Since(start); elapsed > 80*time.Millisecond {
		t.Fatalf("direct provider requests were paced: %s", elapsed)
	}
}

func TestInterruptedBrowserChild(t *testing.T) {
	if os.Args[len(os.Args)-1] != "browser-interrupted" {
		return
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	line, _ := json.Marshal(map[string]any{"check": Check{Name: "google_browser", State: "pass", SearchResults: 3, CheckedAt: time.Now().UTC()}})
	_, _ = os.Stdout.Write(append(line, '\n'))
	_, _ = os.Stdout.WriteString(`{"check":{"name":"google_reg`)
	time.Sleep(time.Minute)
}

func TestBrowserTimeoutKeepsFinishedChecks(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r := Runner{BrowserCommand: []string{executable, "-test.run=^TestInterruptedBrowserChild$", "--", "browser-interrupted"}}
	ctx, cancel := context.WithTimeout(context.Background(), browserDeadlineReserve+3*time.Second)
	defer cancel()
	result := r.browser(ctx, Work{Address: "8.8.8.8", Endpoint: Endpoint{Protocol: "http", Host: "8.8.8.8", Port: 8080}})
	if ctx.Err() != nil {
		t.Fatal("browser stage consumed the time reserved for exit_after")
	}
	if len(result.Checks) != len(coreBrowserChecks()) {
		t.Fatalf("unexpected checks: %+v", result.Checks)
	}
	for _, c := range result.Checks {
		if c.Name == "google_browser" {
			if c.State != "pass" {
				t.Fatalf("finished check was lost: %+v", c)
			}
		} else if c.State != "review" || c.Reason != "browser_timeout" {
			t.Fatalf("unfinished check has the wrong outcome: %+v", c)
		}
	}
}

func TestHotQueriesUseIndexes(t *testing.T) {
	svc := newTestService(t)
	for name, query := range map[string]string{
		"history": "SELECT * FROM ip_runs WHERE address='1.1.1.1' ORDER BY created_at DESC,id DESC LIMIT 20",
		"recent":  "SELECT * FROM ip_runs ORDER BY created_at DESC,id DESC LIMIT 50",
		"reuse":   "SELECT id FROM ip_runs WHERE address='1.1.1.1' AND fingerprint='f' AND profile='p' AND revision=1 AND status='completed' AND finished_at>'2026' ORDER BY created_at DESC,id DESC LIMIT 1",
		"running": "SELECT profile,COUNT(*) FROM ip_runs WHERE status='running' AND lease_until>'2026' GROUP BY profile",
		"claim":   "SELECT * FROM ip_runs WHERE status IN ('queued','running') AND (status='queued' OR lease_until<'2026') AND (profile='p') ORDER BY created_at,id LIMIT 1",
	} {
		rows, err := svc.db.Query("EXPLAIN QUERY PLAN " + query)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		_ = rows.Close()
		if joined := strings.Join(plan, "; "); !strings.Contains(joined, "INDEX") {
			t.Errorf("%s scans the whole table: %s", name, joined)
		}
	}
}

// Sources sharing the lowest priority must not contribute attributes, otherwise
// their order would decide which value wins.
func TestCoreSourcesAfterThePrimaryAddNoAttributes(t *testing.T) {
	r := Runner{IPAPIKey: "k", IPAPIIsKey: "k", IPOKPauseReason: "paused", Factory: func(Endpoint, time.Duration) (*http.Client, error) {
		return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
			body := `{"status":"ok","8.8.8.8":{"detections":{"proxy":false,"hosting":false},"location":{"country_code":"US"}}}`
			if req.URL.Hostname() == "pro.ip-api.com" {
				body = `{"status":"success","query":"8.8.8.8","countryCode":"US","proxy":false,"hosting":false}`
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
		})}, nil
	}}
	for _, p := range r.coreProviderProbes()[1:] {
		if _, attrs := p.run(context.Background(), Work{Address: "8.8.8.8"}); attrs != nil {
			t.Errorf("%s contributes attributes; give it a distinct priority", p.name)
		}
	}
}

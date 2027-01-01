package ipacceptance

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/png"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestClaudeTraceRegionOutcomes(t *testing.T) {
	for loc, want := range map[string]string{"": "review", "XX": "review", "UA": "review", "PR": "review", "GU": "review", "US": "pass", "HK": "fail", "RU": "fail", "T1": "fail"} {
		r := Runner{Factory: func(Endpoint, time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ip=8.8.8.8\nwarp=off\nloc=" + loc + "\n"))}, nil
			})}, nil
		}}
		if c, _ := r.probeClaudeTrace(context.Background(), Work{Address: "8.8.8.8"}); c.State != want {
			t.Errorf("loc=%q: %s/%s, want %s", loc, c.State, c.Reason, want)
		}
	}
	for _, code := range claudeUnsettledRegionCodes {
		for _, supported := range claudeSupportedRegionCodes {
			if code == supported {
				t.Errorf("%s is both supported and unsettled", code)
			}
		}
	}
}

func TestPublicVerdictDoesNotAge(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	if _, err := svc.Import(ctx, []ImportItem{testItem("8.8.8.8")}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "a", Mode: "public"}, 1); err != nil {
		t.Fatal(err)
	}
	w, err := svc.Claim(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var result Result
	for _, c := range goodResult().Checks {
		if publicCheck(c.Name) {
			result.Checks = append(result.Checks, c)
		}
	}
	if err := svc.Complete(ctx, w.RunID, w.Lease, result, nil); err != nil {
		t.Fatal(err)
	}
	var raw, finished string
	if err := svc.db.QueryRow("SELECT result,finished_at FROM ip_runs").Scan(&raw, &finished); err != nil {
		t.Fatal(err)
	}
	age := func(s string) string {
		return regexp.MustCompile(`\d{4}-\d\d-\d\dT[\d:.]+Z`).ReplaceAllStringFunc(s, func(m string) string { return ts(parseTS(m).Add(-30 * 24 * time.Hour)) })
	}
	if _, err := svc.db.Exec("UPDATE ip_runs SET result=?,finished_at=?", age(raw), age(finished)); err != nil {
		t.Fatal(err)
	}
	if run, err := svc.Run(ctx, w.RunID); err != nil || run.Verdict != "pass" {
		t.Fatalf("verdict drifted to %s (%v)", run.Verdict, err)
	}
}

func TestConflictingAddressIsSkippedNotFatal(t *testing.T) {
	ctx := context.Background()
	two := []string{"1.1.1.1", "8.8.8.8"}
	setup := func(mode string) (*Service, string) {
		svc := newTestService(t)
		if _, err := svc.Import(ctx, []ImportItem{testItem("8.8.8.8"), testItem("1.1.1.1")}); err != nil {
			t.Fatal(err)
		}
		b, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "first", Mode: mode}, 1)
		if err != nil {
			t.Fatal(err)
		}
		return svc, b.Runs[0].ID
	}
	check := func(svc *Service, reason, blocker string) {
		t.Helper()
		req := CreateRequest{Addresses: two, IdempotencyKey: "second", Mode: "full"}
		for range 2 { // the repeated request must report the same outcome
			b, err := svc.Create(ctx, req, 1)
			if err != nil {
				t.Fatal(err)
			}
			if len(b.Runs) != 1 || b.Runs[0].Address != "1.1.1.1" || len(b.Skipped) != 1 || b.Skipped[0] != (SkippedAddress{"8.8.8.8", reason, blocker}) {
				t.Fatalf("runs=%d skipped=%+v", len(b.Runs), b.Skipped)
			}
		}
		_, err := svc.Create(ctx, CreateRequest{Addresses: two[1:], IdempotencyKey: "third", Mode: "full"}, 1)
		var conflict *ConflictError
		if !errors.Is(err, ErrConflict) || !errors.As(err, &conflict) || conflict.Skipped[0].Address != "8.8.8.8" {
			t.Fatalf("a batch with nothing to run must fail and name the address: %v", err)
		}
	}
	svc, blocker := setup("light")
	check(svc, SkipOtherRunActive, blocker)
	svc, blocker = setup("full")
	if err := svc.Cancel(ctx, blocker); err != nil {
		t.Fatal(err)
	}
	check(svc, SkipRecentRun, blocker)
}

func TestSyncKeepsImportsWhenOneAddressConflicts(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	item := func(ip string) SyncItem {
		return SyncItem{Username: "u", Password: "p", EntryIP: "9.9.9.9", EntryPort: 1080, EgressIP: ip, Socks5URL: "socks5://u:p@9.9.9.9:1080"}
	}
	if _, err := svc.Sync(ctx, SyncRequest{IdempotencyKey: "a", Mode: "light", Items: []SyncItem{item("8.8.8.8")}}, 1); err != nil {
		t.Fatal(err)
	}
	resp, err := svc.Sync(ctx, SyncRequest{IdempotencyKey: "b", Mode: "full", Items: []SyncItem{item("8.8.8.8"), item("1.1.1.1")}}, 1)
	if err != nil || resp.Created != 1 || resp.QueuedRuns != 1 || len(resp.SkippedRuns) != 1 || resp.SkippedRuns[0].Address != "8.8.8.8" {
		t.Fatalf("%+v %v", resp, err)
	}
}

func TestProviderQuotaIsSharedAndSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	used := 0
	for range 3 { // each guard is a worker that has just started
		guard := NewDefaultProviderQuotaGuard()
		guard.Authority = svc
		for range 15 {
			if guard.acquire(ctx, "ipqs") {
				used++
			}
		}
	}
	// A minute boundary inside the test can open one more window.
	if limit := defaultProviderLimits["ipqs"].PerMinute; used != limit && used > 2*limit {
		t.Fatalf("%d requests allowed, limit %d per minute", used, limit)
	}
	if _, err := svc.db.Exec("UPDATE ip_provider_quota SET minute=0,day_count=?", defaultProviderLimits["ipqs"].PerDay); err != nil {
		t.Fatal(err)
	}
	fresh := NewDefaultProviderQuotaGuard()
	fresh.Authority = svc
	if fresh.acquire(ctx, "ipqs") {
		t.Fatal("daily limit was forgotten after a restart")
	}
	fresh.startCooldown(ctx, "proxycheck")
	other := NewDefaultProviderQuotaGuard()
	other.Authority = svc
	if other.acquire(ctx, "proxycheck") {
		t.Fatal("another worker ignored the cooldown")
	}
}

type offlineAuthority struct{}

func (offlineAuthority) AcquireProviderQuota(context.Context, string) (bool, error) {
	return false, errors.New("offline")
}
func (offlineAuthority) StartProviderCooldown(context.Context, string) error {
	return errors.New("offline")
}

func TestProviderQuotaFallsBackToTheLocalCount(t *testing.T) {
	now := time.Now()
	guard := NewProviderQuotaGuard(map[string]ProviderQuotaLimit{"p": {PerDay: 2}}, func() time.Time { return now })
	guard.Authority = offlineAuthority{}
	got := []bool{guard.acquire(context.Background(), "p"), guard.acquire(context.Background(), "p"), guard.acquire(context.Background(), "p")}
	if !got[0] || !got[1] || got[2] {
		t.Fatalf("%v", got)
	}
}

func noisePNG(t *testing.T, side int) Artifact {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, side, side))
	_, _ = rand.Read(img.Pix)
	for i := 3; i < len(img.Pix); i += 4 {
		img.Pix[i] = 255
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return Artifact{Name: "claude_web", PNG: base64.StdEncoding.EncodeToString(buf.Bytes())}
}

func TestBrowserOutputChild(t *testing.T) {
	mode := os.Args[len(os.Args)-1]
	if mode == "browser-temp" {
		dir := os.TempDir()
		if err := os.WriteFile(dir+"/profile", nil, 0o600); err != nil {
			os.Exit(3)
		}
		_, _ = os.Stderr.WriteString("tempdir=" + dir + "=")
		os.Exit(1) // a helper that dies cannot clean up after itself
	}
	if mode != "browser-large" && mode != "browser-endless" {
		return
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	put := func(v any) {
		line, _ := json.Marshal(v)
		if _, err := os.Stdout.Write(append(line, '\n')); err != nil {
			os.Exit(3)
		}
	}
	check := func(name string) {
		put(map[string]any{"check": Check{Name: name, State: "review", Reason: "reported", CheckedAt: time.Now().UTC()}})
	}
	check("google_browser")
	if mode == "browser-endless" {
		for {
			if _, err := os.Stdout.Write(bytes.Repeat([]byte("A"), 1<<20)); err != nil {
				os.Exit(3)
			}
		}
	}
	put(map[string]any{"artifact": noisePNG(t, 606)}) // above 1 MiB
	small := testArtifact(t, "chatgpt_web")
	put(map[string]any{"artifact": small})
	for _, name := range []string{"google_region", "iprisk_environment", "stripe_checkout"} {
		check(name)
	}
	os.Exit(0)
}

func runBrowserChild(t *testing.T, mode string) BrowserResult {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r := Runner{BrowserCommand: []string{exe, "-test.run=^TestBrowserOutputChild$", "--", mode}}
	return r.browser(context.Background(), Work{Address: "8.8.8.8", Endpoint: Endpoint{Protocol: "http", Host: "8.8.8.8", Port: 8080}})
}

func TestBrowserTempDirIsPrivateAndRemoved(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	runBrowserChild(t, "browser-temp")
	parts := strings.Split(logged.String(), "=")
	if len(parts) < 3 || !strings.Contains(parts[1], "/ipg-") {
		t.Fatalf("no private directory: %s", logged.String())
	}
	if _, err := os.Stat(parts[1]); !os.IsNotExist(err) {
		t.Fatalf("%s was left behind: %v", parts[1], err)
	}
}

func TestOversizedScreenshotIsDroppedAlone(t *testing.T) {
	if _, _, err := noisePNG(t, 606).Decode(); err == nil {
		t.Fatal("fixture must exceed the limit")
	}
	res := runBrowserChild(t, "browser-large")
	if len(res.Artifacts) != 1 || res.Artifacts[0].Name != "chatgpt_web" {
		t.Fatalf("artifacts: %d", len(res.Artifacts))
	}
	for _, c := range res.Checks {
		if c.Reason != "reported" {
			t.Errorf("%s was lost: %s", c.Name, c.Reason)
		}
	}
}

func TestBrowserOutputLimitStopsAndKeepsFinishedChecks(t *testing.T) {
	res := runBrowserChild(t, "browser-endless")
	for _, c := range res.Checks {
		if want := map[bool]string{true: "reported", false: "browser_process_failed"}[c.Name == "google_browser"]; c.Reason != want {
			t.Errorf("%s: %s, want %s", c.Name, c.Reason, want)
		}
	}
}

func TestLimitedBufferLimitsSubprocessOutput(t *testing.T) {
	buf := &limitedBuffer{limit: 1000}
	cmd := exec.Command(os.Args[0], "-test.run=^$", "-test.v", "-test.bench=.", "-h")
	cmd.Stdout, cmd.Stderr = buf, buf
	if err := cmd.Run(); err == nil || len(buf.Bytes()) > 1000 {
		t.Fatalf("stored %d bytes, err=%v", len(buf.Bytes()), err)
	}
	if maxBrowserOutput < MaxBrowserArtifacts*maxArtifactBase64 {
		t.Fatal("the browser limit cannot hold every screenshot")
	}
}

func TestPythonScreenshotLimitMatches(t *testing.T) {
	candidates := []string{
		"../../../moltskin/services/core/ipguard_probe_runner.py",
		"../../tools/ip-acceptance/browser_facts.py",
	}
	var src []byte
	var err error
	var foundPath string
	for _, p := range candidates {
		src, err = os.ReadFile(p)
		if err == nil {
			foundPath = p
			break
		}
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skip("python browser probe helper not present yet")
		}
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "MAX_SCREENSHOT_BASE64_LEN = "+strconv.Itoa(maxArtifactBase64)+"\n") {
		t.Fatalf("%s must use %d", foundPath, maxArtifactBase64)
	}
}

func TestL2RecordsExitChange(t *testing.T) {
	r := Runner{Factory: func(Endpoint, time.Duration) (*http.Client, error) {
		return &http.Client{Transport: acceptanceTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ip":"9.9.9.9"}`))}, nil
		})}, nil
	}}
	res := r.executeL2(context.Background(), Work{Address: "8.8.8.8", Endpoint: Endpoint{Protocol: "http", Host: "1.1.1.1", Port: 80}})
	if res.Network.ExitChanges != 1 || res.PlatformVerdict != "fail" {
		t.Fatalf("%+v %s", res.Network, res.PlatformVerdict)
	}
}

func TestRunSummariesPageAndOmitChecks(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	if _, err := svc.Import(ctx, []ImportItem{testItem("8.8.8.8"), testItem("1.1.1.1")}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(ctx, CreateRequest{Addresses: []string{"1.1.1.1", "8.8.8.8"}, IdempotencyKey: "a"}, 1); err != nil {
		t.Fatal(err)
	}
	w, err := svc.Claim(ctx)
	if err != nil {
		t.Fatal(err)
	}
	res := goodResult()
	for i := range res.Checks {
		if res.Checks[i].ExitIP != "" {
			res.Checks[i].ExitIP = w.Address
		}
		if res.Checks[i].Report != nil {
			res.Checks[i].Report.TargetIP = w.Address
		}
		if e := res.Checks[i].Environment; e != nil {
			e.TargetIP, e.ExitIP = w.Address, w.Address
		}
	}
	if err := svc.Complete(ctx, w.RunID, w.Lease, res, []Artifact{testArtifact(t, "stripe_checkout"), testArtifact(t, "google_browser")}); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for offset := range 2 {
		page, err := svc.RunSummaries(ctx, 1, offset)
		if err != nil || page.Total != 2 || page.Counts["queued"] != 1 || page.Counts["completed"] != 1 || len(page.Runs) != 1 {
			t.Fatalf("%+v %v", page, err)
		}
		run := page.Runs[0]
		seen[run.ID] = true
		if run.ID == w.RunID && (run.Verdict != "pass" || len(run.Result.Checks) != 0 || run.Result.Assessment == nil || *run.Result.Assessment.Score != 100) {
			t.Fatalf("%+v", run.Result)
		}
	}
	if len(seen) != 2 {
		t.Fatal("pages overlap")
	}
	if run, err := svc.Run(ctx, w.RunID); err != nil || strings.Join(run.Artifacts, ",") != "google_browser,stripe_checkout" {
		t.Fatalf("%v %v", run.Artifacts, err)
	}
}

func TestL3LimitedIPOKIsNeitherCleanNorPending(t *testing.T) {
	yes, no := true, false
	clean := func(name string) Check {
		return Check{Name: name, State: "pass", CountryCode: "SG", Proxy: &no, Hosting: &no}
	}
	ipok := func(score float64) Check {
		c := facts("ipok", "review", "provider_assessment_requires_review")
		c.Proxy, c.Hosting = &no, &no
		c.Report = &ReputationReport{TargetIP: "8.8.8.8", Metric: "risk", Level: "limited", ScoreAvailable: true, Score: &score}
		return c
	}
	flagged := clean("iprisk")
	flagged.State, flagged.Hosting = "fail", &yes
	for _, tc := range []struct {
		name, want string
		checks     []Check
	}{
		{"others clean", "pass", []Check{clean("ipapi-is"), clean("iprisk"), ipok(3)}},
		{"high risk score", "review", []Check{clean("ipapi-is"), clean("iprisk"), ipok(70)}},
		{"no clean source", "review", []Check{ipok(3)}},
		{"another source unanswered", "review", []Check{clean("ipapi-is"), facts("iprisk", "review", "provider_browser_busy"), ipok(3)}},
		{"sources disagree", "review", []Check{clean("ipapi-is"), flagged, ipok(3)}},
	} {
		if got, _ := evaluateL3WithConflicts(Result{Checks: tc.checks}, "8.8.8.8", "SG"); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

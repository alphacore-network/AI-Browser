package ipacceptance

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestExpiredLeaseIsNeverReusedAsAResult(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"l1", "l2", "l3", "public", "light", "claude_api"} {
		svc := newTestService(t)
		if _, err := svc.Import(ctx, []ImportItem{testItem("8.8.8.8")}); err != nil {
			t.Fatal(err)
		}
		first, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "a", Mode: mode}, 1)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if w, err := svc.Claim(ctx); err != nil || w == nil {
				t.Fatalf("%s claim: %+v %v", mode, w, err)
			}
			if _, err := svc.db.Exec("UPDATE ip_runs SET lease_until=?,created_at=?", ts(time.Now().Add(-time.Minute)), ts(time.Now().Add(-time.Hour))); err != nil {
				t.Fatal(err)
			}
		}
		if w, err := svc.Claim(ctx); err != nil || w != nil {
			t.Fatalf("%s third claim: %+v %v", mode, w, err)
		}
		again, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "b", Mode: mode}, 1)
		if err != nil {
			t.Fatal(err)
		}
		if again.Runs[0].ID == first.Runs[0].ID || again.Runs[0].Status != "queued" {
			t.Errorf("%s reused a run that never finished: %+v", mode, again.Runs[0])
		}
	}
}

func TestRunsOfARetiredProfileAreCancelled(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	if _, err := svc.Import(ctx, []ImportItem{testItem("8.8.8.8")}); err != nil {
		t.Fatal(err)
	}
	batch, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "a"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.db.Exec("UPDATE ip_runs SET profile='claude-subscription-v6'"); err != nil {
		t.Fatal(err)
	}
	if w, err := svc.Claim(ctx); err != nil || w != nil {
		t.Fatalf("retired profile was leased: %+v %v", w, err)
	}
	if run, err := svc.Run(ctx, batch.Runs[0].ID); err != nil || run.Status != "cancelled" {
		t.Fatalf("%+v %v", run, err)
	}
}

func TestExpiredEvidenceCanBeRejectedButNotAccepted(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	if _, err := svc.Import(ctx, []ImportItem{testItem("8.8.8.8")}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "a"}, 1); err != nil {
		t.Fatal(err)
	}
	w, err := svc.Claim(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(ctx, w.RunID, w.Lease, goodResult(), []Artifact{testArtifact(t, "google_browser"), testArtifact(t, "stripe_checkout")}); err != nil {
		t.Fatal(err)
	}
	var raw, finished string
	if err := svc.db.QueryRow("SELECT result,finished_at FROM ip_runs").Scan(&raw, &finished); err != nil {
		t.Fatal(err)
	}
	stamps := regexp.MustCompile(`\d{4}-\d\d-\d\dT[\d:.]+Z`)
	age := func(s string) string {
		return stamps.ReplaceAllStringFunc(s, func(m string) string { return ts(parseTS(m).Add(-EvidenceMaxAge - time.Hour)) })
	}
	if _, err := svc.db.Exec("UPDATE ip_runs SET result=?,finished_at=?", age(raw), age(finished)); err != nil {
		t.Fatal(err)
	}
	if run, err := svc.Run(ctx, w.RunID); err != nil || run.Verdict != "pass" {
		t.Fatalf("fixture must still read as pass: %+v %v", run, err)
	}
	if _, err := svc.Decide(ctx, w.RunID, DecisionRequest{Decision: "accepted", Note: "x"}, 1); !errors.Is(err, ErrConflict) {
		t.Fatalf("expired evidence was accepted: %v", err)
	}
	if _, err := svc.Decide(ctx, w.RunID, DecisionRequest{Decision: "rejected", Note: "x"}, 1); err != nil {
		t.Fatal(err)
	}
}

type failingResolver struct{}

func (failingResolver) LookupAddr(context.Context, string) ([]string, error) {
	return nil, errors.New("i/o timeout")
}

func (failingResolver) LookupHost(context.Context, string) ([]string, error) {
	return nil, &net.DNSError{Err: "i/o timeout", IsTimeout: true}
}

func TestDNSBLTimeoutIsNotACleanResult(t *testing.T) {
	r := Runner{DNSResolver: failingResolver{}}
	c, a := r.probeRDNSDNSBL(context.Background(), Work{Address: "8.8.8.8"})
	if c.State != "review" || c.Reason != "dnsbl_lookup_incomplete" || a.DNSBLListed != nil {
		t.Fatalf("check=%+v listed=%v", c, a.DNSBLListed)
	}
	if derived := DeriveAttributesFromChecks([]Check{c}); derived == nil || derived.DNSBLListed != nil {
		t.Fatalf("derived attributes claim a result: %+v", derived)
	}
	clean, a := (&Runner{DNSResolver: stubDNSResolver{}}).probeRDNSDNSBL(context.Background(), Work{Address: "8.8.8.8"})
	if clean.State != "pass" || a.DNSBLListed == nil {
		t.Fatalf("NXDOMAIN everywhere must be clean: %+v", clean)
	}
}

func TestNetflixTransportErrorIsNotABlock(t *testing.T) {
	for _, failing := range []string{"80018499", "70143836"} {
		r := Runner{Factory: func(Endpoint, time.Duration) (*http.Client, error) {
			return &http.Client{Transport: acceptanceTransport(func(req *http.Request) (*http.Response, error) {
				if strings.Contains(req.URL.Path, failing) {
					return nil, errors.New("timeout")
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok"))}, nil
			})}, nil
		}}
		if _, a := r.probeRedditNetflix(context.Background(), Work{Address: "8.8.8.8"}); a.NetflixStatus != "unavailable" {
			t.Errorf("title %s failed in transport, status %s", failing, a.NetflixStatus)
		}
	}
}

func TestTimestampsSortAsText(t *testing.T) {
	whole := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if ts(whole) >= ts(whole.Add(500*time.Millisecond)) || !parseTS(ts(whole)).Equal(whole) {
		t.Fatalf("%s vs %s", ts(whole), ts(whole.Add(500*time.Millisecond)))
	}
}

func TestRelayKeepsOneWayTrafficAliveAndClosesSilence(t *testing.T) {
	const idle = 200 * time.Millisecond
	browser, downstream := net.Pipe()
	upstream, site := net.Pipe()
	closed := make(chan struct{})
	go func() { relay(downstream, upstream, idle); close(closed) }()
	go func() {
		for range 12 { // three idle periods of download, nothing sent upstream
			time.Sleep(idle / 4)
			if _, err := site.Write([]byte("x")); err != nil {
				return
			}
		}
	}()
	got := make([]byte, 12)
	if n, err := io.ReadFull(browser, got); err != nil {
		t.Fatalf("download cut after %d of 12 chunks: %v", n, err)
	}
	select {
	case <-closed:
	case <-time.After(10 * idle):
		t.Fatal("silent tunnel was not closed")
	}
}

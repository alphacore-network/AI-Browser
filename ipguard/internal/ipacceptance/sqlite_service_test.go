package ipacceptance

import (
	"bytes"
	"context"
	"encoding/base64"
	"image"
	"image/png"
	"path/filepath"
	"testing"
	"time"

	"github.com/moltskin/ai-browser/ipguard/internal/store"
)

func newTestService(t *testing.T) *Service {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cipher, err := NewAESGCMCipher("test-encryption-key")
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(db)
	svc.Cipher = cipher
	svc.FingerprintKey = "0123456789abcdef0123456789abcdef"
	svc.WorkerToken = "worker-token-0123456789abcdef0123456789"
	return svc
}

func testArtifact(t *testing.T, name string) Artifact {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	return Artifact{Name: name, PNG: base64.StdEncoding.EncodeToString(buf.Bytes())}
}

func testItem(address string) ImportItem {
	return ImportItem{
		Address:     address,
		Label:       "test",
		Supplier:    "unit",
		CountryCode: "SG",
		Endpoint:    &Endpoint{Protocol: "socks5", Host: "9.9.9.9", Port: 1080, Username: "u", Password: "p"},
	}
}

func TestSQLiteServiceEndToEnd(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	if !svc.Available() {
		t.Fatal("service should be available")
	}

	// Import
	addresses, err := svc.Import(ctx, []ImportItem{testItem("8.8.8.8")})
	if err != nil || len(addresses) != 1 || addresses[0] != "8.8.8.8" {
		t.Fatalf("import: %v %v", addresses, err)
	}
	cands, err := svc.Candidates(ctx)
	if err != nil || len(cands) != 1 || cands[0].Address != "8.8.8.8" || cands[0].Revision != 1 {
		t.Fatalf("candidates: %+v %v", cands, err)
	}

	// Create batch
	batch, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "batch-1"}, 1)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if len(batch.Runs) != 1 || batch.Runs[0].Status != "queued" {
		t.Fatalf("batch runs: %+v", batch.Runs)
	}
	// Idempotent retry returns the same batch.
	again, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "batch-1"}, 1)
	if err != nil || again.ID != batch.ID || len(again.Runs) != 1 {
		t.Fatalf("idempotent create: %+v %v", again, err)
	}

	// Claim
	work, err := svc.Claim(ctx)
	if err != nil || work == nil || work.Address != "8.8.8.8" || work.Lease == "" || work.Profile != Profile {
		t.Fatalf("claim: %+v %v", work, err)
	}
	// A second claim while running returns nil (global serial queue).
	if second, err := svc.Claim(ctx); err != nil || second != nil {
		t.Fatalf("second claim should be empty: %+v %v", second, err)
	}
	// Heartbeat extends lease.
	if err := svc.Heartbeat(ctx, work.RunID, work.Lease); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}

	// Complete with a good result and browser artifacts.
	result := goodResult()
	artifacts := []Artifact{testArtifact(t, "google_browser"), testArtifact(t, "stripe_checkout")}
	if err := svc.Complete(ctx, work.RunID, work.Lease, result, artifacts); err != nil {
		t.Fatalf("complete: %v", err)
	}
	run, err := svc.Run(ctx, work.RunID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if run.Status != "completed" || run.Verdict != "pass" || run.Result == nil || run.Result.Assessment == nil || run.Result.Assessment.Score == nil || *run.Result.Assessment.Score != 100 {
		t.Fatalf("unexpected run: status=%s verdict=%s assessment=%+v", run.Status, run.Verdict, run.Result.Assessment)
	}
	if run.Result.Assessment.Version != AssessmentVersion {
		t.Fatalf("assessment version = %s", run.Result.Assessment.Version)
	}

	// Reuse within window: same batch key conflicts? No — a new batch reuses the completed run.
	reuse, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "batch-2"}, 1)
	if err != nil || len(reuse.Runs) != 1 || reuse.Runs[0].ID != work.RunID {
		t.Fatalf("reuse: %+v %v", reuse, err)
	}

	// Decision
	d, err := svc.Decide(ctx, work.RunID, DecisionRequest{Decision: "accepted", Note: "looks good"}, 1)
	if err != nil || d.Decision != "accepted" {
		t.Fatalf("decide: %+v %v", d, err)
	}
	if _, err := svc.Decide(ctx, work.RunID, DecisionRequest{Decision: "rejected", Note: "changed"}, 1); err != ErrConflict {
		t.Fatalf("expected conflict on changed decision, got %v", err)
	}

	// History
	history, err := svc.History(ctx, "8.8.8.8")
	if err != nil || len(history) != 1 || history[0].Decision == nil {
		t.Fatalf("history: %+v %v", history, err)
	}
}

func TestSQLiteServiceReimportBumpsRevisionAndCancelsQueued(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	if _, err := svc.Import(ctx, []ImportItem{testItem("8.8.4.4")}); err != nil {
		t.Fatal(err)
	}
	batch, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.4.4"}, IdempotencyKey: "b1"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	oldRun := batch.Runs[0].ID

	// Re-import with a different endpoint → revision 2 and old queued run cancelled.
	changed := testItem("8.8.4.4")
	changed.Endpoint = &Endpoint{Protocol: "socks5", Host: "9.9.9.10", Port: 1081}
	if _, err := svc.Import(ctx, []ImportItem{changed}); err != nil {
		t.Fatal(err)
	}
	cands, _ := svc.Candidates(ctx)
	if len(cands) != 1 || cands[0].Revision != 2 {
		t.Fatalf("expected revision 2, got %+v", cands)
	}
	old, err := svc.Run(ctx, oldRun)
	if err != nil || old.Status != "cancelled" {
		t.Fatalf("old run should be cancelled: %+v %v", old, err)
	}
}

func TestSQLiteServiceRejectsInvalidInput(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	bad := testItem("127.0.0.1")
	if _, err := svc.Import(ctx, []ImportItem{bad}); err != ErrInvalid {
		t.Fatalf("private address should be invalid, got %v", err)
	}
	if _, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "missing"}, 1); err != ErrNotFound {
		t.Fatalf("unknown candidate should be not found, got %v", err)
	}
}

func TestSQLiteServiceArtifactAndCSVPath(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	if _, err := svc.Import(ctx, []ImportItem{testItem("8.8.8.8")}); err != nil {
		t.Fatal(err)
	}
	batch, err := svc.Create(ctx, CreateRequest{Addresses: []string{"8.8.8.8"}, IdempotencyKey: "b-art"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	work, err := svc.Claim(ctx)
	if err != nil || work == nil {
		t.Fatalf("claim: %v", err)
	}
	// Complete with no artifacts: browser checks marked review, so verdict is review.
	result := goodResult()
	if err := svc.Complete(ctx, work.RunID, work.Lease, result, nil); err != nil {
		t.Fatal(err)
	}
	run, _ := svc.Run(ctx, work.RunID)
	if run.Verdict != "review" {
		t.Fatalf("missing browser artifacts should yield review, got %s", run.Verdict)
	}
	if _, _, err := svc.Artifact(ctx, work.RunID, "google_browser"); err != ErrNotFound {
		t.Fatalf("expected artifact not found, got %v", err)
	}
	_ = batch
	_ = time.Now()
}

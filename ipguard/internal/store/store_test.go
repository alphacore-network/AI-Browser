package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestOpenUpgradesTheFirstReleaseSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`
CREATE TABLE ip_candidates (address TEXT PRIMARY KEY, updated_at TEXT NOT NULL);
CREATE TABLE ip_runs (id TEXT PRIMARY KEY, batch_id TEXT NOT NULL, address TEXT NOT NULL, revision INTEGER NOT NULL,
 fingerprint TEXT NOT NULL, profile TEXT NOT NULL, candidate TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued',
 lease_until TEXT, created_at TEXT NOT NULL);
CREATE UNIQUE INDEX ip_runs_one_active ON ip_runs(address) WHERE status IN ('queued','running');
INSERT INTO ip_runs(id,batch_id,address,revision,fingerprint,profile,candidate,created_at) VALUES('r1','b','8.8.8.8',1,'f','p','{}','2026');`); err != nil {
		t.Fatal(err)
	}
	_ = old.Close()

	for range 2 { // opening again must be a no-op
		db, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		var tier, businessLine string
		if err := db.QueryRow("SELECT tier,business_line FROM ip_runs WHERE id='r1'").Scan(&tier, &businessLine); err != nil {
			t.Fatal(err)
		}
		var bridgedRelay int
		if err := db.QueryRow("SELECT COUNT(*) FROM pragma_table_info('ip_candidates') WHERE name='bridged_relay'").Scan(&bridgedRelay); err != nil || bridgedRelay != 1 {
			t.Fatalf("expected ip_candidates.bridged_relay column after migration, got count=%d err=%v", bridgedRelay, err)
		}
		// Another tier of the same address may now be active at the same time.
		if _, err := db.Exec("INSERT OR REPLACE INTO ip_runs(id,batch_id,address,revision,fingerprint,profile,tier,candidate,created_at) VALUES('r2','b','8.8.8.8',1,'f','p','L1','{}','2026')"); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
	}
}

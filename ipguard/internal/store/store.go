// Package store 管理 IPGuard 的 SQLite 連線與 schema。
package store

import (
	"database/sql"
	_ "embed"
	"fmt"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schema string

// Open 開啟 SQLite 資料庫，先補齊舊版資料表的欄位，再套用 schema（皆冪等）。
// 使用 WAL + busy_timeout + immediate 交易鎖，讓多個連線（server / worker）安全共用同一檔案。
func Open(path string) (*sql.DB, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_txlock=immediate", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// SQLite 單寫者；以單一連線序列化交易，避免 SQLITE_BUSY。
	db.SetMaxOpenConns(1)
	// The schema indexes columns that older tables lack, so upgrade those first.
	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	return db, nil
}

func migrate(db *sql.DB) error {
	for _, add := range []struct{ table, column, decl string }{
		{"ip_candidates", "external_id", "TEXT NOT NULL DEFAULT ''"},
		{"ip_candidates", "business_line", "TEXT NOT NULL DEFAULT ''"},
		{"ip_candidates", "bridged_relay", "INTEGER NOT NULL DEFAULT 0"},
		{"ip_batches", "skipped", "TEXT NOT NULL DEFAULT ''"},
		{"ip_runs", "tier", "TEXT NOT NULL DEFAULT ''"},
		{"ip_runs", "business_line", "TEXT NOT NULL DEFAULT ''"},
	} {
		var tables, columns int
		if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?),
 (SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?)`, add.table, add.table, add.column).Scan(&tables, &columns); err != nil {
			return err
		}
		if tables == 0 || columns > 0 {
			continue
		}
		if _, err := db.Exec("ALTER TABLE " + add.table + " ADD COLUMN " + add.column + " " + add.decl); err != nil {
			return err
		}
	}
	// Replaced by ip_runs_one_active_tier and ip_runs_active. The first one
	// would still limit an address to one active run across all tiers.
	_, err := db.Exec("DROP INDEX IF EXISTS ip_runs_one_active; DROP INDEX IF EXISTS ip_runs_queue")
	return err
}

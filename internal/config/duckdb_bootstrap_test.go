package config

import (
	"database/sql"
	"testing"

	_ "github.com/duckdb/duckdb-go/v2"
)

func TestDuckDBCGOBootstrap(t *testing.T) {
	db, err := sql.Open("duckdb", "")
	if err != nil {
		t.Fatalf("sql.Open(duckdb) failed: %v", err)
	}
	defer db.Close()

	if _, err := db.Exec(`CREATE OR REPLACE MACRO json_extract_scalar(j, p) AS json_extract_string(j, p)`); err != nil {
		t.Fatalf("create macro json_extract_scalar failed: %v", err)
	}

	var val string
	err = db.QueryRow(`SELECT json_extract_scalar('{"metadataOptions":{"httpTokens":"optional"}}', '$.metadataOptions.httpTokens')`).Scan(&val)
	if err != nil {
		t.Fatalf("DuckDB json_extract_scalar query failed: %v", err)
	}
	if val != "optional" {
		t.Fatalf("expected optional, got %q", val)
	}

	var missing sql.NullString
	err = db.QueryRow(`SELECT json_extract_scalar('{"other":true}', '$.metadataOptions.httpTokens')`).Scan(&missing)
	if err != nil {
		t.Fatalf("DuckDB missing json path query failed: %v", err)
	}
	if missing.Valid {
		t.Fatalf("expected NULL for missing json path, got %q", missing.String)
	}
}

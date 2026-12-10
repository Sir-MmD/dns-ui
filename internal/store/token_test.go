package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestTokenScopeMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns-ui.db")
	prev, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	defer prev.Close()
	if _, err := prev.Exec(`CREATE TABLE schema_version (v INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for i, migration := range migrations[:2] {
		if _, err := prev.Exec(migration); err != nil {
			t.Fatal(err)
		}
		if _, err := prev.Exec(`INSERT INTO schema_version (v) VALUES (?)`, i+1); err != nil {
			t.Fatal(err)
		}
	}
	legacy := "dns-ui_" + RandomAlnum(32)
	if _, err := prev.Exec(`INSERT INTO api_tokens(name,token_hash,last4,created) VALUES(?,?,?,?)`, "legacy", Hash(legacy), legacy[len(legacy)-4:], now()); err != nil {
		t.Fatal(err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if !db.CheckToken(legacy, TokenScopeREST) || db.CheckToken(legacy, TokenScopeMCP) {
		t.Error("a legacy token must retain its REST scope only")
	}
	tokens, err := db.Tokens()
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 1 || tokens[0].Scope != TokenScopeREST || tokens[0].LastUsed == 0 {
		t.Fatalf("unexpected migrated token: %+v", tokens)
	}
}

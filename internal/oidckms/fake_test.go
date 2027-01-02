package oidckms

import (
	"context"
	"strings"
	"sync"
)

// fakeDB is an in-memory model of the state table behind the
// appgw.DBClient interface. It applies the store's statements
// by shape, atomically under a mutex, so the conditional
// guard on the empty issuer_key behaves exactly as
// Raft-serialised writes against the real table do.
type fakeDB struct {
	mu        sync.Mutex
	hasRow    bool
	issuerKey string
}

func (f *fakeDB) Execute(_ context.Context, sql string, params ...any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.HasPrefix(sql, "CREATE TABLE"):
		return nil
	case strings.HasPrefix(sql, "INSERT OR IGNORE"):
		f.hasRow = true
		return nil
	case strings.Contains(sql, "SET issuer_key = ?") && strings.Contains(sql, "issuer_key = ''"):
		if f.issuerKey == "" {
			f.issuerKey = params[0].(string)
		}
		return nil
	case strings.Contains(sql, "SET issuer_key = ?") && strings.Contains(sql, "AND issuer_key = ?"):
		// The compare-and-swap completion (CompleteIssuerState):
		// params are (encoded, updated_at, expect).
		if f.issuerKey == params[2].(string) {
			f.issuerKey = params[0].(string)
		}
		return nil
	default:
		return errUnexpectedSQL(sql)
	}
}

func (f *fakeDB) ExecuteMany(_ context.Context, _ [][]any) error {
	return errUnexpectedSQL("ExecuteMany")
}

func (f *fakeDB) Query(_ context.Context, sql string, _ ...any) ([]string, [][]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasPrefix(sql, "SELECT issuer_key FROM") {
		return nil, nil, errUnexpectedSQL(sql)
	}
	if !f.hasRow {
		return []string{"issuer_key"}, nil, nil
	}
	return []string{"issuer_key"}, [][]any{{f.issuerKey}}, nil
}

type sqlError string

func errUnexpectedSQL(s string) error { return sqlError(s) }
func (e sqlError) Error() string      { return "fakeDB: unexpected SQL: " + string(e) }

// testConfig returns a complete feature configuration pointed
// at the given publish directory.
func testConfig(publishDir string) *Config {
	return &Config{
		IssuerURL:  "https://issuer.example.test/oidc",
		PublishDir: publishDir,
	}
}

func testStore(db *fakeDB) *Store {
	return &Store{DB: db}
}

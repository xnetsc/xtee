package host

import (
	"errors"
	"testing"
)

func TestSchemaNotReady(t *testing.T) {
	for _, tc := range []struct {
		err  string
		want bool
	}{
		{"database returned 503 Service Unavailable: leader not found", true},
		{"database error: not leader", true},
		{"create session table: database returned 503 Service Unavailable: leader not found", true},
		{"database error: leadership lost while committing log", true},
		{"database returned 503 Service Unavailable: cluster formation has not settled: writes are refused until this node has formed or joined its cluster", true},
		// The f3 form (iteration-4 matrix, 2026-12-13): the
		// in-process hop's connect failed during a stall and
		// the LibOS presented it as a missing file.
		{"create session table: Post \"http://unix/db/execute\": dial unix /data/db/db.sock: connect: no such file or directory", true},
		// The iteration-4 f1 form: the store did not answer
		// within the client timeout while formation stalled.
		{"create session table: Post \"http://unix/db/execute\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)", true},
		{"database error: table already exists", false},
		{"database returned 400 Bad Request: near \"x\": syntax error", false},
		{"database error: UNIQUE constraint failed: app_sessions.session_id", false},
		{"dial tcp 127.0.0.1:4001: connect: connection refused", false},
	} {
		if got := schemaNotReady(errors.New(tc.err)); got != tc.want {
			t.Errorf("schemaNotReady(%q) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

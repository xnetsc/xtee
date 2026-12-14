package notes

import (
	"errors"
	"testing"
)

// TestStoreNotReady pins the start-time classification: errors
// whose semantics are "the store cannot serve the operation
// right now, and that resolves by itself" are retried until
// the store is usable; genuine failures abort the start.
func TestStoreNotReady(t *testing.T) {
	for _, tc := range []struct {
		err  string
		want bool
	}{
		// Leadership absent or in transition.
		{"db_execute: database returned 503 Service Unavailable: leader not found", true},
		{"db_execute: database error: not leader", true},
		// Recorded verbatim on hardware (closing stage 4,
		// 2026-12-13): a re-election landed mid-start.
		{"db_execute: database error: leadership lost while committing log", true},
		// Formation write gate refusal.
		{"db_execute: database returned 503 Service Unavailable: cluster formation has not settled: writes are refused until this node has formed or joined its cluster", true},
		// Recorded verbatim on hardware (iteration-4 matrix
		// formation f3, 2026-12-13): the plugin Start's write
		// crossed the in-process socket hop during a stall,
		// the connect failed, and the LibOS presented the
		// failure as a missing file.
		{"db_execute: Post \"http://unix/db/execute\": dial unix /data/db/db.sock: connect: no such file or directory", true},
		// The store did not answer within the client timeout
		// while the database half was stalled.
		{"db_execute: Post \"http://unix/db/execute\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)", true},
		// Genuine failures: the store executed the statement
		// and rejected it. These must abort the start.
		{"db_execute: database error: near \"x\": syntax error", false},
		{"db_execute: database error: table app_notes already exists", false},
		{"db_execute: database error: UNIQUE constraint failed: app_notes.id", false},
	} {
		if got := storeNotReady(errors.New(tc.err)); got != tc.want {
			t.Errorf("storeNotReady(%q) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

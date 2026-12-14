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
		{"database error: table already exists", false},
		{"database returned 400 Bad Request: near \"x\": syntax error", false},
		{"dial unix /data/db/db.sock: connect: no such file or directory", false},
	} {
		if got := schemaNotReady(errors.New(tc.err)); got != tc.want {
			t.Errorf("schemaNotReady(%q) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

package appgw

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A store-level failure reported by the database HTTP service
// arrives as HTTP 200 with a response-level "error" field and an
// empty results list. The client must surface it as an error:
// before this was checked, such a response read exactly like a
// successful execution, so a refused write (for example an
// old-generation node's write-gate refusal during an upgrade)
// was reported to the caller as written.
func TestHTTPDBClientResponseLevelError(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"results":[],"error":"writes refused: upgrade marker applied"}`)
	}))
	defer srv.Close()

	client := NewHTTPDBClient([]string{bareAddr(srv)}, srv.Client())
	err := client.Execute(context.Background(), "INSERT INTO t VALUES (1)")
	if err == nil {
		t.Fatal("Execute returned nil for a response-level error, want the refusal surfaced")
	}
	if !strings.Contains(err.Error(), "writes refused") {
		t.Fatalf("Execute error = %v, want it to carry the database's refusal", err)
	}
	if _, _, err := client.Query(context.Background(), "SELECT 1"); err == nil {
		t.Fatal("Query returned nil for a response-level error, want it surfaced")
	}
}

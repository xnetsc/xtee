package appgw

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// countingServer returns a TLS test server that counts requests
// and replies with an empty rqlite result set.
func countingServer(count *atomic.Int64) *httptest.Server {
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"results":[{"columns":["x"],"values":[[1]]}]}`)
	}))
}

func TestHTTPDBClientSingleEndpoint(t *testing.T) {
	var count atomic.Int64
	s := countingServer(&count)
	defer s.Close()

	client := NewHTTPDBClient(s.URL, s.Client())
	ctx := context.Background()
	const n = 10
	for i := 0; i < n; i++ {
		if err := client.Execute(ctx, "INSERT INTO t VALUES (?)", i); err != nil {
			t.Fatalf("execute %d: %v", i, err)
		}
	}
	if count.Load() != n {
		t.Fatalf("endpoint served %d requests, want %d", count.Load(), n)
	}
	cols, rows, err := client.Query(ctx, "SELECT 1")
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(cols) != 1 || cols[0] != "x" || len(rows) != 1 || rows[0][0] != float64(1) {
		t.Fatalf("query result = %v %v, want one column x and one row [1]", cols, rows)
	}
}

func TestHTTPDBClientServerError(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer s.Close()

	client := NewHTTPDBClient(s.URL, s.Client())
	err := client.Execute(context.Background(), "INSERT INTO t VALUES (1)")
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("execute error = %v, want the server's 500 surfaced", err)
	}
}

func TestHTTPDBClientUnreachable(t *testing.T) {
	dead := countingServer(&atomic.Int64{})
	deadURL := dead.URL
	deadClient := dead.Client()
	dead.Close() // connections now refused

	client := NewHTTPDBClient(deadURL, deadClient)
	if err := client.Execute(context.Background(), "INSERT INTO t VALUES (1)"); err == nil {
		t.Fatal("execute against a dead endpoint returned nil, want the connection error")
	}
}

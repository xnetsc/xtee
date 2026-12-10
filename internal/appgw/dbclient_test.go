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
// and replies with an empty rqlite result set. Node addresses are
// bare host:port; the client supplies the https scheme itself.
func countingServer(count *atomic.Int64) *httptest.Server {
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"results":[{"columns":["x"],"values":[[1]]}]}`)
	}))
}

func bareAddr(s *httptest.Server) string {
	return strings.TrimPrefix(s.URL, "https://")
}

func TestHTTPDBClientSpreadsLoad(t *testing.T) {
	var c1, c2 atomic.Int64
	s1 := countingServer(&c1)
	defer s1.Close()
	s2 := countingServer(&c2)
	defer s2.Close()

	client := NewHTTPDBClient([]string{bareAddr(s1), bareAddr(s2)}, s1.Client())
	ctx := context.Background()
	const n = 100
	for i := 0; i < n; i++ {
		if err := client.Execute(ctx, "INSERT INTO t VALUES (?)", i); err != nil {
			t.Fatalf("execute %d: %v", i, err)
		}
	}
	if c1.Load() == 0 || c2.Load() == 0 {
		t.Fatalf("load not spread: node1=%d node2=%d", c1.Load(), c2.Load())
	}
	if c1.Load()+c2.Load() != n {
		t.Fatalf("request count mismatch: node1=%d node2=%d want total %d", c1.Load(), c2.Load(), n)
	}
	// Sequential requests alternate strictly with round-robin.
	if c1.Load() != n/2 || c2.Load() != n/2 {
		t.Fatalf("round-robin not even: node1=%d node2=%d", c1.Load(), c2.Load())
	}
}

func TestHTTPDBClientFailsOver(t *testing.T) {
	var good atomic.Int64
	sGood := countingServer(&good)
	defer sGood.Close()
	sBad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer sBad.Close()

	// Bad node listed first: every request must still succeed by
	// failing over, whichever node the round-robin starts at.
	client := NewHTTPDBClient([]string{bareAddr(sBad), bareAddr(sGood)}, sGood.Client())
	ctx := context.Background()
	for i := 0; i < 10; i++ {
		if _, _, err := client.Query(ctx, "SELECT 1"); err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
	}
	if good.Load() != 10 {
		t.Fatalf("failover node served %d requests, want 10", good.Load())
	}
}

func TestHTTPDBClientUnreachableFailsOver(t *testing.T) {
	var good atomic.Int64
	sGood := countingServer(&good)
	defer sGood.Close()
	dead := countingServer(&atomic.Int64{})
	deadAddr := bareAddr(dead)
	dead.Close() // connections now refused

	client := NewHTTPDBClient([]string{deadAddr, bareAddr(sGood)}, sGood.Client())
	if err := client.Execute(context.Background(), "INSERT INTO t VALUES (1)"); err != nil {
		t.Fatalf("execute with dead first node: %v", err)
	}
	if good.Load() != 1 {
		t.Fatalf("failover node served %d requests, want 1", good.Load())
	}
}

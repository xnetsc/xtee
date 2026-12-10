// Command perf-db benchmarks the database service through its HTTP
// API: single-statement writes, batched transactional writes, and
// linearizable reads, at several concurrency levels. It runs either
// against an RA-TLS cluster (default: identity and TLS configuration
// from a software-quote node file and a file registry, node list
// spread with the same round-robin-plus-failover policy as the
// shipped client) or, with -plain, against a plain rqlite cluster
// as a no-RA-TLS baseline.
//
// Used by scripts/perf-db.sh only; not part of any deployment.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/ratlsboot"
)

// dbAPI is the surface the benchmarks use. In RA-TLS mode it is the
// shipped appgw.HTTPDBClient; in plain mode it is the local
// plainClient below, which mirrors its request policy over HTTP.
type dbAPI interface {
	Execute(ctx context.Context, sql string, params ...any) error
	ExecuteMany(ctx context.Context, stmts [][]any) error
	Query(ctx context.Context, sql string, params ...any) ([]string, [][]any, error)
}

// plainClient speaks plain HTTP to rqlite nodes with the same
// round-robin start and failover walk as appgw.HTTPDBClient.
type plainClient struct {
	bases   []string
	http    *http.Client
	counter atomic.Uint64
}

type result struct {
	Results []struct {
		Columns []string `json:"columns"`
		Values  [][]any  `json:"values"`
		Error   string   `json:"error"`
	} `json:"results"`
}

func (c *plainClient) post(ctx context.Context, path string, stmts [][]any) (*result, error) {
	body, err := json.Marshal(stmts)
	if err != nil {
		return nil, err
	}
	start := int(c.counter.Add(1)-1) % len(c.bases)
	var lastErr error
	for i := range c.bases {
		base := c.bases[(start+i)%len(c.bases)]
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+base+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode/100 != 2 {
			lastErr = fmt.Errorf("database returned %s: %s", resp.Status, string(b))
			continue
		}
		var rr result
		if err := json.Unmarshal(b, &rr); err != nil {
			return nil, err
		}
		for _, r := range rr.Results {
			if r.Error != "" {
				return nil, fmt.Errorf("database error: %s", r.Error)
			}
		}
		return &rr, nil
	}
	return nil, fmt.Errorf("all database nodes failed: %w", lastErr)
}

func (c *plainClient) Execute(ctx context.Context, sql string, params ...any) error {
	stmt := append([]any{sql}, params...)
	_, err := c.post(ctx, "/db/execute", [][]any{stmt})
	return err
}

func (c *plainClient) ExecuteMany(ctx context.Context, stmts [][]any) error {
	_, err := c.post(ctx, "/db/execute?transaction", stmts)
	return err
}

func (c *plainClient) Query(ctx context.Context, sql string, params ...any) ([]string, [][]any, error) {
	stmt := append([]any{sql}, params...)
	rr, err := c.post(ctx, "/db/query?level=linearizable", [][]any{stmt})
	if err != nil {
		return nil, nil, err
	}
	if len(rr.Results) == 0 {
		return nil, nil, nil
	}
	return rr.Results[0].Columns, rr.Results[0].Values, nil
}

// bench runs total operations across conc workers, records every
// operation's latency, and prints one result row.
func bench(mode, name string, total, conc int, fn func(i int) error) {
	lat := make([]time.Duration, total)
	errs := make([]error, total)
	var next atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= total {
					return
				}
				t0 := time.Now()
				errs[i] = fn(i)
				lat[i] = time.Since(t0)
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	nErr := 0
	for _, e := range errs {
		if e != nil {
			nErr++
		}
	}
	if nErr > 0 {
		fmt.Printf("FAIL %s %s conc=%d: %d/%d operations failed, first: %v\n", mode, name, conc, nErr, total, firstErr(errs))
		os.Exit(1)
	}
	sort.Slice(lat, func(a, b int) bool { return lat[a] < lat[b] })
	pct := func(p float64) time.Duration {
		idx := int(p / 100 * float64(len(lat)))
		if idx >= len(lat) {
			idx = len(lat) - 1
		}
		return lat[idx]
	}
	fmt.Printf("%-6s %-22s conc=%-3d ops=%-6d %8.1f ops/s  p50=%7.2fms p95=%7.2fms p99=%7.2fms\n",
		mode, name, conc, total, float64(total)/elapsed.Seconds(),
		ms(pct(50)), ms(pct(95)), ms(pct(99)))
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func firstErr(errs []error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func main() {
	var (
		basesFlag    = flag.String("bases", "", "comma-separated database node addresses (bare host:port)")
		plain        = flag.Bool("plain", false, "talk plain HTTP to a non-RA-TLS cluster (baseline)")
		softNodeFile = flag.String("soft-node-file", "", "software-quote node file (client measurement) for RA-TLS mode")
		registryFile = flag.String("registry-file", "", "file registry for RA-TLS mode")
		writes       = flag.Int("writes", 2000, "single-statement writes per concurrency level")
		batchReqs    = flag.Int("batch-requests", 400, "batch write requests per concurrency level")
		batchSize    = flag.Int("batch-size", 50, "statements per batch write request")
		reads        = flag.Int("reads", 5000, "linearizable reads per concurrency level")
		concFlag     = flag.String("concurrency", "1,8,32", "comma-separated concurrency levels")
	)
	flag.Parse()

	bases := strings.Split(*basesFlag, ",")
	if len(bases) == 0 || bases[0] == "" {
		fmt.Println("-bases is required")
		os.Exit(2)
	}
	var concs []int
	for _, s := range strings.Split(*concFlag, ",") {
		var n int
		if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n <= 0 {
			fmt.Println("bad -concurrency:", s)
			os.Exit(2)
		}
		concs = append(concs, n)
	}

	ctx := context.Background()
	var db dbAPI
	mode := "ratls"
	if *plain {
		mode = "plain"
		db = &plainClient{bases: bases, http: &http.Client{Timeout: 60 * time.Second}}
	} else {
		boot, err := ratlsboot.Setup(ctx, ratlsboot.Params{
			SoftNodeFile: *softNodeFile,
			RegistryFile: *registryFile,
		})
		if err != nil {
			fmt.Println("RA-TLS setup:", err)
			os.Exit(1)
		}
		db = appgw.NewHTTPDBClient(bases, &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:     boot.DBClientConfig(),
				MaxIdleConnsPerHost: 64,
			},
		})
	}

	if err := db.Execute(ctx, `CREATE TABLE IF NOT EXISTS perf_items (
		id INTEGER PRIMARY KEY, val TEXT NOT NULL)`); err != nil {
		fmt.Println("create table:", err)
		os.Exit(1)
	}
	if err := db.Execute(ctx, `DELETE FROM perf_items`); err != nil {
		fmt.Println("clear table:", err)
		os.Exit(1)
	}

	var idCounter atomic.Int64
	fmt.Printf("== perf-db mode=%s nodes=%s ==\n", mode, *basesFlag)
	for _, conc := range concs {
		bench(mode, "write single", *writes, conc, func(i int) error {
			id := idCounter.Add(1)
			return db.Execute(ctx, "INSERT INTO perf_items (id, val) VALUES (?, ?)", id, fmt.Sprintf("v-%d", id))
		})
	}
	for _, conc := range concs {
		bench(mode, fmt.Sprintf("write batch x%d", *batchSize), *batchReqs, conc, func(i int) error {
			stmts := make([][]any, 0, *batchSize)
			for j := 0; j < *batchSize; j++ {
				id := idCounter.Add(1)
				stmts = append(stmts, []any{"INSERT INTO perf_items (id, val) VALUES (?, ?)", id, fmt.Sprintf("v-%d", id)})
			}
			return db.ExecuteMany(ctx, stmts)
		})
	}
	maxID := idCounter.Load()
	for _, conc := range concs {
		bench(mode, "read linearizable", *reads, conc, func(i int) error {
			id := 1 + rand.Int63n(maxID)
			_, rows, err := db.Query(ctx, "SELECT val FROM perf_items WHERE id = ?", id)
			if err != nil {
				return err
			}
			if len(rows) != 1 {
				return fmt.Errorf("read id=%d: %d rows", id, len(rows))
			}
			return nil
		})
	}
	fmt.Printf("== perf-db mode=%s done, rows inserted: %d ==\n", mode, maxID)
}

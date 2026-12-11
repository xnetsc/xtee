// Package appgw is the application gateway that runs inside the
// client enclave of the trusted framework: it authenticates app
// clients with Google or Apple OAuth, establishes a per-session
// encrypted channel by ML-KEM key agreement at authentication time,
// stores sessions in the database, and forwards decrypted requests
// in plaintext over a Unix socket to the business logic.
package appgw

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// DBClient is the gateway's access to the database, over RA-TLS.
// SQL statements use ? placeholders; params are bound by the server.
type DBClient interface {
	Execute(ctx context.Context, sql string, params ...any) error
	Query(ctx context.Context, sql string, params ...any) (columns []string, rows [][]any, err error)
}

// HTTPDBClient is a DBClient speaking to a rqlite HTTP API over an
// RA-TLS-configured HTTP client.
//
// Requests are spread over the node list: every request starts at a
// different node (round-robin over an atomic counter) and walks the
// list from there, failing over to the next node on error. This is
// safe for both writes and reads: any node accepts a write and
// forwards it to the leader if needed, and linearizable reads can
// be served by any node.
type HTTPDBClient struct {
	// Bases are the database node addresses as bare host:port
	// strings, without a scheme. Node addresses never carry a
	// scheme in configuration; the database HTTP API is always
	// HTTPS, and this client supplies the scheme itself.
	Bases []string
	HTTP  *http.Client

	counter atomic.Uint64
}

// NewHTTPDBClient creates a client for the given database node
// addresses (bare host:port, no scheme) using the given (RA-TLS)
// HTTP transport configuration.
func NewHTTPDBClient(bases []string, httpClient *http.Client) *HTTPDBClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &HTTPDBClient{Bases: bases, HTTP: httpClient}
}

type rqliteResult struct {
	Results []struct {
		Columns []string `json:"columns"`
		Values  [][]any  `json:"values"`
		Error   string   `json:"error"`
	} `json:"results"`
	// Error is the response-level error: the database HTTP
	// service reports store-level failures (not leader, write
	// gate refusals, not ready) this way, with an empty results
	// list and HTTP 200. It must be checked: an unchecked
	// response-level error reads exactly like a successful
	// execution of zero statements.
	Error string `json:"error"`
}

func (c *HTTPDBClient) post(ctx context.Context, path string, stmts [][]any) (*rqliteResult, error) {
	body, err := json.Marshal(stmts)
	if err != nil {
		return nil, err
	}
	if len(c.Bases) == 0 {
		return nil, fmt.Errorf("no database nodes configured")
	}
	// Round-robin the starting node so load spreads over the whole
	// list; on failure keep walking the list from that offset.
	start := int(c.counter.Add(1)-1) % len(c.Bases)
	var lastErr error
	for i := range c.Bases {
		base := c.Bases[(start+i)%len(c.Bases)]
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+base+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.HTTP.Do(req)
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
		var rr rqliteResult
		if err := json.Unmarshal(b, &rr); err != nil {
			return nil, fmt.Errorf("decode database response: %w", err)
		}
		if rr.Error != "" {
			lastErr = fmt.Errorf("database error: %s", rr.Error)
			continue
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

// Execute runs a write statement.
func (c *HTTPDBClient) Execute(ctx context.Context, sql string, params ...any) error {
	stmt := append([]any{sql}, params...)
	_, err := c.post(ctx, "/db/execute", [][]any{stmt})
	return err
}

// ExecuteMany runs several write statements in one request, inside
// a single transaction: either all of them commit or none does.
// Each statement is a slice whose first element is the SQL text,
// followed by its bound parameters.
func (c *HTTPDBClient) ExecuteMany(ctx context.Context, stmts [][]any) error {
	_, err := c.post(ctx, "/db/execute?transaction", stmts)
	return err
}

// Query runs a read statement at linearizable consistency, so a
// session written by any node is visible to reads on any node.
func (c *HTTPDBClient) Query(ctx context.Context, sql string, params ...any) ([]string, [][]any, error) {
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

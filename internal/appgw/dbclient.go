// Package appgw is the application gateway that runs inside the
// combined node of the trusted framework: it authenticates app
// clients with Google or Apple OAuth, establishes a per-session
// encrypted channel by X25519MLKEM768 hybrid key agreement at
// authentication time,
// stores sessions in the node's own database, and forwards
// decrypted requests in plaintext over a Unix socket to the
// business logic.
package appgw

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// DBClient is the gateway's access to the node's own database.
// SQL statements use ? placeholders; params are bound by the server.
type DBClient interface {
	Execute(ctx context.Context, sql string, params ...any) error
	// ExecuteMany runs several write statements inside a single
	// transaction: either all of them commit or none does. Each
	// statement is a slice whose first element is the SQL text,
	// followed by its bound parameters.
	ExecuteMany(ctx context.Context, stmts [][]any) error
	Query(ctx context.Context, sql string, params ...any) (columns []string, rows [][]any, err error)
}

// HTTPDBClient is a DBClient speaking to the rqlite HTTP API of the
// node's own database service, over the enclave-internal Unix
// socket the database serves that API on. There is exactly one
// endpoint: the combined node's gateway connects only to its own
// database. The hop never leaves the enclave, so it carries no
// RA-TLS; the socket itself is the boundary. Writes the local node
// cannot apply itself are forwarded to the leader by the database
// service over the node-to-node channel, as for any rqlite node.
type HTTPDBClient struct {
	// Base is the base URL requests are posted to, without a
	// trailing slash (for example "http://unix" over a Unix
	// transport).
	Base string
	HTTP *http.Client
}

// NewHTTPDBClient creates a client for the given base URL using the
// given HTTP client.
func NewHTTPDBClient(base string, httpClient *http.Client) *HTTPDBClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &HTTPDBClient{Base: base, HTTP: httpClient}
}

// NewUnixDBClient creates a DBClient speaking to the database HTTP
// API on the given Unix socket (a filesystem path, or an abstract
// address with a leading @).
func NewUnixDBClient(socketPath string) *HTTPDBClient {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return NewHTTPDBClient("http://unix", &http.Client{Timeout: 30 * time.Second, Transport: transport})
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("database returned %s: %s", resp.Status, string(b))
	}
	var rr rqliteResult
	if err := json.Unmarshal(b, &rr); err != nil {
		return nil, fmt.Errorf("decode database response: %w", err)
	}
	if rr.Error != "" {
		return nil, fmt.Errorf("database error: %s", rr.Error)
	}
	for _, r := range rr.Results {
		if r.Error != "" {
			return nil, fmt.Errorf("database error: %s", r.Error)
		}
	}
	return &rr, nil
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
// session written through any node of the cluster is visible.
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

// Command perf-http benchmarks the framework host's app-facing
// HTTP service: /auth throughput (OAuth verification plus ML-KEM
// session establishment), and session-envelope POST /notes and
// GET /notes against the example business library. The client side
// mirrors tools/e2e-appclient: each authentication generates a
// fresh ML-KEM key, fetches an identity token bound to that key
// from the test minter, verifies the /auth response's attestation
// binding (identity certificate quote chain, measurement, response
// signature) before using the session, derives the session key,
// and seals every request into the session envelope. The measured
// /auth latency therefore includes the local token mint fetch.
//
// Used by scripts/perf-http.sh only; not part of any deployment.
package main

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

var client = &http.Client{
	Timeout: 60 * time.Second,
	Transport: &http.Transport{
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 256,
	},
}

// authConfig carries what authenticate needs beyond the base URL:
// the token endpoint of the test minter, the extra quote
// verification root, the expected host measurements, the expected
// authenticated user id, and the deployment's TCB policy (nil:
// the verifier's strict default).
var authConfig struct {
	mint          string
	rootPEM       []byte
	collateralURL string
	expected      []string
	user          string
	policy        *ratls.TCBPolicy
}

type session struct {
	id   string
	key  []byte
	seqs appclient.Sequencer
}

// authenticate performs one full /auth exchange (bound token,
// attestation verification, decapsulation) and returns the
// established session.
func authenticate(base, _ string) (*session, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	token, err := appclient.FetchBoundToken(context.Background(), client, authConfig.mint, ekBytes)
	if err != nil {
		return nil, err
	}
	authBody, _ := json.Marshal(map[string]any{
		"provider": "google",
		"idToken":  token,
		"kemKey":   base64.StdEncoding.EncodeToString(ekBytes),
	})
	resp, err := client.Post(base+"/auth", "application/json", bytes.NewReader(authBody))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("auth: %s: %s", resp.Status, b)
	}
	var auth appclient.AuthResponse
	if err := json.NewDecoder(resp.Body).Decode(&auth); err != nil {
		return nil, err
	}
	if err := auth.Verify(authConfig.rootPEM, authConfig.collateralURL, authConfig.expected, authConfig.user, dk.EncapsulationKey().Bytes(), authConfig.policy); err != nil {
		return nil, fmt.Errorf("auth response verification: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(auth.KemCiphertext)
	if err != nil {
		return nil, err
	}
	shared, err := dk.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	key, err := appgw.DeriveSessionKey(shared, auth.SessionID)
	if err != nil {
		return nil, err
	}
	return &session{id: auth.SessionID, key: key}, nil
}

// call performs one envelope-sealed request in the session channel.
func (s *session) call(base, method, path string, payload []byte) (int, []byte, error) {
	seq := s.seqs.Next()
	body, err := appclient.SealRequest(s.key, seq, method, path, payload)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequest(method, base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Session-Id", s.id)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}
	if len(b) == 0 {
		return resp.StatusCode, nil, nil
	}
	status, plain, err := appclient.OpenResponse(s.key, seq, b)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return status, plain, nil
}

// bench runs total operations across conc workers and prints one
// result row. setup, when non-nil, runs once per worker and
// returns that worker's state (its own session); a setup error
// fails every operation the worker picks up.
func bench(name string, total, conc int, setup func() (*session, error), fn func(*session) error) {
	lat := make([]time.Duration, total)
	errs := make([]error, total)
	var next atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var sess *session
			var setupErr error
			if setup != nil {
				sess, setupErr = setup()
			}
			for {
				i := int(next.Add(1) - 1)
				if i >= total {
					return
				}
				if setupErr != nil {
					errs[i] = setupErr
					continue
				}
				t0 := time.Now()
				errs[i] = fn(sess)
				lat[i] = time.Since(t0)
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	for _, e := range errs {
		if e != nil {
			fmt.Printf("FAIL %s conc=%d: %v\n", name, conc, e)
			os.Exit(1)
		}
	}
	sort.Slice(lat, func(a, b int) bool { return lat[a] < lat[b] })
	pct := func(p float64) time.Duration {
		idx := int(p / 100 * float64(len(lat)))
		if idx >= len(lat) {
			idx = len(lat) - 1
		}
		return lat[idx]
	}
	fmt.Printf("%-22s conc=%-3d ops=%-6d %8.1f ops/s  p50=%7.2fms p95=%7.2fms p99=%7.2fms\n",
		name, conc, total, float64(total)/elapsed.Seconds(),
		ms(pct(50)), ms(pct(95)), ms(pct(99)))
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func main() {
	var (
		base     = flag.String("base", "", "framework host base URL, e.g. http://127.0.0.1:3000")
		mint     = flag.String("mint", "", "token endpoint of the test minter, e.g. http://127.0.0.1:18080/token")
		root     = flag.String("root", "", "path to an extra quote-verification root PEM (the software authority root in tests)")
		collat   = flag.String("collateral", os.Getenv("RATLS_COLLATERAL_URL"), "base URL of the PCS endpoint collateral is fetched from (default: the RATLS_COLLATERAL_URL environment variable, or the Intel PCS endpoint when both are empty)")
		expect   = flag.String("expect", "", "comma-separated expected host measurements (hex)")
		user     = flag.String("user", "", "expected authenticated user id (the token subject)")
		authOps  = flag.Int("auth-ops", 300, "/auth operations per concurrency level")
		postOps  = flag.Int("post-ops", 1000, "POST /notes operations per concurrency level")
		getOps   = flag.Int("get-ops", 2000, "GET /notes operations per concurrency level")
		concFlag = flag.String("concurrency", "1,8,32", "comma-separated concurrency levels")
	)
	flag.Parse()
	if *base == "" || *mint == "" || *expect == "" {
		fmt.Println("-base, -mint and -expect are required")
		os.Exit(2)
	}
	authConfig.mint = *mint
	authConfig.collateralURL = *collat
	authConfig.expected = strings.Split(*expect, ",")
	authConfig.user = *user
	// The TCB policy is deployment configuration, taken from the
	// same bootstrap value the nodes use (RATLS_TCB_POLICY, the
	// ratls.config.tcbPolicy JSON shape).
	if s := os.Getenv("RATLS_TCB_POLICY"); s != "" {
		p, err := registry.ParseTCBPolicy([]byte(s))
		if err != nil {
			fmt.Println("parse RATLS_TCB_POLICY:", err)
			os.Exit(2)
		}
		authConfig.policy = &p
	}
	if *root != "" {
		pem, err := os.ReadFile(*root)
		if err != nil {
			fmt.Println("read root PEM:", err)
			os.Exit(2)
		}
		authConfig.rootPEM = pem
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

	fmt.Printf("== perf-http host=%s ==\n", *base)
	for _, conc := range concs {
		bench("auth", *authOps, conc, nil, func(*session) error {
			_, err := authenticate(*base, "")
			return err
		})
	}
	authSetup := func() (*session, error) { return authenticate(*base, "") }
	for _, conc := range concs {
		var seq atomic.Int64
		bench("POST /notes", *postOps, conc, authSetup, func(sess *session) error {
			n := seq.Add(1)
			payload, _ := json.Marshal(map[string]any{"body": fmt.Sprintf("perf-note-%d", n)})
			status, _, err := sess.call(*base, http.MethodPost, "/notes", payload)
			if err != nil {
				return err
			}
			if status != http.StatusCreated {
				return fmt.Errorf("POST /notes status %d", status)
			}
			return nil
		})
	}
	for _, conc := range concs {
		bench("GET /notes", *getOps, conc, authSetup, func(sess *session) error {
			status, _, err := sess.call(*base, http.MethodGet, "/notes", nil)
			if err != nil {
				return err
			}
			if status != http.StatusOK {
				return fmt.Errorf("GET /notes status %d", status)
			}
			return nil
		})
	}
	fmt.Println("== perf-http done ==")
}

// Command e2e-logscan-client is a test helper used only by
// scripts/e2e-logscan.sh. It performs the app client flow exactly
// as tools/e2e-appclient does (KEM-bound OAuth token, /auth,
// attestation verification of the response, session envelope
// traffic), and additionally prints the two secret values it used,
// so the script can scan the service logs for them:
//
//	TOKEN <the identity token submitted to /auth>
//	SESSIONKEY_B64 <the derived session key, base64>
//	SESSIONKEY_HEX <the derived session key, hex>
//
// Printing secrets is this helper's purpose; it runs only inside
// the logscan test, against test services, with a test token.
package main

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "logscan-client:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		base   = flag.String("base", "", "framework host base URL")
		mint   = flag.String("mint", "", "token endpoint of the test minter")
		root   = flag.String("root", "", "path to an extra quote-verification root PEM")
		collat = flag.String("collateral", os.Getenv("RATLS_COLLATERAL_URL"), "base URL of the PCS endpoint collateral is fetched from (default: the RATLS_COLLATERAL_URL environment variable, or the Intel PCS endpoint when both are empty)")
		expect = flag.String("expect", "", "comma-separated expected host measurements (hex)")
		user   = flag.String("user", "", "expected authenticated user id")
		note   = flag.String("note", "", "note text to store")
	)
	flag.Parse()
	if *base == "" || *mint == "" || *expect == "" || *note == "" {
		return fmt.Errorf("-base, -mint, -expect and -note are required")
	}
	var rootPEM []byte
	if *root != "" {
		var err error
		rootPEM, err = os.ReadFile(*root)
		if err != nil {
			return err
		}
	}
	// The TCB policy is deployment configuration, taken from the
	// same bootstrap value the nodes use (RATLS_TCB_POLICY, the
	// ratls.config.tcbPolicy JSON shape). Unset means no policy is
	// supplied and the verifier's strict default applies.
	var policy *ratls.TCBPolicy
	if s := os.Getenv("RATLS_TCB_POLICY"); s != "" {
		p, err := registry.ParseTCBPolicy([]byte(s))
		if err != nil {
			return err
		}
		policy = &p
	}
	expected := strings.Split(*expect, ",")

	client := &http.Client{Timeout: 15 * time.Second}
	ctx := context.Background()

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return err
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	token, err := appclient.FetchBoundToken(ctx, client, *mint, ekBytes)
	if err != nil {
		return err
	}
	fmt.Println("TOKEN", token)

	authBody, _ := json.Marshal(map[string]any{
		"provider": "google",
		"idToken":  token,
		"kemKey":   base64.StdEncoding.EncodeToString(ekBytes),
	})
	resp, err := client.Post(*base+"/auth", "application/json", bytes.NewReader(authBody))
	if err != nil {
		return fmt.Errorf("auth request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("auth failed: %s: %s", resp.Status, b)
	}
	var auth appclient.AuthResponse
	if err := json.NewDecoder(resp.Body).Decode(&auth); err != nil {
		return err
	}
	if err := auth.Verify(rootPEM, *collat, expected, *user, dk.EncapsulationKey().Bytes(), policy); err != nil {
		return fmt.Errorf("auth response verification failed: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(auth.KemCiphertext)
	if err != nil {
		return err
	}
	shared, err := dk.Decapsulate(ct)
	if err != nil {
		return err
	}
	key, err := appgw.DeriveSessionKey(shared, auth.SessionID)
	if err != nil {
		return err
	}
	fmt.Println("SESSIONKEY_B64", base64.StdEncoding.EncodeToString(key))
	fmt.Println("SESSIONKEY_HEX", hex.EncodeToString(key))
	fmt.Println("authenticated, session", auth.SessionID, "(host attestation verified)")

	seqs := &appclient.Sequencer{}
	call := func(method, path string, payload []byte) (int, []byte, error) {
		seq := seqs.Next()
		body, err := appclient.SealRequest(key, seq, method, path, payload)
		if err != nil {
			return 0, nil, err
		}
		req, err := http.NewRequest(method, *base+path, bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("X-Session-Id", auth.SessionID)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if len(b) == 0 {
			return resp.StatusCode, nil, nil
		}
		status, plain, err := appclient.OpenResponse(key, seq, b)
		if err != nil {
			return resp.StatusCode, nil, err
		}
		return status, plain, nil
	}

	payload, _ := json.Marshal(map[string]any{"body": *note})
	status, out, err := call(http.MethodPost, "/notes", payload)
	if err != nil {
		return err
	}
	if status != http.StatusCreated || !bytes.Contains(out, []byte(`"stored":true`)) {
		return fmt.Errorf("note create failed: %d %s", status, out)
	}
	status, out, err = call(http.MethodGet, "/notes", nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK || !bytes.Contains(out, []byte(*note)) {
		return fmt.Errorf("note not found in list: %d %s", status, out)
	}
	fmt.Println("E2E APP FLOW PASS")
	return nil
}

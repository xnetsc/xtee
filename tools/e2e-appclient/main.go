// Command e2e-appclient is a test helper acting as an app client
// of the framework host. It performs session establishment exactly
// as a production app client does:
//
//   - it generates an X25519MLKEM768 hybrid key pair and obtains
//     an identity token bound to that key (the combined key's
//     SHA-256 hash rides in the token's nonce claim, under the
//     provider's signature);
//   - it submits token and key to /auth;
//   - it verifies the DCAP quote and key binding before using the
//     session. With embedded release pins it also checks the contract
//     membership, release certificate and complete login transcript.
//
// Later traffic uses only the session envelope: only the TEE knows
// the session password, so responses that decrypt under it are
// thereby proven to come from the TEE.
//
// Used by the e2e scripts only.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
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
	"github.com/rqlite/rqlite/v10/releaseclient"
	"github.com/rqlite/rqlite/v10/releaseproof/wire"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "appclient:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		base    = flag.String("base", "", "framework host base URL, e.g. http://127.0.0.1:3000")
		mint    = flag.String("mint", "", "token endpoint of the OAuth provider (test minter), e.g. http://127.0.0.1:18080/token")
		prov    = flag.String("provider", "google", "OAuth provider the token is for: google or apple")
		root    = flag.String("root", "", "path to an extra quote-verification root PEM (the software authority root in tests)")
		collat  = flag.String("collateral", os.Getenv("RATLS_COLLATERAL_URL"), "base URL of the PCS endpoint collateral is fetched from (default: the RATLS_COLLATERAL_URL environment variable, or the Intel PCS endpoint when both are empty)")
		expect  = flag.String("expect", "", "expected measurements (hex), one baseline in a release build")
		rpc     = flag.String("rpc", "", "registry RPC endpoint for a release build")
		chainID = flag.Uint64("chain-id", 0, "registry chain ID for a release build")
		addr    = flag.String("contract", "", "registry address for a release build")
		user    = flag.String("user", "", "expected authenticated user id (the token subject)")
		note    = flag.String("note", "", "note text to store")
		replay  = flag.Bool("replay", false, "run the replay check instead of the normal flow: one sealed POST /notes is submitted twice verbatim, the second submission must be rejected, and the note must be stored exactly once")
		hdrRead = flag.Bool("header-read", false, "carry GET request envelopes in the X-Envelope header with an empty body (the only form a browser can send) instead of in the request body; POSTs keep the body carrier")
		stream  = flag.Bool("stream", false, "use the streaming envelope mode (X-Envelope-Stream) for the session's calls instead of the whole-envelope message mode")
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
	var releases *releaseclient.Client
	if wire.Required() {
		if *user == "" || len(rootPEM) != 0 || (policy != nil && policy.AllowDebug) {
			return fmt.Errorf("a release login requires -user, the Intel root and a production enclave")
		}
		var err error
		releases, err = releaseclient.New(releaseclient.Config{
			RPC: *rpc, ChainID: *chainID, Contract: *addr,
			Baseline: *expect, TrustJSON: wire.Pins(),
		})
		if err != nil {
			return err
		}
	} else if *rpc != "" || *chainID != 0 || *addr != "" {
		return fmt.Errorf("release registry flags require a build with pinned trust")
	}

	client := &http.Client{Timeout: 15 * time.Second}
	ctx := context.Background()

	dk, err := appgw.GenerateHybridKey()
	if err != nil {
		return err
	}
	ekBytes := dk.EncapsulationKey()
	token, err := appclient.FetchBoundToken(ctx, client, *mint, ekBytes)
	if err != nil {
		return err
	}
	authBody, _ := json.Marshal(map[string]any{
		"provider": *prov,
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
	var sessionID string
	var expiresAt int64
	var ct []byte
	if releases != nil {
		raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
		if err != nil {
			return err
		}
		verifyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		session, err := releases.VerifyAuth(verifyCtx, authBody, raw, *user)
		if err != nil {
			return fmt.Errorf("release verification failed: %w", err)
		}
		sessionID, expiresAt, ct = session.ID, session.ExpiresAt, session.NegotiationKey
	} else {
		var auth appclient.AuthResponse
		if err := json.NewDecoder(resp.Body).Decode(&auth); err != nil {
			return err
		}
		if err := auth.Verify(rootPEM, *collat, strings.Split(*expect, ","), *user, policy); err != nil {
			return fmt.Errorf("auth response verification failed: %w", err)
		}
		ct, err = base64.StdEncoding.DecodeString(auth.NegotiationKey)
		if err != nil {
			return err
		}
		sessionID, expiresAt = auth.SessionID, auth.ExpiresAt
	}
	shared, err := dk.Decapsulate(ct)
	if err != nil {
		return err
	}
	key, err := appgw.DeriveSessionKey(shared, sessionID)
	if err != nil {
		return err
	}
	fmt.Println("authenticated, session", sessionID, "expires", expiresAt,
		"(host attestation verified)")

	// streamCall is call in the streaming envelope mode: the
	// payload is sealed frame by frame as the request body, the
	// mode is declared in the X-Envelope-Stream header, and the
	// response is opened as a stream (its plaintext is collected
	// here; the framing is exercised on the wire either way).
	streamCall := func(method, path string, payload []byte, seq uint64) (int, []byte, error) {
		sealed, err := appclient.SealRequestStream(key, seq, method, path, bytes.NewReader(payload))
		if err != nil {
			return 0, nil, err
		}
		req, err := http.NewRequest(method, *base+path, sealed)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("X-Session-Id", sessionID)
		req.Header.Set(appgw.StreamHeader, "1")
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		if resp.Header.Get(appgw.StreamHeader) != "1" {
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, nil, fmt.Errorf("response is not a stream envelope: %s", b)
		}
		status, plain, err := appclient.OpenResponseStream(key, seq, resp.Body)
		if err != nil {
			return resp.StatusCode, nil, err
		}
		b, err := io.ReadAll(plain)
		if err != nil {
			return status, nil, err
		}
		return status, b, nil
	}

	seqs := &appclient.Sequencer{}
	call := func(method, path string, payload []byte) (int, []byte, error) {
		seq := seqs.Next()
		if *stream {
			return streamCall(method, path, payload, seq)
		}
		body, err := appclient.SealRequest(key, seq, method, path, payload)
		if err != nil {
			return 0, nil, err
		}
		var req *http.Request
		if *hdrRead && method == http.MethodGet {
			// The header carrier: the same envelope bytes, base64
			// encoded into the X-Envelope header, and no body at
			// all — the form the Fetch standard leaves a browser
			// for a GET.
			req, err = http.NewRequest(method, *base+path, nil)
			if err != nil {
				return 0, nil, err
			}
			req.Header.Set(appgw.EnvelopeHeader, base64.StdEncoding.EncodeToString(body))
		} else {
			req, err = http.NewRequest(method, *base+path, bytes.NewReader(body))
			if err != nil {
				return 0, nil, err
			}
		}
		req.Header.Set("X-Session-Id", sessionID)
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
		// The status acted on is the one inside the authenticated
		// response payload, not the outer HTTP status.
		status, plain, err := appclient.OpenResponse(key, seq, b)
		if err != nil {
			return resp.StatusCode, nil, err
		}
		return status, plain, nil
	}

	// rawCall posts already-sealed envelope bytes without opening
	// the response, for the replay check, which submits one sealed
	// request twice verbatim.
	rawCall := func(path string, body []byte) (int, error) {
		req, err := http.NewRequest(http.MethodPost, *base+path, bytes.NewReader(body))
		if err != nil {
			return 0, err
		}
		req.Header.Set("X-Session-Id", sessionID)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		_, _ = io.ReadAll(resp.Body)
		return resp.StatusCode, nil
	}

	if *replay {
		payload, _ := json.Marshal(map[string]any{"body": *note})
		sealed, err := appclient.SealRequest(key, seqs.Next(), http.MethodPost, "/notes", payload)
		if err != nil {
			return err
		}
		status, err := rawCall("/notes", sealed)
		if err != nil {
			return err
		}
		fmt.Println("POST /notes (first submission) ->", status)
		if status != http.StatusCreated {
			return fmt.Errorf("first submission status = %d, want 201", status)
		}
		status, err = rawCall("/notes", sealed)
		if err != nil {
			return err
		}
		fmt.Println("POST /notes (verbatim resubmission) ->", status)
		if status != http.StatusConflict {
			return fmt.Errorf("resubmission status = %d, want 409 (replay rejected)", status)
		}
		status, out, err := call(http.MethodGet, "/notes", nil)
		if err != nil {
			return err
		}
		fmt.Println("GET /notes ->", status, string(out))
		if status != http.StatusOK {
			return fmt.Errorf("note list status = %d, want 200", status)
		}
		if n := bytes.Count(out, []byte(*note)); n != 1 {
			return fmt.Errorf("note appears %d times in the list, want exactly 1", n)
		}
		fmt.Println("replay check: duplicate submission rejected, note stored exactly once")
		return nil
	}

	// The health endpoint is served by the business library itself
	// over the Unix socket; its response body proves the request
	// reached the library and the reply came back through the host.
	status, out, err := call(http.MethodGet, "/healthz", nil)
	if err != nil {
		return err
	}
	fmt.Println("GET /healthz ->", status, string(out))
	if status != http.StatusOK || !bytes.Contains(out, []byte(`"ok":true`)) {
		return fmt.Errorf("business library health check failed")
	}

	payload, _ := json.Marshal(map[string]any{"body": *note})
	status, out, err = call(http.MethodPost, "/notes", payload)
	if err != nil {
		return err
	}
	fmt.Println("POST /notes ->", status, string(out))
	if status != http.StatusCreated || !bytes.Contains(out, []byte(`"stored":true`)) {
		return fmt.Errorf("note create failed")
	}
	status, out, err = call(http.MethodGet, "/notes", nil)
	if err != nil {
		return err
	}
	fmt.Println("GET /notes ->", status, string(out))
	if status != http.StatusOK || !bytes.Contains(out, []byte(*note)) {
		return fmt.Errorf("note not found in list")
	}
	fmt.Println("E2E APP FLOW PASS")
	return nil
}

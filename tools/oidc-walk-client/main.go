// Command oidc-walk-client is the driver for the Segment 27
// real-cloud closing run: a test app client that establishes a
// session with the test node by public-key login and sends one
// sealed request to the business plugin, which is what triggers
// the fixture plugin's cloud walk (see
// tools/oidc-fixture-plugin). It prints the plugin's response
// verbatim.
//
// The login key is an Ed25519 key generated on first use and
// kept as a raw seed in the file -key names, so the deployment
// can register the same key in the registry contract: run with
// -print-login first to learn the public key, its registration
// hash and the session user id the login will be held under.
//
// Session establishment verifies the host's /auth response
// exactly as a production app client does (quote chain,
// measurement, key binding, signature) before any traffic is
// sent; -expect names the one measurement this run registered.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
		fmt.Fprintln(os.Stderr, "oidc-walk-client:", err)
		os.Exit(1)
	}
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	if raw, err := os.ReadFile(path); err == nil {
		seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			return nil, fmt.Errorf("decode seed in %s: %w", path, err)
		}
		if len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("seed in %s is %d bytes, want %d", path, len(seed), ed25519.SeedSize)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	seedHex := hex.EncodeToString(key.Seed()) + "\n"
	if err := os.WriteFile(path, []byte(seedHex), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func run() error {
	var (
		base       = flag.String("base", "", "gateway base URL, e.g. http://127.0.0.1:13000")
		keyFile    = flag.String("key", "", "file holding the login key's seed (created on first use)")
		expect     = flag.String("expect", "", "expected host measurement (hex)")
		collat     = flag.String("collateral", "", "base URL collateral is fetched from (default: the Intel PCS endpoint)")
		path       = flag.String("path", "/walk", "request path forwarded to the business plugin")
		printLogin = flag.Bool("print-login", false, "print the login key's public key, registration hash and session user id, then exit")
	)
	flag.Parse()
	if *keyFile == "" {
		return fmt.Errorf("-key is required")
	}
	key, err := loadKey(*keyFile)
	if err != nil {
		return err
	}
	login := appclient.NewEd25519PubkeyLogin(key)
	userID := appgw.LoginUserID(login.PublicKey)
	if *printLogin {
		sum := sha256.Sum256(login.PublicKey)
		fmt.Printf("public_key=%x\n", login.PublicKey)
		fmt.Printf("key_hash=0x%x\n", sum)
		fmt.Printf("user_id=%s\n", userID)
		return nil
	}
	if *base == "" || *expect == "" {
		return fmt.Errorf("-base and -expect are required")
	}
	var policy *ratls.TCBPolicy
	if s := os.Getenv("RATLS_TCB_POLICY"); s != "" {
		p, err := registry.ParseTCBPolicy([]byte(s))
		if err != nil {
			return err
		}
		policy = &p
	}
	client := &http.Client{Timeout: 240 * time.Second}
	ctx := context.Background()

	dk, err := appgw.GenerateHybridKey()
	if err != nil {
		return err
	}
	ekBytes := dk.EncapsulationKey()
	auth, err := appclient.AuthenticatePubkey(ctx, client, *base, login, appgw.KemTypeX25519MLKEM768, ekBytes)
	if err != nil {
		return err
	}
	if err := auth.Verify(nil, *collat, []string{*expect}, userID, ekBytes, policy); err != nil {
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
	skey, err := appgw.DeriveSessionKey(shared, auth.SessionID)
	if err != nil {
		return err
	}
	fmt.Println("authenticated, session", auth.SessionID, "expires", auth.ExpiresAt, "(host attestation verified)")

	seqs := &appclient.Sequencer{}
	seq := seqs.Next()
	body, err := appclient.SealRequest(skey, seq, http.MethodPost, *path, []byte("{}"))
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, *base+*path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-Session-Id", auth.SessionID)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return fmt.Errorf("gateway answered %s with an empty body", resp.Status)
	}
	status, plain, err := appclient.OpenResponse(skey, seq, raw)
	if err != nil {
		return fmt.Errorf("open response (outer status %s): %w", resp.Status, err)
	}
	fmt.Printf("plugin answered %d:\n%s\n", status, plain)
	return nil
}

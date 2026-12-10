// Command e2e-appclient is a test helper acting as an app client of
// the framework host: it authenticates with an identity token and an
// ML-KEM key, derives the session key, and performs encrypted note
// operations. Used by scripts/e2e.sh only.
package main

import (
	"bytes"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appgw"
)

func main() {
	base := os.Args[1]  // framework host base URL, e.g. http://127.0.0.1:3000
	token := os.Args[2] // identity token
	note := os.Args[3]  // note text to store

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		panic(err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	authBody, _ := json.Marshal(map[string]any{
		"provider": "google",
		"idToken":  token,
		"kemKey":   base64.StdEncoding.EncodeToString(ekBytes),
	})
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Post(base+"/auth", "application/json", bytes.NewReader(authBody))
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		panic(fmt.Sprintf("auth failed: %s: %s", resp.Status, b))
	}
	var auth struct {
		SessionID     string `json:"sessionId"`
		KemCiphertext string `json:"kemCiphertext"`
		ExpiresAt     int64  `json:"expiresAt"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&auth); err != nil {
		panic(err)
	}
	ct, err := base64.StdEncoding.DecodeString(auth.KemCiphertext)
	if err != nil {
		panic(err)
	}
	shared, err := dk.Decapsulate(ct)
	if err != nil {
		panic(err)
	}
	key, err := appgw.DeriveSessionKey(shared, auth.SessionID)
	if err != nil {
		panic(err)
	}
	fmt.Println("authenticated, session", auth.SessionID, "expires", auth.ExpiresAt)

	call := func(method, path string, payload []byte) (int, []byte) {
		env, err := appgw.Seal(key, payload)
		if err != nil {
			panic(err)
		}
		body, _ := appgw.EncodeEnvelope(env)
		req, err := http.NewRequest(method, base+path, bytes.NewReader(body))
		if err != nil {
			panic(err)
		}
		req.Header.Set("X-Session-Id", auth.SessionID)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			panic(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if len(b) == 0 {
			return resp.StatusCode, nil
		}
		envResp, err := appgw.DecodeEnvelope(b)
		if err != nil {
			panic(fmt.Sprintf("response is not an envelope: %s", b))
		}
		plain, err := appgw.Open(key, envResp)
		if err != nil {
			panic(err)
		}
		return resp.StatusCode, plain
	}

	// The health endpoint is served by the business library itself
	// over the Unix socket; its response body proves the request
	// reached the library and the reply came back through the host.
	status, out := call(http.MethodGet, "/healthz", nil)
	fmt.Println("GET /healthz ->", status, string(out))
	if status != http.StatusOK || !bytes.Contains(out, []byte(`"ok":true`)) {
		panic("business library health check failed")
	}

	payload, _ := json.Marshal(map[string]any{"body": note})
	status, out = call(http.MethodPost, "/notes", payload)
	fmt.Println("POST /notes ->", status, string(out))
	if status != http.StatusCreated || !bytes.Contains(out, []byte(`"stored":true`)) {
		panic("note create failed")
	}
	status, out = call(http.MethodGet, "/notes", nil)
	fmt.Println("GET /notes ->", status, string(out))
	if status != http.StatusOK || !bytes.Contains(out, []byte(note)) {
		panic("note not found in list")
	}
	fmt.Println("E2E APP FLOW PASS")
}

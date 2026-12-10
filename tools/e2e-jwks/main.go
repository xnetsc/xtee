// Command e2e-jwks is a test helper: it generates an RSA key and
// serves a JWKS document for it, plus a /token endpoint that mints
// signed Google-shaped identity tokens. A token request may carry
// a "nonce" query parameter, which is signed into the token as its
// nonce claim: that is how the tests bind a token to the exact
// ML-KEM encapsulation key the app client will submit to /auth.
// It also prints one unbound token at startup. Used by the e2e and
// perf scripts only; not part of any deployment.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"time"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func main() {
	addr := os.Args[1] // listen address
	aud := os.Args[2]  // audience (client id)
	sub := os.Args[3]  // subject (user id)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	jwks := map[string]any{
		"keys": []map[string]any{{
			"kid": "e2e-1",
			"kty": "RSA",
			"n":   b64(key.PublicKey.N.Bytes()),
			"e":   b64(big.NewInt(int64(key.PublicKey.E)).Bytes()),
		}},
	}
	mint := func(nonce string) string {
		claims := map[string]any{
			"iss": "https://accounts.google.com",
			"aud": aud,
			"sub": sub,
			"exp": time.Now().Add(time.Hour).Unix(),
		}
		if nonce != "" {
			claims["nonce"] = nonce
		}
		header := b64([]byte(`{"alg":"RS256","kid":"e2e-1","typ":"JWT"}`))
		payloadRaw, _ := json.Marshal(claims)
		input := header + "." + b64(payloadRaw)
		h := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
		if err != nil {
			panic(err)
		}
		return input + "." + b64(sig)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jwks)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintln(w, mint(r.URL.Query().Get("nonce")))
	})
	go func() { _ = http.ListenAndServe(addr, mux) }()

	fmt.Println(mint(""))
	select {}
}

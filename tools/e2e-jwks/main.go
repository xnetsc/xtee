// Command e2e-jwks is a test helper: it generates an RSA key, serves
// a JWKS document for it, and prints a signed Google-shaped identity
// token. Used by scripts/e2e.sh only; not part of any deployment.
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
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jwks)
	})
	go func() { _ = http.ListenAndServe(addr, mux) }()

	header := b64([]byte(`{"alg":"RS256","kid":"e2e-1","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]any{
		"iss": "https://accounts.google.com",
		"aud": aud,
		"sub": sub,
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	payload := b64(claims)
	input := header + "." + payload
	h := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if err != nil {
		panic(err)
	}
	fmt.Println(input + "." + b64(sig))
	select {}
}

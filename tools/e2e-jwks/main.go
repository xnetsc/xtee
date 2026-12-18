// Command e2e-jwks is a test helper: it generates an RSA key and
// serves a JWKS document for it, plus a /token endpoint that mints
// signed Google-shaped identity tokens. A token request may carry
// a "nonce" query parameter, which is signed into the token as its
// nonce claim: that is how the tests bind a token to the exact
// combined (X25519MLKEM768) encapsulation key the app client
// will submit to /auth.
// It also prints one unbound token at startup. Used by the e2e and
// perf scripts only; not part of any deployment.
//
// The /authorize endpoint stands in for the provider's OAuth
// authorization endpoint, so a browser client can run the real
// redirect flow against this issuer: it takes the standard
// implicit-flow parameters (response_type=id_token, client_id,
// redirect_uri, scope, nonce, state), auto-approves — there is no
// user to log in; approval is the test's premise — and answers
// with a redirect to the redirect_uri carrying a freshly minted,
// nonce-bound ID token in the fragment, exactly the shape the
// real providers return. Two provider behaviours are kept
// honest: the client_id must be the audience this issuer is
// started with (an unregistered client is refused, as the real
// providers refuse it), and the token's audience is always that
// client id. The redirect_uri itself is not checked against a
// registry — this issuer keeps none; the real providers do, and
// a client must register its page URL there.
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
	"net/url"
	"os"
	"strings"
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
		header := b64([]byte(`{"alg":"PS256","kid":"e2e-1","typ":"JWT"}`))
		payloadRaw, _ := json.Marshal(claims)
		input := header + "." + b64(payloadRaw)
		h := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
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
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if rt := q.Get("response_type"); rt != "" && rt != "id_token" {
			http.Error(w, "unsupported response_type "+rt, http.StatusBadRequest)
			return
		}
		if cid := q.Get("client_id"); cid != "" && cid != aud {
			http.Error(w, "unregistered client_id "+cid, http.StatusBadRequest)
			return
		}
		redirectURI := q.Get("redirect_uri")
		if redirectURI == "" {
			http.Error(w, "missing redirect_uri", http.StatusBadRequest)
			return
		}
		frag := url.Values{}
		frag.Set("id_token", mint(q.Get("nonce")))
		if st := q.Get("state"); st != "" {
			frag.Set("state", st)
		}
		sep := "#"
		if strings.Contains(redirectURI, "#") {
			sep = "&"
		}
		w.Header().Set("Location", redirectURI+sep+frag.Encode())
		w.WriteHeader(http.StatusFound)
	})
	go func() { _ = http.ListenAndServe(addr, mux) }()

	fmt.Println(mint(""))
	select {}
}

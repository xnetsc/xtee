// Command e2e-oauth-idp is a test helper standing in for the real
// Google and Apple identity endpoints. It exists so the OAuth
// verifier can be exercised through its production path: the
// verifier keeps its default JWKS URLs (https://www.googleapis.com
// /oauth2/v3/certs and https://appleid.apple.com/auth/keys), the
// hostnames resolve to this server (the e2e script bind-mounts an
// augmented /etc/hosts for the run), and TLS verifies against a
// local CA the host is pointed at with SSL_CERT_FILE.
//
// The documents served are indistinguishable in form from the real
// providers' documents:
//
//   - the JWKS JSON has exactly the real endpoints' shape and
//     field set: Google keys are {kty,use,kid,alg,n,e}, Apple keys
//     are {kty,kid,use,alg,n,e}, base64url without padding, under a
//     single top-level "keys" array, served as application/json;
//   - the minted ID tokens carry the claim sets the real providers
//     issue. Google: iss, azp, aud, sub, email, email_verified,
//     at_hash, iat, exp, nonce. Apple: iss, aud, sub, auth_time,
//     iat, exp, nonce, c_hash. The header is {alg,kid,typ}.
//
// A separate plain-HTTP listener serves the test harness only: the
// token minting endpoints the app client fetches its KEM-bound
// token from (/token/google, /token/apple), plus rogue variants
// (/rogue/google, /rogue/apple) signed by a key that is never
// published in any JWKS, for the negative case. The verifier never
// talks to the minting listener.
//
// Used by scripts/e2e-oauth-dns.sh only.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"time"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// halfHash is the form of the at_hash and c_hash claims: the
// base64url encoding of the left half of the SHA-256 of the value.
func halfHash(value string) string {
	h := sha256.Sum256([]byte(value))
	return b64(h[:len(h)/2])
}

type googleJWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type appleJWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type provider struct {
	name string
	kid  string
	key  *rsa.PrivateKey
	aud  string
}

func (p *provider) sign(claims map[string]any) string {
	headerRaw, _ := json.Marshal(map[string]any{
		"alg": "PS256",
		"kid": p.kid,
		"typ": "JWT",
	})
	payloadRaw, _ := json.Marshal(claims)
	input := b64(headerRaw) + "." + b64(payloadRaw)
	h := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPSS(rand.Reader, p.key, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	if err != nil {
		panic(err)
	}
	return input + "." + b64(sig)
}

func (p *provider) mint(nonce string, sub string) string {
	now := time.Now()
	claims := map[string]any{
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
		"sub": sub,
		"aud": p.aud,
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	switch p.name {
	case "google":
		claims["iss"] = "https://accounts.google.com"
		claims["azp"] = p.aud
		claims["email"] = "e2e-user@example.com"
		claims["email_verified"] = true
		claims["at_hash"] = halfHash("e2e-access-token")
	case "apple":
		claims["iss"] = "https://appleid.apple.com"
		claims["auth_time"] = now.Unix()
		claims["c_hash"] = halfHash("e2e-authorization-code")
	}
	return p.sign(claims)
}

func jwkFields(key *rsa.PublicKey) (n, e string) {
	return b64(key.N.Bytes()), b64(big.NewInt(int64(key.E)).Bytes())
}

func main() {
	var (
		certFile  = flag.String("cert", "", "TLS server certificate PEM (SANs for www.googleapis.com and appleid.apple.com)")
		keyFile   = flag.String("key", "", "TLS server private key PEM")
		httpsAddr = flag.String("https-addr", ":443", "address of the HTTPS JWKS listener")
		mintAddr  = flag.String("mint-addr", "127.0.0.1:18081", "address of the plain-HTTP token minting listener (test harness only)")
		googleAud = flag.String("google-aud", "", "audience (client id) for Google tokens")
		appleAud  = flag.String("apple-aud", "", "audience (client id) for Apple tokens")
		user      = flag.String("user", "user-123", "token subject (user id)")
	)
	flag.Parse()
	if *certFile == "" || *keyFile == "" || *googleAud == "" || *appleAud == "" {
		log.Fatal("-cert, -key, -google-aud and -apple-aud are required")
	}

	newKey := func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			log.Fatal(err)
		}
		return k
	}
	google := &provider{name: "google", kid: "e2e-google-1", key: newKey(), aud: *googleAud}
	apple := &provider{name: "apple", kid: "e2e-apple-1", key: newKey(), aud: *appleAud}
	// The rogue signer is never published in any JWKS document;
	// tokens from it must be rejected by the verifier.
	rogueKey := newKey()
	rogueGoogle := &provider{name: "google", kid: "e2e-rogue-1", key: rogueKey, aud: *googleAud}
	rogueApple := &provider{name: "apple", kid: "e2e-rogue-1", key: rogueKey, aud: *appleAud}

	gn, ge := jwkFields(&google.key.PublicKey)
	googleJWKS, _ := json.Marshal(map[string]any{
		"keys": []googleJWK{{Kty: "RSA", Use: "sig", Kid: google.kid, Alg: "PS256", N: gn, E: ge}},
	})
	an, ae := jwkFields(&apple.key.PublicKey)
	appleJWKS, _ := json.Marshal(map[string]any{
		"keys": []appleJWK{{Kty: "RSA", Kid: apple.kid, Use: "sig", Alg: "PS256", N: an, E: ae}},
	})

	jwksMux := http.NewServeMux()
	serveJWKS := func(providerName string, doc []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			fmt.Printf("JWKS %s served to %s\n", providerName, r.RemoteAddr)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(doc)
		}
	}
	jwksMux.HandleFunc("/oauth2/v3/certs", serveJWKS("google", googleJWKS))
	jwksMux.HandleFunc("/auth/keys", serveJWKS("apple", appleJWKS))

	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatal(err)
	}
	httpsSrv := &http.Server{
		Addr:      *httpsAddr,
		Handler:   jwksMux,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
	}
	go func() { log.Fatal(httpsSrv.ListenAndServeTLS("", "")) }()

	mintMux := http.NewServeMux()
	mintHandler := func(p *provider) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintln(w, p.mint(r.URL.Query().Get("nonce"), *user))
		}
	}
	mintMux.HandleFunc("/token/google", mintHandler(google))
	mintMux.HandleFunc("/token/apple", mintHandler(apple))
	mintMux.HandleFunc("/rogue/google", mintHandler(rogueGoogle))
	mintMux.HandleFunc("/rogue/apple", mintHandler(rogueApple))
	fmt.Printf("e2e-oauth-idp: JWKS on %s, minting on %s\n", *httpsAddr, *mintAddr)
	log.Fatal(http.ListenAndServe(*mintAddr, mintMux))
}

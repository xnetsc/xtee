package appgw

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// jwtIssuerMaterial is one issuer key pair in the forms the
// JWT login works with: the canonical public key bytes the
// registration is keyed by, the JWK the token carries, the
// JOSE alg the token declares, and a signer producing JWS
// signatures over a signing input.
type jwtIssuerMaterial struct {
	keyType string
	alg     string
	pubKey  []byte
	jwk     map[string]any
	sign    func(signingInput []byte) ([]byte, error)
}

func b64urlBytes(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func padCoord(v *big.Int, size int) []byte {
	out := make([]byte, size)
	b := v.Bytes()
	copy(out[size-len(b):], b)
	return out
}

func ed25519Issuer(t *testing.T) jwtIssuerMaterial {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return jwtIssuerMaterial{
		keyType: LoginKeyTypeEd25519,
		alg:     "EdDSA",
		pubKey:  pub,
		jwk:     map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64urlBytes(pub)},
		sign: func(signingInput []byte) ([]byte, error) {
			return ed25519.Sign(priv, signingInput), nil
		},
	}
}

func p256Issuer(t *testing.T) jwtIssuerMaterial {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return jwtIssuerMaterial{
		keyType: LoginKeyTypeECDSAP256,
		alg:     "ES256",
		pubKey:  elliptic.Marshal(elliptic.P256(), priv.X, priv.Y),
		jwk: map[string]any{"kty": "EC", "crv": "P-256",
			"x": b64urlBytes(padCoord(priv.X, 32)), "y": b64urlBytes(padCoord(priv.Y, 32))},
		sign: func(signingInput []byte) ([]byte, error) {
			digest := sha256.Sum256(signingInput)
			r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
			if err != nil {
				return nil, err
			}
			return append(padCoord(r, 32), padCoord(s, 32)...), nil
		},
	}
}

func rsaIssuer(t *testing.T, priv *rsa.PrivateKey, keyType string, hash crypto.Hash, alg string) jwtIssuerMaterial {
	t.Helper()
	pubKey, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return jwtIssuerMaterial{
		keyType: keyType,
		alg:     alg,
		pubKey:  pubKey,
		jwk: map[string]any{"kty": "RSA",
			"n": b64urlBytes(priv.PublicKey.N.Bytes()),
			"e": b64urlBytes(big.NewInt(int64(priv.PublicKey.E)).Bytes())},
		sign: func(signingInput []byte) ([]byte, error) {
			var digest []byte
			switch hash {
			case crypto.SHA256:
				h := sha256.Sum256(signingInput)
				digest = h[:]
			case crypto.SHA384:
				h := sha512.Sum384(signingInput)
				digest = h[:]
			case crypto.SHA512:
				h := sha512.Sum512(signingInput)
				digest = h[:]
			}
			return rsa.SignPSS(rand.Reader, priv, hash, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash})
		},
	}
}

// rsaPKCS1Issuer builds the issuer material for one
// RSASSA-PKCS1-v1_5 type over the shared RSA key: the plain
// rsaEncryption canonical key bytes, the JWK of the key, and
// a signer producing PKCS#1 v1.5 signatures under the type's
// hash, the way the real issuers sign their tokens.
func rsaPKCS1Issuer(t *testing.T, priv *rsa.PrivateKey, keyType string, hash crypto.Hash, alg string) jwtIssuerMaterial {
	t.Helper()
	pubKey, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return jwtIssuerMaterial{
		keyType: keyType,
		alg:     alg,
		pubKey:  pubKey,
		jwk: map[string]any{"kty": "RSA",
			"n": b64urlBytes(priv.PublicKey.N.Bytes()),
			"e": b64urlBytes(big.NewInt(int64(priv.PublicKey.E)).Bytes())},
		sign: func(signingInput []byte) ([]byte, error) {
			var digest []byte
			switch hash {
			case crypto.SHA256:
				h := sha256.Sum256(signingInput)
				digest = h[:]
			case crypto.SHA384:
				h := sha512.Sum384(signingInput)
				digest = h[:]
			case crypto.SHA512:
				h := sha512.Sum512(signingInput)
				digest = h[:]
			}
			return rsa.SignPKCS1v15(rand.Reader, priv, hash, digest)
		},
	}
}

func secp256k1Issuer(t *testing.T) jwtIssuerMaterial {
	t.Helper()
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubKey, err := MarshalSecp256k1PublicKey(priv.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	point := priv.PubKey().SerializeUncompressed()
	return jwtIssuerMaterial{
		keyType: LoginKeyTypeECDSAK1,
		alg:     "ES256K",
		pubKey:  pubKey,
		jwk: map[string]any{"kty": "EC", "crv": "secp256k1",
			"x": b64urlBytes(point[1:33]), "y": b64urlBytes(point[33:65])},
		sign: func(signingInput []byte) ([]byte, error) {
			digest := sha256.Sum256(signingInput)
			compact := k1ecdsa.SignCompact(priv, digest[:], false)
			return compact[1:65], nil
		},
	}
}

// mldsa65Issuer builds the issuer material for the ML-DSA-65
// type: the canonical public key is the raw FIPS 204
// encoding, the JWK is the AKP form of RFC 9964 carrying that
// encoding in its pub member, and the signer produces the raw
// ML-DSA signature over the signing input, under the empty
// context RFC 9964 prescribes (the field form's own
// verification, reused unchanged).
func mldsa65Issuer(t *testing.T) jwtIssuerMaterial {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(*mldsa.PublicKey).Bytes()
	return jwtIssuerMaterial{
		keyType: LoginKeyTypeMLDSA65,
		alg:     "ML-DSA-65",
		pubKey:  pub,
		jwk:     map[string]any{"kty": "AKP", "pub": b64urlBytes(pub)},
		sign: func(signingInput []byte) ([]byte, error) {
			return priv.Sign(rand.Reader, signingInput, nil)
		},
	}
}

// issueToken signs a login token over the given claims with
// the issuer material, as the issuer the client logged in to
// would: the challenge the client carried there stands in the
// nonce claim, signed in with everything else, and the
// issuer's public key rides in the jwk header parameter.
func issueToken(t *testing.T, issuer jwtIssuerMaterial, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": issuer.alg, "typ": "JWT", "jwk": issuer.jwk})
	payload, _ := json.Marshal(claims)
	input := b64urlBytes(header) + "." + b64urlBytes(payload)
	sig, err := issuer.sign([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64urlBytes(sig)
}

// goodJWTClaims assembles the claim set of a well-formed login
// token for challenge: the nonce is the composed login nonce
// declaring the hybrid negotiation type and carrying a fresh
// hybrid encapsulation key (ComposeLoginNonce), the form's
// only negotiation declaration. It returns the claims and the
// decapsulation key for the session the login establishes.
func goodJWTClaims(t *testing.T, challenge string) (map[string]any, *HybridDecapsulationKey) {
	t.Helper()
	dk, err := GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"iss":   "https://issuer.example",
		"sub":   "user-123",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"nonce": ComposeLoginNonce(KemTypeX25519MLKEM768, dk.EncapsulationKey(), challenge),
	}, dk
}

// challengeOf takes the challenge back out of a claim set's
// composed nonce, for tests that rebuild the nonce around the
// same challenge.
func challengeOf(t *testing.T, claims map[string]any) string {
	t.Helper()
	nonce, _ := claims["nonce"].(string)
	_, _, challenge, err := ParseLoginNonce(nonce)
	if err != nil {
		t.Fatalf("claims nonce does not parse: %v", err)
	}
	return challenge
}

// postToken posts a raw token body to /auth and returns the
// status code and body.
func postToken(t *testing.T, url, token, contentType string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url+"/auth", strings.NewReader(token))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// TestJWTLoginSucceeds runs the full JWT login once per issuer
// key family the form carries: the issuer's key is registered,
// the client takes a challenge and carries it to the issuer,
// the issuer signs it into the token's nonce claim together
// with the subject, the issuer and the negotiation facts, and
// the gateway verifies the token against the registration and
// establishes the session. The Ed25519 leg also runs an
// encrypted round trip that observes the authenticated
// identity.
func TestJWTLoginSucceeds(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuers := map[string]jwtIssuerMaterial{
		LoginKeyTypeEd25519:        ed25519Issuer(t),
		LoginKeyTypeECDSAP256:      p256Issuer(t),
		LoginKeyTypeECDSAK1:        secp256k1Issuer(t),
		LoginKeyTypeRSAPSSRSAE256:  rsaIssuer(t, rsaKey, LoginKeyTypeRSAPSSRSAE256, crypto.SHA256, "PS256"),
		LoginKeyTypeRSAPSSRSAE384:  rsaIssuer(t, rsaKey, LoginKeyTypeRSAPSSRSAE384, crypto.SHA384, "PS384"),
		LoginKeyTypeRSAPKCS1SHA256: rsaPKCS1Issuer(t, rsaKey, LoginKeyTypeRSAPKCS1SHA256, crypto.SHA256, "RS256"),
		LoginKeyTypeRSAPKCS1SHA384: rsaPKCS1Issuer(t, rsaKey, LoginKeyTypeRSAPKCS1SHA384, crypto.SHA384, "RS384"),
		LoginKeyTypeRSAPKCS1SHA512: rsaPKCS1Issuer(t, rsaKey, LoginKeyTypeRSAPKCS1SHA512, crypto.SHA512, "RS512"),
		LoginKeyTypeMLDSA65:        mldsa65Issuer(t),
	}
	for keyType, issuer := range issuers {
		t.Run(keyType, func(t *testing.T) {
			f := newPubkeyFixture(t)
			f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
			claims, dk := goodJWTClaims(t, f.challenge(t))
			token := issueToken(t, issuer, claims)
			status, raw := postToken(t, f.ts.URL, token, "application/jwt")
			if status != http.StatusOK {
				t.Fatalf("/auth status = %d, body = %s", status, raw)
			}
			var authResp struct {
				SessionID      string `json:"sessionId"`
				NegotiationKey string `json:"negotiationKey"`
				UserID         string `json:"userId"`
			}
			if err := json.Unmarshal(raw, &authResp); err != nil {
				t.Fatal(err)
			}
			if authResp.UserID != "user-123" {
				t.Fatalf("authenticated user = %q, want the token subject %q", authResp.UserID, "user-123")
			}
			row, ok := f.db.sessions[authResp.SessionID]
			if !ok {
				t.Fatalf("session %q not stored", authResp.SessionID)
			}
			if row[0] != "user-123" || row[1] != "https://issuer.example" {
				t.Fatalf("stored session = (%v, %v), want (user-123, https://issuer.example)", row[0], row[1])
			}
			if keyType != LoginKeyTypeEd25519 {
				return
			}
			ct, err := base64.StdEncoding.DecodeString(authResp.NegotiationKey)
			if err != nil {
				t.Fatal(err)
			}
			shared, err := dk.Decapsulate(ct)
			if err != nil {
				t.Fatal(err)
			}
			sessKey, err := DeriveSessionKey(shared, authResp.SessionID)
			if err != nil {
				t.Fatal(err)
			}
			env, err := SealRequest(sessKey, 1, http.MethodPost, "/whoami", []byte("ping"))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := EncodeEnvelope(env)
			req, _ := http.NewRequest(http.MethodPost, f.ts.URL+"/whoami", strings.NewReader(string(body)))
			req.Header.Set("X-Session-Id", authResp.SessionID)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			respRaw, _ := io.ReadAll(resp.Body)
			respEnv, err := DecodeEnvelope(respRaw)
			if err != nil {
				t.Fatalf("response not an envelope: %v (%s)", err, respRaw)
			}
			_, plain, err := OpenResponse(sessKey, respEnv)
			if err != nil {
				t.Fatal(err)
			}
			if want := "user=user-123 provider=https://issuer.example"; string(plain) != want {
				t.Fatalf("business logic saw %q, want %q", plain, want)
			}
		})
	}
}

// TestJWTLoginMLDSA65 runs the JWT form's post-quantum leg
// end to end (Segment 47): the issuer's ML-DSA-65 key stands
// registered under the hash of its raw FIPS 204 encoding, the
// token carries the key in the AKP form of RFC 9964 and
// declares the ML-DSA-65 alg, and the gateway judges the
// registration's consistency by the alg, verifies the
// signature with the field form's own ML-DSA verifier, takes
// the composed nonce apart, negotiates the session and
// answers an encrypted round trip under the session key the
// negotiation produced.
func TestJWTLoginMLDSA65(t *testing.T) {
	f := newPubkeyFixture(t)
	issuer := mldsa65Issuer(t)
	f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
	claims, dk := goodJWTClaims(t, f.challenge(t))
	token := issueToken(t, issuer, claims)
	status, raw := postToken(t, f.ts.URL, token, "application/jwt")
	if status != http.StatusOK {
		t.Fatalf("/auth status = %d, body = %s", status, raw)
	}
	var authResp struct {
		SessionID      string `json:"sessionId"`
		NegotiationKey string `json:"negotiationKey"`
		UserID         string `json:"userId"`
	}
	if err := json.Unmarshal(raw, &authResp); err != nil {
		t.Fatal(err)
	}
	if authResp.UserID != "user-123" {
		t.Fatalf("authenticated user = %q, want the token subject %q", authResp.UserID, "user-123")
	}
	row, ok := f.db.sessions[authResp.SessionID]
	if !ok {
		t.Fatalf("session %q not stored", authResp.SessionID)
	}
	if row[0] != "user-123" || row[1] != "https://issuer.example" {
		t.Fatalf("stored session = (%v, %v), want (user-123, https://issuer.example)", row[0], row[1])
	}
	ct, err := base64.StdEncoding.DecodeString(authResp.NegotiationKey)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	sessKey, err := DeriveSessionKey(shared, authResp.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	env, err := SealRequest(sessKey, 1, http.MethodPost, "/whoami", []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := EncodeEnvelope(env)
	req, _ := http.NewRequest(http.MethodPost, f.ts.URL+"/whoami", strings.NewReader(string(body)))
	req.Header.Set("X-Session-Id", authResp.SessionID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	respRaw, _ := io.ReadAll(resp.Body)
	respEnv, err := DecodeEnvelope(respRaw)
	if err != nil {
		t.Fatalf("response not an envelope: %v (%s)", err, respRaw)
	}
	_, plain, err := OpenResponse(sessKey, respEnv)
	if err != nil {
		t.Fatal(err)
	}
	if want := "user=user-123 provider=https://issuer.example"; string(plain) != want {
		t.Fatalf("business logic saw %q, want %q", plain, want)
	}
}

// TestJWTLoginRecognisedByShape pins the recognition rule: the
// gateway tells the forms apart by the body's own shape, not
// by any header or marker. A token presented under a JSON
// content type is still the JWT form; a JSON field form
// presented to the same gateway is still the field form.
func TestJWTLoginRecognisedByShape(t *testing.T) {
	f := newPubkeyFixture(t)
	issuer := ed25519Issuer(t)
	f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
	claims, _ := goodJWTClaims(t, f.challenge(t))
	token := issueToken(t, issuer, claims)
	status, raw := postToken(t, f.ts.URL, token, "application/json")
	if status != http.StatusOK {
		t.Fatalf("token under a JSON content type: /auth status = %d, body = %s", status, raw)
	}

	key := ed25519LoginKey(t)
	f.keys.register(key.keyType, key.pubKey, []string{KemTypeX25519MLKEM768})
	fields, _ := loginFields(t, key, f.challenge(t), KemTypeX25519MLKEM768)
	status, raw = f.attempt(t, fields)
	if status != http.StatusOK {
		t.Fatalf("JSON field form beside JWT login: /auth status = %d, body = %s", status, raw)
	}
}

// TestJWTLoginDisabledWithoutRegistrations pins the
// fail-closed gate: with no login key registration source
// configured, a JWT login is refused and the challenge
// endpoint stays closed.
func TestJWTLoginDisabledWithoutRegistrations(t *testing.T) {
	biz := http.NewServeMux()
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	srv := NewServer(NewOAuthVerifier(nil, nil), store, businessTransport(biz))
	srv.QuoteSource = newFakeQuoteSource()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/auth/challenge", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("/auth/challenge status = %d, want 404 with no challenge-consuming login enabled", resp.StatusCode)
	}
	issuer := ed25519Issuer(t)
	claims, _ := goodJWTClaims(t, "some-challenge")
	token := issueToken(t, issuer, claims)
	status, raw := postToken(t, ts.URL, token, "application/jwt")
	if status != http.StatusUnauthorized {
		t.Fatalf("/auth status = %d, body = %s, want 401 with no registration source configured", status, raw)
	}
}

// TestJWTLoginRejections runs the JWT form's refusal set: each
// case fails one check of the flow and must end the login with
// no session created.
func TestJWTLoginRejections(t *testing.T) {
	t.Run("issuer key not registered", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := ed25519Issuer(t)
		claims, _ := goodJWTClaims(t, f.challenge(t))
		token := issueToken(t, issuer, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("alg declares a different type than registered", func(t *testing.T) {
		f := newPubkeyFixture(t)
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		// The key stands registered under the SHA-384 type; the
		// token declares PS256 (the SHA-256 type).
		registered := rsaIssuer(t, rsaKey, LoginKeyTypeRSAPSSRSAE384, crypto.SHA384, "PS384")
		f.keys.register(LoginKeyTypeRSAPSSRSAE384, registered.pubKey, []string{KemTypeX25519MLKEM768})
		presented := rsaIssuer(t, rsaKey, LoginKeyTypeRSAPSSRSAE256, crypto.SHA256, "PS256")
		claims, _ := goodJWTClaims(t, f.challenge(t))
		token := issueToken(t, presented, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("token declares RS256 but is signed as PSS", func(t *testing.T) {
		f := newPubkeyFixture(t)
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		registered := rsaPKCS1Issuer(t, rsaKey, LoginKeyTypeRSAPKCS1SHA256, crypto.SHA256, "RS256")
		f.keys.register(LoginKeyTypeRSAPKCS1SHA256, registered.pubKey, []string{KemTypeX25519MLKEM768})
		// The token declares RS256 and presents the registered
		// key, but its signature is an RSA-PSS signature: under
		// the registered PKCS#1 v1.5 type it does not verify.
		pssSigned := rsaIssuer(t, rsaKey, LoginKeyTypeRSAPSSRSAE256, crypto.SHA256, "PS256")
		forged := jwtIssuerMaterial{keyType: registered.keyType, alg: "RS256", pubKey: registered.pubKey, jwk: registered.jwk, sign: pssSigned.sign}
		claims, _ := goodJWTClaims(t, f.challenge(t))
		token := issueToken(t, forged, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("personal_sign registration cannot be presented as a token", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := secp256k1Issuer(t)
		// The same key registered under its Ethereum form: a
		// JWS signature has no EIP-191 position, so the token
		// declares the plain form and the types differ.
		f.keys.register(LoginKeyTypeECDSAK1Eth, issuer.pubKey, []string{KemTypeX25519MLKEM768})
		claims, _ := goodJWTClaims(t, f.challenge(t))
		token := issueToken(t, issuer, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("pss-restricted key has no JWK form", func(t *testing.T) {
		f := newPubkeyFixture(t)
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		pssKey, err := MarshalRSAPSSPublicKey(&rsaKey.PublicKey, crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		f.keys.register(LoginKeyTypeRSAPSSPSS256, pssKey, []string{KemTypeX25519MLKEM768})
		// The token's JWK reduces to the rsaEncryption form,
		// whose hash is not the registered key's hash.
		issuer := rsaIssuer(t, rsaKey, LoginKeyTypeRSAPSSRSAE256, crypto.SHA256, "PS256")
		claims, _ := goodJWTClaims(t, f.challenge(t))
		token := issueToken(t, issuer, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("signature forged", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := ed25519Issuer(t)
		f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
		// The token presents the registered key in its jwk but
		// is signed by another key.
		other := ed25519Issuer(t)
		forged := jwtIssuerMaterial{keyType: issuer.keyType, alg: issuer.alg, pubKey: issuer.pubKey, jwk: issuer.jwk, sign: other.sign}
		claims, _ := goodJWTClaims(t, f.challenge(t))
		token := issueToken(t, forged, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("unknown challenge", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := ed25519Issuer(t)
		f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
		claims, _ := goodJWTClaims(t, "a-challenge-this-gateway-never-issued")
		token := issueToken(t, issuer, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("challenge replayed with the token", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := ed25519Issuer(t)
		f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
		claims, _ := goodJWTClaims(t, f.challenge(t))
		token := issueToken(t, issuer, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusOK {
			t.Fatalf("first presentation: /auth status = %d, body = %s", status, raw)
		}
		status, raw = postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("replayed presentation: /auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("challenge expired", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := ed25519Issuer(t)
		f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
		base := time.Now()
		f.srv.Now = func() time.Time { return base }
		challenge := f.challenge(t)
		f.srv.Now = func() time.Time { return base.Add(3 * time.Minute) }
		claims, _ := goodJWTClaims(t, challenge)
		claims["exp"] = base.Add(time.Hour).Unix()
		token := issueToken(t, issuer, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("token expired", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := ed25519Issuer(t)
		f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
		claims, _ := goodJWTClaims(t, f.challenge(t))
		claims["exp"] = time.Now().Add(-time.Hour).Unix()
		token := issueToken(t, issuer, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("token carries no expiry", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := ed25519Issuer(t)
		f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
		claims, _ := goodJWTClaims(t, f.challenge(t))
		delete(claims, "exp")
		token := issueToken(t, issuer, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("token carries no nonce", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := ed25519Issuer(t)
		f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
		claims, _ := goodJWTClaims(t, f.challenge(t))
		delete(claims, "nonce")
		token := issueToken(t, issuer, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401: a token without a nonce binds no challenge", status, raw)
		}
	})

	t.Run("negotiation type not in the registered list", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := ed25519Issuer(t)
		f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeSecp256r1})
		claims, _ := goodJWTClaims(t, f.challenge(t))
		token := issueToken(t, issuer, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("negotiation key does not match the declared type", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := ed25519Issuer(t)
		f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768, KemTypeSecp256r1})
		// The nonce declares secp256r1 (in the registered
		// list) but carries the hybrid key: the key is used
		// as its declared type without classification, and
		// the encapsulation under that type fails.
		claims, dk := goodJWTClaims(t, f.challenge(t))
		claims["nonce"] = ComposeLoginNonce(KemTypeSecp256r1, dk.EncapsulationKey(), challengeOf(t, claims))
		token := issueToken(t, issuer, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusBadRequest {
			t.Fatalf("/auth status = %d, body = %s, want 400", status, raw)
		}
	})

	t.Run("nonce is the bare challenge", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := ed25519Issuer(t)
		f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
		claims, _ := goodJWTClaims(t, f.challenge(t))
		claims["nonce"] = challengeOf(t, claims)
		token := issueToken(t, issuer, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401: the bare challenge is not the nonce, only the composition is", status, raw)
		}
	})

	t.Run("nonce composition is incomplete", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := ed25519Issuer(t)
		f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
		claims, _ := goodJWTClaims(t, f.challenge(t))
		claims["nonce"] = b64urlBytes([]byte(KemTypeX25519MLKEM768)) + "." + b64urlBytes([]byte("some-key"))
		token := issueToken(t, issuer, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401: a nonce that does not split into its three parts declares nothing", status, raw)
		}
	})

	t.Run("AKP key that is not an ML-DSA-65 key", func(t *testing.T) {
		f := newPubkeyFixture(t)
		// The AKP form carries exactly the ML-DSA-65 public
		// key encoding; bytes of any other size do not
		// reduce to a login key, and the token is refused
		// at the parse.
		header, _ := json.Marshal(map[string]any{"alg": "ML-DSA-65", "typ": "JWT", "jwk": map[string]any{"kty": "AKP", "pub": b64urlBytes([]byte("not-a-real-key"))}})
		payload, _ := json.Marshal(map[string]any{"nonce": "x"})
		token := b64urlBytes(header) + "." + b64urlBytes(payload) + "." + b64urlBytes([]byte("sig"))
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusBadRequest {
			t.Fatalf("/auth status = %d, body = %s, want 400: the AKP form carries no key but the ML-DSA-65 encoding", status, raw)
		}
	})

	t.Run("ML-DSA-65 token against a different registered type", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := mldsa65Issuer(t)
		// The key stands registered under another type; the
		// token declares mldsa65 by its alg over its AKP key,
		// and the declared type is not the registered one.
		f.keys.register(LoginKeyTypeEd25519, issuer.pubKey, []string{KemTypeX25519MLKEM768})
		claims, _ := goodJWTClaims(t, f.challenge(t))
		token := issueToken(t, issuer, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("malformed bodies", func(t *testing.T) {
		f := newPubkeyFixture(t)
		for _, body := range []string{"", "not-a-token", "one.two", "a.b.c.d"} {
			status, raw := postToken(t, f.ts.URL, body, "application/jwt")
			if status != http.StatusBadRequest {
				t.Fatalf("body %q: /auth status = %d, body = %s, want 400", body, status, raw)
			}
		}
	})
}

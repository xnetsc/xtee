package appgw

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The tests of this file cover the symmetric form of JWT
// login (Segment 36): a session key serves as an HMAC key at
// /auth, a token signed with it under HS256, HS384 or HS512
// names its session in the kid header, and the gateway
// verifies the HMAC under that session's key and negotiates
// the login's new session as any JWT login does. The chain's
// head is a session a public-key-signed JWT's login
// negotiated; each HS login's new session continues it.

// jwtNegotiatedSession runs one asymmetric JWT login for the
// ed25519 issuer and returns the session it established: its
// id and its session key, derived as the client derives it.
func jwtNegotiatedSession(t *testing.T, f *pubkeyFixture, issuer jwtIssuerMaterial) (string, []byte) {
	t.Helper()
	claims, dk := goodJWTClaims(t, f.challenge(t))
	token := issueToken(t, issuer, claims)
	status, raw := postToken(t, f.ts.URL, token, "application/jwt")
	if status != http.StatusOK {
		t.Fatalf("JWT login: /auth status = %d, body = %s", status, raw)
	}
	var authResp struct {
		SessionID      string `json:"sessionId"`
		NegotiationKey string `json:"negotiationKey"`
	}
	if err := json.Unmarshal(raw, &authResp); err != nil {
		t.Fatal(err)
	}
	if authResp.SessionID == "" {
		t.Fatalf("JWT login response carries no session id: %s", raw)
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
	return authResp.SessionID, sessKey
}

// hsTokenClaims assembles the claim set of an HS login token:
// the composed nonce declaring the hybrid negotiation type and
// carrying a fresh hybrid encapsulation key. It returns the
// claims and the decapsulation key for the session the login
// establishes.
func hsTokenClaims(t *testing.T, f *pubkeyFixture) (map[string]any, *HybridDecapsulationKey) {
	t.Helper()
	dk, err := GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"iss":   "https://issuer.example",
		"sub":   "user-123",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"nonce": ComposeLoginNonce(KemTypeX25519MLKEM768, dk.EncapsulationKey(), f.challenge(t)),
	}, dk
}

// issueHSToken signs a login token with a session key under
// one of the HS algorithms, naming sessionID in the kid header
// and carrying no jwk.
func issueHSToken(t *testing.T, alg, sessionID string, sessKey []byte, claims map[string]any) string {
	t.Helper()
	var newHash func() hash.Hash
	switch alg {
	case "HS256":
		newHash = sha256.New
	case "HS384":
		newHash = sha512.New384
	case "HS512":
		newHash = sha512.New
	default:
		t.Fatalf("issueHSToken called with non-HS alg %q", alg)
	}
	header, _ := json.Marshal(map[string]any{"alg": alg, "typ": "JWT", "kid": sessionID})
	payload, _ := json.Marshal(claims)
	input := b64urlBytes(header) + "." + b64urlBytes(payload)
	mac := hmac.New(newHash, sessKey)
	mac.Write([]byte(input))
	return input + "." + b64urlBytes(mac.Sum(nil))
}

// hsLogin presents one HS token signed with the named
// session's key and returns the session the login establishes:
// its id and its session key, derived as the client derives
// it.
func hsLogin(t *testing.T, f *pubkeyFixture, alg, sessionID string, sessKey []byte) (string, []byte) {
	t.Helper()
	claims, dk := hsTokenClaims(t, f)
	token := issueHSToken(t, alg, sessionID, sessKey, claims)
	status, raw := postToken(t, f.ts.URL, token, "application/jwt")
	if status != http.StatusOK {
		t.Fatalf("HS login: /auth status = %d, body = %s", status, raw)
	}
	var authResp struct {
		SessionID      string `json:"sessionId"`
		NegotiationKey string `json:"negotiationKey"`
		UserID         string `json:"userId"`
	}
	if err := json.Unmarshal(raw, &authResp); err != nil {
		t.Fatal(err)
	}
	if authResp.SessionID == "" || authResp.SessionID == sessionID {
		t.Fatalf("HS login answered session id %q for kid %q: a new session is negotiated", authResp.SessionID, sessionID)
	}
	if authResp.UserID != "user-123" {
		t.Fatalf("HS login authenticated user = %q, want the token subject", authResp.UserID)
	}
	ct, err := base64.StdEncoding.DecodeString(authResp.NegotiationKey)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := DeriveSessionKey(shared, authResp.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	return authResp.SessionID, newKey
}

// sealedRoundTrip runs one sealed request under a session and
// observes the authenticated identity at the business logic.
func sealedRoundTrip(t *testing.T, f *pubkeyFixture, sessionID string, sessKey []byte) {
	t.Helper()
	env, err := SealRequest(sessKey, 1, http.MethodPost, "/whoami", []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := EncodeEnvelope(env)
	req, _ := http.NewRequest(http.MethodPost, f.ts.URL+"/whoami", strings.NewReader(string(body)))
	req.Header.Set("X-Session-Id", sessionID)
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

// TestHSSessionKeyLogin runs the full HS login once per
// algorithm: the head session is negotiated by a
// public-key-signed JWT, its key signs the HS token, and the
// login establishes a new session that carries a sealed round
// trip. The signing key is the session key itself, the same
// key the head session's data path encrypts with.
func TestHSSessionKeyLogin(t *testing.T) {
	for _, alg := range []string{"HS256", "HS384", "HS512"} {
		t.Run(alg, func(t *testing.T) {
			f := newPubkeyFixture(t)
			issuer := ed25519Issuer(t)
			f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
			headID, headKey := jwtNegotiatedSession(t, f, issuer)
			newID, newKey := hsLogin(t, f, alg, headID, headKey)
			sealedRoundTrip(t, f, newID, newKey)
		})
	}
}

// TestHSChainAndExpiry walks the chain and its expiry
// boundary: a session an HS login negotiated signs the next
// HS login in its turn, and once a session has expired its
// key signs nothing, under any continuation; a fresh start is
// then to be had only from a public-key-signed JWT's login
// again, whose new session signs again.
func TestHSChainAndExpiry(t *testing.T) {
	f := newPubkeyFixture(t)
	issuer := ed25519Issuer(t)
	f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})

	headID, headKey := jwtNegotiatedSession(t, f, issuer)
	secondID, secondKey := hsLogin(t, f, "HS256", headID, headKey)
	thirdID, thirdKey := hsLogin(t, f, "HS384", secondID, secondKey)
	sealedRoundTrip(t, f, thirdID, thirdKey)

	// The head session expires: its key can no longer log in.
	f.db.sessions[headID][3] = time.Now().Add(-time.Minute).Unix()
	claims, _ := hsTokenClaims(t, f)
	token := issueHSToken(t, "HS256", headID, headKey, claims)
	status, raw := postToken(t, f.ts.URL, token, "application/jwt")
	if status != http.StatusUnauthorized {
		t.Fatalf("expired session as kid: /auth status = %d, body = %s, want 401", status, raw)
	}

	freshID, freshKey := jwtNegotiatedSession(t, f, issuer)
	renewedID, renewedKey := hsLogin(t, f, "HS512", freshID, freshKey)
	sealedRoundTrip(t, f, renewedID, renewedKey)
}

// TestHSLoginRejections runs the HS form's refusal set.
func TestHSLoginRejections(t *testing.T) {
	setup := func(t *testing.T) (*pubkeyFixture, string, []byte) {
		f := newPubkeyFixture(t)
		issuer := ed25519Issuer(t)
		f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
		headID, headKey := jwtNegotiatedSession(t, f, issuer)
		return f, headID, headKey
	}

	t.Run("unknown kid", func(t *testing.T) {
		f, _, _ := setup(t)
		claims, _ := hsTokenClaims(t, f)
		token := issueHSToken(t, "HS256", "no-such-session-id", []byte("0123456789abcdef0123456789abcdef"), claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("kid missing", func(t *testing.T) {
		f, _, headKey := setup(t)
		claims, _ := hsTokenClaims(t, f)
		header, _ := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT"})
		payload, _ := json.Marshal(claims)
		input := b64urlBytes(header) + "." + b64urlBytes(payload)
		mac := hmac.New(sha256.New, headKey)
		mac.Write([]byte(input))
		token := input + "." + b64urlBytes(mac.Sum(nil))
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("signed with the wrong key", func(t *testing.T) {
		f, headID, _ := setup(t)
		claims, _ := hsTokenClaims(t, f)
		token := issueHSToken(t, "HS256", headID, []byte("fedcba9876543210fedcba9876543210"), claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("kid names one session, signed with another's key", func(t *testing.T) {
		f := newPubkeyFixture(t)
		issuer := ed25519Issuer(t)
		f.keys.register(issuer.keyType, issuer.pubKey, []string{KemTypeX25519MLKEM768})
		headID, _ := jwtNegotiatedSession(t, f, issuer)
		_, otherKey := jwtNegotiatedSession(t, f, issuer)
		claims, _ := hsTokenClaims(t, f)
		token := issueHSToken(t, "HS256", headID, otherKey, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})

	t.Run("nonce carries a fourth segment", func(t *testing.T) {
		f, headID, headKey := setup(t)
		claims, _ := hsTokenClaims(t, f)
		// A segment before the composition's three has no
		// place in it: the nonce does not parse.
		claims["nonce"] = b64urlBytes([]byte("hmac")) + "." + claims["nonce"].(string)
		token := issueHSToken(t, "HS256", headID, headKey, claims)
		status, raw := postToken(t, f.ts.URL, token, "application/jwt")
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, body = %s, want 401", status, raw)
		}
	})
}

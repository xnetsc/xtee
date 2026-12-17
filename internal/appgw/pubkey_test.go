package appgw

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeLoginKeys is an in-memory LoginKeySource: the registration
// records a test installs under the keys' hashes, standing in
// for the contract's.
type fakeLoginKeys struct {
	keys map[[32]byte]fakeLoginKeyReg
	err  error
}

type fakeLoginKeyReg struct {
	keyType  string
	kemTypes []string
}

func (f *fakeLoginKeys) LoginKey(_ context.Context, pubKeyHash [32]byte) (string, []string, bool, error) {
	if f.err != nil {
		return "", nil, false, f.err
	}
	reg, ok := f.keys[pubKeyHash]
	if !ok {
		return "", nil, false, nil
	}
	return reg.keyType, reg.kemTypes, true, nil
}

func (f *fakeLoginKeys) register(keyType string, pubKey []byte, kemTypes []string) {
	if f.keys == nil {
		f.keys = map[[32]byte]fakeLoginKeyReg{}
	}
	f.keys[sha256.Sum256(pubKey)] = fakeLoginKeyReg{
		keyType:  keyType,
		kemTypes: kemTypes,
	}
}

// loginKeyMaterial is one login key pair in the canonical byte
// forms the gateway works with, plus its signer.
type loginKeyMaterial struct {
	keyType string
	pubKey  []byte
	sign    func(message []byte) ([]byte, error)
}

func ed25519LoginKey(t *testing.T) loginKeyMaterial {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return loginKeyMaterial{
		keyType: LoginKeyTypeEd25519,
		pubKey:  pub,
		sign: func(message []byte) ([]byte, error) {
			return ed25519.Sign(priv, message), nil
		},
	}
}

func ecdsaP256LoginKey(t *testing.T) loginKeyMaterial {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return loginKeyMaterial{
		keyType: LoginKeyTypeECDSAP256,
		pubKey:  elliptic.Marshal(elliptic.P256(), priv.X, priv.Y),
		sign: func(message []byte) ([]byte, error) {
			digest := sha256.Sum256(message)
			return ecdsa.SignASN1(rand.Reader, priv, digest[:])
		},
	}
}

func mlDSA65LoginKey(t *testing.T) loginKeyMaterial {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(*mldsa.PublicKey)
	return loginKeyMaterial{
		keyType: LoginKeyTypeMLDSA65,
		pubKey:  pub.Bytes(),
		sign: func(message []byte) ([]byte, error) {
			return priv.Sign(rand.Reader, message, nil)
		},
	}
}

// pubkeyFixture is a gateway with public-key login enabled over
// an in-memory session store and registration source.
type pubkeyFixture struct {
	ts   *httptest.Server
	db   *stubDB
	keys *fakeLoginKeys
	srv  *Server
}

func newPubkeyFixture(t *testing.T) *pubkeyFixture {
	t.Helper()
	biz := http.NewServeMux()
	biz.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "user=%s provider=%s", r.Header.Get("X-User-Id"), r.Header.Get("X-User-Provider"))
	})
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	keys := &fakeLoginKeys{}
	srv := NewServer(NewOAuthVerifier(nil, nil), store, businessTransport(biz))
	srv.Signer = newFakeAuthSigner(t)
	srv.LoginKeys = keys
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &pubkeyFixture{ts: ts, db: db, keys: keys, srv: srv}
}

// challenge asks the gateway for a login challenge.
func (f *pubkeyFixture) challenge(t *testing.T) string {
	t.Helper()
	resp, err := http.Post(f.ts.URL+"/auth/challenge", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/auth/challenge status = %d, body = %s", resp.StatusCode, raw)
	}
	var out struct {
		Challenge string `json:"challenge"`
		ExpiresAt int64  `json:"expiresAt"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out.Challenge == "" {
		t.Fatal("challenge response carries no challenge")
	}
	return out.Challenge
}

// attempt posts one public-key login to /auth and returns the
// status code and body.
func (f *pubkeyFixture) attempt(t *testing.T, fields map[string]any) (int, []byte) {
	t.Helper()
	body, _ := json.Marshal(fields)
	resp, err := http.Post(f.ts.URL+"/auth", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// loginFields assembles a well-formed public-key login request
// for key, signed over challenge, declaring kemType and carrying
// a fresh ML-KEM-768 encapsulation key. It returns the fields and
// the decapsulation key for the session the login establishes.
func loginFields(t *testing.T, key loginKeyMaterial, challenge, kemType string) (map[string]any, *mlkem.DecapsulationKey768) {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := key.sign(LoginMessage(challenge))
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"provider":  pubkeyProvider,
		"publicKey": base64.StdEncoding.EncodeToString(key.pubKey),
		"kemType":   kemType,
		"kemKey":    base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
		"challenge": challenge,
		"signature": base64.StdEncoding.EncodeToString(sig),
	}, dk
}

// TestPubkeyLoginSucceeds runs the full public-key login once
// per wired key type: challenge, registration check, signature
// verification, ML-KEM-768 negotiation, session creation, and an
// encrypted round trip that observes the authenticated identity.
func TestPubkeyLoginSucceeds(t *testing.T) {
	gens := map[string]func(*testing.T) loginKeyMaterial{
		LoginKeyTypeEd25519:   ed25519LoginKey,
		LoginKeyTypeECDSAP256: ecdsaP256LoginKey,
		LoginKeyTypeMLDSA65:   mlDSA65LoginKey,
	}
	for _, keyType := range SupportedLoginKeyTypes() {
		t.Run(keyType, func(t *testing.T) {
			f := newPubkeyFixture(t)
			key := gens[keyType](t)
			f.keys.register(key.keyType, key.pubKey, []string{KemTypeMLKEM768})
			wantUser := LoginUserID(key.pubKey)

			fields, dk := loginFields(t, key, f.challenge(t), KemTypeMLKEM768)
			status, raw := f.attempt(t, fields)
			if status != http.StatusOK {
				t.Fatalf("/auth status = %d, body = %s", status, raw)
			}
			var authResp struct {
				SessionID     string `json:"sessionId"`
				KemCiphertext string `json:"kemCiphertext"`
				UserID        string `json:"userId"`
			}
			if err := json.Unmarshal(raw, &authResp); err != nil {
				t.Fatal(err)
			}
			if authResp.UserID != wantUser {
				t.Fatalf("authenticated user = %q, want the key handle %q", authResp.UserID, wantUser)
			}
			row, ok := f.db.sessions[authResp.SessionID]
			if !ok {
				t.Fatalf("session %q not stored", authResp.SessionID)
			}
			if row[0] != wantUser || row[1] != pubkeyProvider {
				t.Fatalf("stored session = (%v, %v), want (%s, %s)", row[0], row[1], wantUser, pubkeyProvider)
			}
			ct, err := base64.StdEncoding.DecodeString(authResp.KemCiphertext)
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
			if want := "user=" + wantUser + " provider=" + pubkeyProvider; string(plain) != want {
				t.Fatalf("business logic saw %q, want %q", plain, want)
			}
		})
	}
}

// TestPubkeyLoginRejections runs the rejection cases: every one
// must answer 401 and create no session.
func TestPubkeyLoginRejections(t *testing.T) {
	setup := func(t *testing.T) (*pubkeyFixture, loginKeyMaterial) {
		f := newPubkeyFixture(t)
		key := ed25519LoginKey(t)
		f.keys.register(key.keyType, key.pubKey, []string{KemTypeMLKEM768})
		return f, key
	}
	want401 := func(t *testing.T, f *pubkeyFixture, status int, raw []byte) {
		t.Helper()
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, want 401, body = %s", status, raw)
		}
		if len(f.db.sessions) != 0 {
			t.Fatalf("a rejected login created %d sessions", len(f.db.sessions))
		}
	}

	t.Run("unregistered key", func(t *testing.T) {
		f := newPubkeyFixture(t)
		key := ed25519LoginKey(t)
		fields, _ := loginFields(t, key, f.challenge(t), KemTypeMLKEM768)
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("signature by a different key", func(t *testing.T) {
		f, key := setup(t)
		other := ed25519LoginKey(t)
		fields, _ := loginFields(t, key, f.challenge(t), KemTypeMLKEM768)
		sig, err := other.sign(LoginMessage(fields["challenge"].(string)))
		if err != nil {
			t.Fatal(err)
		}
		fields["signature"] = base64.StdEncoding.EncodeToString(sig)
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("challenge replay after success", func(t *testing.T) {
		f, key := setup(t)
		challenge := f.challenge(t)
		fields, _ := loginFields(t, key, challenge, KemTypeMLKEM768)
		status, raw := f.attempt(t, fields)
		if status != http.StatusOK {
			t.Fatalf("first login status = %d, body = %s", status, raw)
		}
		status, raw = f.attempt(t, fields)
		if status != http.StatusUnauthorized {
			t.Fatalf("replayed login status = %d, want 401, body = %s", status, raw)
		}
		if len(f.db.sessions) != 1 {
			t.Fatalf("sessions = %d, want exactly the first login's", len(f.db.sessions))
		}
	})

	t.Run("challenge replay after failure", func(t *testing.T) {
		f, key := setup(t)
		challenge := f.challenge(t)
		fields, _ := loginFields(t, key, challenge, KemTypeMLKEM768)
		fields["signature"] = base64.StdEncoding.EncodeToString([]byte("not a signature"))
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
		// The failed attempt consumed the challenge: even the
		// correct signature over it is now refused.
		fields, _ = loginFields(t, key, challenge, KemTypeMLKEM768)
		status, raw = f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("unknown challenge", func(t *testing.T) {
		f, key := setup(t)
		fields, _ := loginFields(t, key, "never issued", KemTypeMLKEM768)
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("registered type differs from the key's actual type", func(t *testing.T) {
		f := newPubkeyFixture(t)
		key := mlDSA65LoginKey(t)
		// The registration stands under the ML-DSA key's hash
		// but names the key ed25519: the hash lookup finds it,
		// and the type gate alone refuses the login.
		f.keys.register(LoginKeyTypeEd25519, key.pubKey, []string{KemTypeMLKEM768})
		fields, _ := loginFields(t, key, f.challenge(t), KemTypeMLKEM768)
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("negotiation type not in the registered list", func(t *testing.T) {
		f, key := setup(t)
		fields, _ := loginFields(t, key, f.challenge(t), "MLKEM1024")
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("negotiation key does not match the declared type", func(t *testing.T) {
		f, key := setup(t)
		fields, _ := loginFields(t, key, f.challenge(t), KemTypeMLKEM768)
		fields["kemKey"] = base64.StdEncoding.EncodeToString([]byte("not a negotiation key"))
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("signature over a different challenge", func(t *testing.T) {
		f, key := setup(t)
		challenge := f.challenge(t)
		fields, _ := loginFields(t, key, challenge, KemTypeMLKEM768)
		sig, err := key.sign(LoginMessage("some other challenge"))
		if err != nil {
			t.Fatal(err)
		}
		fields["signature"] = base64.StdEncoding.EncodeToString(sig)
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("expired challenge", func(t *testing.T) {
		f, key := setup(t)
		now := time.Now()
		f.srv.Now = func() time.Time { return now }
		challenge := f.challenge(t)
		now = now.Add(loginChallengeTTL + time.Second)
		fields, _ := loginFields(t, key, challenge, KemTypeMLKEM768)
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("registration lookup failure", func(t *testing.T) {
		f, key := setup(t)
		f.keys.err = fmt.Errorf("contract unreachable")
		fields, _ := loginFields(t, key, f.challenge(t), KemTypeMLKEM768)
		status, raw := f.attempt(t, fields)
		if status != http.StatusInternalServerError {
			t.Fatalf("/auth status = %d, want 500, body = %s", status, raw)
		}
		if len(f.db.sessions) != 0 {
			t.Fatal("a login whose lookup failed created a session")
		}
	})
}

// TestPubkeyLoginDisabled: without a LoginKeySource the method
// is off — challenges are not issued and logins fail.
func TestPubkeyLoginDisabled(t *testing.T) {
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	srv := NewServer(NewOAuthVerifier(nil, nil), store, nil)
	srv.Signer = newFakeAuthSigner(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/auth/challenge", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("/auth/challenge status = %d, want 404", resp.StatusCode)
	}

	key := ed25519LoginKey(t)
	body, _ := json.Marshal(map[string]any{
		"provider":  pubkeyProvider,
		"publicKey": base64.StdEncoding.EncodeToString(key.pubKey),
		"kemType":   KemTypeMLKEM768,
		"kemKey":    "",
		"challenge": "whatever",
		"signature": "",
	})
	resp, err = http.Post(ts.URL+"/auth", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/auth status = %d, want 401", resp.StatusCode)
	}
}

// TestClassifyLoginKey pins the byte shapes the type gate
// determines actual types by, including the shapes it must
// refuse to guess at.
func TestClassifyLoginKey(t *testing.T) {
	if got, ok := classifyLoginKey(ed25519LoginKey(t).pubKey); !ok || got != LoginKeyTypeEd25519 {
		t.Fatalf("classifyLoginKey(ed25519) = %q, %v", got, ok)
	}
	if got, ok := classifyLoginKey(ecdsaP256LoginKey(t).pubKey); !ok || got != LoginKeyTypeECDSAP256 {
		t.Fatalf("classifyLoginKey(ecdsa-p256) = %q, %v", got, ok)
	}
	if got, ok := classifyLoginKey(mlDSA65LoginKey(t).pubKey); !ok || got != LoginKeyTypeMLDSA65 {
		t.Fatalf("classifyLoginKey(ml-dsa-65) = %q, %v", got, ok)
	}
	// A 65-byte value whose point is not on the curve is not a
	// P-256 key, and arbitrary bytes of no shape are nothing.
	offCurve := make([]byte, 65)
	offCurve[0] = 0x04
	if _, ok := classifyLoginKey(offCurve); ok {
		t.Fatal("classifyLoginKey accepted an off-curve 65-byte value as a key")
	}
	if _, ok := classifyLoginKey([]byte("short")); ok {
		t.Fatal("classifyLoginKey accepted shapeless bytes")
	}
	if got, ok := classifyKemKey(mustKEMKey(t)); !ok || got != KemTypeMLKEM768 {
		t.Fatalf("classifyKemKey(ml-kem-768) = %q, %v", got, ok)
	}
	if _, ok := classifyKemKey([]byte("short")); ok {
		t.Fatal("classifyKemKey accepted shapeless bytes")
	}
}

func mustKEMKey(t *testing.T) []byte {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return dk.EncapsulationKey().Bytes()
}

package appgw

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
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

func ecdsaP384LoginKey(t *testing.T) loginKeyMaterial {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return loginKeyMaterial{
		keyType: LoginKeyTypeECDSAP384,
		pubKey:  elliptic.Marshal(elliptic.P384(), priv.X, priv.Y),
		sign: func(message []byte) ([]byte, error) {
			digest := sha512.Sum384(message)
			return ecdsa.SignASN1(rand.Reader, priv, digest[:])
		},
	}
}

func ecdsaP521LoginKey(t *testing.T) loginKeyMaterial {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return loginKeyMaterial{
		keyType: LoginKeyTypeECDSAP521,
		pubKey:  elliptic.Marshal(elliptic.P521(), priv.X, priv.Y),
		sign: func(message []byte) ([]byte, error) {
			digest := sha512.Sum512(message)
			return ecdsa.SignASN1(rand.Reader, priv, digest[:])
		},
	}
}

// secp256k1LoginKeys builds the two login materials of one
// secp256k1 key: the plain form and the Ethereum personal_sign
// form, over the same canonical public key bytes, as one key
// serves both forms under different registered type names.
func secp256k1LoginKeys(t *testing.T) (plain, eth loginKeyMaterial) {
	t.Helper()
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubKey, err := MarshalSecp256k1PublicKey(priv.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	plain = loginKeyMaterial{
		keyType: LoginKeyTypeECDSAK1,
		pubKey:  pubKey,
		sign: func(message []byte) ([]byte, error) {
			digest := sha256.Sum256(message)
			return k1ecdsa.Sign(priv, digest[:]).Serialize(), nil
		},
	}
	eth = loginKeyMaterial{
		keyType: LoginKeyTypeECDSAK1Eth,
		pubKey:  pubKey,
		sign: func(message []byte) ([]byte, error) {
			compact := k1ecdsa.SignCompact(priv, EthPersonalSignDigest(message), false)
			sig := make([]byte, 0, 65)
			sig = append(sig, compact[1:]...)
			sig = append(sig, compact[0])
			return sig, nil
		},
	}
	return plain, eth
}

func ed448LoginKey(t *testing.T) loginKeyMaterial {
	t.Helper()
	pub, priv, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return loginKeyMaterial{
		keyType: LoginKeyTypeEd448,
		pubKey:  pub,
		sign: func(message []byte) ([]byte, error) {
			return ed448.Sign(priv, message, ""), nil
		},
	}
}

// rsaPSSLoginKey builds the login material for one RSA type
// over the shared RSA key: the canonical public key bytes of
// the type's family and a signer producing RSA-PSS signatures
// under the type's hash, salt length equal to the digest size.
func rsaPSSLoginKey(t *testing.T, priv *rsa.PrivateKey, keyType string) loginKeyMaterial {
	t.Helper()
	var hash crypto.Hash
	var digestOf func([]byte) []byte
	var pubKey []byte
	var err error
	switch keyType {
	case LoginKeyTypeRSAPSSRSAE256, LoginKeyTypeRSAPSSPSS256:
		hash, digestOf = crypto.SHA256, sha256Digest
	case LoginKeyTypeRSAPSSRSAE384, LoginKeyTypeRSAPSSPSS384:
		hash, digestOf = crypto.SHA384, sha384Digest
	case LoginKeyTypeRSAPSSRSAE512, LoginKeyTypeRSAPSSPSS512:
		hash, digestOf = crypto.SHA512, sha512Digest
	default:
		t.Fatalf("rsaPSSLoginKey called with non-RSA type %q", keyType)
	}
	switch keyType {
	case LoginKeyTypeRSAPSSRSAE256, LoginKeyTypeRSAPSSRSAE384, LoginKeyTypeRSAPSSRSAE512:
		pubKey, err = x509.MarshalPKIXPublicKey(&priv.PublicKey)
	default:
		pubKey, err = MarshalRSAPSSPublicKey(&priv.PublicKey, hash)
	}
	if err != nil {
		t.Fatal(err)
	}
	return loginKeyMaterial{
		keyType: keyType,
		pubKey:  pubKey,
		sign: func(message []byte) ([]byte, error) {
			return rsa.SignPSS(rand.Reader, priv, hash, digestOf(message), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash})
		},
	}
}

// rsaPKCS1LoginKey builds the login material for one
// RSASSA-PKCS1-v1_5 type over the shared RSA key: the plain
// rsaEncryption SubjectPublicKeyInfo and a signer producing
// PKCS#1 v1.5 signatures under the type's hash.
func rsaPKCS1LoginKey(t *testing.T, priv *rsa.PrivateKey, keyType string) loginKeyMaterial {
	t.Helper()
	var hash crypto.Hash
	var digestOf func([]byte) []byte
	switch keyType {
	case LoginKeyTypeRSAPKCS1SHA256:
		hash, digestOf = crypto.SHA256, sha256Digest
	case LoginKeyTypeRSAPKCS1SHA384:
		hash, digestOf = crypto.SHA384, sha384Digest
	case LoginKeyTypeRSAPKCS1SHA512:
		hash, digestOf = crypto.SHA512, sha512Digest
	default:
		t.Fatalf("rsaPKCS1LoginKey called with non-PKCS1 type %q", keyType)
	}
	pubKey, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return loginKeyMaterial{
		keyType: keyType,
		pubKey:  pubKey,
		sign: func(message []byte) ([]byte, error) {
			return rsa.SignPKCS1v15(rand.Reader, priv, hash, digestOf(message))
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
	srv.QuoteSource = newFakeQuoteSource()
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
// a fresh hybrid (X25519MLKEM768) encapsulation key. It returns
// the fields and the decapsulation key for the session the
// login establishes.
func loginFields(t *testing.T, key loginKeyMaterial, challenge, kemType string) (map[string]any, *HybridDecapsulationKey) {
	t.Helper()
	dk, err := GenerateHybridKey()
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
		"kemKey":    base64.StdEncoding.EncodeToString(dk.EncapsulationKey()),
		"challenge": challenge,
		"signature": base64.StdEncoding.EncodeToString(sig),
	}, dk
}

// loginFieldsWithKem assembles a well-formed public-key login
// request for key, signed over challenge, declaring kemType and
// carrying the given negotiation key bytes of that type.
func loginFieldsWithKem(t *testing.T, key loginKeyMaterial, challenge, kemType string, kemKey []byte) map[string]any {
	t.Helper()
	sig, err := key.sign(LoginMessage(challenge))
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"provider":  pubkeyProvider,
		"publicKey": base64.StdEncoding.EncodeToString(key.pubKey),
		"kemType":   kemType,
		"kemKey":    base64.StdEncoding.EncodeToString(kemKey),
		"challenge": challenge,
		"signature": base64.StdEncoding.EncodeToString(sig),
	}
}

// allLoginKeyMaterials builds one login key pair per wired key
// type. The nine RSA types share one generated RSA key: the
// types differ in the public key's canonical form and in the
// signature's scheme and hash, not in the key itself.
func allLoginKeyMaterials(t *testing.T) map[string]loginKeyMaterial {
	t.Helper()
	k1Plain, k1Eth := secp256k1LoginKeys(t)
	out := map[string]loginKeyMaterial{
		LoginKeyTypeEd25519:    ed25519LoginKey(t),
		LoginKeyTypeEd448:      ed448LoginKey(t),
		LoginKeyTypeECDSAP256:  ecdsaP256LoginKey(t),
		LoginKeyTypeECDSAP384:  ecdsaP384LoginKey(t),
		LoginKeyTypeECDSAP521:  ecdsaP521LoginKey(t),
		LoginKeyTypeECDSAK1:    k1Plain,
		LoginKeyTypeECDSAK1Eth: k1Eth,
		LoginKeyTypeMLDSA65:    mlDSA65LoginKey(t),
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, keyType := range []string{
		LoginKeyTypeRSAPSSRSAE256, LoginKeyTypeRSAPSSRSAE384, LoginKeyTypeRSAPSSRSAE512,
		LoginKeyTypeRSAPSSPSS256, LoginKeyTypeRSAPSSPSS384, LoginKeyTypeRSAPSSPSS512,
	} {
		out[keyType] = rsaPSSLoginKey(t, priv, keyType)
	}
	for _, keyType := range []string{
		LoginKeyTypeRSAPKCS1SHA256, LoginKeyTypeRSAPKCS1SHA384, LoginKeyTypeRSAPKCS1SHA512,
	} {
		out[keyType] = rsaPKCS1LoginKey(t, priv, keyType)
	}
	return out
}

// TestPubkeyLoginSucceeds runs the full public-key login once
// per wired key type: challenge, registration check, signature
// verification, X25519MLKEM768 negotiation, session creation,
// and an encrypted round trip that observes the authenticated
// identity.
func TestPubkeyLoginSucceeds(t *testing.T) {
	materials := allLoginKeyMaterials(t)
	for _, keyType := range SupportedLoginKeyTypes() {
		t.Run(keyType, func(t *testing.T) {
			f := newPubkeyFixture(t)
			key, ok := materials[keyType]
			if !ok {
				t.Fatalf("no test key material for supported type %q", keyType)
			}
			f.keys.register(key.keyType, key.pubKey, []string{KemTypeX25519MLKEM768})
			wantUser := LoginUserID(key.pubKey)

			fields, dk := loginFields(t, key, f.challenge(t), KemTypeX25519MLKEM768)
			status, raw := f.attempt(t, fields)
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
			if want := "user=" + wantUser + " provider=" + pubkeyProvider; string(plain) != want {
				t.Fatalf("business logic saw %q, want %q", plain, want)
			}
		})
	}
}

// TestPubkeyLoginECDHNegotiation runs a full public-key login
// once per ECDH negotiation group: the registration lists the
// group, the login declares it and presents a negotiation key
// of it, and the session the login establishes carries traffic
// under the key the agreement produced.
func TestPubkeyLoginECDHNegotiation(t *testing.T) {
	for _, kemType := range []string{KemTypeSecp256r1, KemTypeSecp256k1} {
		t.Run(kemType, func(t *testing.T) {
			f := newPubkeyFixture(t)
			key := ed25519LoginKey(t)
			f.keys.register(key.keyType, key.pubKey, []string{kemType})
			wantUser := LoginUserID(key.pubKey)

			dk, err := GenerateECDHKey(kemType)
			if err != nil {
				t.Fatal(err)
			}
			fields := loginFieldsWithKem(t, key, f.challenge(t), kemType, dk.EncapsulationKey())
			status, raw := f.attempt(t, fields)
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
			if authResp.UserID != wantUser {
				t.Fatalf("authenticated user = %q, want the key handle %q", authResp.UserID, wantUser)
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
		f.keys.register(key.keyType, key.pubKey, []string{KemTypeX25519MLKEM768})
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
		fields, _ := loginFields(t, key, f.challenge(t), KemTypeX25519MLKEM768)
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("signature by a different key", func(t *testing.T) {
		f, key := setup(t)
		other := ed25519LoginKey(t)
		fields, _ := loginFields(t, key, f.challenge(t), KemTypeX25519MLKEM768)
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
		fields, _ := loginFields(t, key, challenge, KemTypeX25519MLKEM768)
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
		fields, _ := loginFields(t, key, challenge, KemTypeX25519MLKEM768)
		fields["signature"] = base64.StdEncoding.EncodeToString([]byte("not a signature"))
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
		// The failed attempt consumed the challenge: even the
		// correct signature over it is now refused.
		fields, _ = loginFields(t, key, challenge, KemTypeX25519MLKEM768)
		status, raw = f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("unknown challenge", func(t *testing.T) {
		f, key := setup(t)
		fields, _ := loginFields(t, key, "never issued", KemTypeX25519MLKEM768)
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("registered type differs from the key's actual type", func(t *testing.T) {
		f := newPubkeyFixture(t)
		key := mlDSA65LoginKey(t)
		// The registration stands under the ML-DSA key's hash
		// but names the key ed25519: the hash lookup finds it,
		// and the type gate alone refuses the login.
		f.keys.register(LoginKeyTypeEd25519, key.pubKey, []string{KemTypeX25519MLKEM768})
		fields, _ := loginFields(t, key, f.challenge(t), KemTypeX25519MLKEM768)
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("negotiation type not in the registered list", func(t *testing.T) {
		f, key := setup(t)
		// The pure ML-KEM name: a draft-registered group the
		// system does not use, and not in this key's list.
		fields, _ := loginFields(t, key, f.challenge(t), "MLKEM768")
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("negotiation key does not match the declared type", func(t *testing.T) {
		f, key := setup(t)
		fields, _ := loginFields(t, key, f.challenge(t), KemTypeX25519MLKEM768)
		fields["kemKey"] = base64.StdEncoding.EncodeToString([]byte("not a negotiation key"))
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("negotiation key missing its X25519 half", func(t *testing.T) {
		f, key := setup(t)
		fields, _ := loginFields(t, key, f.challenge(t), KemTypeX25519MLKEM768)
		// A bare ML-KEM-768 encapsulation key under the hybrid's
		// name: the combined key's second half is absent, so the
		// key does not parse as the declared type.
		fields["kemKey"] = base64.StdEncoding.EncodeToString(mustBareMLKEMKey(t))
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("secp256k1 key registered plain, ethereum signature presented", func(t *testing.T) {
		f := newPubkeyFixture(t)
		_, eth := secp256k1LoginKeys(t)
		// The registration names the plain form; the signature
		// presented is of the Ethereum form. The gateway verifies
		// under the registered form alone and refuses: the other
		// form is never tried.
		f.keys.register(LoginKeyTypeECDSAK1, eth.pubKey, []string{KemTypeX25519MLKEM768})
		fields, _ := loginFields(t, eth, f.challenge(t), KemTypeX25519MLKEM768)
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("secp256k1 key registered ethereum, plain signature presented", func(t *testing.T) {
		f := newPubkeyFixture(t)
		plain, _ := secp256k1LoginKeys(t)
		f.keys.register(LoginKeyTypeECDSAK1Eth, plain.pubKey, []string{KemTypeX25519MLKEM768})
		fields, _ := loginFields(t, plain, f.challenge(t), KemTypeX25519MLKEM768)
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("secp256k1 key registered under an unrelated type", func(t *testing.T) {
		f := newPubkeyFixture(t)
		plain, _ := secp256k1LoginKeys(t)
		// The key's shape names its two secp256k1 forms only; a
		// registration naming it ecdsa_secp256r1_sha256 fails the
		// type gate before any signature is looked at.
		f.keys.register(LoginKeyTypeECDSAP256, plain.pubKey, []string{KemTypeX25519MLKEM768})
		fields, _ := loginFields(t, plain, f.challenge(t), KemTypeX25519MLKEM768)
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("secp256r1 declared, secp256k1 negotiation key presented", func(t *testing.T) {
		f, key := setup(t)
		f.keys.register(key.keyType, key.pubKey, []string{KemTypeSecp256r1})
		dk, err := GenerateECDHKey(KemTypeSecp256k1)
		if err != nil {
			t.Fatal(err)
		}
		fields := loginFieldsWithKem(t, key, f.challenge(t), KemTypeSecp256r1, dk.EncapsulationKey())
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("secp256k1 declared, secp256r1 negotiation key presented", func(t *testing.T) {
		f, key := setup(t)
		f.keys.register(key.keyType, key.pubKey, []string{KemTypeSecp256k1})
		dk, err := GenerateECDHKey(KemTypeSecp256r1)
		if err != nil {
			t.Fatal(err)
		}
		fields := loginFieldsWithKem(t, key, f.challenge(t), KemTypeSecp256k1, dk.EncapsulationKey())
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("ecdh negotiation type not in the registered list", func(t *testing.T) {
		f, key := setup(t)
		// setup registered the hybrid alone; the login declares
		// secp256k1, which the key's registration does not list.
		dk, err := GenerateECDHKey(KemTypeSecp256k1)
		if err != nil {
			t.Fatal(err)
		}
		fields := loginFieldsWithKem(t, key, f.challenge(t), KemTypeSecp256k1, dk.EncapsulationKey())
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("rsa key registered under the other family's type", func(t *testing.T) {
		materials := allLoginKeyMaterials(t)
		for _, tc := range []struct{ key, registeredAs string }{
			{LoginKeyTypeRSAPSSRSAE256, LoginKeyTypeRSAPSSPSS256},
			{LoginKeyTypeRSAPSSPSS256, LoginKeyTypeRSAPSSRSAE256},
		} {
			f := newPubkeyFixture(t)
			key := materials[tc.key]
			f.keys.register(tc.registeredAs, key.pubKey, []string{KemTypeX25519MLKEM768})
			fields, _ := loginFields(t, key, f.challenge(t), KemTypeX25519MLKEM768)
			status, raw := f.attempt(t, fields)
			want401(t, f, status, raw)
		}
	})

	t.Run("rsa signature under the other scheme of the same family", func(t *testing.T) {
		materials := allLoginKeyMaterials(t)
		for _, tc := range []struct{ key, registeredAs string }{
			{LoginKeyTypeRSAPSSRSAE256, LoginKeyTypeRSAPKCS1SHA256},
			{LoginKeyTypeRSAPKCS1SHA256, LoginKeyTypeRSAPSSRSAE256},
		} {
			f := newPubkeyFixture(t)
			key := materials[tc.key]
			// The key is of the registered type's family and
			// shape, but the material signs under the other
			// scheme, so verification under the registered
			// type fails.
			f.keys.register(tc.registeredAs, key.pubKey, []string{KemTypeX25519MLKEM768})
			fields, _ := loginFields(t, key, f.challenge(t), KemTypeX25519MLKEM768)
			status, raw := f.attempt(t, fields)
			want401(t, f, status, raw)
		}
	})

	t.Run("rsa signature under a different hash than registered", func(t *testing.T) {
		f := newPubkeyFixture(t)
		materials := allLoginKeyMaterials(t)
		key := materials[LoginKeyTypeRSAPSSRSAE384]
		// The key is registered as rsa_pss_rsae_sha256; the
		// material signs with SHA-384, so verification under the
		// registered type fails.
		f.keys.register(LoginKeyTypeRSAPSSRSAE256, key.pubKey, []string{KemTypeX25519MLKEM768})
		fields, _ := loginFields(t, key, f.challenge(t), KemTypeX25519MLKEM768)
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("signature over a different challenge", func(t *testing.T) {
		f, key := setup(t)
		challenge := f.challenge(t)
		fields, _ := loginFields(t, key, challenge, KemTypeX25519MLKEM768)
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
		fields, _ := loginFields(t, key, challenge, KemTypeX25519MLKEM768)
		status, raw := f.attempt(t, fields)
		want401(t, f, status, raw)
	})

	t.Run("registration lookup failure", func(t *testing.T) {
		f, key := setup(t)
		f.keys.err = fmt.Errorf("contract unreachable")
		fields, _ := loginFields(t, key, f.challenge(t), KemTypeX25519MLKEM768)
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
	srv.QuoteSource = newFakeQuoteSource()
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
		"kemType":   KemTypeX25519MLKEM768,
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
	materials := allLoginKeyMaterials(t)
	// Every wired type's own key classifies to a set holding
	// that type: the singleton for the raw and point shapes,
	// the family's types for the RSA shapes (six for an
	// rsaEncryption key, three for an id-RSASSA-PSS key), and
	// the key's two signature forms for the secp256k1 shape.
	for _, keyType := range SupportedLoginKeyTypes() {
		key, ok := materials[keyType]
		if !ok {
			t.Fatalf("no test key material for supported type %q", keyType)
		}
		got, determinable := classifyLoginKey(key.pubKey)
		if !determinable {
			t.Fatalf("classifyLoginKey(%s key) is not determinable", keyType)
		}
		if !contains(got, keyType) {
			t.Fatalf("classifyLoginKey(%s key) = %v, want the set to hold %q", keyType, got, keyType)
		}
		switch keyType {
		case LoginKeyTypeRSAPSSRSAE256, LoginKeyTypeRSAPSSRSAE384, LoginKeyTypeRSAPSSRSAE512,
			LoginKeyTypeRSAPKCS1SHA256, LoginKeyTypeRSAPKCS1SHA384, LoginKeyTypeRSAPKCS1SHA512:
			if len(got) != 6 {
				t.Fatalf("classifyLoginKey(%s key) = %v, want the rsaEncryption family's six types", keyType, got)
			}
		case LoginKeyTypeRSAPSSPSS256, LoginKeyTypeRSAPSSPSS384, LoginKeyTypeRSAPSSPSS512:
			if len(got) != 3 {
				t.Fatalf("classifyLoginKey(%s key) = %v, want the family's three types", keyType, got)
			}
		case LoginKeyTypeECDSAK1, LoginKeyTypeECDSAK1Eth:
			if len(got) != 2 {
				t.Fatalf("classifyLoginKey(%s key) = %v, want the key's two signature forms", keyType, got)
			}
		default:
			if len(got) != 1 {
				t.Fatalf("classifyLoginKey(%s key) = %v, want exactly that type", keyType, got)
			}
		}
	}
	// The two RSA families' shapes do not overlap.
	rsaeTypes, _ := classifyLoginKey(materials[LoginKeyTypeRSAPSSRSAE256].pubKey)
	for _, other := range []string{LoginKeyTypeRSAPSSPSS256, LoginKeyTypeRSAPSSPSS384, LoginKeyTypeRSAPSSPSS512} {
		if contains(rsaeTypes, other) {
			t.Fatalf("an rsaEncryption key classified as %v, holding the PSS type %q", rsaeTypes, other)
		}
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
	if got, ok := classifyKemKey(mustHybridKey(t)); !ok || got != KemTypeX25519MLKEM768 {
		t.Fatalf("classifyKemKey(x25519mlkem768) = %q, %v", got, ok)
	}
	// Each ECDH group's point classifies as its own group: the
	// curve the point lies on names the type.
	for _, kemType := range []string{KemTypeSecp256r1, KemTypeSecp256k1} {
		dk, err := GenerateECDHKey(kemType)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := classifyKemKey(dk.EncapsulationKey()); !ok || got != kemType {
			t.Fatalf("classifyKemKey(%s point) = %q, %v", kemType, got, ok)
		}
	}
	// A bare ML-KEM-768 encapsulation key is not the hybrid's
	// combined key and classifies as nothing.
	if _, ok := classifyKemKey(mustBareMLKEMKey(t)); ok {
		t.Fatal("classifyKemKey accepted a bare ML-KEM-768 key as a negotiation key")
	}
	if _, ok := classifyKemKey([]byte("short")); ok {
		t.Fatal("classifyKemKey accepted shapeless bytes")
	}
}

// TestMarshalRSAPSSPublicKey pins the rsa_pss_pss_* canonical
// form: the bytes this package builds for clients parse back
// as an id-RSASSA-PSS key of the same RSA key, and the encoded
// parameters restrict the key to the requested hash (PSS and
// MGF1 hash alike, salt length equal to the hash size). The
// standard library's x509 parser cannot read the form at all
// (it knows no RSASSA-PSS public keys), so the parameter check
// walks the DER directly.
func TestMarshalRSAPSSPublicKey(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		der, err := MarshalRSAPSSPublicKey(&priv.PublicKey, hash)
		if err != nil {
			t.Fatalf("MarshalRSAPSSPublicKey(%s): %v", hash, err)
		}
		key, family, err := parseRSALoginKey(der)
		if err != nil {
			t.Fatalf("parseRSALoginKey(MarshalRSAPSSPublicKey(%s)): %v", hash, err)
		}
		if family != rsaFamilyPSS {
			t.Fatalf("family = %q, want %q", family, rsaFamilyPSS)
		}
		if key.N.Cmp(priv.N) != 0 || key.E != priv.E {
			t.Fatal("the parsed key differs from the marshalled key")
		}
		var spki subjectPublicKeyInfo
		if _, err := asn1.Unmarshal(der, &spki); err != nil {
			t.Fatal(err)
		}
		var params rsaPSSParameters
		if _, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &params); err != nil {
			t.Fatalf("unmarshal PSS parameters (%s): %v", hash, err)
		}
		wantOID, err := hashOID(hash)
		if err != nil {
			t.Fatal(err)
		}
		if !params.HashAlgorithm.Algorithm.Equal(wantOID) {
			t.Fatalf("PSS hash algorithm = %s, want %s", params.HashAlgorithm.Algorithm, wantOID)
		}
		var mgfHash pkix.AlgorithmIdentifier
		if _, err := asn1.Unmarshal(params.MGF.Parameters.FullBytes, &mgfHash); err != nil {
			t.Fatalf("unmarshal MGF parameters (%s): %v", hash, err)
		}
		if !params.MGF.Algorithm.Equal(oidMGF1) || !mgfHash.Algorithm.Equal(wantOID) {
			t.Fatalf("MGF = %s with hash %s, want MGF1 with %s", params.MGF.Algorithm, mgfHash.Algorithm, wantOID)
		}
		if params.SaltLength != hash.Size() {
			t.Fatalf("PSS salt length = %d, want the hash size %d", params.SaltLength, hash.Size())
		}
	}
}

func mustHybridKey(t *testing.T) []byte {
	t.Helper()
	dk, err := GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	return dk.EncapsulationKey()
}

func mustBareMLKEMKey(t *testing.T) []byte {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return dk.EncapsulationKey().Bytes()
}

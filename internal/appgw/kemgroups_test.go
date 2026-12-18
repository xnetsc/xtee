package appgw

import (
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// allKemTypes lists the whole wired negotiation menu: the
// TLS 1.3 standard's key agreement groups (the RFC 10024
// hybrids, the RFC 8446 ECDHE groups, the RFC 7919 finite
// field groups) and the secp256k1 exception.
var allKemTypes = []string{
	KemTypeX25519MLKEM768,
	KemTypeSecP256r1MLKEM768,
	KemTypeSecP384r1MLKEM1024,
	KemTypeSecp256r1,
	KemTypeSecp384r1,
	KemTypeSecp521r1,
	KemTypeX25519,
	KemTypeX448,
	KemTypeSecp256k1,
	KemTypeFFDHE2048,
	KemTypeFFDHE3072,
	KemTypeFFDHE4096,
	KemTypeFFDHE6144,
	KemTypeFFDHE8192,
}

// kemClientKey is the client side of one negotiation group:
// the encapsulation key a login submits and the decapsulation
// of the ciphertext answering it.
type kemClientKey interface {
	EncapsulationKey() []byte
	Decapsulate(ciphertext []byte) ([]byte, error)
}

// generateKemClientKey generates a fresh client key pair of
// one negotiation type, through the generator of its family.
func generateKemClientKey(t *testing.T, kemType string) kemClientKey {
	t.Helper()
	switch kemType {
	case KemTypeX25519MLKEM768:
		dk, err := GenerateHybridKey()
		if err != nil {
			t.Fatal(err)
		}
		return dk
	case KemTypeSecP256r1MLKEM768, KemTypeSecP384r1MLKEM1024:
		dk, err := GenerateSecPMLKEMKey(kemType)
		if err != nil {
			t.Fatal(err)
		}
		return dk
	case KemTypeFFDHE2048, KemTypeFFDHE3072, KemTypeFFDHE4096, KemTypeFFDHE6144, KemTypeFFDHE8192:
		dk, err := GenerateFFDHEKey(kemType)
		if err != nil {
			t.Fatal(err)
		}
		return dk
	default:
		dk, err := GenerateECDHKey(kemType)
		if err != nil {
			t.Fatal(err)
		}
		return dk
	}
}

// finishLogin proves the session a login established: it
// decapsulates the response's ciphertext with the client key,
// derives the session key, and runs one sealed round trip
// whose business side observes wantWhoami.
func finishLogin(t *testing.T, f *pubkeyFixture, dk kemClientKey, raw []byte, wantWhoami string) {
	t.Helper()
	var authResp struct {
		SessionID     string `json:"sessionId"`
		KemCiphertext string `json:"kemCiphertext"`
	}
	if err := json.Unmarshal(raw, &authResp); err != nil {
		t.Fatal(err)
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
	if string(plain) != wantWhoami {
		t.Fatalf("business logic saw %q, want %q", plain, wantWhoami)
	}
}

// TestPubkeyLoginAllNegotiationGroups runs a full public-key
// login once per group of the negotiation menu: the
// registration lists the group, the login declares it and
// presents a negotiation key of it, and the session the login
// establishes carries a sealed round trip under the key the
// agreement produced.
func TestPubkeyLoginAllNegotiationGroups(t *testing.T) {
	for _, kemType := range allKemTypes {
		t.Run(kemType, func(t *testing.T) {
			f := newPubkeyFixture(t)
			key := ed25519LoginKey(t)
			f.keys.register(key.keyType, key.pubKey, []string{kemType})
			dk := generateKemClientKey(t, kemType)
			fields := loginFieldsWithKem(t, key, f.challenge(t), kemType, dk.EncapsulationKey())
			status, raw := f.attempt(t, fields)
			if status != http.StatusOK {
				t.Fatalf("/auth status = %d, body = %s", status, raw)
			}
			finishLogin(t, f, dk, raw, "user="+LoginUserID(key.pubKey)+" provider="+pubkeyProvider)
		})
	}
}

// TestClassifyKemKeyAllGroups pins the actual-type judgement:
// a key generated for each group of the menu is judged to be
// of that group, and byte strings that are no group's key are
// judged to be of none.
func TestClassifyKemKeyAllGroups(t *testing.T) {
	for _, kemType := range allKemTypes {
		dk := generateKemClientKey(t, kemType)
		got, ok := classifyKemKey(dk.EncapsulationKey())
		if !ok || got != kemType {
			t.Fatalf("classifyKemKey(a %s key) = %q, %v; want %q, true", kemType, got, ok, kemType)
		}
	}
	// A bare ML-KEM-768 encapsulation key is no group's key:
	// the pure ML-KEM groups are not in the standard set this
	// system uses.
	bare, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := classifyKemKey(bare.EncapsulationKey().Bytes()); ok {
		t.Fatalf("classifyKemKey(a bare ML-KEM-768 key) = %q, true; want no type", got)
	}
	// A finite field value outside its group's range (here,
	// zero at the ffdhe2048 length) is not a key of the group.
	if got, ok := classifyKemKey(make([]byte, 256)); ok {
		t.Fatalf("classifyKemKey(256 zero bytes) = %q, true; want no type", got)
	}
	// Random bytes of a hybrid's length are not a hybrid key.
	random := make([]byte, HybridEncapsulationKeySize)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	if got, ok := classifyKemKey(random); ok {
		t.Fatalf("classifyKemKey(random hybrid-length bytes) = %q, true; want no type", got)
	}
	if got, ok := classifyKemKey(nil); ok {
		t.Fatalf("classifyKemKey(empty) = %q, true; want no type", got)
	}
}

// TestPubkeyLoginNegotiationRejections runs the negotiation
// rejection cases of the aligned menu: a declared type the
// presented key does not match, a group the registration does
// not list, a type this gateway does not support, and a
// presented value that is no key of its declared group. Every
// one must answer 401 and create no session.
func TestPubkeyLoginNegotiationRejections(t *testing.T) {
	setup := func(t *testing.T, kemTypes []string) (*pubkeyFixture, loginKeyMaterial) {
		f := newPubkeyFixture(t)
		key := ed25519LoginKey(t)
		f.keys.register(key.keyType, key.pubKey, kemTypes)
		return f, key
	}
	attempt := func(t *testing.T, kemTypes []string, declared string, presented kemClientKey) {
		t.Helper()
		f, key := setup(t, kemTypes)
		fields := loginFieldsWithKem(t, key, f.challenge(t), declared, presented.EncapsulationKey())
		status, raw := f.attempt(t, fields)
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, want 401, body = %s", status, raw)
		}
		if len(f.db.sessions) != 0 {
			t.Fatalf("a session was created for a refused login")
		}
	}
	both := []string{KemTypeSecp256r1, KemTypeX25519, KemTypeX25519MLKEM768, KemTypeSecP256r1MLKEM768, KemTypeFFDHE2048, KemTypeFFDHE3072}

	t.Run("declared secp256r1, presented x25519", func(t *testing.T) {
		attempt(t, both, KemTypeSecp256r1, generateKemClientKey(t, KemTypeX25519))
	})
	t.Run("declared x25519, presented secp256r1", func(t *testing.T) {
		attempt(t, both, KemTypeX25519, generateKemClientKey(t, KemTypeSecp256r1))
	})
	t.Run("declared SecP256r1MLKEM768, presented X25519MLKEM768", func(t *testing.T) {
		attempt(t, both, KemTypeSecP256r1MLKEM768, generateKemClientKey(t, KemTypeX25519MLKEM768))
	})
	t.Run("declared ffdhe3072, presented ffdhe2048", func(t *testing.T) {
		attempt(t, both, KemTypeFFDHE3072, generateKemClientKey(t, KemTypeFFDHE2048))
	})
	t.Run("group not in the registration", func(t *testing.T) {
		attempt(t, []string{KemTypeSecp256r1}, KemTypeX448, generateKemClientKey(t, KemTypeX448))
	})
	t.Run("unsupported type declared", func(t *testing.T) {
		attempt(t, []string{"MLKEM768"}, "MLKEM768", generateKemClientKey(t, KemTypeX25519MLKEM768))
	})
	t.Run("declared ffdhe2048, presented value out of range", func(t *testing.T) {
		f, key := setup(t, []string{KemTypeFFDHE2048})
		fields := loginFieldsWithKem(t, key, f.challenge(t), KemTypeFFDHE2048, make([]byte, 256))
		status, raw := f.attempt(t, fields)
		if status != http.StatusUnauthorized {
			t.Fatalf("/auth status = %d, want 401, body = %s", status, raw)
		}
		if len(f.db.sessions) != 0 {
			t.Fatalf("a session was created for a refused login")
		}
	})
}

// TestJWTLoginNegotiationGroups runs the JWT login form once
// per sampled group of the menu beyond the hybrid the form
// already carried: the issuer's registration lists the group,
// the token declares it and carries a key of it, and the
// session is established under the agreement's key. The
// negotiation facts ride in the token exactly as they ride in
// the field form, and the gateway judges them by the same
// rules.
func TestJWTLoginNegotiationGroups(t *testing.T) {
	for _, kemType := range []string{KemTypeSecp384r1, KemTypeX448, KemTypeSecP384r1MLKEM1024, KemTypeFFDHE2048} {
		t.Run(kemType, func(t *testing.T) {
			f := newPubkeyFixture(t)
			issuer := ed25519Issuer(t)
			f.keys.register(issuer.keyType, issuer.pubKey, []string{kemType})
			dk := generateKemClientKey(t, kemType)
			claims := map[string]any{
				"iss":     "https://issuer.example",
				"sub":     "user-123",
				"exp":     time.Now().Add(time.Hour).Unix(),
				"nonce":   f.challenge(t),
				"kemType": kemType,
				"kemKey":  b64urlBytes(dk.EncapsulationKey()),
			}
			token := issueToken(t, issuer, claims)
			status, raw := postToken(t, f.ts.URL, token, "application/jwt")
			if status != http.StatusOK {
				t.Fatalf("/auth status = %d, body = %s", status, raw)
			}
			finishLogin(t, f, dk, raw, "user=user-123 provider=https://issuer.example")
		})
	}
}

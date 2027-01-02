package oidckms

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Segment 48 acceptance legs for the creation-time
// signing algorithm (user rulings, 2026-12-18): every
// algorithm in the set runs the whole chain once — creation
// under the contract entry's TLS-standard name, the state row
// carrying that name, the discovery document listing exactly
// the corresponding JOSE name, the JWKS publishing the key in
// its key form, the minted token's header carrying the JOSE
// name, and the holder-side verifier (fakecloud_test.go)
// accepting the token against the published JWKS under the
// standard JOSE verification of that form. The default leg,
// the post-creation contract-change leg, the refusal legs,
// the legacy-row leg and the stored-document legs follow.

type algCase struct {
	tlsName string
	jose    string
	kty     string
	crv     string // EC cases
	coordLn int    // EC cases: one coordinate's byte length
	pubLen  int    // AKP case: the raw public key's byte length
}

var algCases = []algCase{
	{tlsName: "rsa_pkcs1_sha256", jose: "RS256", kty: "RSA"},
	{tlsName: "rsa_pkcs1_sha384", jose: "RS384", kty: "RSA"},
	{tlsName: "rsa_pkcs1_sha512", jose: "RS512", kty: "RSA"},
	{tlsName: "ecdsa_secp256r1_sha256", jose: "ES256", kty: "EC", crv: "P-256", coordLn: 32},
	{tlsName: "ecdsa_secp384r1_sha384", jose: "ES384", kty: "EC", crv: "P-384", coordLn: 48},
	{tlsName: "ecdsa_secp521r1_sha512", jose: "ES512", kty: "EC", crv: "P-521", coordLn: 66},
	{tlsName: "mldsa65", jose: "ML-DSA-65", kty: "AKP", pubLen: 1952},
}

func tokenHeader(t *testing.T, token string) (alg, kid string) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		t.Fatal(err)
	}
	return header.Alg, header.Kid
}

func TestAllSigningAlgorithmsFullChain(t *testing.T) {
	ctx := context.Background()
	for _, tc := range algCases {
		t.Run(tc.tlsName, func(t *testing.T) {
			rig := newTestRig(t)
			rig.algValue, rig.algSet = tc.tlsName, true
			rig.createKey(t)

			ks, err := rig.issuer.KeyState(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if ks.Algorithm != tc.tlsName {
				t.Fatalf("the state row's algorithm = %q, want the contract's TLS name %q", ks.Algorithm, tc.tlsName)
			}

			discovery, jwks, err := rig.issuer.Documents(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var disc discoveryDoc
			if err := json.Unmarshal(discovery, &disc); err != nil {
				t.Fatal(err)
			}
			if len(disc.IDTokenSigningAlgValuesSupported) != 1 || disc.IDTokenSigningAlgValuesSupported[0] != tc.jose {
				t.Fatalf("discovery signing algorithms = %v, want exactly [%s]", disc.IDTokenSigningAlgValuesSupported, tc.jose)
			}
			var set jwksDoc
			if err := json.Unmarshal(jwks, &set); err != nil {
				t.Fatal(err)
			}
			if len(set.Keys) != 1 {
				t.Fatalf("JWKS carries %d keys, want 1", len(set.Keys))
			}
			key := set.Keys[0]
			if key.Kty != tc.kty || key.Alg != tc.jose || key.Kid != ks.KID {
				t.Fatalf("JWKS key = kty %q alg %q kid %q, want kty %q alg %q kid %q", key.Kty, key.Alg, key.Kid, tc.kty, tc.jose, ks.KID)
			}
			switch tc.kty {
			case "RSA":
				if key.N == "" || key.E != "AQAB" || key.Crv != "" || key.X != "" || key.Y != "" || key.Pub != "" {
					t.Fatalf("RSA key form wrong: %+v", key)
				}
			case "EC":
				x, err := base64.RawURLEncoding.DecodeString(key.X)
				if err != nil {
					t.Fatal(err)
				}
				y, err := base64.RawURLEncoding.DecodeString(key.Y)
				if err != nil {
					t.Fatal(err)
				}
				if key.Crv != tc.crv || len(x) != tc.coordLn || len(y) != tc.coordLn || key.N != "" || key.E != "" || key.Pub != "" {
					t.Fatalf("EC key form wrong: crv %q, x %d bytes, y %d bytes, want crv %q and %d-byte coordinates", key.Crv, len(x), len(y), tc.crv, tc.coordLn)
				}
			case "AKP":
				pub, err := base64.RawURLEncoding.DecodeString(key.Pub)
				if err != nil {
					t.Fatal(err)
				}
				if len(pub) != tc.pubLen || key.N != "" || key.E != "" || key.Crv != "" || key.X != "" || key.Y != "" {
					t.Fatalf("AKP key form wrong: pub %d bytes, want %d (RFC 9964)", len(pub), tc.pubLen)
				}
			}

			// The registration material names the algorithm by
			// its TLS name and embeds the same documents.
			regBytes, err := rig.issuer.Registration(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var reg struct {
				Aliyun registrationSet `json:"aliyun"`
			}
			if err := json.Unmarshal(regBytes, &reg); err != nil {
				t.Fatal(err)
			}
			if reg.Aliyun.SigningKey.Algorithm != tc.tlsName || reg.Aliyun.Issuer.SigningAlgorithm != tc.tlsName {
				t.Fatalf("registration material names %q / %q, want the TLS name %q", reg.Aliyun.SigningKey.Algorithm, reg.Aliyun.Issuer.SigningAlgorithm, tc.tlsName)
			}
			var embeddedJWKS string
			for _, d := range reg.Aliyun.Documents {
				if d.Kind == "jwks" {
					embeddedJWKS = d.Content
				}
			}
			if embeddedJWKS != string(jwks) {
				t.Fatal("the registration material's JWKS is not the served JWKS")
			}

			tok, err := rig.issuer.Mint(ctx)
			if err != nil {
				t.Fatal(err)
			}
			alg, kid := tokenHeader(t, tok)
			if alg != tc.jose || kid != ks.KID {
				t.Fatalf("token header = alg %q kid %q, want alg %q kid %q", alg, kid, tc.jose, ks.KID)
			}
			if err := rig.verifier.verify(tok); err != nil {
				t.Fatalf("the holder-side verifier refused a %s token: %v", tc.jose, err)
			}
		})
	}
}

// The contract carries no signing algorithm entry: the
// creation uses the default, ecdsa_secp256r1_sha256 (user
// ruling, 2026-12-18), and the whole chain runs under it.
func TestDefaultAlgorithmWhenContractSilent(t *testing.T) {
	ctx := context.Background()
	rig := newTestRig(t)
	rig.algValue, rig.algSet = "", false
	rig.createKey(t)
	ks, err := rig.issuer.KeyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ks.Algorithm != DefaultSigningAlgorithm {
		t.Fatalf("algorithm = %q, want the default %q", ks.Algorithm, DefaultSigningAlgorithm)
	}
	_, jwks, err := rig.issuer.Documents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var set jwksDoc
	if err := json.Unmarshal(jwks, &set); err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 1 || set.Keys[0].Kty != "EC" || set.Keys[0].Crv != "P-256" || set.Keys[0].Alg != "ES256" {
		t.Fatalf("default key form = %+v, want one P-256 EC key under ES256", set.Keys)
	}
	tok, err := rig.issuer.Mint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if alg, _ := tokenHeader(t, tok); alg != "ES256" {
		t.Fatalf("token alg = %q, want ES256", alg)
	}
	if err := rig.verifier.verify(tok); err != nil {
		t.Fatalf("the holder-side verifier refused the default-algorithm token: %v", err)
	}
}

// A contract value that changes after creation moves nothing:
// the standing key, its algorithm and its documents stand,
// and the divergence is logged naming both algorithms and
// the standing rule.
func TestContractChangeAfterCreationDoesNotMoveKey(t *testing.T) {
	ctx := context.Background()
	rig := newTestRig(t)
	rig.algValue, rig.algSet = "ecdsa_secp384r1_sha384", true
	rig.createKey(t)
	kid := mustKID(t, rig)
	discBefore, jwksBefore, err := rig.issuer.Documents(ctx)
	if err != nil {
		t.Fatal(err)
	}

	rig.algValue = "rsa_pkcs1_sha256"
	rig.logs = nil
	if err := rig.km.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if got := mustKID(t, rig); got != kid {
		t.Fatalf("the key changed after a contract change: %s -> %s", kid, got)
	}
	ks, err := rig.issuer.KeyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ks.Algorithm != "ecdsa_secp384r1_sha384" {
		t.Fatalf("the standing algorithm = %q, want the created ecdsa_secp384r1_sha384", ks.Algorithm)
	}
	discAfter, jwksAfter, err := rig.issuer.Documents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(discBefore, discAfter) || !bytes.Equal(jwksBefore, jwksAfter) {
		t.Fatal("the documents changed after a contract change")
	}
	joined := strings.Join(rig.logs, "\n")
	if !strings.Contains(joined, "rsa_pkcs1_sha256") || !strings.Contains(joined, "ecdsa_secp384r1_sha384") || !strings.Contains(joined, "state row governs") {
		t.Fatalf("no log line records the divergence and the standing rule; logs: %q", joined)
	}
}

// A value outside the set — a JOSE name included — is refused
// by name, with the expected TLS set named, and creates
// nothing.
func TestInvalidSigningAlgorithmRefused(t *testing.T) {
	ctx := context.Background()
	for _, bad := range []string{"RS256", "ES384", "ML-DSA-65", "ed25519", "PS256"} {
		rig := newTestRig(t)
		rig.algValue, rig.algSet = bad, true
		err := rig.km.Step(ctx)
		if err == nil {
			t.Fatalf("source %q: the step created or accepted; want a refusal", bad)
		}
		if !strings.Contains(err.Error(), bad) || !strings.Contains(err.Error(), "ecdsa_secp256r1_sha256") || !strings.Contains(err.Error(), "mldsa65") {
			t.Fatalf("source %q: refusal %q does not name the value and the expected set", bad, err)
		}
		ks, kerr := rig.issuer.KeyState(ctx)
		if kerr != nil {
			t.Fatal(kerr)
		}
		if ks.Exists {
			t.Fatalf("source %q: a key was created under a refused value", bad)
		}
	}
	// The issuer refuses the same way when called directly.
	rig := newTestRig(t)
	if _, err := rig.issuer.CreateKey(ctx, "RS256", ""); err == nil || !strings.Contains(err.Error(), "rsa_pkcs1_sha256") {
		t.Fatalf("CreateKey with a JOSE name: err = %v, want a refusal naming the expected set", err)
	}
}

// A state row written before Segment 48 — an RSA key, no
// algorithm, no stored documents — loads and works: the
// algorithm reads as rsa_pkcs1_sha256, the documents are
// recovered from the key (RS256 discovery, RSA JWKS), tokens
// mint and verify, and no read writes anything back.
func TestLegacyRSAStateRow(t *testing.T) {
	ctx := context.Background()
	rig := newTestRig(t)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := specFor(legacySigningAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	legacy := &issuerState{Version: 1, Key: issuerKey{
		KID:        spec.thumbprint(key.Public()),
		PrivateKey: base64.StdEncoding.EncodeToString(der),
		CreatedAt:  rig.now.Unix(),
	}}
	enc, err := encodeIssuerState(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.store.CreateIssuerKey(ctx, enc); err != nil {
		t.Fatal(err)
	}
	rowBefore := rig.db.issuerKey

	ks, err := rig.issuer.KeyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !ks.Exists || ks.Algorithm != "rsa_pkcs1_sha256" || ks.KID != legacy.Key.KID {
		t.Fatalf("legacy key state = %+v, want the RSA key read as rsa_pkcs1_sha256", ks)
	}
	discovery, jwks, err := rig.issuer.Documents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var disc discoveryDoc
	if err := json.Unmarshal(discovery, &disc); err != nil {
		t.Fatal(err)
	}
	if len(disc.IDTokenSigningAlgValuesSupported) != 1 || disc.IDTokenSigningAlgValuesSupported[0] != "RS256" {
		t.Fatalf("legacy discovery algorithms = %v, want [RS256]", disc.IDTokenSigningAlgValuesSupported)
	}
	var set jwksDoc
	if err := json.Unmarshal(jwks, &set); err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 1 || set.Keys[0].Kty != "RSA" || set.Keys[0].Alg != "RS256" || set.Keys[0].Kid != legacy.Key.KID {
		t.Fatalf("legacy JWKS = %+v, want the one RSA key under RS256", set.Keys)
	}
	if _, err := rig.issuer.PublishArtifacts(ctx); err != nil {
		t.Fatal(err)
	}
	rig.hosting.publishFromDir(t, rig.cfg.PublishDir)
	tok, err := rig.issuer.Mint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if alg, _ := tokenHeader(t, tok); alg != "RS256" {
		t.Fatalf("legacy token alg = %q, want RS256", alg)
	}
	if err := rig.verifier.verify(tok); err != nil {
		t.Fatalf("the holder-side verifier refused a legacy-row token: %v", err)
	}
	if rig.db.issuerKey != rowBefore {
		t.Fatal("a read path wrote the state row back; recovery must not store anything")
	}
}

// The documents are generated once, at creation, and stored:
// after a restart the three outlets serve the stored bytes,
// and bytes planted in the stored documents are what the
// outlets serve — proof the serving path returns the stored
// document rather than a fresh render.
func TestStoredDocumentsServedVerbatim(t *testing.T) {
	ctx := context.Background()
	rig := newTestRig(t)
	rig.algValue, rig.algSet = "ecdsa_secp256r1_sha256", true
	rig.createKey(t)
	discAtCreation, jwksAtCreation, err := rig.issuer.Documents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	regAtCreation, err := rig.issuer.Registration(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Restart: a fresh issuer over the same store serves the
	// creation-time bytes on every outlet.
	fresh := NewIssuer(rig.cfg, rig.store)
	fresh.Now = rig.issuer.Now
	disc, jwks, err := fresh.Documents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(disc, discAtCreation) || !bytes.Equal(jwks, jwksAtCreation) {
		t.Fatal("after a restart the documents differ from creation time")
	}
	reg, err := fresh.Registration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reg, regAtCreation) {
		t.Fatal("after a restart the registration document differs from creation time")
	}

	// Plant sentinel bytes in the stored documents: the
	// outlets must serve the sentinels, because they serve
	// the stored document and never render.
	st, err := decodeIssuerState(rig.db.issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	if st.Documents == nil {
		t.Fatal("the created state carries no stored documents")
	}
	st.Documents.JWKS = `{"keys":["sentinel-jwks"]}`
	st.Documents.Discovery = `{"sentinel":"discovery"}`
	st.Documents.RegistrationFull = `{"sentinel":"registration"}`
	enc, err := encodeIssuerState(st)
	if err != nil {
		t.Fatal(err)
	}
	rig.db.mu.Lock()
	rig.db.issuerKey = enc
	rig.db.mu.Unlock()
	rowBefore := rig.db.issuerKey

	fresh2 := NewIssuer(rig.cfg, rig.store)
	fresh2.Now = rig.issuer.Now
	disc, jwks, err = fresh2.Documents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(jwks) != `{"keys":["sentinel-jwks"]}` || string(disc) != `{"sentinel":"discovery"}` {
		t.Fatalf("the outlets did not serve the stored bytes: jwks %s, discovery %s", jwks, disc)
	}
	reg, err = fresh2.Registration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(reg) != `{"sentinel":"registration"}` {
		t.Fatalf("the registration outlet did not serve the stored bytes: %s", reg)
	}
	if rig.db.issuerKey != rowBefore {
		t.Fatal("a read path rewrote the state row")
	}
}

// The publish directory's copies are recoverable from the
// standing key: delete the directory, restart, and the files
// are restored byte-identical with the key untouched (user
// ruling, 2026-12-18: restoration from the existing key is
// recovery, not generation, and never produces a new key).
func TestPublishDirectoryRecovery(t *testing.T) {
	ctx := context.Background()
	rig := newTestRig(t)
	rig.createKey(t)
	kid := mustKID(t, rig)
	rowBefore := rig.db.issuerKey

	files := []string{
		AliyunRegistrationFile, AWSRegistrationFile,
		AliyunDiscoveryFile, AliyunJWKSFile,
		AWSDiscoveryFile, AWSJWKSFile,
		AliyunCSRFile, AWSCSRFile,
	}
	before := map[string][]byte{}
	for _, name := range files {
		b, err := os.ReadFile(filepath.Join(rig.cfg.PublishDir, name))
		if err != nil {
			t.Fatal(err)
		}
		before[name] = b
	}
	if err := os.RemoveAll(rig.cfg.PublishDir); err != nil {
		t.Fatal(err)
	}

	fresh := NewIssuer(rig.cfg, rig.store)
	fresh.Now = rig.issuer.Now
	written, err := fresh.PublishArtifacts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != len(files) {
		t.Fatalf("restored %d files, want %d", len(written), len(files))
	}
	for _, name := range files {
		b, err := os.ReadFile(filepath.Join(rig.cfg.PublishDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b, before[name]) {
			t.Fatalf("restored %s differs from the original bytes", name)
		}
	}
	ks, err := fresh.KeyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ks.KID != kid || rig.db.issuerKey != rowBefore {
		t.Fatal("the recovery changed the key or the state row")
	}
	// With key and documents in place, a further pass writes
	// nothing.
	written, err = fresh.PublishArtifacts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 0 {
		t.Fatalf("a steady-state pass rewrote %v, want no writes", written)
	}
}

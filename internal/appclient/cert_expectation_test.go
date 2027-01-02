package appclient_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

// certSourceRegistry is a registry whose contract side
// carries an OIDC issuer certificate information set (or
// fails to read one), over a memory measurement registry.
type certSourceRegistry struct {
	inner   *registry.MemoryRegistry
	set     map[[32]byte]ratls.IssuerCertPair
	present bool
	err     error
	reads   int
}

func (c *certSourceRegistry) NodeMeasurements(ctx context.Context) ([][32]byte, error) {
	return c.inner.NodeMeasurements(ctx)
}

func (c *certSourceRegistry) UpgradePairs(ctx context.Context) (map[[32]byte][32]byte, error) {
	return c.inner.UpgradePairs(ctx)
}

func (c *certSourceRegistry) OIDCIssuerCert(context.Context) (map[[32]byte]ratls.IssuerCertPair, bool, error) {
	c.reads++
	return c.set, c.present, c.err
}

func mustPKIX(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// pairSetOf builds the record set a bundle stands for:
// the one pair its information forms.
func pairSetOf(t *testing.T, certs ...*x509.Certificate) map[[32]byte]ratls.IssuerCertPair {
	t.Helper()
	pair, err := ratls.IssuerCertInfoFromBundle(certs)
	if err != nil {
		t.Fatal(err)
	}
	return map[[32]byte]ratls.IssuerCertPair{pair.Cert.Fingerprint: pair}
}

func ecJWKS(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	size := (pub.Curve.Params().BitSize + 7) / 8
	x := make([]byte, size)
	y := make([]byte, size)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	crv := pub.Curve.Params().Name
	return []byte(fmt.Sprintf(`{"keys":[{"kty":"EC","use":"sig","kid":"k1","alg":"ES256","crv":%q,"x":%q,"y":%q}]}`,
		crv,
		base64.RawURLEncoding.EncodeToString(x),
		base64.RawURLEncoding.EncodeToString(y)))
}

func issueCertFor(t *testing.T, pub any, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "rig ca"},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "cluster issuer"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// TestCertExpectationCacheStates pins T7 of round
// 39:214x's test matrix in the corrected shape of the
// round's Item 9: the builder's states over the contract
// read channel — the record set carried whole, as
// recorded (which of its pairs stand in force for the key
// is the verifier's judgement on the same record, pinned
// in internal/ratls), the absent entry, the no-key state,
// the failure forms, and the cache's TTL behaviour — plus
// the JWKS key families below.
func TestCertExpectationCacheStates(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := ecJWKS(t, &key.PublicKey)
	source := func(context.Context) ([]byte, error) { return jwks, nil }
	mem := &registry.MemoryRegistry{}
	recorded := issueCertFor(t, key.Public(), now.Add(-time.Hour), now.Add(24*time.Hour))

	// Recorded: the expectation carries the pair under
	// the recorded certificate's fingerprint, with the
	// JWKS key.
	reg := &certSourceRegistry{inner: mem, set: pairSetOf(t, recorded), present: true}
	cache := appclient.NewCertExpectationCache(reg, source)
	cache.Now = func() time.Time { return now }
	exp, has, err := cache.Expectation(ctx)
	if err != nil || !has {
		t.Fatalf("expectation: has=%v err=%v", has, err)
	}
	fp := ratls.CertificateFingerprint(recorded)
	pair, ok := exp.Pairs[fp]
	if !ok || len(exp.Pairs) != 1 {
		t.Fatalf("the expectation carries %d pairs, want the recorded one", len(exp.Pairs))
	}
	if pair.Cert.Fingerprint != fp || !bytes.Equal(pair.Cert.PublicKeyDER, mustPKIX(t, key.Public())) {
		t.Fatal("the carried pair is not the recorded certificate's information")
	}
	thumb, err := ratls.KeyThumbprintOf(exp.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	wantThumb, err := ratls.KeyThumbprintOf(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if thumb != wantThumb {
		t.Fatal("the expectation's key is not the JWKS key")
	}
	// Cache: a second read inside the TTL does not re-read
	// the contract entry.
	if _, _, err := cache.Expectation(ctx); err != nil {
		t.Fatal(err)
	}
	if reg.reads != 1 {
		t.Fatalf("the contract entry was read %d times inside the TTL, want 1", reg.reads)
	}

	// Absent entry: the un-certified expectation.
	reg2 := &certSourceRegistry{inner: mem, present: false}
	cache2 := appclient.NewCertExpectationCache(reg2, source)
	cache2.Now = func() time.Time { return now }
	exp, has, err = cache2.Expectation(ctx)
	if err != nil || !has || len(exp.Pairs) != 0 {
		t.Fatalf("absent entry: exp=%+v has=%v err=%v", exp, has, err)
	}

	// An expired record is carried as recorded: the
	// builder caches the contract's record, and the
	// pair's force is judged by the verifier, not here.
	expired := issueCertFor(t, key.Public(), now.Add(-48*time.Hour), now.Add(-time.Hour))
	reg3 := &certSourceRegistry{inner: mem, set: pairSetOf(t, expired), present: true}
	cache3 := appclient.NewCertExpectationCache(reg3, source)
	cache3.Now = func() time.Time { return now }
	exp, has, err = cache3.Expectation(ctx)
	if err != nil || !has {
		t.Fatalf("expired record: has=%v err=%v", has, err)
	}
	if _, ok := exp.Pairs[ratls.CertificateFingerprint(expired)]; !ok {
		t.Fatal("the expired record's pair was not carried")
	}

	// A record issued for another key is carried the same
	// way, under its own certificate's fingerprint.
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	foreign := issueCertFor(t, otherKey.Public(), now.Add(-time.Hour), now.Add(24*time.Hour))
	reg4 := &certSourceRegistry{inner: mem, set: pairSetOf(t, foreign), present: true}
	cache4 := appclient.NewCertExpectationCache(reg4, source)
	cache4.Now = func() time.Time { return now }
	exp, has, err = cache4.Expectation(ctx)
	if err != nil || !has {
		t.Fatalf("foreign record: has=%v err=%v", has, err)
	}
	fpair, ok := exp.Pairs[ratls.CertificateFingerprint(foreign)]
	if !ok || !bytes.Equal(fpair.Cert.PublicKeyDER, mustPKIX(t, otherKey.Public())) {
		t.Fatal("the foreign record's pair was not carried as recorded")
	}

	// A registry read failure is an error, not an absence.
	reg5 := &certSourceRegistry{inner: mem, err: errors.New("contract read failed")}
	cache5 := appclient.NewCertExpectationCache(reg5, source)
	if _, _, err := cache5.Expectation(ctx); err == nil {
		t.Fatal("a failed contract read built an expectation")
	}

	// No key in the JWKS: no expectation, no error.
	emptySource := func(context.Context) ([]byte, error) { return []byte(`{"keys":[]}`), nil }
	cache6 := appclient.NewCertExpectationCache(reg, emptySource)
	if _, has, err := cache6.Expectation(ctx); err != nil || has {
		t.Fatalf("empty JWKS: has=%v err=%v", has, err)
	}

	// A malformed JWKS is an error.
	badSource := func(context.Context) ([]byte, error) { return []byte(`{"keys":[{"kty":"OKP"}]}`), nil }
	cache7 := appclient.NewCertExpectationCache(reg, badSource)
	if _, _, err := cache7.Expectation(ctx); err == nil {
		t.Fatal("a malformed JWKS built an expectation")
	}
}

// TestParseJWKSClusterKeyFamilies pins the JWKS parser over
// the key families the issuer creates: EC, RSA and AKP
// (ML-DSA-65).
func TestParseJWKSClusterKeyFamilies(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := appclient.ParseJWKSClusterKey(ecJWKS(t, &ecKey.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	gotEC, ok := pub.(*ecdsa.PublicKey)
	if !ok || gotEC.X.Cmp(ecKey.X) != 0 || gotEC.Y.Cmp(ecKey.Y) != 0 {
		t.Fatal("the EC key did not round-trip")
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaJWKS := []byte(fmt.Sprintf(`{"keys":[{"kty":"RSA","use":"sig","kid":"k1","alg":"RS256","n":%q,"e":%q}]}`,
		base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
		base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes())))
	pub, err = appclient.ParseJWKSClusterKey(rsaJWKS)
	if err != nil {
		t.Fatal(err)
	}
	gotRSA, ok := pub.(*rsa.PublicKey)
	if !ok || gotRSA.N.Cmp(rsaKey.N) != 0 || gotRSA.E != rsaKey.E {
		t.Fatal("the RSA key did not round-trip")
	}

	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	mlPub := mlKey.Public().(*mldsa.PublicKey)
	akpJWKS := []byte(fmt.Sprintf(`{"keys":[{"kty":"AKP","use":"sig","kid":"k1","alg":"ML-DSA-65","pub":%q}]}`,
		base64.RawURLEncoding.EncodeToString(mlPub.Bytes())))
	pub, err = appclient.ParseJWKSClusterKey(akpJWKS)
	if err != nil {
		t.Fatal(err)
	}
	gotML, ok := pub.(*mldsa.PublicKey)
	if !ok || !gotML.Equal(mlPub) {
		t.Fatal("the ML-DSA key did not round-trip")
	}
}

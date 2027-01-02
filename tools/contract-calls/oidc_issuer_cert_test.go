package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

// TestOIDCIssuerCertRecord pins T8 of round 39:214x's
// test matrix in the corrected shape of the round's
// Item 9: the --oidc-issuer-cert flow records only the
// information pair extracted from the bundle, keyed by
// the certificate's fingerprint — never the bundle
// itself; pairs compose over the record's standing value
// and coexist; a pair is deleted by its fingerprint with
// the other pair standing untouched; and the composed
// value lands in the setup setConfig entries under
// ratls.config.oidcIssuerCert.
func TestOIDCIssuerCertRecord(t *testing.T) {
	now := time.Now()
	mkCert := func(cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, pub any) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(randInt63(t)),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			IsCA:                  true,
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
		}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		if pub == nil {
			pub = key.Public()
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	clusterKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootA, rootAKey := mkCert("root a", nil, nil, nil)
	rootB, rootBKey := mkCert("root b", nil, nil, nil)
	issuedA, _ := mkCert("cluster issuer", rootA, rootAKey, clusterKey.Public())
	issuedB, _ := mkCert("cluster issuer", rootB, rootBKey, clusterKey.Public())

	bundlePEM := func(certs ...*x509.Certificate) string {
		var buf bytes.Buffer
		for _, c := range certs {
			if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
				t.Fatal(err)
			}
		}
		return buf.String()
	}
	parse := func(value []byte) map[[32]byte]ratls.IssuerCertPair {
		set, err := registry.ParseOIDCIssuerCert(value)
		if err != nil {
			t.Fatal(err)
		}
		return set
	}

	// One bundle in: one pair, keyed by the issued
	// certificate's fingerprint, carrying its root's
	// information; the value holds no certificate body.
	valueA, err := issuerCertRecordValue("", bundlePEM(issuedA, rootA), "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(valueA), "BEGIN CERTIFICATE") {
		t.Fatal("the record value carries a certificate body")
	}
	setA := parse(valueA)
	fpA := ratls.CertificateFingerprint(issuedA)
	pairA, ok := setA[fpA]
	if !ok || len(setA) != 1 {
		t.Fatalf("the composed set carries %d pairs, want the one under %x", len(setA), fpA)
	}
	if pairA.Root == nil || pairA.Root.Fingerprint != ratls.CertificateFingerprint(rootA) {
		t.Fatal("the pair does not carry its root's information")
	}
	der, err := x509.MarshalPKIXPublicKey(clusterKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pairA.Cert.PublicKeyDER, der) {
		t.Fatal("the pair does not carry the certified public key")
	}

	// The composed value lands in the setup entries exact.
	chainID := big.NewInt(1)
	entries, err := setupEntries("", chainID, "", "", "", "", "", "", string(valueA), "", "")
	if err != nil {
		t.Fatal(err)
	}
	var found []byte
	for _, e := range entries {
		if e.name == "ratls.config.oidcIssuerCert" {
			found = e.value
		}
	}
	if !bytes.Equal(found, valueA) {
		t.Fatal("the oidcIssuerCert entry is not the composed record value")
	}

	// A second pair composes over the standing value: two
	// pairs coexist.
	valueAB, err := issuerCertRecordValue(string(valueA), bundlePEM(issuedB, rootB), "")
	if err != nil {
		t.Fatal(err)
	}
	setAB := parse(valueAB)
	fpB := ratls.CertificateFingerprint(issuedB)
	if len(setAB) != 2 {
		t.Fatalf("the composed set carries %d pairs, want 2", len(setAB))
	}
	if _, ok := setAB[fpA]; !ok {
		t.Fatal("the first pair did not survive the second composition")
	}
	pairB, ok := setAB[fpB]
	if !ok || pairB.Root == nil || pairB.Root.Fingerprint != ratls.CertificateFingerprint(rootB) {
		t.Fatal("the second pair does not stand with its root")
	}

	// Deletion by fingerprint: pair A goes, pair B stands
	// untouched, field for field.
	valueB, err := issuerCertRecordValue(string(valueAB), "", hex.EncodeToString(fpA[:]))
	if err != nil {
		t.Fatal(err)
	}
	setB := parse(valueB)
	if len(setB) != 1 {
		t.Fatalf("after the deletion the set carries %d pairs, want 1", len(setB))
	}
	gotB, ok := setB[fpB]
	if !ok {
		t.Fatal("the deletion removed the wrong pair")
	}
	sameInfo := func(a, b ratls.IssuerCertInfo) bool {
		return a.Fingerprint == b.Fingerprint &&
			bytes.Equal(a.PublicKeyDER, b.PublicKeyDER) &&
			a.NotBefore.Equal(b.NotBefore) && a.NotAfter.Equal(b.NotAfter)
	}
	if !sameInfo(gotB.Cert, pairB.Cert) || !sameInfo(*gotB.Root, *pairB.Root) {
		t.Fatal("the standing pair changed under the deletion")
	}

	// Deleting a fingerprint the record does not carry is
	// refused; so are a malformed bundle and a malformed
	// base.
	if _, err := issuerCertRecordValue(string(valueB), "", hex.EncodeToString(fpA[:])); err == nil {
		t.Fatal("a deletion of an absent pair was accepted")
	}
	if _, err := issuerCertRecordValue("", "not a pem bundle", ""); err == nil {
		t.Fatal("a malformed bundle was accepted")
	}
	if _, err := issuerCertRecordValue("not a record", "", ""); err == nil {
		t.Fatal("a malformed record base was accepted")
	}

	// No inputs: no entry.
	entries, err = setupEntries("", chainID, "", "", "", "", "", "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.name == "ratls.config.oidcIssuerCert" {
			t.Fatal("an empty input wrote the oidcIssuerCert entry")
		}
	}
}

func randInt63(t *testing.T) int64 {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 60))
	if err != nil {
		t.Fatal(err)
	}
	return n.Int64() + 1
}

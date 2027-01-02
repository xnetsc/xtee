package registry

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/ratls"
)

// TestParseOIDCIssuerCertForms pins the corrected T4 of
// round 39:214x's test matrix: the
// ratls.config.oidcIssuerCert entry is a set of
// certificate information pairs keyed by certificate
// fingerprint — one pair (the issued certificate's
// information with its root's), several pairs coexisting
// — encoding and parsing round-trips whole, and the
// malformed forms are refused by name. No certificate
// body is ever in the value.
func TestParseOIDCIssuerCertForms(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	mk := func(cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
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
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	root, rootKey := mk("root", nil, nil)
	inter, interKey := mk("intermediate", root, rootKey)
	issued, _ := mk("issued", inter, interKey)
	issued2, _ := mk("issued-2", root, rootKey)

	pairOf := func(certs ...*x509.Certificate) ratls.IssuerCertPair {
		pair, err := ratls.IssuerCertInfoFromBundle(certs)
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}
	setOf := func(pairs ...ratls.IssuerCertPair) map[[32]byte]ratls.IssuerCertPair {
		set := make(map[[32]byte]ratls.IssuerCertPair, len(pairs))
		for _, p := range pairs {
			set[p.Cert.Fingerprint] = p
		}
		return set
	}
	sameInfo := func(a, b ratls.IssuerCertInfo) bool {
		return a.Fingerprint == b.Fingerprint &&
			bytes.Equal(a.PublicKeyDER, b.PublicKeyDER) &&
			a.NotBefore.Equal(b.NotBefore) && a.NotAfter.Equal(b.NotAfter)
	}
	sameSet := func(a, b map[[32]byte]ratls.IssuerCertPair) bool {
		if len(a) != len(b) {
			return false
		}
		for fp, pa := range a {
			pb, ok := b[fp]
			if !ok || !sameInfo(pa.Cert, pb.Cert) || (pa.Root == nil) != (pb.Root == nil) {
				return false
			}
			if pa.Root != nil && !sameInfo(*pa.Root, *pb.Root) {
				return false
			}
		}
		return true
	}

	// The pair forms: issued alone (no root recorded),
	// issued with its chain and root, and two pairs
	// coexisting in one set.
	for name, set := range map[string]map[[32]byte]ratls.IssuerCertPair{
		"one pair, no root":   setOf(pairOf(issued)),
		"one pair, with root": setOf(pairOf(issued, inter, root)),
		"two pairs":           setOf(pairOf(issued, inter, root), pairOf(issued2, root)),
		"empty set":           {},
	} {
		value, err := EncodeOIDCIssuerCert(set)
		if err != nil {
			t.Fatalf("%s: encode: %v", name, err)
		}
		if strings.Contains(string(value), "CERTIFICATE") {
			t.Fatalf("%s: the encoded value carries certificate material", name)
		}
		got, err := ParseOIDCIssuerCert(value)
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		if !sameSet(got, set) {
			t.Fatalf("%s: the set did not round-trip", name)
		}
		// One set has one encoding.
		again, err := EncodeOIDCIssuerCert(got)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(again, value) {
			t.Fatalf("%s: the encoding is not stable", name)
		}
	}

	// The root a pair records is the bundle's root: its
	// fingerprint is the root certificate's.
	pair := pairOf(issued, inter, root)
	if pair.Root == nil || pair.Root.Fingerprint != ratls.CertificateFingerprint(root) {
		t.Fatal("the pair does not record the bundle's root")
	}
	if got := pairOf(issued, inter); got.Root != nil {
		t.Fatal("a bundle without a self-signed top recorded a root")
	}

	// Malformed forms are refused.
	good, err := EncodeOIDCIssuerCert(setOf(pair))
	if err != nil {
		t.Fatal(err)
	}
	fpHex := hex.EncodeToString(pair.Cert.Fingerprint[:])
	for name, in := range map[string][]byte{
		"empty":        {},
		"not JSON":     []byte("hello"),
		"a PEM bundle": []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
		"key not hex":  []byte(`{"zz":{}}`),
		"trailing":     append(append([]byte{}, good...), []byte(" {}")...),
		"wrong key":    []byte(strings.Replace(string(good), fpHex, strings.Repeat("0", 64), 1)),
		"unknown field": []byte(strings.Replace(string(good),
			`"pub"`, `"bogus":1,"pub"`, 1)),
	} {
		if _, err := ParseOIDCIssuerCert(in); err == nil {
			t.Fatalf("%s: parsed without error, want a refusal", name)
		}
	}

	// The adopted record round trip: items -> record ->
	// items carries the set whole, as its record text.
	it := &configItems{}
	set := setOf(pairOf(issued, inter, root), pairOf(issued2, root))
	value, err := EncodeOIDCIssuerCert(set)
	if err != nil {
		t.Fatal(err)
	}
	it.oidcIssuerCert, it.oidcIssuerCertRaw, it.oidcIssuerCertSet = set, value, true
	cfg := &ResolvedConfig{}
	it.applyTo(cfg)
	if !cfg.HasOIDCIssuerCert || cfg.OIDCIssuerCert != string(value) {
		t.Fatal("the adopted record does not carry the information set")
	}
	if strings.Contains(cfg.OIDCIssuerCert, "BEGIN CERTIFICATE") {
		t.Fatal("the adopted record carries a certificate body")
	}
	back := itemsFromRecord(cfg)
	if !back.oidcIssuerCertSet || !sameSet(back.oidcIssuerCert, set) {
		t.Fatal("the record's information set did not reconstruct")
	}
}

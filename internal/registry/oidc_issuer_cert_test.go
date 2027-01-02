package registry

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// TestParseOIDCIssuerCertForms pins T4 of round 39:214x's
// test matrix: the bundle forms of the
// ratls.config.oidcIssuerCert entry — the issued
// certificate alone, with an intermediate, with the full
// chain and root — parse in bundle order, and the malformed
// forms are refused by name.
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

	bundle := func(certs ...*x509.Certificate) []byte {
		var buf bytes.Buffer
		for _, c := range certs {
			if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
				t.Fatal(err)
			}
		}
		return buf.Bytes()
	}

	for name, in := range map[string][]*x509.Certificate{
		"issued alone":            {issued},
		"issued + intermediate":   {issued, inter},
		"issued + chain + root":   {issued, inter, root},
		"issued + root (skipped)": {issued, root},
	} {
		got, err := ParseOIDCIssuerCert(bundle(in...))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != len(in) {
			t.Fatalf("%s: parsed %d certificates, want %d", name, len(got), len(in))
		}
		for i := range in {
			if !got[i].Equal(in[i]) {
				t.Fatalf("%s: certificate %d is not the bundle's", name, i)
			}
		}
	}

	for name, in := range map[string][]byte{
		"empty":              {},
		"not PEM":            []byte("hello"),
		"a CSR block":        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte{1, 2, 3}}),
		"a key block":        pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		"garbage cert block": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
		"trailing content":   append(bundle(issued), []byte("junk")...),
	} {
		if _, err := ParseOIDCIssuerCert(in); err == nil {
			t.Fatalf("%s: parsed without error, want a refusal", name)
		}
	}

	// The adopted record round trip: items -> record ->
	// items carries the bundle whole.
	it := &configItems{}
	certs, err := ParseOIDCIssuerCert(bundle(issued, inter, root))
	if err != nil {
		t.Fatal(err)
	}
	it.oidcIssuerCert, it.oidcIssuerCertRaw, it.oidcIssuerCertSet = certs, bundle(issued, inter, root), true
	cfg := &ResolvedConfig{}
	it.applyTo(cfg)
	if !cfg.HasOIDCIssuerCert || cfg.OIDCIssuerCert != string(bundle(issued, inter, root)) {
		t.Fatal("the adopted record does not carry the bundle")
	}
	back := itemsFromRecord(cfg)
	if !back.oidcIssuerCertSet || len(back.oidcIssuerCert) != 3 {
		t.Fatal("the record's bundle did not reconstruct")
	}
	if !strings.Contains(cfg.OIDCIssuerCert, "BEGIN CERTIFICATE") {
		t.Fatal("the record's bundle is not the PEM text")
	}
}

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// TestSetupEntriesOIDCIssuerCert pins T8 of round
// 39:214x's test matrix: a supplied issuer certificate
// bundle lands in the setup setConfig entries under
// ratls.config.oidcIssuerCert with the file's bytes exact;
// a malformed bundle is refused by the tool; an empty input
// writes no entry.
func TestSetupEntriesOIDCIssuerCert(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "rig root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	bundlePEM := buf.String()

	chainID := big.NewInt(1)
	entries, err := setupEntries("", chainID, "", "", "", "", "", "", bundlePEM, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var found []byte
	for _, e := range entries {
		if e.name == "ratls.config.oidcIssuerCert" {
			found = e.value
		}
	}
	if string(found) != bundlePEM {
		t.Fatalf("the oidcIssuerCert entry = %q, want the bundle's exact bytes", found)
	}

	if _, err := setupEntries("", chainID, "", "", "", "", "", "", "not a pem bundle", "", ""); err == nil {
		t.Fatal("a malformed bundle was accepted")
	}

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

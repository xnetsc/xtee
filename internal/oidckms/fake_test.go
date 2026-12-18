package oidckms

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDB is an in-memory model of the state table behind the
// appgw.DBClient interface. It applies the store's statements
// by shape, atomically under a mutex, so the conditional
// guard on the empty issuer_key behaves exactly as
// Raft-serialised writes against the real table do.
type fakeDB struct {
	mu        sync.Mutex
	hasRow    bool
	issuerKey string
}

func (f *fakeDB) Execute(_ context.Context, sql string, params ...any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.HasPrefix(sql, "CREATE TABLE"):
		return nil
	case strings.HasPrefix(sql, "INSERT OR IGNORE"):
		f.hasRow = true
		return nil
	case strings.Contains(sql, "SET issuer_key = ?") && strings.Contains(sql, "issuer_key = ''"):
		if f.issuerKey == "" {
			f.issuerKey = params[0].(string)
		}
		return nil
	case strings.Contains(sql, "SET issuer_key = ?"):
		f.issuerKey = params[0].(string)
		return nil
	default:
		return errUnexpectedSQL(sql)
	}
}

func (f *fakeDB) ExecuteMany(_ context.Context, _ [][]any) error {
	return errUnexpectedSQL("ExecuteMany")
}

func (f *fakeDB) Query(_ context.Context, sql string, _ ...any) ([]string, [][]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasPrefix(sql, "SELECT issuer_key FROM") {
		return nil, nil, errUnexpectedSQL(sql)
	}
	if !f.hasRow {
		return []string{"issuer_key"}, nil, nil
	}
	return []string{"issuer_key"}, [][]any{{f.issuerKey}}, nil
}

type sqlError string

func errUnexpectedSQL(s string) error { return sqlError(s) }
func (e sqlError) Error() string      { return "fakeDB: unexpected SQL: " + string(e) }

// testConfig returns a complete feature configuration pointed
// at the given publish directory.
func testConfig(publishDir string) *Config {
	return &Config{
		IssuerURL:    "https://issuer.example.test/oidc",
		ClientID:     "ratls-node-client",
		Subject:      "ratls-node-cluster",
		ProviderARN:  "acs:ram::123456789012:oidc-provider/ratls-node",
		RoleARN:      "acs:ram::123456789012:role/ratls-node-kms",
		TLSChainFile: "",
		PublishDir:   publishDir,
	}
}

func testStore(db *fakeDB) *Store {
	return &Store{DB: db}
}

// testChain builds a three-certificate chain (leaf,
// intermediate, self-signed root) and writes it, leaf first,
// as a PEM file in dir, returning the loaded chain and the
// certificates.
func testChain(t *testing.T, dir string) (*TLSChain, []*x509.Certificate) {
	t.Helper()
	mk := func(cn string, isCA bool, parent *x509.Certificate, parentKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(time.Now().UnixNano()),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			IsCA:                  isCA,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageDigitalSignature,
		}
		if isCA {
			tmpl.KeyUsage |= x509.KeyUsageCertSign
		}
		if parent == nil {
			parent = tmpl
			parentKey = key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	root, rootKey := mk("root.test", true, nil, nil)
	inter, interKey := mk("intermediate.test", true, root, rootKey)
	leaf, _ := mk("issuer.example.test", false, inter, interKey)
	certs := []*x509.Certificate{leaf, inter, root}
	var pemText strings.Builder
	for _, c := range certs {
		_ = pem.Encode(&pemText, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	path := filepath.Join(dir, "chain.pem")
	if err := os.WriteFile(path, []byte(pemText.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	chain, err := LoadTLSChain(path)
	if err != nil {
		t.Fatal(err)
	}
	return chain, certs
}

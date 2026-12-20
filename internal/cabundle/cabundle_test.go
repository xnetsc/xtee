package cabundle

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// makeRoot creates one self-signed root certificate and
// returns its PEM and key.
func makeRoot(t *testing.T, name string) (pemBytes []byte, key *ecdsa.PrivateKey, cert *x509.Certificate) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), k, cert
}

func bundleOf(pems ...[]byte) []byte {
	var out []byte
	for _, p := range pems {
		out = append(out, p...)
	}
	return out
}

func writeLocal(t *testing.T, dir string, pemBytes []byte) string {
	t.Helper()
	p := filepath.Join(dir, "local.pem")
	if err := os.WriteFile(p, pemBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func countMerged(t *testing.T, m *Manager) int {
	t.Helper()
	b, err := os.ReadFile(m.MergedPath())
	if err != nil {
		t.Fatal(err)
	}
	roots, err := ParseBundle(b)
	if err != nil {
		t.Fatal(err)
	}
	return len(roots)
}

// TestMergeDedupCounts pins the merge arithmetic, including
// the ruled case: a contract bundle sharing one root with the
// local bundle yields local + contract − 1 distinct roots.
func TestMergeDedupCounts(t *testing.T) {
	a, _, _ := makeRoot(t, "root-a")
	b, _, _ := makeRoot(t, "root-b")
	c, _, _ := makeRoot(t, "root-c")

	local, err := ParseBundle(bundleOf(a, b))
	if err != nil {
		t.Fatal(err)
	}
	contract, err := ParseBundle(bundleOf(b, c))
	if err != nil {
		t.Fatal(err)
	}
	merged := MergeRoots(local, contract)
	if len(merged) != 3 {
		t.Fatalf("merged %d roots, want 3 (2 local + 2 contract − 1 shared)", len(merged))
	}
	// A root repeated inside one source also appears once.
	dup, err := ParseBundle(bundleOf(a, a, b))
	if err != nil {
		t.Fatal(err)
	}
	if got := MergeRoots(dup, nil); len(got) != 2 {
		t.Fatalf("merged %d roots from a self-duplicating bundle, want 2", len(got))
	}
}

// TestSyncLifecycle walks the whole state machine: first
// merge from the local bundle alone, adoption of a contract
// bundle, a no-op re-sync, a rejected adoption that changes
// nothing, and a re-merge when the contract bundle changes.
func TestSyncLifecycle(t *testing.T) {
	ctx := context.Background()
	a, _, _ := makeRoot(t, "local-a")
	b, _, _ := makeRoot(t, "local-b")
	shared, _, _ := makeRoot(t, "shared")
	extra1, _, _ := makeRoot(t, "contract-extra-1")
	extra2, _, _ := makeRoot(t, "contract-extra-2")

	dir := t.TempDir()
	caDir := filepath.Join(dir, "certs")
	localPath := writeLocal(t, dir, bundleOf(a, shared))
	m, err := New(caDir, localPath)
	if err != nil {
		t.Fatal(err)
	}

	// First sync, no contract bundle: the merged file is the
	// local bundle alone and the record names no contract hash.
	changed, err := m.Sync(ctx, "", [32]byte{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("first sync reported no change")
	}
	if got := countMerged(t, m); got != 2 {
		t.Fatalf("merged %d roots, want the 2 local roots", got)
	}
	rec, ok := m.readRecord()
	if !ok || rec.ContractHash != "" || rec.MergedRoots != 2 {
		t.Fatalf("record = %+v, %v; want empty contract hash and 2 roots", rec, ok)
	}

	// Adopt a contract bundle sharing one root with the local
	// bundle: 2 + 2 − 1 = 3 distinct roots.
	contractV1 := bundleOf(shared, extra1)
	h1 := sha256.Sum256(contractV1)
	fetches := 0
	m.Fetch = func(_ context.Context, url string) ([]byte, error) {
		fetches++
		return contractV1, nil
	}
	changed, err = m.Sync(ctx, "https://ca.example/v1.pem", h1, true)
	if err != nil {
		t.Fatal(err)
	}
	if !changed || fetches != 1 {
		t.Fatalf("adoption: changed=%v fetches=%d, want true and 1", changed, fetches)
	}
	if got := countMerged(t, m); got != 3 {
		t.Fatalf("merged %d roots, want 3 (2 local + 2 contract − 1 shared)", got)
	}
	rec, ok = m.readRecord()
	if !ok || rec.ContractHash != hex.EncodeToString(h1[:]) {
		t.Fatalf("record hash = %q, want %x", rec.ContractHash, h1)
	}

	// Re-sync to the same target: no fetch, no change.
	changed, err = m.Sync(ctx, "https://ca.example/v1.pem", h1, true)
	if err != nil {
		t.Fatal(err)
	}
	if changed || fetches != 1 {
		t.Fatalf("re-sync: changed=%v fetches=%d, want false and still 1", changed, fetches)
	}

	// A bundle whose bytes do not match the contract hash is
	// rejected and changes nothing on disk or in the record.
	before, _ := os.ReadFile(m.MergedPath())
	m.Fetch = func(_ context.Context, url string) ([]byte, error) { return contractV1, nil }
	if _, err := m.Sync(ctx, "https://ca.example/v2.pem", sha256.Sum256([]byte("other")), true); err == nil {
		t.Fatal("sync with a mismatched hash succeeded, want an error")
	}
	after, _ := os.ReadFile(m.MergedPath())
	if string(before) != string(after) {
		t.Fatal("the merged file changed after a rejected adoption")
	}
	if rec, _ := m.readRecord(); rec.ContractHash != hex.EncodeToString(h1[:]) {
		t.Fatal("the record changed after a rejected adoption")
	}

	// The contract bundle changes: re-merge from the pristine
	// sources. extra1 leaves the set, extra2 enters it.
	contractV2 := bundleOf(extra2)
	h2 := sha256.Sum256(contractV2)
	m.Fetch = func(_ context.Context, url string) ([]byte, error) { return contractV2, nil }
	changed, err = m.Sync(ctx, "https://ca.example/v2.pem", h2, true)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("re-merge reported no change")
	}
	if got := countMerged(t, m); got != 3 {
		t.Fatalf("merged %d roots after the contract change, want 3 (2 local + 1 new contract root)", got)
	}
	mergedBytes, _ := os.ReadFile(m.MergedPath())
	roots, err := ParseBundle(mergedBytes)
	if err != nil {
		t.Fatal(err)
	}
	subjects := map[string]bool{}
	for _, r := range roots {
		subjects[r.cert.Subject.CommonName] = true
	}
	if subjects["contract-extra-1"] {
		t.Fatal("the old contract root is still in the merged set after the change")
	}
	if !subjects["contract-extra-2"] || !subjects["local-a"] {
		t.Fatalf("merged subjects = %v, want local-a and contract-extra-2 present", subjects)
	}
	_ = b

	// A fresh manager over the same directory adopts the disk
	// state without fetching.
	m2, err := New(caDir, localPath)
	if err != nil {
		t.Fatal(err)
	}
	m2.Fetch = func(_ context.Context, url string) ([]byte, error) {
		return nil, fmt.Errorf("fetch must not run for an on-disk target state")
	}
	changed, err = m2.Sync(ctx, "https://ca.example/v2.pem", h2, true)
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatal("restart sync reported a change for an on-disk target state")
	}
	if got := countMerged(t, m2); got != 3 {
		t.Fatalf("restart merged %d roots, want 3", got)
	}
}

// TestSyncFirstBootFetchFailure: when the first startup
// cannot fetch the contract bundle, the sync reports the
// failure and the merged file still appears, holding the
// local bundle alone; a later sync adopts the contract
// bundle over it.
func TestSyncFirstBootFetchFailure(t *testing.T) {
	ctx := context.Background()
	a, _, _ := makeRoot(t, "local-a")
	extra, _, _ := makeRoot(t, "contract-extra")

	dir := t.TempDir()
	m, err := New(filepath.Join(dir, "certs"), writeLocal(t, dir, a))
	if err != nil {
		t.Fatal(err)
	}
	contract := bundleOf(extra)
	h := sha256.Sum256(contract)
	m.Fetch = func(_ context.Context, url string) ([]byte, error) {
		return nil, fmt.Errorf("connection refused")
	}
	if _, err := m.Sync(ctx, "https://ca.example/bundle.pem", h, true); err == nil {
		t.Fatal("sync with an unreachable bundle succeeded, want an error")
	}
	if got := countMerged(t, m); got != 1 {
		t.Fatalf("merged %d roots after the failed first adoption, want the 1 local root", got)
	}
	if rec, ok := m.readRecord(); !ok || rec.ContractHash != "" {
		t.Fatalf("record = %+v, %v; want a local-only record", rec, ok)
	}

	m.Fetch = func(_ context.Context, url string) ([]byte, error) { return contract, nil }
	changed, err := m.Sync(ctx, "https://ca.example/bundle.pem", h, true)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("the retry reported no change")
	}
	if got := countMerged(t, m); got != 2 {
		t.Fatalf("merged %d roots after the retry, want 2", got)
	}
}

// TestPoolVerifiesContractRoot proves the merged pool is a
// working trust set: a TLS server chained to a contract-only
// root verifies through the manager's client after adoption,
// and did not verify before it.
func TestPoolVerifiesContractRoot(t *testing.T) {
	ctx := context.Background()
	localPEM, _, _ := makeRoot(t, "local-root")
	contractPEM, contractKey, contractCert := makeRoot(t, "contract-root")

	// Issue a server certificate under the contract root.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, contractCert, &leafKey.PublicKey, contractKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustECKey(t, leafKey)}),
	)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	srv.StartTLS()
	defer srv.Close()

	dir := t.TempDir()
	m, err := New(filepath.Join(dir, "certs"), writeLocal(t, dir, localPEM))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Sync(ctx, "", [32]byte{}, false); err != nil {
		t.Fatal(err)
	}
	client := m.HTTPClient(5 * time.Second)
	if resp, err := client.Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("the contract-rooted endpoint verified before the contract bundle was adopted")
	}

	h := sha256.Sum256(contractPEM)
	m.Fetch = func(_ context.Context, url string) ([]byte, error) { return contractPEM, nil }
	if _, err := m.Sync(ctx, "https://ca.example/bundle.pem", h, true); err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("the contract-rooted endpoint does not verify through the merged pool: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
}

func mustECKey(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	b, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

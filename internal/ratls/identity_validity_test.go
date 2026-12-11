package ratls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

// TestVerifyLeafExpiredIdentityRejected: the identity
// certificate's validity window is judged against the verifier's
// clock. An identity whose window has ended is rejected, so a
// leaked identity key cannot impersonate its measurement
// indefinitely; one whose window has not begun is rejected too.
func TestVerifyLeafExpiredIdentityRejected(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	src, err := auth.IssueNode([32]byte{1}, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	v := softVerifier(t, auth)

	// Minted 25 hours ago: its 24-hour window has closed.
	old, err := GenerateIdentityAt(src, [32]byte{}, time.Now().Add(-25*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := old.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyLeaf(leaf); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expired identity rejection, got %v", err)
	}

	// Minted two hours in the future: its window has not opened.
	future, err := GenerateIdentityAt(src, [32]byte{}, time.Now().Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err = future.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyLeaf(leaf); err == nil || !strings.Contains(err.Error(), "not valid before") {
		t.Fatalf("expected not-yet-valid identity rejection, got %v", err)
	}

	// Control: a current identity verifies.
	id := testIdentity(t, auth, [32]byte{1})
	leaf, err = id.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyLeaf(leaf); err != nil {
		t.Fatalf("current identity rejected: %v", err)
	}
}

// TestVerifyLeafECDSAIdentityRejected: an identity keyed with a
// classical algorithm is rejected even when a valid quote binds
// it. The identity key is post-quantum by the system's own
// choice; a quote cannot promote a classical key into an
// identity of this system.
func TestVerifyLeafECDSAIdentityRejected(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	src, err := auth.IssueNode([32]byte{1}, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rd, err := ReportDataForKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	quote, err := src.GetQuote(rd)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "rqlite-ratls"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{
			{Id: QuoteExtensionOID, Value: quote},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	v := softVerifier(t, auth)
	if _, err := v.VerifyLeaf(leaf); err == nil || !strings.Contains(err.Error(), "not ML-DSA-65") {
		t.Fatalf("expected ML-DSA-65 requirement rejection, got %v", err)
	}
}

// TestHandshakeClassicalOnlyPeerFails: the TLS configuration
// offers only the hybrid post-quantum group at TLS 1.3, so a
// peer limited to classical groups cannot complete a handshake
// in either direction.
func TestHandshakeClassicalOnlyPeerFails(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	id := testIdentity(t, auth, [32]byte{1})
	v := softVerifier(t, auth)
	policy := func([32]byte) error { return nil }

	// Classical-only client against the RA-TLS server.
	serverCfg := v.ServerConfig(id, policy)
	classicalClient := &tls.Config{
		InsecureSkipVerify: true, // the handshake must fail at key agreement, before any verification
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
		MinVersion:         tls.VersionTLS12,
	}
	if clientErr, _ := handshakeBoth(t, serverCfg, classicalClient); clientErr == nil {
		t.Fatal("classical-only client completed a handshake with the RA-TLS server")
	}

	// RA-TLS client against a classical-only server.
	classicalServer := &tls.Config{
		Certificates:     []tls.Certificate{id.Certificate},
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS12,
	}
	clientCfg := v.ClientConfig(id, policy)
	if clientErr, _ := handshakeBoth(t, classicalServer, clientCfg); clientErr == nil {
		t.Fatal("RA-TLS client completed a handshake with a classical-only server")
	}

	// Control: two RA-TLS endpoints complete the handshake.
	clientErr, serverErr := handshakeBoth(t, v.ServerConfig(id, policy), v.ClientConfig(id, policy))
	if clientErr != nil || serverErr != nil {
		t.Fatalf("RA-TLS handshake failed: client %v, server %v", clientErr, serverErr)
	}
}

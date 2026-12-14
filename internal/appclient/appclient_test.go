package appclient_test

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

// platformSpec mirrors the software platform shape the ratls
// collateral fixtures use: every TCB component at the given SVN.
func platformSpec(svn int) ratls.SoftSpec {
	var spec ratls.SoftSpec
	spec.FMSPC = []byte{0x00, 0x60, 0x6A, 0x00, 0x00, 0x00}
	for i := range spec.TCBComponents {
		spec.TCBComponents[i] = svn
	}
	spec.PCESVN = svn
	spec.QEMRSigner = [32]byte{0x8c}
	spec.QEISVProdID = 1
	spec.QEISVSVN = 8
	spec.QEAttributes = [16]byte{0x11}
	return spec
}

// TestAuthResponseVerifyTCBPolicy drives AuthResponse.Verify
// against a host identity whose platform sits at the software
// collateral's lower TCB level (status SWHardeningNeeded). With
// no policy supplied, the strict default rejects it; with the
// deployment's policy supplied as an explicit input, listing that
// status, the same response verifies in full.
func TestAuthResponseVerifyTCBPolicy(t *testing.T) {
	auth, err := ratls.NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	// The collateral documents describe the platform family at
	// its top level (components and PCESVN 16); the host identity
	// is issued at SVN 8, so only the lower level matches it.
	docSpec := platformSpec(8)
	for i := range docSpec.TCBComponents {
		docSpec.TCBComponents[i] = 16
	}
	docSpec.PCESVN = 16
	docs, err := auth.Collateral(docSpec, false)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/sgx/certification/v4/tcb", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("SGX-TCB-Info-Issuer-Chain", url.QueryEscape(string(docs.IssuerChainPEM)))
		_, _ = w.Write(docs.TCBInfoJSON)
	})
	mux.HandleFunc("/sgx/certification/v4/qe/identity", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("SGX-QE-Identity-Issuer-Chain", url.QueryEscape(string(docs.IssuerChainPEM)))
		_, _ = w.Write(docs.QEIdentityJSON)
	})
	mux.HandleFunc("/sgx/certification/v4/rootcacrl", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(docs.RootCACRL)
	})
	mux.HandleFunc("/sgx/certification/v4/pckcrl", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(docs.PCKCRL)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	src, err := auth.IssueNodeEx([32]byte{1}, [32]byte{9}, platformSpec(8))
	if err != nil {
		t.Fatal(err)
	}
	id, err := ratls.GenerateIdentity(src, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := id.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	kemKey := []byte("client encapsulation key for the policy test")
	kemHash := sha256.Sum256(kemKey)
	resp := &appclient.AuthResponse{
		SessionID:       "session-1",
		KemCiphertext:   base64.StdEncoding.EncodeToString([]byte("kem ciphertext")),
		ExpiresAt:       4102444800,
		UserID:          "user-1",
		HostCertificate: base64.StdEncoding.EncodeToString(leaf.Raw),
	}
	digest := appgw.AuthResponseDigest(resp.SessionID, resp.KemCiphertext, resp.ExpiresAt, resp.UserID, kemHash[:])
	sig, err := id.PrivateKey.Sign(rand.Reader, digest, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Signature = base64.StdEncoding.EncodeToString(sig)
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: auth.RootCert.Raw})
	expected := []string{registry.FormatMeasurement(id.Measurement)}

	// No policy supplied: the strict default applies and the
	// platform's SWHardeningNeeded status is rejected.
	err = resp.Verify(rootPEM, srv.URL, expected, "user-1", kemKey, nil)
	if err == nil || !strings.Contains(err.Error(), "SWHardeningNeeded") {
		t.Fatalf("expected SWHardeningNeeded rejection with no policy supplied, got %v", err)
	}

	// The deployment's policy, supplied explicitly and listing
	// the platform's status, accepts the same response.
	policy := &ratls.TCBPolicy{
		AllowedStatuses:   []string{"UpToDate", "SWHardeningNeeded"},
		QEAllowedStatuses: []string{"UpToDate"},
	}
	if err := resp.Verify(rootPEM, srv.URL, expected, "user-1", kemKey, policy); err != nil {
		t.Fatalf("response rejected despite the supplied policy allowing its TCB status: %v", err)
	}

	// A supplied policy that does not list the status still
	// rejects it: the input is the policy in force, not a bypass.
	other := &ratls.TCBPolicy{
		AllowedStatuses:   []string{"UpToDate"},
		QEAllowedStatuses: []string{"UpToDate"},
	}
	err = resp.Verify(rootPEM, srv.URL, expected, "user-1", kemKey, other)
	if err == nil || !strings.Contains(err.Error(), "SWHardeningNeeded") {
		t.Fatalf("expected SWHardeningNeeded rejection under a policy not listing it, got %v", err)
	}
}

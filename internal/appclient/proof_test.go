package appclient

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rqlite/rqlite/v10/internal/proofbundle"
)

func specBytes(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "proof-spec.json"))
	if err != nil {
		t.Fatalf("read the published spec: %v", err)
	}
	return raw
}

var proofEntry = proofbundle.DeclassificationEntry{
	Data:      "the daily aggregate report",
	Recipient: "the analytics provider",
	Trigger:   "the user turns on sharing",
}

// syntheticQuote builds a quote byte string of the layout
// ratls.ParseQuote reads, carrying the given fields. Chain
// verification is Verify's job and is not exercised here;
// VerifyProofBundle works on the parsed fields.
func syntheticQuote(measurement, signer [32]byte, negotiationKey []byte) []byte {
	raw := make([]byte, 1014)
	binary.LittleEndian.PutUint16(raw[0:2], 4)
	copy(raw[48+64:48+64+32], measurement[:])
	copy(raw[48+128:48+128+32], signer[:])
	reportData := sha512.Sum512(negotiationKey)
	copy(raw[48+320:48+320+64], reportData[:])
	return raw
}

func proofResponse(t *testing.T, key *rsa.PrivateKey, spec []byte, list []proofbundle.DeclassificationEntry, measurement [32]byte) (*AuthResponse, *proofbundle.Bundle) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bundle, served, err := proofbundle.Generate(proofbundle.GenerateParams{
		Spec:             spec,
		Declassification: list,
		Artifacts:        []string{self},
		Form:             proofbundle.FormFirst,
		Mechanism:        "capi",
		FrameworkCommit:  "test-commit",
		Measurement:      "0x" + hex.EncodeToString(measurement[:]),
		Key:              key,
	})
	if err != nil {
		t.Fatalf("generate a bundle: %v", err)
	}
	negotiationKey := []byte("test-negotiation-key")
	signer := proofbundle.MRSIGNEROf(&key.PublicKey)
	return &AuthResponse{
		SessionID:      "session-1",
		NegotiationKey: base64.StdEncoding.EncodeToString(negotiationKey),
		UserID:         "user-1",
		Attestation:    base64.StdEncoding.EncodeToString(syntheticQuote(measurement, signer, negotiationKey)),
		ProofBundle:    string(served),
	}, bundle
}

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func pin(t *testing.T) PinnedSpec {
	t.Helper()
	spec, err := proofbundle.ParseSpec(specBytes(t))
	if err != nil {
		t.Fatal(err)
	}
	return PinnedSpec{Canonical: specBytes(t), ID: spec.ID, Version: spec.Version}
}

func TestVerifyProofBundlePositive(t *testing.T) {
	key := testKey(t)
	var measurement [32]byte
	measurement[0] = 0x11
	resp, bundle := proofResponse(t, key, specBytes(t), []proofbundle.DeclassificationEntry{proofEntry}, measurement)
	got, err := resp.VerifyProofBundle(pin(t))
	if err != nil {
		t.Fatalf("verify a good bundle: %v", err)
	}
	if got.Measurement != bundle.Measurement {
		t.Fatalf("verified bundle measurement = %q", got.Measurement)
	}
	// With the declassification list hash pinned to this
	// bundle's list, verification still passes.
	listHash, err := bundle.DeclassificationHash()
	if err != nil {
		t.Fatal(err)
	}
	p := pin(t)
	p.DeclassificationHash = &listHash
	if _, err := resp.VerifyProofBundle(p); err != nil {
		t.Fatalf("verify with the matching list pin: %v", err)
	}
}

func TestVerifyProofBundleAbsent(t *testing.T) {
	key := testKey(t)
	var measurement [32]byte
	resp, _ := proofResponse(t, key, specBytes(t), nil, measurement)
	resp.ProofBundle = ""
	if _, err := resp.VerifyProofBundle(pin(t)); err == nil {
		t.Fatal("a response with no bundle passed bundle verification")
	}
}

func TestVerifyProofBundleUnpinnedSpecVersion(t *testing.T) {
	key := testKey(t)
	// A spec identical to the published one except its
	// version: a bundle generated against it names a version
	// the client did not pin.
	v, err := proofbundle.ParseJSON(specBytes(t))
	if err != nil {
		t.Fatal(err)
	}
	v.(map[string]any)["specVersion"] = "2"
	otherSpec, err := proofbundle.Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	var measurement [32]byte
	resp, _ := proofResponse(t, key, otherSpec, nil, measurement)
	if _, err := resp.VerifyProofBundle(pin(t)); err == nil {
		t.Fatal("a bundle naming an unpinned spec version passed")
	}
}

func TestVerifyProofBundleSpecHashMismatch(t *testing.T) {
	key := testKey(t)
	// Same id and version, one clause reworded: the spec hash
	// differs from the pinned spec's.
	v, err := proofbundle.ParseJSON(specBytes(t))
	if err != nil {
		t.Fatal(err)
	}
	clauses := v.(map[string]any)["clauses"].([]any)
	clauses[0].(map[string]any)["statement"] = "A different promise."
	otherSpec, err := proofbundle.Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	var measurement [32]byte
	resp, _ := proofResponse(t, key, otherSpec, nil, measurement)
	if _, err := resp.VerifyProofBundle(pin(t)); err == nil {
		t.Fatal("a bundle naming a different spec text passed")
	}
}

func TestVerifyProofBundleWrongMeasurement(t *testing.T) {
	key := testKey(t)
	var bundleMeasurement, quoteMeasurement [32]byte
	bundleMeasurement[0] = 0x22
	quoteMeasurement[0] = 0x33
	resp, _ := proofResponse(t, key, specBytes(t), nil, bundleMeasurement)
	// Rebind the quote to a different measurement than the
	// bundle names.
	negotiationKey, _ := base64.StdEncoding.DecodeString(resp.NegotiationKey)
	signer := proofbundle.MRSIGNEROf(&key.PublicKey)
	resp.Attestation = base64.StdEncoding.EncodeToString(syntheticQuote(quoteMeasurement, signer, negotiationKey))
	if _, err := resp.VerifyProofBundle(pin(t)); err == nil {
		t.Fatal("a bundle whose measurement differs from the quote's passed")
	}
}

func TestVerifyProofBundleWrongSigner(t *testing.T) {
	key, other := testKey(t), testKey(t)
	var measurement [32]byte
	resp, _ := proofResponse(t, key, specBytes(t), nil, measurement)
	negotiationKey, _ := base64.StdEncoding.DecodeString(resp.NegotiationKey)
	resp.Attestation = base64.StdEncoding.EncodeToString(
		syntheticQuote(measurement, proofbundle.MRSIGNEROf(&other.PublicKey), negotiationKey))
	if _, err := resp.VerifyProofBundle(pin(t)); err == nil {
		t.Fatal("a bundle whose signer differs from the quote's signer passed")
	}
}

func TestVerifyProofBundleDeclassificationPinMismatch(t *testing.T) {
	key := testKey(t)
	var measurement [32]byte
	resp, _ := proofResponse(t, key, specBytes(t), []proofbundle.DeclassificationEntry{proofEntry}, measurement)
	empty := &proofbundle.Bundle{}
	emptyHash, err := empty.DeclassificationHash()
	if err != nil {
		t.Fatal(err)
	}
	p := pin(t)
	p.DeclassificationHash = &emptyHash
	if _, err := resp.VerifyProofBundle(p); err == nil {
		t.Fatal("a bundle with a different declassification list than pinned passed")
	}
}

func TestExplainProofBundleEmptyList(t *testing.T) {
	key := testKey(t)
	var measurement [32]byte
	resp, _ := proofResponse(t, key, specBytes(t), nil, measurement)
	e, err := resp.ExplainProofBundle(pin(t))
	if err != nil {
		t.Fatalf("explain a bundle with an empty list: %v", err)
	}
	if len(e.Exceptions) != 1 || !strings.Contains(e.Exceptions[0], "no exceptions") ||
		!strings.Contains(e.Exceptions[0], "anyone else") {
		t.Fatalf("empty-list explanation = %v", e.Exceptions)
	}
	// The first statement is the spec's first principle, and
	// the produced-for-you clause is rendered in plain words.
	if !strings.Contains(e.Statements[0], "never just given out") {
		t.Fatalf("first statement = %q", e.Statements[0])
	}
	found := false
	for _, s := range e.Statements {
		if strings.Contains(s, "Data produced for you counts as your data too.") {
			found = true
		}
	}
	if !found {
		t.Fatal("the explanation lacks the produced-for-you statement")
	}
}

func TestExplainProofBundleOneEntry(t *testing.T) {
	key := testKey(t)
	var measurement [32]byte
	resp, _ := proofResponse(t, key, specBytes(t), []proofbundle.DeclassificationEntry{proofEntry}, measurement)
	e, err := resp.ExplainProofBundle(pin(t))
	if err != nil {
		t.Fatalf("explain a bundle with one entry: %v", err)
	}
	if len(e.Exceptions) != 1 {
		t.Fatalf("exceptions = %v", e.Exceptions)
	}
	want := "Exception: send the daily aggregate report to the analytics provider, when you the user turns on sharing."
	if e.Exceptions[0] != want {
		t.Fatalf("rendered exception = %q, want %q", e.Exceptions[0], want)
	}
}

func TestExplainProofBundleRefusesUnverified(t *testing.T) {
	key := testKey(t)
	var measurement [32]byte
	resp, _ := proofResponse(t, key, specBytes(t), nil, measurement)
	// Alter the served bundle's measurement: the signature
	// no longer verifies, and no explanation may be produced.
	resp.ProofBundle = strings.Replace(resp.ProofBundle, `"measurement":"0x`+strings.Repeat("00", 32),
		`"measurement":"0x`+strings.Repeat("44", 32), 1)
	if resp.ProofBundle == "" || !strings.Contains(resp.ProofBundle, strings.Repeat("44", 32)) {
		t.Fatal("the tamper did not land")
	}
	if _, err := resp.ExplainProofBundle(pin(t)); err == nil {
		t.Fatal("an explanation was produced for an unverified bundle")
	}
}

// TestExplanationPlainLanguage pins the register ruling on
// the rendered explanation: no formal vocabulary in the
// human statements.
func TestExplanationPlainLanguage(t *testing.T) {
	key := testKey(t)
	var measurement [32]byte
	resp, _ := proofResponse(t, key, specBytes(t), []proofbundle.DeclassificationEntry{proofEntry}, measurement)
	e, err := resp.ExplainProofBundle(pin(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range append(append([]string{}, e.Statements...), e.Exceptions...) {
		for _, banned := range []string{"noninterference", "declassification", "label", "trace"} {
			if strings.Contains(strings.ToLower(s), banned) {
				t.Fatalf("rendered statement %q carries the formal term %q", s, banned)
			}
		}
	}
}

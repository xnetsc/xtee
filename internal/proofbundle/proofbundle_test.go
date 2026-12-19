package proofbundle

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func specBytes(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "proof-spec.json"))
	if err != nil {
		t.Fatalf("read the published spec: %v", err)
	}
	return raw
}

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate a test key: %v", err)
	}
	return key
}

var oneEntry = []DeclassificationEntry{{
	Data:      "the daily aggregate report",
	Recipient: "the analytics provider",
	Trigger:   "the user turns on sharing",
}}

func generate(t *testing.T, key *rsa.PrivateKey, list []DeclassificationEntry) (*Bundle, []byte) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("locate the test binary: %v", err)
	}
	b, served, err := Generate(GenerateParams{
		Spec:             specBytes(t),
		Declassification: list,
		Artifacts:        []string{self},
		Form:             FormFirst,
		Mechanism:        "capi",
		FrameworkCommit:  "test-commit",
		Measurement:      "0x" + strings.Repeat("11", 32),
		Key:              key,
	})
	if err != nil {
		t.Fatalf("generate a bundle: %v", err)
	}
	return b, served
}

func TestSpecCanonicalForm(t *testing.T) {
	raw := specBytes(t)
	if !IsCanonical(raw) {
		t.Fatal("docs/proof-spec.json is not in canonical form; regenerate it with the canonicaliser")
	}
	spec, err := ParseSpec(raw)
	if err != nil {
		t.Fatalf("parse the published spec: %v", err)
	}
	if spec.ID != "ratls-universal-data-handling" || spec.Version != "1" {
		t.Fatalf("spec identity = %q version %q", spec.ID, spec.Version)
	}
	want := sha256.Sum256(raw)
	if spec.Hash != want {
		t.Fatalf("spec hash = %x, want %x", spec.Hash, want)
	}
	var ownerOnly string
	for _, c := range spec.Clauses {
		if c.ID == "owner-only" {
			ownerOnly = c.Statement
		}
	}
	wantStatement := "Your data only ever comes back to you. It is never sent to anyone else, except for the exceptions listed below."
	if ownerOnly != wantStatement {
		t.Fatalf("owner-only statement = %q, want %q", ownerOnly, wantStatement)
	}
	classes := map[string]bool{}
	for _, c := range spec.Classes {
		classes[c.ID] = true
	}
	for _, id := range []string{"user-bound", "framework-common-secret", "public", "business-own"} {
		if !classes[id] {
			t.Fatalf("the class table is missing %s", id)
		}
	}
}

// TestSpecStatementsPlainLanguage pins the register ruling:
// the human statements of the spec carry no formal
// vocabulary.
func TestSpecStatementsPlainLanguage(t *testing.T) {
	v, err := ParseJSON(specBytes(t))
	if err != nil {
		t.Fatal(err)
	}
	var statements []string
	var gather func(o any)
	gather = func(o any) {
		switch t := o.(type) {
		case map[string]any:
			for k, val := range t {
				if k == "statement" || k == "recipients" {
					if s, ok := val.(string); ok {
						statements = append(statements, s)
					}
				} else {
					gather(val)
				}
			}
		case []any:
			for _, e := range t {
				gather(e)
			}
		}
	}
	gather(v)
	if len(statements) < 20 {
		t.Fatalf("only %d statements found in the spec; the scan is broken", len(statements))
	}
	for _, s := range statements {
		for _, banned := range []string{"noninterference", "declassification", "label", "trace"} {
			if strings.Contains(strings.ToLower(s), banned) {
				t.Fatalf("statement %q carries the formal term %q", s, banned)
			}
		}
	}
}

func TestGenerateParseVerify(t *testing.T) {
	key := testKey(t)
	b, served := generate(t, key, oneEntry)
	if !IsCanonical(served) {
		t.Fatal("the served bundle is not canonical")
	}
	parsed, err := ParseBundle(served)
	if err != nil {
		t.Fatalf("parse the generated bundle: %v", err)
	}
	if err := parsed.VerifySignature(); err != nil {
		t.Fatalf("verify the generated bundle: %v", err)
	}
	mr, err := parsed.SignerMRSIGNER()
	if err != nil {
		t.Fatal(err)
	}
	if mr != MRSIGNEROf(&key.PublicKey) {
		t.Fatal("the bundle's signer hash does not match its key")
	}
	if parsed.Measurement != b.Measurement || len(parsed.Declassification) != 1 ||
		parsed.Declassification[0] != oneEntry[0] {
		t.Fatalf("round trip lost fields: %+v", parsed)
	}
	if len(parsed.CapabilityEvidence) != 1 || parsed.CapabilityEvidence[0].Artifact != filepath.Base(mustExecutable(t)) {
		t.Fatalf("evidence did not round trip: %+v", parsed.CapabilityEvidence)
	}
}

func mustExecutable(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return self
}

// tamper rewrites one field of a served bundle and
// re-canonicalises it, the way an attacker with the file
// (but not the key) would have to.
func tamper(t *testing.T, served []byte, field string, value any) []byte {
	t.Helper()
	v, err := ParseJSON(served)
	if err != nil {
		t.Fatal(err)
	}
	v.(map[string]any)[field] = value
	out, err := Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTamperedMeasurementFailsSignature(t *testing.T) {
	key := testKey(t)
	_, served := generate(t, key, oneEntry)
	forged := tamper(t, served, "measurement", "0x"+strings.Repeat("22", 32))
	parsed, err := ParseBundle(forged)
	if err != nil {
		t.Fatalf("parse the forged bundle: %v", err)
	}
	if err := parsed.VerifySignature(); err == nil {
		t.Fatal("a bundle with an altered measurement verified")
	}
}

func TestTamperedDeclassificationFailsSignature(t *testing.T) {
	key := testKey(t)
	_, served := generate(t, key, oneEntry)
	v, err := ParseJSON(served)
	if err != nil {
		t.Fatal(err)
	}
	v.(map[string]any)["declassification"] = []any{}
	forged, err := Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseBundle(forged)
	if err != nil {
		t.Fatalf("parse the forged bundle: %v", err)
	}
	if err := parsed.VerifySignature(); err == nil {
		t.Fatal("a bundle with its declassification list altered after signing verified")
	}
}

func TestWrongSignerFails(t *testing.T) {
	key, other := testKey(t), testKey(t)
	_, served := generate(t, key, oneEntry)
	der, err := x509.MarshalPKIXPublicKey(&other.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	forged := tamper(t, served, "signerPublicKey", base64.StdEncoding.EncodeToString(der))
	parsed, err := ParseBundle(forged)
	if err != nil {
		t.Fatalf("parse the forged bundle: %v", err)
	}
	if err := parsed.VerifySignature(); err == nil {
		t.Fatal("a bundle naming a different signer verified")
	}
	if mr, _ := parsed.SignerMRSIGNER(); mr == MRSIGNEROf(&key.PublicKey) {
		t.Fatal("the forged bundle still hashes to the original signer")
	}
}

func TestLoadBundle(t *testing.T) {
	key := testKey(t)
	b, served := generate(t, key, oneEntry)
	core, err := b.CoreHash()
	if err != nil {
		t.Fatal(err)
	}
	coreHex := hex.EncodeToString(core[:])
	dir := t.TempDir()
	path := filepath.Join(dir, "proof-bundle.json")
	if err := os.WriteFile(path, served, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := LoadBundle(path, coreHex)
	if err != nil {
		t.Fatalf("load a good bundle: %v", err)
	}
	if string(got) != string(served) {
		t.Fatal("the loaded bundle differs from the file")
	}
	// Absent bundle: both inputs empty is today's behaviour.
	if got, err := LoadBundle("", ""); got != nil || err != nil {
		t.Fatalf("absent bundle = %v, %v", got, err)
	}
	// Exactly one input set is a deployment defect.
	if _, err := LoadBundle(path, ""); err == nil {
		t.Fatal("a bundle file with no bound hash loaded")
	}
	if _, err := LoadBundle("", coreHex); err == nil {
		t.Fatal("a bound hash with no bundle file loaded")
	}
	// Swapped bundle: a valid bundle of another deployment
	// (another measurement, another core) is refused on the
	// core hash.
	other := &Bundle{
		SpecID: b.SpecID, SpecVersion: b.SpecVersion, SpecHash: b.SpecHash,
		Form: b.Form, Mechanism: b.Mechanism, FrameworkCommit: "other-commit",
		Declassification:   b.Declassification,
		CapabilityEvidence: b.CapabilityEvidence,
		Measurement:        "0x" + strings.Repeat("33", 32),
		SignerPublicKey:    b.SignerPublicKey,
	}
	if err := other.sign(key); err != nil {
		t.Fatal(err)
	}
	otherServed, err := other.ServedBytes()
	if err != nil {
		t.Fatal(err)
	}
	swapPath := filepath.Join(dir, "swapped.json")
	if err := os.WriteFile(swapPath, otherServed, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBundle(swapPath, coreHex); err == nil {
		t.Fatal("a swapped bundle loaded against this deployment's bound hash")
	}
	// Single-field alteration of the file on disk.
	altered := tamper(t, served, "mechanism", "goplugin")
	altPath := filepath.Join(dir, "altered.json")
	if err := os.WriteFile(altPath, altered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBundle(altPath, coreHex); err == nil {
		t.Fatal("a bundle with one altered field loaded")
	}
	// Malformed bundle.
	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBundle(badPath, coreHex); err == nil {
		t.Fatal("a malformed bundle loaded")
	}
}

func TestCrossCheck(t *testing.T) {
	egress := []Evidence{{Artifact: "business.so", EgressPrimitives: []string{"connect", "socket"}}}
	if err := CrossCheck(egress, nil); err == nil {
		t.Fatal("direct egress with no declaration passed the cross-check")
	}
	if err := CrossCheck(egress, oneEntry); err != nil {
		t.Fatalf("direct egress with a declaration failed the cross-check: %v", err)
	}
	clean := []Evidence{{Artifact: "business.so"}}
	if err := CrossCheck(clean, nil); err != nil {
		t.Fatalf("a clean artifact with no declaration failed the cross-check: %v", err)
	}
}

func TestExtractEvidence(t *testing.T) {
	self := mustExecutable(t)
	ev, err := ExtractEvidence(self, FirstFormEntrySymbol, FirstFormContractPkg)
	if err != nil {
		t.Fatalf("extract evidence from the test binary: %v", err)
	}
	if ev.Artifact != filepath.Base(self) {
		t.Fatalf("artifact name = %q", ev.Artifact)
	}
	for i := 1; i < len(ev.UndefinedSymbols); i++ {
		if ev.UndefinedSymbols[i-1] > ev.UndefinedSymbols[i] {
			t.Fatal("undefined symbols are not sorted")
		}
	}
	notELF := filepath.Join(t.TempDir(), "not-elf")
	if err := os.WriteFile(notELF, []byte("plain text"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractEvidence(notELF, FirstFormEntrySymbol, FirstFormContractPkg); err == nil {
		t.Fatal("a non-ELF artifact produced evidence")
	}
}

// TestPythonConformance cross-checks the Go generator
// against the packaging generator (docker/proof-bundle.py):
// the Python core hash must equal the Go one over the same
// inputs, a Python-signed bundle must verify in Go, and a
// Go-signed bundle must verify in Python. It skips when the
// Python tool's own dependencies are unavailable here; the
// packaging images carry them.
func TestPythonConformance(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3 on this machine")
	}
	probe := exec.Command(python, "-c", "import cryptography, elftools")
	if probe.Run() != nil {
		t.Skip("python3 lacks cryptography or pyelftools on this machine")
	}
	script := filepath.Join("..", "..", "docker", "proof-bundle.py")
	key := testKey(t)
	dir := t.TempDir()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	self := mustExecutable(t)
	specPath := filepath.Join("..", "..", "docs", "proof-spec.json")
	listJSON, _ := json.Marshal(oneEntry)

	b, served := generate(t, key, oneEntry)
	core, err := b.CoreHash()
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		cmd := exec.Command(python, append([]string{script}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("python proof-bundle %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	pyCore := run("corehash", "--spec", specPath,
		"--declassification", string(listJSON),
		"--artifact", self, "--form", "first", "--mechanism", "capi",
		"--framework-commit", "test-commit", "--signer-key", keyPath)
	if pyCore != hex.EncodeToString(core[:]) {
		t.Fatalf("core hash mismatch: python %s, go %s", pyCore, hex.EncodeToString(core[:]))
	}
	pyBundle := filepath.Join(dir, "py-bundle.json")
	run("sign", "--spec", specPath,
		"--declassification", string(listJSON),
		"--artifact", self, "--form", "first", "--mechanism", "capi",
		"--framework-commit", "test-commit", "--signer-key", keyPath,
		"--measurement", b.Measurement, "--out", pyBundle)
	pyRaw, err := os.ReadFile(pyBundle)
	if err != nil {
		t.Fatal(err)
	}
	if string(pyRaw) != string(served) {
		t.Fatalf("the Python and Go bundles differ:\npython: %s\ngo:     %s", pyRaw, served)
	}
	goBundlePath := filepath.Join(dir, "go-bundle.json")
	if err := os.WriteFile(goBundlePath, served, 0o644); err != nil {
		t.Fatal(err)
	}
	if out := run("verify", "--bundle", goBundlePath); out != "OK" {
		t.Fatalf("python verify of the Go bundle = %q", out)
	}
}

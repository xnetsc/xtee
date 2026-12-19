package proofbundle

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// Form names, as the bundle records them: the combined
// node's form and the embedded form.
const (
	FormFirst  = "first"
	FormSecond = "second"
)

// Entry symbols and contract packages per form, the inputs
// of evidence extraction (see ExtractEvidence).
const (
	FirstFormEntrySymbol  = "RatlsPluginStart"
	FirstFormContractPkg  = "github.com/rqlite/rqlite/v10/pluginapi"
	SecondFormEntrySymbol = "RatlsInit"
	SecondFormContractPkg = "github.com/rqlite/rqlite/v10/initapi"
)

// DeclassificationEntry is one declared exception of the
// universal spec: exactly the three things the spec's entry
// shape names, in the operator's own words, carried in the
// bundle verbatim from the packaging configuration. An empty
// list declares that nothing of a user's is sent to anyone
// else.
type DeclassificationEntry struct {
	Data      string `json:"data"`
	Recipient string `json:"recipient"`
	Trigger   string `json:"trigger"`
}

// Bundle is the proof bundle: the signed document a
// deployment's finalize generates and its nodes serve with
// every session establishment. Its fields are the canonical
// JSON object's; the served form is the canonical bytes of
// the whole object, signature included.
type Bundle struct {
	SpecID             string
	SpecVersion        string
	SpecHash           string // hex SHA-256 of the spec's canonical bytes
	Form               string
	Mechanism          string
	FrameworkCommit    string
	Declassification   []DeclassificationEntry
	CapabilityEvidence []Evidence
	BusinessProofHash  string // hex SHA-256 of the business's own proof artifact, "" when none was packaged
	Measurement        string // 0x-prefixed hex, the deployment's MRENCLAVE
	SignerPublicKey    string // base64 DER (PKIX) of the enclave signing key's public half
	Signature          string // base64 RSASSA-PKCS1-v1.5 signature over the canonical signed form

	raw map[string]any // the parsed object, for re-canonicalisation
}

// GenerateParams is everything a finalize step brings to
// bundle generation. All of it is operator-side packaging
// material; the business-logic author supplies nothing (see
// the spec document's zero-touch statement).
type GenerateParams struct {
	// Spec is the spec document's canonical bytes (the
	// published docs/proof-spec.json, as packaged).
	Spec []byte
	// Declassification is the declared list, verbatim from
	// the packaging configuration; empty declares no
	// third-party egress.
	Declassification []DeclassificationEntry
	// Artifacts are the business artifact files evidence is
	// extracted from (first form: the business library;
	// second form: the host program).
	Artifacts []string
	Form      string
	Mechanism string
	// FrameworkCommit is the framework identity as available
	// at build: the tree commit, or the release version.
	FrameworkCommit string
	// BusinessProofHash is the hex SHA-256 of the business's
	// own machine-checkable proof artifact, when the
	// packaging carried one; "" otherwise.
	BusinessProofHash string
	// Measurement is the deployment's MRENCLAVE, 0x-prefixed
	// hex, as the finalize's signing produced it.
	Measurement string
	// Key is the enclave signing key of this finalize: the
	// same key that signed the manifest.
	Key *rsa.PrivateKey
}

// Generate builds and signs a bundle from packaging inputs:
// it parses the spec, extracts the capability evidence from
// the business artifacts, runs the finalize cross-check of
// the declared list against the evidence, and signs the
// result with the enclave signing key. It returns the bundle
// and its served (canonical, signed) bytes.
func Generate(p GenerateParams) (*Bundle, []byte, error) {
	spec, err := ParseSpec(p.Spec)
	if err != nil {
		return nil, nil, fmt.Errorf("proof bundle: %w", err)
	}
	if p.Form != FormFirst && p.Form != FormSecond {
		return nil, nil, fmt.Errorf("proof bundle: unknown form %q (accepted: %s, %s)", p.Form, FormFirst, FormSecond)
	}
	if p.Key == nil {
		return nil, nil, fmt.Errorf("proof bundle: no enclave signing key")
	}
	entrySymbol, contractPkg := FirstFormEntrySymbol, FirstFormContractPkg
	if p.Form == FormSecond {
		entrySymbol, contractPkg = SecondFormEntrySymbol, SecondFormContractPkg
	}
	b := &Bundle{
		SpecID:            spec.ID,
		SpecVersion:       spec.Version,
		SpecHash:          hex.EncodeToString(spec.Hash[:]),
		Form:              p.Form,
		Mechanism:         p.Mechanism,
		FrameworkCommit:   p.FrameworkCommit,
		BusinessProofHash: p.BusinessProofHash,
		Measurement:       p.Measurement,
	}
	for _, e := range p.Declassification {
		for field, v := range map[string]string{"data": e.Data, "recipient": e.Recipient, "trigger": e.Trigger} {
			if v == "" {
				return nil, nil, fmt.Errorf("proof bundle: a declassification entry carries an empty %s; an entry states what data, to whom, and on what trigger", field)
			}
			if err := RequireCanonicalText("declassification entry "+field, v); err != nil {
				return nil, nil, fmt.Errorf("proof bundle: %w", err)
			}
		}
		b.Declassification = append(b.Declassification, e)
	}
	if b.Declassification == nil {
		b.Declassification = []DeclassificationEntry{}
	}
	if len(p.Artifacts) == 0 {
		return nil, nil, fmt.Errorf("proof bundle: no business artifact to extract capability evidence from")
	}
	for _, path := range p.Artifacts {
		ev, err := ExtractEvidence(path, entrySymbol, contractPkg)
		if err != nil {
			return nil, nil, fmt.Errorf("proof bundle: %w", err)
		}
		b.CapabilityEvidence = append(b.CapabilityEvidence, ev)
	}
	if err := CrossCheck(b.CapabilityEvidence, b.Declassification); err != nil {
		return nil, nil, fmt.Errorf("proof bundle: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&p.Key.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("proof bundle: encode the signer public key: %w", err)
	}
	b.SignerPublicKey = base64.StdEncoding.EncodeToString(pubDER)
	if err := b.sign(p.Key); err != nil {
		return nil, nil, err
	}
	served, err := b.ServedBytes()
	if err != nil {
		return nil, nil, err
	}
	return b, served, nil
}

// object builds the bundle's generic JSON object. With
// signature false the object is the signed form (what the
// signature covers); with measurement also false it is the
// core form (what the manifest-bound core hash covers).
func (b *Bundle) object(signature, measurement bool) map[string]any {
	list := make([]any, 0, len(b.Declassification))
	for _, e := range b.Declassification {
		list = append(list, map[string]any{
			"data":      e.Data,
			"recipient": e.Recipient,
			"trigger":   e.Trigger,
		})
	}
	evidence := make([]any, 0, len(b.CapabilityEvidence))
	for _, ev := range b.CapabilityEvidence {
		evidence = append(evidence, map[string]any{
			"artifact":         ev.Artifact,
			"contractLinked":   ev.ContractLinked,
			"egressPrimitives": ev.EgressPrimitives,
			"entryExported":    ev.EntryExported,
			"undefinedSymbols": ev.UndefinedSymbols,
		})
	}
	m := map[string]any{
		"businessProofHash":  b.BusinessProofHash,
		"capabilityEvidence": evidence,
		"declassification":   list,
		"form":               b.Form,
		"framework":          map[string]any{"commit": b.FrameworkCommit},
		"mechanism":          b.Mechanism,
		"signerPublicKey":    b.SignerPublicKey,
		"specHash":           b.SpecHash,
		"specId":             b.SpecID,
		"specVersion":        b.SpecVersion,
	}
	if measurement {
		m["measurement"] = b.Measurement
	}
	if signature {
		m["signature"] = b.Signature
	}
	return m
}

// SignedBytes is the canonical form the bundle's signature
// covers: the whole object except the signature itself.
func (b *Bundle) SignedBytes() ([]byte, error) {
	return Canonical(b.object(false, true))
}

// CoreBytes is the canonical core form: the whole object
// except the signature and the measurement. The core is what
// a finalize computes before the manifest is rendered (the
// measurement does not exist yet), and its hash is what the
// rendered manifest binds, so a bundle whose core differs
// from the manifest-bound hash is refused at node startup.
// Excluding exactly the measurement is what keeps that
// binding free of circularity: the measurement is a function
// of the manifest, and the manifest carries the core hash.
func (b *Bundle) CoreBytes() ([]byte, error) {
	return Canonical(b.object(false, false))
}

// CoreHash is the SHA-256 of the canonical core form.
func (b *Bundle) CoreHash() ([32]byte, error) {
	core, err := b.CoreBytes()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(core), nil
}

// ServedBytes is the bundle's served form: the canonical
// bytes of the whole object, signature included.
func (b *Bundle) ServedBytes() ([]byte, error) {
	return Canonical(b.object(true, true))
}

func (b *Bundle) sign(key *rsa.PrivateKey) error {
	signed, err := b.SignedBytes()
	if err != nil {
		return err
	}
	digest := sha256.Sum256(signed)
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		return fmt.Errorf("proof bundle: sign with the enclave signing key: %w", err)
	}
	b.Signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// SignerKey parses the bundle's carried signer public key.
func (b *Bundle) SignerKey() (*rsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(b.SignerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("the bundle's signer public key is not base64: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse the bundle's signer public key: %w", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("the bundle's signer public key is %T, not an RSA key", pub)
	}
	return rsaPub, nil
}

// SignerMRSIGNER is the SGX signer hash of the bundle's
// carried signer key: the SHA-256 of the RSA modulus in the
// little-endian byte order the SIGSTRUCT carries it in,
// padded to the key's byte size. A quote issued for an
// enclave this key signed carries exactly this value as its
// MRSIGNER.
func (b *Bundle) SignerMRSIGNER() ([32]byte, error) {
	pub, err := b.SignerKey()
	if err != nil {
		return [32]byte{}, err
	}
	return MRSIGNEROf(pub), nil
}

// MRSIGNEROf computes the SGX signer hash of an RSA public
// key (see Bundle.SignerMRSIGNER).
func MRSIGNEROf(pub *rsa.PublicKey) [32]byte {
	size := (pub.N.BitLen() + 7) / 8
	be := pub.N.Bytes()
	le := make([]byte, size)
	for i, c := range be {
		le[size-1-i] = c
	}
	return sha256.Sum256(le)
}

// VerifySignature checks the bundle's signature over its
// canonical signed form, under its carried signer key.
func (b *Bundle) VerifySignature() error {
	pub, err := b.SignerKey()
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(b.Signature)
	if err != nil {
		return fmt.Errorf("the bundle's signature is not base64: %w", err)
	}
	signed, err := b.SignedBytes()
	if err != nil {
		return err
	}
	digest := sha256.Sum256(signed)
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return fmt.Errorf("the bundle's signature does not verify under its signer key: %w", err)
	}
	return nil
}

// ParseBundle parses a bundle's served bytes. The bytes must
// be the canonical form: a bundle in any other spelling is
// refused, so the bytes a node serves are the bytes every
// check in this package is computed over.
func ParseBundle(raw []byte) (*Bundle, error) {
	if !IsCanonical(raw) {
		return nil, fmt.Errorf("the proof bundle is not in canonical form")
	}
	v, err := ParseJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("parse the proof bundle: %w", err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("the proof bundle is not a JSON object")
	}
	b := &Bundle{raw: obj}
	b.SpecID = StringField(obj, "specId")
	b.SpecVersion = StringField(obj, "specVersion")
	b.SpecHash = StringField(obj, "specHash")
	b.Form = StringField(obj, "form")
	b.Mechanism = StringField(obj, "mechanism")
	b.BusinessProofHash = StringField(obj, "businessProofHash")
	b.Measurement = StringField(obj, "measurement")
	b.SignerPublicKey = StringField(obj, "signerPublicKey")
	b.Signature = StringField(obj, "signature")
	if fw := ObjectField(obj, "framework"); fw != nil {
		b.FrameworkCommit = StringField(fw, "commit")
	}
	entries, err := ObjectArray(obj, "declassification")
	if err != nil {
		return nil, fmt.Errorf("proof bundle declassification: %w", err)
	}
	for _, e := range entries {
		b.Declassification = append(b.Declassification, DeclassificationEntry{
			Data:      StringField(e, "data"),
			Recipient: StringField(e, "recipient"),
			Trigger:   StringField(e, "trigger"),
		})
	}
	if b.Declassification == nil {
		b.Declassification = []DeclassificationEntry{}
	}
	evidence, err := ObjectArray(obj, "capabilityEvidence")
	if err != nil {
		return nil, fmt.Errorf("proof bundle capability evidence: %w", err)
	}
	for _, e := range evidence {
		ev := Evidence{Artifact: StringField(e, "artifact")}
		ev.EntryExported, _ = ObjectField(e, "entryExported").(bool)
		ev.ContractLinked, _ = ObjectField(e, "contractLinked").(bool)
		if ev.UndefinedSymbols, err = StringArray(e, "undefinedSymbols"); err != nil {
			return nil, fmt.Errorf("proof bundle evidence: %w", err)
		}
		if ev.EgressPrimitives, err = StringArray(e, "egressPrimitives"); err != nil {
			return nil, fmt.Errorf("proof bundle evidence: %w", err)
		}
		b.CapabilityEvidence = append(b.CapabilityEvidence, ev)
	}
	if b.SpecID == "" || b.SpecVersion == "" || b.SpecHash == "" || b.Measurement == "" ||
		b.SignerPublicKey == "" || b.Signature == "" {
		return nil, fmt.Errorf("the proof bundle is missing a required field (spec id, spec version, spec hash, measurement, signer public key or signature)")
	}
	// The parsed bundle must re-serialise to the bytes it
	// was parsed from: no field the checks do not see may
	// ride along.
	reserialised, err := b.ServedBytes()
	if err != nil {
		return nil, err
	}
	if string(reserialised) != string(raw) {
		return nil, fmt.Errorf("the proof bundle carries fields outside its defined set")
	}
	return b, nil
}

// DeclassificationHash is the SHA-256 of the canonical form
// of the bundle's declassification list alone: the value a
// client pins when it wants to accept exactly one declared
// list for a service.
func (b *Bundle) DeclassificationHash() ([32]byte, error) {
	list := make([]any, 0, len(b.Declassification))
	for _, e := range b.Declassification {
		list = append(list, map[string]any{
			"data":      e.Data,
			"recipient": e.Recipient,
			"trigger":   e.Trigger,
		})
	}
	canon, err := Canonical(list)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(canon), nil
}

// LoadBundle is the node-side startup load, shared by both
// forms. path names the bundle file the deployment package
// carries; expectedCoreHashHex is the core hash the signed
// manifest binds (the RATLS_PROOF_BUNDLE_SHA256 value). Both
// empty means the deployment carries no bundle: nil is
// returned and the node behaves exactly as a node without
// one. Exactly one of them set is a deployment defect and
// fails. A present bundle that does not parse, whose core
// hash differs from the bound value, or whose signature does
// not verify, fails startup with the reason: a swapped or
// altered bundle file is refused here, before anything
// serves.
func LoadBundle(path, expectedCoreHashHex string) ([]byte, error) {
	if path == "" && expectedCoreHashHex == "" {
		return nil, nil
	}
	if path == "" {
		return nil, fmt.Errorf("the deployment's manifest binds a proof bundle hash (%s) but names no bundle file", expectedCoreHashHex)
	}
	if expectedCoreHashHex == "" {
		return nil, fmt.Errorf("the deployment carries a proof bundle file (%s) but its manifest binds no bundle hash; an unbound bundle is never served", path)
	}
	want, err := hex.DecodeString(strings.TrimPrefix(expectedCoreHashHex, "0x"))
	if err != nil || len(want) != sha256.Size {
		return nil, fmt.Errorf("the manifest-bound proof bundle hash %q is not a SHA-256 hash", expectedCoreHashHex)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the proof bundle %s: %w", path, err)
	}
	b, err := ParseBundle(raw)
	if err != nil {
		return nil, fmt.Errorf("proof bundle %s: %w", path, err)
	}
	core, err := b.CoreHash()
	if err != nil {
		return nil, fmt.Errorf("proof bundle %s: %w", path, err)
	}
	if subtle.ConstantTimeCompare(core[:], want) != 1 {
		return nil, fmt.Errorf("proof bundle %s: its core hash %x does not match the hash %s the signed manifest binds; the bundle does not belong to this deployment's measurement", path, core, expectedCoreHashHex)
	}
	if err := b.VerifySignature(); err != nil {
		return nil, fmt.Errorf("proof bundle %s: %w", path, err)
	}
	return raw, nil
}

package appclient

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/rqlite/rqlite/v10/internal/proofbundle"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

// PinnedSpec is what a client holds about the universal
// data-handling spec before it verifies anything: the spec
// itself, obtained out of band from the publication channel,
// never from the node being verified (a spec the node
// supplied would make the verification circular).
type PinnedSpec struct {
	// Canonical is the pinned spec's canonical bytes
	// (docs/proof-spec.json as published). Their SHA-256 is
	// the hash a bundle must name.
	Canonical []byte
	// ID and Version are the spec identity the client
	// accepts. A bundle naming any other id or version is
	// rejected: an unknown spec is never an invitation to
	// fetch a newer one. Empty fields are taken from the
	// pinned bytes themselves.
	ID      string
	Version string
	// DeclassificationHash, when set, pins the exact
	// declassification list the client agreed to for this
	// service: the SHA-256 of the canonical form of the
	// bundle's list alone (see
	// proofbundle.Bundle.DeclassificationHash). A bundle
	// whose list hashes to anything else is rejected.
	DeclassificationHash *[32]byte
}

// VerifyProofBundle checks the response's proof bundle
// against this response's own quote and the pinned spec, as
// one closed set of equalities; any one failing rejects:
//
//   - the response carries a bundle, and the bundle parses;
//   - the bundle's spec id and version are the pinned ones,
//     and its spec hash is the hash of the pinned canonical
//     bytes;
//   - the bundle's measurement equals the quote's MRENCLAVE;
//   - the bundle's signer hash (the MRSIGNER of its carried
//     signing key) equals the quote's MRSIGNER, and the
//     bundle's signature verifies under that key;
//   - the quote's report data binds this response's
//     negotiation key, as in Verify;
//   - when the pin carries a declassification list hash, the
//     bundle's list hashes to it.
//
// Quote chain verification itself (signature chain,
// collateral, TCB) stays Verify's job: the two are used
// together, Verify for the quote, this for the bundle the
// quote anchors. A response without a bundle fails this
// check and only this check; Verify's behaviour is
// unchanged either way.
func (r *AuthResponse) VerifyProofBundle(pin PinnedSpec) (*proofbundle.Bundle, error) {
	if len(pin.Canonical) == 0 {
		return nil, fmt.Errorf("no pinned spec supplied: the spec is held out of band, before verification, never taken from the node")
	}
	spec, err := proofbundle.ParseSpec(pin.Canonical)
	if err != nil {
		return nil, fmt.Errorf("pinned spec: %w", err)
	}
	if pin.ID != "" && pin.ID != spec.ID {
		return nil, fmt.Errorf("the pin names spec %q but the pinned bytes are spec %q", pin.ID, spec.ID)
	}
	if pin.Version != "" && pin.Version != spec.Version {
		return nil, fmt.Errorf("the pin names spec version %q but the pinned bytes are version %q", pin.Version, spec.Version)
	}
	if r.ProofBundle == "" {
		return nil, fmt.Errorf("the response carries no proof bundle")
	}
	bundle, err := proofbundle.ParseBundle([]byte(r.ProofBundle))
	if err != nil {
		return nil, fmt.Errorf("proof bundle: %w", err)
	}
	if bundle.SpecID != spec.ID {
		return nil, fmt.Errorf("the bundle names spec %q; the pinned spec is %q", bundle.SpecID, spec.ID)
	}
	if bundle.SpecVersion != spec.Version {
		return nil, fmt.Errorf("the bundle names spec version %q; the pinned spec is version %q: an unknown spec version is a rejection, not an upgrade", bundle.SpecVersion, spec.Version)
	}
	if bundle.SpecHash != hex.EncodeToString(spec.Hash[:]) {
		return nil, fmt.Errorf("the bundle's spec hash %s is not the pinned spec's hash %s", bundle.SpecHash, hex.EncodeToString(spec.Hash[:]))
	}
	quoteRaw, err := base64.StdEncoding.DecodeString(r.Attestation)
	if err != nil {
		return nil, fmt.Errorf("attestation is not base64: %w", err)
	}
	q, err := ratls.ParseQuote(quoteRaw)
	if err != nil {
		return nil, fmt.Errorf("parse the response's quote: %w", err)
	}
	negotiationKey, err := base64.StdEncoding.DecodeString(r.NegotiationKey)
	if err != nil {
		return nil, fmt.Errorf("negotiation key is not base64: %w", err)
	}
	if reportData := sha512.Sum512(negotiationKey); q.ReportData != reportData {
		return nil, fmt.Errorf("attestation report data does not bind the response's negotiation key")
	}
	measurement, err := registry.ParseMeasurement(bundle.Measurement)
	if err != nil {
		return nil, fmt.Errorf("the bundle's measurement: %w", err)
	}
	if measurement != q.MRENCLAVE {
		return nil, fmt.Errorf("the bundle's measurement %s is not the quote's measurement %x", bundle.Measurement, q.MRENCLAVE)
	}
	signer, err := bundle.SignerMRSIGNER()
	if err != nil {
		return nil, fmt.Errorf("proof bundle: %w", err)
	}
	if signer != q.MRSIGNER {
		return nil, fmt.Errorf("the bundle's signer hash %x is not the quote's signer hash %x", signer, q.MRSIGNER)
	}
	if err := bundle.VerifySignature(); err != nil {
		return nil, err
	}
	if pin.DeclassificationHash != nil {
		listHash, err := bundle.DeclassificationHash()
		if err != nil {
			return nil, err
		}
		if listHash != *pin.DeclassificationHash {
			return nil, fmt.Errorf("the bundle's declassification list does not hash to the pinned list hash")
		}
	}
	return bundle, nil
}

// Explanation is the plain-words rendering of what is in
// force for a deployment: the universal spec's own
// plain-language statements, plus this deployment's
// exception entries rendered mechanically from the verified
// bundle. It is produced only from the pinned canonical spec
// bytes and a bundle that passed VerifyProofBundle, so what
// the reader sees cannot drift from what was checked.
type Explanation struct {
	SpecID      string
	SpecVersion string
	Measurement string
	// Statements are the spec's clause statements, in the
	// spec's own order, verbatim from the pinned spec.
	Statements []string
	// Exceptions renders the deployment's declassification
	// list: one line per entry, or the single statement that
	// there are no exceptions when the list is empty.
	Exceptions []string
}

// String renders the explanation as plain text, one
// statement per line, exceptions last.
func (e *Explanation) String() string {
	var sb strings.Builder
	for _, s := range e.Statements {
		sb.WriteString(s)
		sb.WriteString("\n")
	}
	for _, s := range e.Exceptions {
		sb.WriteString(s)
		sb.WriteString("\n")
	}
	return sb.String()
}

// ExplainProofBundle verifies the response's bundle (see
// VerifyProofBundle) and, only when verification passes,
// renders the explanation of what is in force. An unverified
// bundle is never explained: on any verification failure this
// returns the error and no explanation.
func (r *AuthResponse) ExplainProofBundle(pin PinnedSpec) (*Explanation, error) {
	bundle, err := r.VerifyProofBundle(pin)
	if err != nil {
		return nil, err
	}
	spec, err := proofbundle.ParseSpec(pin.Canonical)
	if err != nil {
		return nil, fmt.Errorf("pinned spec: %w", err)
	}
	e := &Explanation{
		SpecID:      spec.ID,
		SpecVersion: spec.Version,
		Measurement: bundle.Measurement,
	}
	for _, clause := range spec.Clauses {
		e.Statements = append(e.Statements, clause.Statement)
	}
	if len(bundle.Declassification) == 0 {
		e.Exceptions = append(e.Exceptions,
			"There are no exceptions. Nothing of yours is sent to anyone else.")
	}
	for _, entry := range bundle.Declassification {
		e.Exceptions = append(e.Exceptions, fmt.Sprintf(
			"Exception: send %s to %s, when you %s.", entry.Data, entry.Recipient, entry.Trigger))
	}
	return e, nil
}

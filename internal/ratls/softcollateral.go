package ratls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// This file is the collateral half of the software stand-in: the
// software authority constructs the full DCAP collateral document
// set for its platform, in the exact shapes Intel PCS serves, so
// the production collateral path (fetch through the configured
// PCS endpoint, then full evaluation: issuer chain anchoring,
// document signatures, revocation, TCB status, QE identity) runs
// against the software platform exactly as it runs against a
// hardware platform. The documents are data the authority
// constructs; nothing on the verification side treats them
// specially. The only substitution in verification remains the
// anchor judgement (see Verifier.AnchorHook): the documents'
// issuer chains anchor at the authority's root, which the
// judgement accepts as the Intel anchor.

// SoftCollateral is one constructed collateral document set: the
// TCB info and QE identity documents in their served form (the
// signed member next to its signature member), the PEM issuer
// chain both documents are served with, and the root CA and PCK
// CA revocation lists (DER, empty).
type SoftCollateral struct {
	TCBInfoJSON    []byte
	QEIdentityJSON []byte
	IssuerChainPEM []byte
	RootCACRL      []byte
	PCKCRL         []byte
}

// Collateral constructs the collateral document set for the
// platform spec describes (field groups left at their zero values
// take the default software platform's values, exactly as for
// quote issuance). The TCB info lists the platform's own TCB
// level with status UpToDate over a lower level with status
// SWHardeningNeeded; with outOfDate set, the level at the
// platform's own TCB is OutOfDate instead, under a higher
// UpToDate level the platform does not reach. The QE identity
// names the spec's QE under an all-ones attribute and miscselect
// mask, with its top TCB level at the spec's QE ISVSVN. Both
// revocation lists are empty.
func (a *SoftAuthority) Collateral(spec SoftSpec, outOfDate bool) (*SoftCollateral, error) {
	spec = spec.withDefaults()
	key, chain, err := softCollateralSigner(a)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	issue := now.Add(-time.Hour)
	next := now.Add(30 * 24 * time.Hour)
	tcb, err := signCollateralDoc(key, "tcbInfo", softTCBInfoContent(spec, outOfDate, issue, next))
	if err != nil {
		return nil, fmt.Errorf("TCB info document: %w", err)
	}
	qe, err := signCollateralDoc(key, "enclaveIdentity", softQEIdentityContent(spec, issue, next))
	if err != nil {
		return nil, fmt.Errorf("QE identity document: %w", err)
	}
	rootCRL, err := softCRL(a.RootCert, a.rootKey)
	if err != nil {
		return nil, fmt.Errorf("root CA CRL: %w", err)
	}
	pckCRL, err := softCRL(a.interCert, a.interKey)
	if err != nil {
		return nil, fmt.Errorf("PCK CRL: %w", err)
	}
	return &SoftCollateral{
		TCBInfoJSON:    tcb,
		QEIdentityJSON: qe,
		IssuerChainPEM: chain,
		RootCACRL:      rootCRL,
		PCKCRL:         pckCRL,
	}, nil
}

// softCollateralSigner creates the collateral signing key and
// certificate under the authority's platform CA, plus the PEM
// issuer chain (signing leaf, then the CA) the documents are
// served with.
func softCollateralSigner(a *SoftAuthority) (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(77),
		Subject:               pkix.Name{CommonName: "SGX TCB Signing"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.interCert, &key.PublicKey, a.interKey)
	if err != nil {
		return nil, nil, err
	}
	chain := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.interCert.Raw})...,
	)
	return key, chain, nil
}

// signCollateralDoc signs a collateral document's signed content
// (the inner JSON object) and returns the full document in the
// served shape: the content under its member name next to the
// signature member, the signature computed over the content bytes
// exactly as they appear.
func signCollateralDoc(key *ecdsa.PrivateKey, member, content string) ([]byte, error) {
	h := sha256.Sum256([]byte(content))
	sig, err := rawECDSASign(key, h[:])
	if err != nil {
		return nil, err
	}
	return []byte(`{"` + member + `":` + content + `,"signature":"` + hex.EncodeToString(sig) + `"}`), nil
}

func svnList(components []int) string {
	parts := make([]string, len(components))
	for i, svn := range components {
		parts[i] = fmt.Sprintf(`{"svn":%d}`, svn)
	}
	return strings.Join(parts, ",")
}

func shiftedComponents(spec SoftSpec, delta int) []int {
	out := make([]int, len(spec.TCBComponents))
	for i, svn := range spec.TCBComponents {
		v := svn + delta
		if v < 0 {
			v = 0
		}
		out[i] = v
	}
	return out
}

func shiftedPCESVN(spec SoftSpec, delta int) int {
	if v := spec.PCESVN + delta; v > 0 {
		return v
	}
	return 0
}

func collateralDates(issue, next time.Time) (string, string) {
	const layout = "2006-01-02T15:04:05Z"
	return issue.UTC().Format(layout), next.UTC().Format(layout)
}

// softTCBInfoContent builds the signed content of a TCB info
// document (the tcbInfo member's value) for the platform spec
// describes.
func softTCBInfoContent(spec SoftSpec, outOfDate bool, issue, next time.Time) string {
	issueDate, nextUpdate := collateralDates(issue, next)
	var levels string
	if outOfDate {
		levels = fmt.Sprintf(`{"tcb":{"sgxtcbcomponents":[%s],"pcesvn":%d},"tcbDate":%q,"tcbStatus":"UpToDate","advisoryIDs":[]},`+
			`{"tcb":{"sgxtcbcomponents":[%s],"pcesvn":%d},"tcbDate":%q,"tcbStatus":"OutOfDate","advisoryIDs":[]}`,
			svnList(shiftedComponents(spec, 8)), shiftedPCESVN(spec, 8), issueDate,
			svnList(spec.TCBComponents[:]), spec.PCESVN, issueDate)
	} else {
		levels = fmt.Sprintf(`{"tcb":{"sgxtcbcomponents":[%s],"pcesvn":%d},"tcbDate":%q,"tcbStatus":"UpToDate","advisoryIDs":[]},`+
			`{"tcb":{"sgxtcbcomponents":[%s],"pcesvn":%d},"tcbDate":%q,"tcbStatus":"SWHardeningNeeded","advisoryIDs":[]}`,
			svnList(spec.TCBComponents[:]), spec.PCESVN, issueDate,
			svnList(shiftedComponents(spec, -8)), shiftedPCESVN(spec, -8), issueDate)
	}
	return fmt.Sprintf(`{"id":"SGX","version":3,"issueDate":%q,"nextUpdate":%q,"fmspc":"%X","pceId":"%04X","tcbType":0,"tcbLevels":[%s]}`,
		issueDate, nextUpdate, spec.FMSPC, spec.PCEID, levels)
}

// softQEIdentityContent builds the signed content of a QE
// identity document (the enclaveIdentity member's value) for the
// QE spec describes: same MRSIGNER and product id, all attributes
// significant under an all-ones mask, and two TCB levels, the top
// one at the spec's own ISVSVN.
func softQEIdentityContent(spec SoftSpec, issue, next time.Time) string {
	issueDate, nextUpdate := collateralDates(issue, next)
	attrs := strings.ToUpper(hex.EncodeToString(spec.QEAttributes[:]))
	return fmt.Sprintf(`{"id":"QE","version":2,"issueDate":%q,"nextUpdate":%q,`+
		`"miscselect":"%08X","miscselectMask":"FFFFFFFF","attributes":"%s","attributesMask":"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",`+
		`"mrsigner":"%X","isvprodid":%d,"tcbLevels":[`+
		`{"tcb":{"isvsvn":%d},"tcbDate":%q,"tcbStatus":"UpToDate"},`+
		`{"tcb":{"isvsvn":1},"tcbDate":%q,"tcbStatus":"OutOfDate"}]}`,
		issueDate, nextUpdate,
		spec.QEMiscSelect, attrs, spec.QEMRSigner, spec.QEISVProdID, spec.QEISVSVN,
		issueDate, issueDate)
}

// softCRL builds a signed, empty revocation list under the given
// issuer.
func softCRL(issuer *x509.Certificate, key *ecdsa.PrivateKey) ([]byte, error) {
	return x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Hour),
		NextUpdate: time.Now().Add(24 * time.Hour),
	}, issuer, key)
}

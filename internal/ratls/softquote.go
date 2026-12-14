package ratls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"
)

// This file is the software stand-in for the single hardware step in
// RA-TLS: obtaining a quote signed by the platform. It produces quotes
// in the exact DCAP v3 byte format, signed by a software attestation
// key, with a QE report signed by a software PCK key whose certificate
// chain leads to a configurable root. Everything downstream of the
// quote bytes (parsing, chain verification, signature verification,
// measurement extraction, report-data binding) is the production code
// path and does not know the quote came from software.
//
// The stand-in is used only when a real hardware quote attempt has
// failed (see HardwareFirstSource), and in tests.

// SoftAuthority is a software quote-signing authority: a root CA, an
// intermediate "platform CA", and the machinery to issue per-node PCK
// certificates and attestation keys.
type SoftAuthority struct {
	RootCert    *x509.Certificate
	rootKey     *ecdsa.PrivateKey
	interCert   *x509.Certificate
	interKey    *ecdsa.PrivateKey
	RootCertPEM []byte
}

// NewSoftAuthority creates a software root and intermediate CA.
func NewSoftAuthority() (*SoftAuthority, error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Soft SGX Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, err
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Soft SGX Platform CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		return nil, err
	}

	return &SoftAuthority{
		RootCert:    rootCert,
		rootKey:     rootKey,
		interCert:   interCert,
		interKey:    interKey,
		RootCertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}),
	}, nil
}

// SoftSpec shapes a software quote's platform description. A
// software quote is a complete platform description, in the same
// shape as a hardware quote: the PCK certificate carries the SGX
// extensions (FMSPC, TCB component SVNs, PCEID, PCESVN, SGX
// type), the generated quote's ISV report body carries the same
// TCB components as its CPU SVN and the header the same PCESVN,
// and the QE report body carries the given QE identity fields, so
// DCAP collateral verification runs against software quotes
// exactly as it runs against hardware quotes. A field group left
// at its zero value takes the default software platform's value
// (see defaultSoftSpec), so every software quote carries the
// full description.
type SoftSpec struct {
	// FMSPC is the platform family, six bytes.
	FMSPC         []byte
	TCBComponents [16]int
	PCESVN        int
	// PCEID is the platform's PCE identifier, two bytes. The
	// zero value is the default platform's, which is also zero.
	PCEID [2]byte
	// ISVAttributes optionally overrides the ISV report body's
	// enclave attributes. The zero value produces the default
	// attributes of a normal enclave: initialized, 64-bit, not a
	// debug enclave, XFRM with the legacy x87 and SSE bits.
	ISVAttributes [16]byte
	// QE report body fields.
	QEMRSigner   [32]byte
	QEISVProdID  uint16
	QEISVSVN     uint16
	QEAttributes [16]byte
	QEMiscSelect uint32
}

// defaultISVAttributes is the report body attributes value the
// software quote source emits when the spec does not override it:
// flags initialized and 64-bit, XFRM legacy bits set.
var defaultISVAttributes = [16]byte{0: attrFlagInitted | attrFlagMode64Bit, 8: attrXFRMLegacy}

// defaultSoftSpec is the software platform profile a quote
// carries for every field group its spec leaves at the zero
// value: a current platform (all TCB component SVNs and the
// PCESVN at 16) in the fixture family, with a zero QE report body
// (zero MRSIGNER, product id, SVN, attributes and miscselect).
var defaultSoftSpec = func() SoftSpec {
	s := SoftSpec{
		FMSPC:  []byte{0x00, 0x60, 0x6A, 0x00, 0x00, 0x00},
		PCESVN: 16,
	}
	for i := range s.TCBComponents {
		s.TCBComponents[i] = 16
	}
	return s
}()

// withDefaults returns the spec with every field group left at
// its zero value taken from defaultSoftSpec. The certificate
// extension, the quote's CPU SVN and header PCESVN, and the QE
// report body are all built from the normalised spec, so they
// agree with each other exactly as a hardware platform's do.
func (s SoftSpec) withDefaults() SoftSpec {
	if len(s.FMSPC) != 6 {
		s.FMSPC = defaultSoftSpec.FMSPC
	}
	if s.TCBComponents == ([16]int{}) {
		s.TCBComponents = defaultSoftSpec.TCBComponents
	}
	if s.PCESVN == 0 {
		s.PCESVN = defaultSoftSpec.PCESVN
	}
	return s
}

// sgxExtensionValue builds the DER value of the SGX extensions
// extension (OID 1.2.840.113741.1.13.1) for a PCK certificate,
// in the entry shapes a hardware PCK certificate carries: a
// sequence of (OID, value) entries holding the TCB (a sequence
// of (OID, integer) component entries: arcs 1 to 16 below the
// TCB OID are the component SVNs, arc 17 is the PCESVN), the
// PCEID (an octet string of two bytes), the FMSPC (an octet
// string of six bytes) and the SGX type (an enumerated value,
// 0 for Standard).
func sgxExtensionValue(spec SoftSpec) ([]byte, error) {
	type entry struct {
		OID   asn1.ObjectIdentifier
		Value asn1.RawValue
	}
	type component struct {
		OID   asn1.ObjectIdentifier
		Value int
	}
	raw := func(der []byte) (asn1.RawValue, error) {
		var rv asn1.RawValue
		_, err := asn1.Unmarshal(der, &rv)
		return rv, err
	}
	comps := make([]component, 0, 17)
	for i, svn := range spec.TCBComponents {
		oid := append(asn1.ObjectIdentifier{}, oidSGXTCB...)
		comps = append(comps, component{OID: append(oid, i+1), Value: svn})
	}
	pceOID := append(append(asn1.ObjectIdentifier{}, oidSGXTCB...), 17)
	comps = append(comps, component{OID: pceOID, Value: spec.PCESVN})
	tcbSeq, err := asn1.Marshal(comps)
	if err != nil {
		return nil, err
	}
	tcbRaw, err := raw(tcbSeq)
	if err != nil {
		return nil, err
	}
	sgxType, err := asn1.Marshal(asn1.Enumerated(0))
	if err != nil {
		return nil, err
	}
	sgxTypeRaw, err := raw(sgxType)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal([]entry{
		{OID: oidSGXTCB, Value: tcbRaw},
		{OID: oidSGXPCEID, Value: asn1.RawValue{Tag: 4, Bytes: spec.PCEID[:]}},
		{OID: oidSGXFMSPC, Value: asn1.RawValue{Tag: 4, Bytes: spec.FMSPC}},
		{OID: oidSGXType, Value: sgxTypeRaw},
	})
}

// IssueNode creates a software quote source for one node with the given
// measurement: a fresh PCK key and certificate (issued by the
// intermediate) and a fresh attestation key.
func (a *SoftAuthority) IssueNode(mrenclave, mrsigner [32]byte) (*SoftQuoteSource, error) {
	return a.IssueNodeEx(mrenclave, mrsigner, SoftSpec{})
}

// IssueNodeEx is IssueNode with a SoftSpec shaping the quote.
func (a *SoftAuthority) IssueNodeEx(mrenclave, mrsigner [32]byte, spec SoftSpec) (*SoftQuoteSource, error) {
	spec = spec.withDefaults()
	pckKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pckTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "Soft SGX PCK"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	extValue, err := sgxExtensionValue(spec)
	if err != nil {
		return nil, fmt.Errorf("build SGX extensions: %w", err)
	}
	pckTmpl.ExtraExtensions = []pkix.Extension{{Id: oidSGXExtensions, Value: extValue}}
	pckDER, err := x509.CreateCertificate(rand.Reader, pckTmpl, a.interCert, &pckKey.PublicKey, a.interKey)
	if err != nil {
		return nil, err
	}
	interDER := a.interCert.Raw
	chainPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pckDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER})...,
	)
	// The chain ends with the root certificate, as a hardware
	// quote's certification data does.
	chainPEM = append(chainPEM, a.RootCertPEM...)

	attKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &SoftQuoteSource{
		mrenclave: mrenclave,
		mrsigner:  mrsigner,
		pckKey:    pckKey,
		pckChain:  chainPEM,
		attKey:    attKey,
		spec:      spec,
	}, nil
}

// SoftQuoteSource produces DCAP v3 quotes in software. It implements
// QuoteSource.
type SoftQuoteSource struct {
	mrenclave [32]byte
	mrsigner  [32]byte
	pckKey    *ecdsa.PrivateKey
	pckChain  []byte // PEM: PCK leaf + intermediate
	attKey    *ecdsa.PrivateKey
	spec      SoftSpec
}

// GetQuote builds and signs a quote binding reportData.
func (s *SoftQuoteSource) GetQuote(reportData [sgxReportDataSize]byte) ([]byte, error) {
	// ISV report body. The CPU SVN carries the spec's TCB
	// components, as a hardware report carries the platform's.
	body := make([]byte, reportBodyLen)
	for i, svn := range s.spec.TCBComponents {
		body[i] = byte(svn)
	}
	attrs := s.spec.ISVAttributes
	if attrs == ([16]byte{}) {
		attrs = defaultISVAttributes
	}
	copy(body[attributesOff:], attrs[:])
	copy(body[mrEnclaveOff:], s.mrenclave[:])
	copy(body[mrSignerOff:], s.mrsigner[:])
	copy(body[reportDataOff:], reportData[:])

	// Header: version 3, ECDSA attestation key type (2), and the
	// spec's PCESVN.
	header := make([]byte, quoteHeaderLen)
	binary.LittleEndian.PutUint16(header[0:2], 3)
	binary.LittleEndian.PutUint16(header[2:4], 2)
	binary.LittleEndian.PutUint16(header[10:12], uint16(s.spec.PCESVN))

	signed := append(append([]byte{}, header...), body...)

	// Attestation public key bytes.
	attPub := make([]byte, ecdsaPubKeyLen)
	s.attKey.PublicKey.X.FillBytes(attPub[:32])
	s.attKey.PublicKey.Y.FillBytes(attPub[32:])

	// QE auth data: empty. QE report binds attestation key + auth data.
	authData := []byte{}
	qeReport := make([]byte, reportBodyLen)
	binary.LittleEndian.PutUint32(qeReport[miscSelectOff:], s.spec.QEMiscSelect)
	copy(qeReport[attributesOff:], s.spec.QEAttributes[:])
	copy(qeReport[mrSignerOff:], s.spec.QEMRSigner[:])
	binary.LittleEndian.PutUint16(qeReport[isvProdIDOff:], s.spec.QEISVProdID)
	binary.LittleEndian.PutUint16(qeReport[isvSVNOff:], s.spec.QEISVSVN)
	bind := sha256.Sum256(append(append([]byte{}, attPub...), authData...))
	copy(qeReport[reportDataOff:], bind[:])

	h := sha256.Sum256(qeReport)
	qeSig, err := rawECDSASign(s.pckKey, h[:])
	if err != nil {
		return nil, err
	}

	h = sha256.Sum256(signed)
	quoteSig, err := rawECDSASign(s.attKey, h[:])
	if err != nil {
		return nil, fmt.Errorf("sign quote: %w", err)
	}

	var sigData []byte
	sigData = append(sigData, quoteSig...)
	sigData = append(sigData, attPub...)
	sigData = append(sigData, qeReport...)
	sigData = append(sigData, qeSig...)
	var authSize [2]byte
	binary.LittleEndian.PutUint16(authSize[:], uint16(len(authData)))
	sigData = append(sigData, authSize[:]...)
	sigData = append(sigData, authData...)
	var certType [2]byte
	binary.LittleEndian.PutUint16(certType[:], certDataTypePCK)
	var certSize [4]byte
	binary.LittleEndian.PutUint32(certSize[:], uint32(len(s.pckChain)))
	sigData = append(sigData, certType[:]...)
	sigData = append(sigData, certSize[:]...)
	sigData = append(sigData, s.pckChain...)

	out := append([]byte{}, signed...)
	var sl [4]byte
	binary.LittleEndian.PutUint32(sl[:], uint32(len(sigData)))
	out = append(out, sl[:]...)
	out = append(out, sigData...)
	return out, nil
}

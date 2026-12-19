package ratls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
)

// DCAP quote (version 3) layout, as produced by Intel SGX hardware and by
// Gramine's /dev/attestation/quote. All offsets are fixed by the format.
//
//	[0:48]     header
//	[48:432]   ISV report body (SGX reportbody_t, 384 bytes)
//	[432:436]  signature data length (uint32 LE)
//	[436:...]  signature data:
//	             quote signature (64), attestation public key (64),
//	             QE report body (384), QE report signature (64),
//	             QE auth data size (uint16 LE), QE auth data,
//	             certification data type (uint16 LE),
//	             certification data size (uint32 LE), certification data
const (
	quoteHeaderLen    = 48
	reportBodyLen     = 384
	quoteSignedLen    = quoteHeaderLen + reportBodyLen // 432, bytes covered by quote signature
	sigDataLenOff     = quoteSignedLen
	sigDataOff        = sigDataLenOff + 4
	ecdsaSigLen       = 64
	ecdsaPubKeyLen    = 64
	qeReportOff       = sigDataOff + ecdsaSigLen + ecdsaPubKeyLen
	qeReportSigOff    = qeReportOff + reportBodyLen
	qeAuthSizeOff     = qeReportSigOff + ecdsaSigLen
	certDataTypePCK   = 5
	reportDataLen     = 64
	miscSelectOff     = 16  // within report body
	attributesOff     = 48  // within report body
	mrEnclaveOff      = 64  // within report body
	mrSignerOff       = 128 // within report body
	isvProdIDOff      = 256 // within report body
	isvSVNOff         = 258 // within report body
	reportDataOff     = 320 // within report body
	sgxReportDataSize = 64
)

// Quote is a parsed DCAP quote.
type Quote struct {
	Raw        []byte
	Version    uint16
	MRENCLAVE  [32]byte
	MRSIGNER   [32]byte
	ReportData [sgxReportDataSize]byte
	// CPUSVN is the platform TCB component SVN vector, from the
	// ISV report body, and PCESVN is the PCE SVN from the quote
	// header. Together they are the platform TCB the collateral
	// TCB level derivation runs against.
	CPUSVN [16]byte
	PCESVN uint16
	// Attributes is the ISV report body's enclave attributes
	// (flags then XFRM, eight bytes each).
	Attributes [16]byte
	// QEReport is the parsed QE report body from the quote's
	// signature data, used by QE identity collateral checks.
	QEReport QEReportBody
}

// QEReportBody is the subset of an SGX report body that the QE
// identity collateral document is checked against.
type QEReportBody struct {
	MRSigner   [32]byte
	ISVProdID  uint16
	ISVSVN     uint16
	Attributes [16]byte
	MiscSelect uint32
}

// ParseQuote parses the fixed-layout parts of a DCAP quote.
// Quote versions 3 and 4 share the layout parsed here.
func ParseQuote(raw []byte) (*Quote, error) {
	if len(raw) < sigDataOff+ecdsaSigLen+ecdsaPubKeyLen+reportBodyLen+ecdsaSigLen+2 {
		return nil, fmt.Errorf("quote too short: %d bytes", len(raw))
	}
	q := &Quote{Raw: raw}
	q.Version = binary.LittleEndian.Uint16(raw[0:2])
	if q.Version != 3 && q.Version != 4 {
		return nil, fmt.Errorf("unsupported quote version %d", q.Version)
	}
	q.PCESVN = binary.LittleEndian.Uint16(raw[10:12])
	body := raw[quoteHeaderLen:quoteSignedLen]
	copy(q.CPUSVN[:], body[0:16])
	copy(q.Attributes[:], body[attributesOff:attributesOff+16])
	copy(q.MRENCLAVE[:], body[mrEnclaveOff:mrEnclaveOff+32])
	copy(q.MRSIGNER[:], body[mrSignerOff:mrSignerOff+32])
	copy(q.ReportData[:], body[reportDataOff:reportDataOff+sgxReportDataSize])
	qe := raw[qeReportOff : qeReportOff+reportBodyLen]
	copy(q.QEReport.MRSigner[:], qe[mrSignerOff:mrSignerOff+32])
	q.QEReport.ISVProdID = binary.LittleEndian.Uint16(qe[isvProdIDOff:])
	q.QEReport.ISVSVN = binary.LittleEndian.Uint16(qe[isvSVNOff:])
	copy(q.QEReport.Attributes[:], qe[attributesOff:attributesOff+16])
	q.QEReport.MiscSelect = binary.LittleEndian.Uint32(qe[miscSelectOff:])
	return q, nil
}

// Enclave attribute flag bits in the first eight bytes of the
// report body attributes field, and the XFRM bits in the second
// eight bytes that every enclave must request.
const (
	attrFlagInitted   = 0x01 // enclave has been initialized
	attrFlagDebug     = 0x02 // enclave is a debug enclave
	attrFlagMode64Bit = 0x04 // enclave runs in 64-bit mode
	attrXFRMLegacy    = 0x03 // x87 and SSE state
)

// CheckProduction requires an initialized 64-bit enclave with debug disabled.
func (q *Quote) CheckProduction() error {
	return checkEnclaveAttributes(q.Attributes, false)
}

// checkEnclaveAttributes applies the enclave attribute rules to an
// ISV report body attributes field: the enclave must be
// initialized and in 64-bit mode, and its XFRM must include the
// legacy x87 and SSE bits. A debug enclave is rejected unless
// allowDebug is set, which only a test deployment's TCB policy
// opts in to (see TCBPolicy.AllowDebug).
func checkEnclaveAttributes(attrs [16]byte, allowDebug bool) error {
	flags := binary.LittleEndian.Uint64(attrs[0:8])
	xfrm := binary.LittleEndian.Uint64(attrs[8:16])
	if flags&attrFlagInitted == 0 {
		return errors.New("ratls: enclave is not initialized (INIT attribute not set)")
	}
	if flags&attrFlagMode64Bit == 0 {
		return errors.New("ratls: enclave is not in 64-bit mode")
	}
	if flags&attrFlagDebug != 0 && !allowDebug {
		return errors.New("ratls: debug enclave is not allowed (DEBUG attribute is set)")
	}
	if xfrm&attrXFRMLegacy != attrXFRMLegacy {
		return errors.New("ratls: enclave XFRM lacks the legacy x87 and SSE bits")
	}
	return nil
}

func rawECDSAVerify(pub *ecdsa.PublicKey, hash []byte, sig []byte) bool {
	if len(sig) != ecdsaSigLen {
		return false
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	return ecdsa.Verify(pub, hash, r, s)
}

func rawECDSASign(priv *ecdsa.PrivateKey, hash []byte) ([]byte, error) {
	r, s, err := ecdsa.Sign(rand.Reader, priv, hash)
	if err != nil {
		return nil, err
	}
	out := make([]byte, ecdsaSigLen)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

// VerifyQuoteSignatureChain verifies a DCAP quote end to end, except for
// collateral checks (TCB info and QE identity), which are a separate
// policy input and not part of the signature chain:
//
//  1. the PCK certificate chain in the quote's certification data,
//     verified and anchored at the Intel SGX Root CA by v (a nil
//     verifier applies the default anchor judgement, with no
//     anchor hook);
//  2. the QE report signature, made by the PCK key;
//  3. the binding of the attestation key into the QE report's report
//     data: SHA256(attestation key || QE auth data);
//  4. the quote signature, made by the attestation key over the quote
//     header and ISV report body.
func VerifyQuoteSignatureChain(raw []byte, v *Verifier) error {
	if v == nil {
		v = &Verifier{}
	}
	_, err := v.verifyQuoteChain(raw)
	return err
}

// verifyQuoteChain is VerifyQuoteSignatureChain, additionally
// returning the verified PCK leaf certificate (the collateral checks
// read the platform TCB data from its SGX extensions).
func (v *Verifier) verifyQuoteChain(raw []byte) (*x509.Certificate, error) {
	leaf, _, err := v.verifyQuoteChainFull(raw)
	return leaf, err
}

// verifyQuoteChainFull is verifyQuoteChain, additionally returning
// the VERIFIED PCK certificate chain (leaf first, root last) as
// chain building produced it, which the collateral revocation
// checks run against. The chain the quote presenter chose the
// order of is never used for revocation: only the verified chain
// states which CA actually issued the leaf.
func (v *Verifier) verifyQuoteChainFull(raw []byte) (*x509.Certificate, []*x509.Certificate, error) {
	if _, err := ParseQuote(raw); err != nil {
		return nil, nil, err
	}

	sigLen := int(binary.LittleEndian.Uint32(raw[sigDataLenOff:sigDataOff]))
	if sigDataOff+sigLen > len(raw) {
		return nil, nil, errors.New("quote signature data overruns quote")
	}
	sig := raw[sigDataOff : sigDataOff+sigLen]
	if len(sig) < ecdsaSigLen+ecdsaPubKeyLen+reportBodyLen+ecdsaSigLen+2 {
		return nil, nil, errors.New("quote signature data too short")
	}
	quoteSig := sig[:ecdsaSigLen]
	attKeyBytes := sig[ecdsaSigLen : ecdsaSigLen+ecdsaPubKeyLen]
	qeReport := sig[ecdsaSigLen+ecdsaPubKeyLen : ecdsaSigLen+ecdsaPubKeyLen+reportBodyLen]
	qeReportSig := sig[ecdsaSigLen+ecdsaPubKeyLen+reportBodyLen : ecdsaSigLen+ecdsaPubKeyLen+reportBodyLen+ecdsaSigLen]
	rest := sig[ecdsaSigLen+ecdsaPubKeyLen+reportBodyLen+ecdsaSigLen:]
	if len(rest) < 2 {
		return nil, nil, errors.New("missing QE auth data size")
	}
	authSize := int(binary.LittleEndian.Uint16(rest[:2]))
	rest = rest[2:]
	if len(rest) < authSize+2+4 {
		return nil, nil, errors.New("truncated QE auth / certification data")
	}
	authData := rest[:authSize]
	rest = rest[authSize:]
	certType := binary.LittleEndian.Uint16(rest[:2])
	certSize := int(binary.LittleEndian.Uint32(rest[2:6]))
	rest = rest[6:]
	if len(rest) < certSize {
		return nil, nil, errors.New("truncated certification data")
	}
	certData := rest[:certSize]
	if certType != certDataTypePCK {
		return nil, nil, fmt.Errorf("unsupported certification data type %d", certType)
	}

	pckLeaf, intermediates, _, err := parsePCKChainAll(certData)
	if err != nil {
		return nil, nil, err
	}
	verified, err := v.verifyAnchored(pckLeaf, intermediates, v.now())
	if err != nil {
		return nil, nil, fmt.Errorf("PCK chain verification failed: %w", err)
	}
	pckPub, ok := pckLeaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, nil, errors.New("PCK leaf public key is not ECDSA")
	}

	// QE report signature by PCK key.
	h := sha256.Sum256(qeReport)
	if !rawECDSAVerify(pckPub, h[:], qeReportSig) {
		return nil, nil, errors.New("QE report signature verification failed")
	}

	// QE report data binds the attestation key and the auth data.
	var expectRD [sgxReportDataSize]byte
	bind := sha256.Sum256(append(append([]byte{}, attKeyBytes...), authData...))
	copy(expectRD[:32], bind[:])
	qeRD := qeReport[reportDataOff : reportDataOff+sgxReportDataSize]
	if !bytes.Equal(expectRD[:], qeRD) {
		return nil, nil, errors.New("QE report data does not bind attestation key")
	}

	// Quote signature by attestation key.
	attPub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(attKeyBytes[:32]),
		Y:     new(big.Int).SetBytes(attKeyBytes[32:]),
	}
	if !elliptic.P256().IsOnCurve(attPub.X, attPub.Y) {
		return nil, nil, errors.New("attestation key is not on P-256")
	}
	h = sha256.Sum256(raw[:quoteSignedLen])
	if !rawECDSAVerify(attPub, h[:], quoteSig) {
		return nil, nil, errors.New("quote signature verification failed")
	}
	return pckLeaf, verified, nil
}

func parsePCKChain(data []byte) (leaf *x509.Certificate, intermediates *x509.CertPool, err error) {
	leaf, intermediates, _, err = parsePCKChainAll(data)
	return leaf, intermediates, err
}

// parsePCKChainAll parses a PEM certificate chain (leaf first),
// additionally returning the certificates as a slice in chain
// order.
func parsePCKChainAll(data []byte) (leaf *x509.Certificate, intermediates *x509.CertPool, certs []*x509.Certificate, err error) {
	intermediates = x509.NewCertPool()
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("parse PCK chain certificate: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, nil, nil, errors.New("no certificates in PCK chain")
	}
	leaf = certs[0]
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	return leaf, intermediates, certs, nil
}

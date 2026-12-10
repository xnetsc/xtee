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

// ParseQuote parses the fixed-layout parts of a DCAP v3 quote.
func ParseQuote(raw []byte) (*Quote, error) {
	if len(raw) < sigDataOff+ecdsaSigLen+ecdsaPubKeyLen+reportBodyLen+ecdsaSigLen+2 {
		return nil, fmt.Errorf("quote too short: %d bytes", len(raw))
	}
	q := &Quote{Raw: raw}
	q.Version = binary.LittleEndian.Uint16(raw[0:2])
	if q.Version != 3 {
		return nil, fmt.Errorf("unsupported quote version %d", q.Version)
	}
	body := raw[quoteHeaderLen:quoteSignedLen]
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
//     verified against roots;
//  2. the QE report signature, made by the PCK key;
//  3. the binding of the attestation key into the QE report's report
//     data: SHA256(attestation key || QE auth data);
//  4. the quote signature, made by the attestation key over the quote
//     header and ISV report body.
func VerifyQuoteSignatureChain(raw []byte, roots *x509.CertPool) error {
	_, err := verifyQuoteChain(raw, roots)
	return err
}

// verifyQuoteChain is VerifyQuoteSignatureChain, additionally
// returning the verified PCK leaf certificate (the collateral checks
// read the platform TCB data from its SGX extensions).
func verifyQuoteChain(raw []byte, roots *x509.CertPool) (*x509.Certificate, error) {
	if _, err := ParseQuote(raw); err != nil {
		return nil, err
	}

	sigLen := int(binary.LittleEndian.Uint32(raw[sigDataLenOff:sigDataOff]))
	if sigDataOff+sigLen > len(raw) {
		return nil, errors.New("quote signature data overruns quote")
	}
	sig := raw[sigDataOff : sigDataOff+sigLen]
	if len(sig) < ecdsaSigLen+ecdsaPubKeyLen+reportBodyLen+ecdsaSigLen+2 {
		return nil, errors.New("quote signature data too short")
	}
	quoteSig := sig[:ecdsaSigLen]
	attKeyBytes := sig[ecdsaSigLen : ecdsaSigLen+ecdsaPubKeyLen]
	qeReport := sig[ecdsaSigLen+ecdsaPubKeyLen : ecdsaSigLen+ecdsaPubKeyLen+reportBodyLen]
	qeReportSig := sig[ecdsaSigLen+ecdsaPubKeyLen+reportBodyLen : ecdsaSigLen+ecdsaPubKeyLen+reportBodyLen+ecdsaSigLen]
	rest := sig[ecdsaSigLen+ecdsaPubKeyLen+reportBodyLen+ecdsaSigLen:]
	if len(rest) < 2 {
		return nil, errors.New("missing QE auth data size")
	}
	authSize := int(binary.LittleEndian.Uint16(rest[:2]))
	rest = rest[2:]
	if len(rest) < authSize+2+4 {
		return nil, errors.New("truncated QE auth / certification data")
	}
	authData := rest[:authSize]
	rest = rest[authSize:]
	certType := binary.LittleEndian.Uint16(rest[:2])
	certSize := int(binary.LittleEndian.Uint32(rest[2:6]))
	rest = rest[6:]
	if len(rest) < certSize {
		return nil, errors.New("truncated certification data")
	}
	certData := rest[:certSize]
	if certType != certDataTypePCK {
		return nil, fmt.Errorf("unsupported certification data type %d", certType)
	}

	pckLeaf, intermediates, err := parsePCKChain(certData)
	if err != nil {
		return nil, err
	}
	if _, err := pckLeaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("PCK chain verification failed: %w", err)
	}
	pckPub, ok := pckLeaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("PCK leaf public key is not ECDSA")
	}

	// QE report signature by PCK key.
	h := sha256.Sum256(qeReport)
	if !rawECDSAVerify(pckPub, h[:], qeReportSig) {
		return nil, errors.New("QE report signature verification failed")
	}

	// QE report data binds the attestation key and the auth data.
	var expectRD [sgxReportDataSize]byte
	bind := sha256.Sum256(append(append([]byte{}, attKeyBytes...), authData...))
	copy(expectRD[:32], bind[:])
	qeRD := qeReport[reportDataOff : reportDataOff+sgxReportDataSize]
	if !bytes.Equal(expectRD[:], qeRD) {
		return nil, errors.New("QE report data does not bind attestation key")
	}

	// Quote signature by attestation key.
	attPub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(attKeyBytes[:32]),
		Y:     new(big.Int).SetBytes(attKeyBytes[32:]),
	}
	if !elliptic.P256().IsOnCurve(attPub.X, attPub.Y) {
		return nil, errors.New("attestation key is not on P-256")
	}
	h = sha256.Sum256(raw[:quoteSignedLen])
	if !rawECDSAVerify(attPub, h[:], quoteSig) {
		return nil, errors.New("quote signature verification failed")
	}
	return pckLeaf, nil
}

func parsePCKChain(data []byte) (leaf *x509.Certificate, intermediates *x509.CertPool, err error) {
	intermediates = x509.NewCertPool()
	var certs []*x509.Certificate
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
			return nil, nil, fmt.Errorf("parse PCK chain certificate: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, nil, errors.New("no certificates in PCK chain")
	}
	leaf = certs[0]
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	return leaf, intermediates, nil
}

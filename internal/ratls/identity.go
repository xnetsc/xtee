package ratls

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"
)

// QuoteExtensionOID carries the raw DCAP quote inside the identity
// certificate, as an X.509 extension.
var QuoteExtensionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2, 1}

// ConfigExtensionOID carries the identity of the configuration the
// node resolved from the contract, as an X.509 extension. Peers only
// connect when both sides resolved the same configuration.
var ConfigExtensionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2, 2}

// Identity is one node's RA-TLS identity: an ML-DSA-65 key pair that
// exists only in memory, and a self-signed certificate binding that
// key to a platform quote. The quote's report data is SHA-512 of the
// public key encoding, so a verifier can check that the quote was
// issued for exactly the key used in the TLS handshake.
type Identity struct {
	Certificate tls.Certificate
	Quote       []byte
	Measurement [32]byte // MRENCLAVE from the identity's own quote
	// ConfigID is the identity of the configuration this node
	// resolved from the contract. It is carried in the certificate;
	// zero means the certificate carries no configuration identity.
	ConfigID   [32]byte
	PrivateKey *mldsa.PrivateKey
	PublicKey  *mldsa.PublicKey
}

// ReportDataForKey computes the report data binding for a public key:
// SHA-512 of the PKIX encoding, exactly filling the 64-byte field.
func ReportDataForKey(pub crypto.PublicKey) ([sgxReportDataSize]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return [sgxReportDataSize]byte{}, err
	}
	return sha512.Sum512(der), nil
}

// GenerateIdentity creates a new in-memory ML-DSA-65 key pair, obtains
// a quote binding its public key from src, and builds the identity
// certificate carrying the quote. A non-zero configID is embedded in
// the certificate as the configuration identity. The certificate's
// validity window is centred on the system wall clock; services use
// GenerateIdentityAt with the coordinated clock instead.
func GenerateIdentity(src QuoteSource, configID [32]byte) (*Identity, error) {
	return GenerateIdentityAt(src, configID, time.Now())
}

// GenerateIdentityAt is GenerateIdentity with the certificate's
// validity window centred on now: the services pass the coordinated
// clock's time, so the window is a coordinated-time statement like
// every other absolute time in the system.
func GenerateIdentityAt(src QuoteSource, configID [32]byte, now time.Time) (*Identity, error) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("generate ML-DSA key: %w", err)
	}
	pub, _ := priv.Public().(*mldsa.PublicKey)

	rd, err := ReportDataForKey(pub)
	if err != nil {
		return nil, err
	}
	quote, err := src.GetQuote(rd)
	if err != nil {
		return nil, fmt.Errorf("get quote: %w", err)
	}
	parsed, err := ParseQuote(quote)
	if err != nil {
		return nil, fmt.Errorf("parse own quote: %w", err)
	}
	if parsed.ReportData != rd {
		return nil, fmt.Errorf("quote report data does not match identity key")
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "rqlite-ratls"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
		ExtraExtensions: []pkix.Extension{
			{Id: QuoteExtensionOID, Value: quote},
		},
	}
	if configID != ([32]byte{}) {
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{
			Id: ConfigExtensionOID, Value: configID[:],
		})
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("create identity certificate: %w", err)
	}
	return &Identity{
		Certificate: tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		},
		Quote:       quote,
		Measurement: parsed.MRENCLAVE,
		ConfigID:    configID,
		PrivateKey:  priv,
		PublicKey:   pub,
	}, nil
}

// ExtractConfigID returns the configuration identity carried by a
// certificate, if any.
func ExtractConfigID(cert *x509.Certificate) ([32]byte, bool) {
	var id [32]byte
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(ConfigExtensionOID) && len(ext.Value) == 32 {
			copy(id[:], ext.Value)
			return id, true
		}
	}
	return id, false
}

// Certificate returns the identity's leaf certificate, parsed.
func (id *Identity) Leaf() (*x509.Certificate, error) {
	return x509.ParseCertificate(id.Certificate.Certificate[0])
}

// ExtractQuote returns the quote carried by a certificate, if any.
func ExtractQuote(cert *x509.Certificate) ([]byte, bool) {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(QuoteExtensionOID) {
			return ext.Value, true
		}
	}
	return nil, false
}

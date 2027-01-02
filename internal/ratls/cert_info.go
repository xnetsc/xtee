package ratls

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"time"
)

// This file carries the compact certificate information
// the contract records for the cluster's signing key
// (user rulings, 2027-01-02): the certificate information
// and its root certificate's information, in pairs, keyed
// by certificate fingerprint, several pairs coexisting.
// The certificate body itself never goes on the contract
// — a certificate is far too large for that, and the
// user's words were always certificate INFORMATION on the
// contract — it is placed on the node as a file in the
// issuer's publish directory (see internal/oidckms), and
// a certificate stands in force exactly when the placed
// body matches the recorded information on public key,
// fingerprint and validity.

// IssuerCertInfo is the recorded information of one
// certificate: its public key, its fingerprint (the
// SHA-256 of its DER encoding), and its validity window.
// It is everything a verifier needs to judge a presented
// certificate against the record, and nothing more: no
// certificate body is in it.
type IssuerCertInfo struct {
	// PublicKey is the certificate's public key, parsed
	// from PublicKeyDER.
	PublicKey crypto.PublicKey
	// PublicKeyDER is the certificate's public key in
	// PKIX form, as recorded.
	PublicKeyDER []byte
	// Fingerprint is the SHA-256 of the certificate's
	// DER encoding: the certificate's name in the
	// record set and in every comparison.
	Fingerprint [32]byte
	// NotBefore and NotAfter are the certificate's
	// validity window, as recorded.
	NotBefore time.Time
	NotAfter  time.Time
}

// IssuerCertPair is one pair of the contract's issuer
// certificate record set: the information of the
// certificate a CA issued for the cluster's signing key,
// together with the information of that certificate's
// root. Root is nil when the bundle the pair was taken
// from carried no root: the root is optional in the
// record (the user's "ca根可有可无"), and a pair without
// root information sets no root condition.
type IssuerCertPair struct {
	Cert IssuerCertInfo
	Root *IssuerCertInfo
}

// CertificateFingerprint names a certificate: the
// SHA-256 of its DER encoding. It is the record set's
// key and the value every certificate comparison is made
// in.
func CertificateFingerprint(cert *x509.Certificate) [32]byte {
	return sha256.Sum256(cert.Raw)
}

// IssuerCertInfoOf reads one certificate's information
// for the record: its public key, its fingerprint and
// its validity window.
func IssuerCertInfoOf(cert *x509.Certificate) (IssuerCertInfo, error) {
	der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return IssuerCertInfo{}, fmt.Errorf("read the certificate's public key for its information record: %w", err)
	}
	return IssuerCertInfo{
		PublicKey:    cert.PublicKey,
		PublicKeyDER: der,
		Fingerprint:  CertificateFingerprint(cert),
		NotBefore:    cert.NotBefore,
		NotAfter:     cert.NotAfter,
	}, nil
}

// ParseCertificateBundle parses a PEM bundle wholly of
// certificates, in bundle order: the issued certificate
// first, then the chain toward the root, the root last
// when the bundle carries one. It errors on an empty
// value, on content outside the PEM blocks, on any
// non-certificate block, and on any block that does not
// parse: a bundle that is not wholly certificates is not
// a partial bundle, it is a malformed one.
func ParseCertificateBundle(b []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := b
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("parse certificate bundle: the value holds a %q PEM block, not a certificate", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate bundle: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("parse certificate bundle: the value holds no certificate")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("parse certificate bundle: the value holds content outside its PEM blocks")
	}
	return certs, nil
}

// IssuerCertInfoFromBundle extracts the pair a CA-issued
// bundle carries: the first certificate's information,
// and the root's information when the bundle carries a
// root — its last certificate, when that certificate is
// self-signed and is not the issued certificate itself.
// A bundle whose last certificate is not self-signed
// carries chain certificates but no root, and the pair
// then records no root.
func IssuerCertInfoFromBundle(certs []*x509.Certificate) (IssuerCertPair, error) {
	if len(certs) == 0 {
		return IssuerCertPair{}, fmt.Errorf("extract the certificate information: the bundle holds no certificate")
	}
	certInfo, err := IssuerCertInfoOf(certs[0])
	if err != nil {
		return IssuerCertPair{}, err
	}
	pair := IssuerCertPair{Cert: certInfo}
	if last := certs[len(certs)-1]; len(certs) > 1 && isSelfSignedCert(last) {
		rootInfo, err := IssuerCertInfoOf(last)
		if err != nil {
			return IssuerCertPair{}, err
		}
		pair.Root = &rootInfo
	}
	return pair, nil
}

// isSelfSignedCert reports whether a certificate is
// signed with its own key: its issuer is itself and the
// signature verifies under its own public key.
func isSelfSignedCert(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawSubject, cert.RawIssuer) &&
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

// IssuerCertInfoInForce reports whether a certificate
// information record is in force for a key at a moment:
// the record's public key is the key's, and the moment
// stands inside the record's validity window. It is the
// force judgement of the record alone, shared by every
// consumer of the record set.
func IssuerCertInfoInForce(info IssuerCertInfo, pub crypto.PublicKey, now time.Time) bool {
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return false
	}
	if !bytes.Equal(info.PublicKeyDER, pubDER) {
		return false
	}
	return !now.Before(info.NotBefore) && !now.After(info.NotAfter)
}

// PlacedCertInForce reports whether a certificate placed
// on a node is in force under a record set at a moment:
// the set carries a pair under the placed certificate's
// fingerprint, and that pair is in force for the key
// (see IssuerCertInfoInForce) — the pair's recorded key
// being the standing key's is what makes the placed
// certificate the recorded one, its fingerprint having
// keyed the pair. A placed certificate keying no pair, or
// a pair whose record names another key or whose window
// has closed, is not in force: the node then stands in
// the un-certified state, under the same key.
func PlacedCertInForce(set map[[32]byte]IssuerCertPair, placed *x509.Certificate, pub crypto.PublicKey, now time.Time) bool {
	if placed == nil {
		return false
	}
	pair, ok := set[CertificateFingerprint(placed)]
	if !ok {
		return false
	}
	return IssuerCertInfoInForce(pair.Cert, pub, now)
}

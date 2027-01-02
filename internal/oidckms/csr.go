package oidckms

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"net"
)

// The certificate signing request for the cluster's
// signing key: the certificate information a CA signs so
// the key becomes a certified key (user commission,
// 2027-01-02). It is generated in the same act that
// creates the key (see Issuer.CreateKey) and stored in
// the issuer documents beside the JWKS; every outlet
// serves the stored bytes under the same rule as the
// other documents. The operator picks it up from those
// outlets — the publish directory files, the node's
// document endpoints, the registration information — and
// takes it to a CA. The CA-issued certificate then comes
// back in two halves, neither of them a new channel: its
// information is recorded on the contract (the
// ratls.config.oidcIssuerCert entry, a set of
// information pairs keyed by certificate fingerprint —
// the certificate body is far too large for the
// contract, user ruling 2027-01-02), and its body is
// placed back onto the node as a file in this same
// publish directory, the CSR's path in reverse (see
// Issuer.IssuedCert).
//
// The subject is the issuer itself: the issuer URL's
// host, as CommonName and as the one subject alternative
// name (a DNS name, or an IP address when the host is
// one). The request asks for the basicConstraints
// CA:TRUE extension, because the certified key is the
// key the nodes' RA-TLS identity certificates are signed
// with once a certificate is recorded; whether an issuing
// CA grants that is the CA's act, and no verification in
// this system depends on the extension (the client-side
// judgement is a trace to the contract's record, not
// path validation — see internal/ratls).

// csrFileNames are the publish-directory file names of
// the CSR, one per cloud set, under the same naming rule
// as the other artifacts: a name alone says which cloud
// set the file belongs to. The CSR's content is one
// cluster's and is identical in both files, exactly as
// the discovery document and the JWKS are.
const (
	AliyunCSRFile = "aliyun-issuer-csr.pem"
	AWSCSRFile    = "aws-issuer-csr.pem"
)

// CSRContentType is the content type the CSR is served
// and published under: the PKCS#10 media type.
const CSRContentType = "application/pkcs10"

// IssuerCertFile is the publish-directory file name of
// the CA-issued certificate bundle for the cluster's
// signing key: the placement position the operator puts
// the issued bundle at, in the same directory the CSR
// was picked up from. The bundle is the issued
// certificate first, then the chain toward the root, the
// root last when the bundle carries one. The file is the
// operator's placement, not one of this package's
// artifacts: PublishArtifacts neither writes nor removes
// it, and no endpoint serves it — it is read in place by
// Issuer.IssuedCert and judged against the contract's
// information record (see internal/ratls).
const IssuerCertFile = "issuer-cert.pem"

// basicConstraintsCAExtension is the requested extension
// asking the CA to certify the key as an issuing key:
// extension 2.5.29.19 with the value SEQUENCE { BOOLEAN
// TRUE } (CA true, no path length constraint).
var basicConstraintsCAExtension = pkix.Extension{
	Id:    asn1.ObjectIdentifier{2, 5, 29, 19},
	Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff},
}

// renderCSR renders the signing request for one key: the
// PKCS#10 CSR of the key's public half, signed with the
// key, in PEM form. The subject is the issuer's host
// from cfg, so the CSR is a function of the key and the
// issuer configuration and nothing else.
func renderCSR(cfg *Config, signer crypto.Signer) (string, error) {
	host := issuerHost(cfg.IssuerURL)
	if host == "" {
		return "", fmt.Errorf("the issuer URL %q has no host to name as the CSR subject", cfg.IssuerURL)
	}
	tmpl := &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: host},
		ExtraExtensions: []pkix.Extension{basicConstraintsCAExtension},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, signer)
	if err != nil {
		return "", fmt.Errorf("create the certificate signing request for the issuer key: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// parseCSR parses a PEM CSR and verifies its signature:
// the check a consumer of the stored document can make
// that the request is intact and was signed by the key
// it names. It is the parse the package's tests pin the
// stored CSR against.
func parseCSR(pemText string) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, fmt.Errorf("the stored CSR is not a PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse the stored CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("the stored CSR's signature does not verify: %w", err)
	}
	return csr, nil
}

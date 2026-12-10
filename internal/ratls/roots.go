package ratls

import (
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"sync"
)

//go:embed intel_sgx_root_ca.pem
var intelSGXRootCAPEM []byte

var (
	intelRootOnce sync.Once
	intelRoot     *x509.Certificate
)

// intelRootCert returns the embedded Intel SGX Provisioning
// Certification Root CA certificate. It is the anchor of chain
// verification: every verified certificate chain (a quote's PCK
// chain, a collateral document's issuer chain) must terminate at
// this root, judged at one place (see Verifier.verifyAnchored).
// The single substitution is Verifier.AnchorHook.
func intelRootCert() *x509.Certificate {
	intelRootOnce.Do(func() {
		block, _ := pem.Decode(intelSGXRootCAPEM)
		if block == nil {
			panic("ratls: embedded Intel SGX root CA is not PEM")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			panic("ratls: embedded Intel SGX root CA does not parse: " + err.Error())
		}
		intelRoot = cert
	})
	return intelRoot
}

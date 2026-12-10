package ratls

import (
	"crypto/x509"
	_ "embed"
	"fmt"
)

//go:embed intel_sgx_root_ca.pem
var intelSGXRootCAPEM []byte

// DefaultRoots returns the root pool for quote chain verification: the
// Intel SGX Provisioning Certification Root CA, plus any extra roots
// supplied as PEM (for example the root of a software quote authority
// used when hardware is unavailable).
func DefaultRoots(extraPEMs ...[]byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(intelSGXRootCAPEM) {
		return nil, fmt.Errorf("failed to load embedded Intel SGX root CA")
	}
	for _, pem := range extraPEMs {
		if len(pem) == 0 {
			continue
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("failed to load extra root CA")
		}
	}
	return pool, nil
}

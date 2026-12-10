package ratls

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
)

// SoftNodeFile is the on-disk form of one node's software quote
// source, plus the root of the authority that issued it. It exists so
// that separate processes (which cannot share an in-memory
// SoftAuthority) can act as nodes of one simulated deployment when no
// SGX hardware is present.
type SoftNodeFile struct {
	MRENCLAVE   [32]byte `json:"mrenclave"`
	MRSIGNER    [32]byte `json:"mrsigner"`
	PCKKeyPEM   string   `json:"pckKeyPem"`
	AttKeyPEM   string   `json:"attKeyPem"`
	PCKChainPEM string   `json:"pckChainPem"`
	RootPEM     string   `json:"rootPem"`
}

func ecKeyToPEM(k *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), nil
}

func ecKeyFromPEM(s string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, fmt.Errorf("no PEM block")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

// IssueNodeFile creates the SoftNodeFile for one node with the given
// measurement under this authority.
func (a *SoftAuthority) IssueNodeFile(mrenclave [32]byte) (*SoftNodeFile, error) {
	sum := sha256.Sum256(a.RootCert.Raw)
	src, err := a.IssueNode(mrenclave, sum)
	if err != nil {
		return nil, err
	}
	pckPEM, err := ecKeyToPEM(src.pckKey)
	if err != nil {
		return nil, err
	}
	attPEM, err := ecKeyToPEM(src.attKey)
	if err != nil {
		return nil, err
	}
	return &SoftNodeFile{
		MRENCLAVE:   mrenclave,
		MRSIGNER:    sum,
		PCKKeyPEM:   pckPEM,
		AttKeyPEM:   attPEM,
		PCKChainPEM: string(src.pckChain),
		RootPEM:     string(a.RootCertPEM),
	}, nil
}

// Source reconstructs the software quote source from the file.
func (f *SoftNodeFile) Source() (*SoftQuoteSource, error) {
	pckKey, err := ecKeyFromPEM(f.PCKKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("pck key: %w", err)
	}
	attKey, err := ecKeyFromPEM(f.AttKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("attestation key: %w", err)
	}
	return &SoftQuoteSource{
		mrenclave: f.MRENCLAVE,
		mrsigner:  f.MRSIGNER,
		pckKey:    pckKey,
		pckChain:  []byte(f.PCKChainPEM),
		attKey:    attKey,
	}, nil
}

// WriteSoftNodeFile writes f to path as JSON.
func WriteSoftNodeFile(path string, f *SoftNodeFile) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// ReadSoftNodeFile reads a SoftNodeFile from path.
func ReadSoftNodeFile(path string) (*SoftNodeFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f SoftNodeFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

package ratls

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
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
	// Optional SoftSpec fields (see SoftSpec): the node's
	// platform description. Unset field groups take the default
	// software platform's values.
	FMSPC         string   `json:"fmspc,omitempty"` // hex, six bytes
	TCBComponents []int    `json:"tcbComponents,omitempty"`
	PCESVN        int      `json:"pceSvn,omitempty"`
	PCEID         string   `json:"pceId,omitempty"` // hex, two bytes
	ISVAttributes [16]byte `json:"isvAttributes,omitempty"`
	QEMRSigner    [32]byte `json:"qeMrSigner,omitempty"`
	QEISVProdID   uint16   `json:"qeIsvProdId,omitempty"`
	QEISVSVN      uint16   `json:"qeIsvSvn,omitempty"`
	QEAttributes  [16]byte `json:"qeAttributes,omitempty"`
	QEMiscSelect  uint32   `json:"qeMiscSelect,omitempty"`
}

// Spec reconstructs the SoftSpec stored in the file.
func (f *SoftNodeFile) Spec() (SoftSpec, error) {
	var spec SoftSpec
	if f.FMSPC != "" {
		b, err := hex.DecodeString(strings.TrimPrefix(f.FMSPC, "0x"))
		if err != nil {
			return spec, fmt.Errorf("fmspc: %w", err)
		}
		if len(b) != 6 {
			return spec, fmt.Errorf("fmspc must be 6 bytes, got %d", len(b))
		}
		spec.FMSPC = b
	}
	if len(f.TCBComponents) == 16 {
		copy(spec.TCBComponents[:], f.TCBComponents)
	} else if len(f.TCBComponents) != 0 {
		return spec, fmt.Errorf("tcbComponents must have 16 entries, got %d", len(f.TCBComponents))
	}
	if f.PCEID != "" {
		b, err := hex.DecodeString(strings.TrimPrefix(f.PCEID, "0x"))
		if err != nil {
			return spec, fmt.Errorf("pceId: %w", err)
		}
		if len(b) != 2 {
			return spec, fmt.Errorf("pceId must be 2 bytes, got %d", len(b))
		}
		copy(spec.PCEID[:], b)
	}
	spec.PCESVN = f.PCESVN
	spec.ISVAttributes = f.ISVAttributes
	spec.QEMRSigner = f.QEMRSigner
	spec.QEISVProdID = f.QEISVProdID
	spec.QEISVSVN = f.QEISVSVN
	spec.QEAttributes = f.QEAttributes
	spec.QEMiscSelect = f.QEMiscSelect
	return spec.withDefaults(), nil
}

func specToFile(f *SoftNodeFile, spec SoftSpec) {
	f.FMSPC = hex.EncodeToString(spec.FMSPC)
	f.TCBComponents = append([]int{}, spec.TCBComponents[:]...)
	f.PCESVN = spec.PCESVN
	f.PCEID = hex.EncodeToString(spec.PCEID[:])
	f.ISVAttributes = spec.ISVAttributes
	f.QEMRSigner = spec.QEMRSigner
	f.QEISVProdID = spec.QEISVProdID
	f.QEISVSVN = spec.QEISVSVN
	f.QEAttributes = spec.QEAttributes
	f.QEMiscSelect = spec.QEMiscSelect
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
	return a.IssueNodeFileEx(mrenclave, SoftSpec{})
}

// IssueNodeFileEx is IssueNodeFile with a SoftSpec shaping the
// node's quotes.
func (a *SoftAuthority) IssueNodeFileEx(mrenclave [32]byte, spec SoftSpec) (*SoftNodeFile, error) {
	spec = spec.withDefaults()
	sum := sha256.Sum256(a.RootCert.Raw)
	src, err := a.IssueNodeEx(mrenclave, sum, spec)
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
	nf := &SoftNodeFile{
		MRENCLAVE:   mrenclave,
		MRSIGNER:    sum,
		PCKKeyPEM:   pckPEM,
		AttKeyPEM:   attPEM,
		PCKChainPEM: string(src.pckChain),
		RootPEM:     string(a.RootCertPEM),
	}
	specToFile(nf, spec)
	return nf, nil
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
	spec, err := f.Spec()
	if err != nil {
		return nil, err
	}
	return &SoftQuoteSource{
		mrenclave: f.MRENCLAVE,
		mrsigner:  f.MRSIGNER,
		pckKey:    pckKey,
		pckChain:  []byte(f.PCKChainPEM),
		attKey:    attKey,
		spec:      spec,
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

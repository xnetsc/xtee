package appgw

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"fmt"
)

// Session key negotiation is the hybrid key agreement of
// RFC 10024, the post-quantum key agreement the TLS 1.3
// standard carries, in its three standardised groups. This
// file carries the first of them, X25519MLKEM768: the client's
// combined encapsulation key is the ML-KEM-768 encapsulation
// key (1184 bytes) followed by the X25519 public key
// (32 bytes), in the byte order of the group's key shares; the
// combined ciphertext answering it is the ML-KEM ciphertext
// (1088 bytes) followed by the responder's ephemeral X25519
// public key (32 bytes); and the combined shared secret is the
// ML-KEM shared secret followed by the X25519 shared secret,
// in that order. The combined shared secret is what
// DeriveSessionKey consumes; the derivation itself is
// unchanged. The two SecP groups of the same RFC are below.
// A bare ML-KEM-768 key is not a negotiation key anywhere in
// this system: the pure ML-KEM groups stand in the TLS
// registry only on a document that is not a published RFC,
// and only standardised algorithms are used.

// Combined key and ciphertext sizes of the hybrid.
const (
	HybridEncapsulationKeySize = mlkem.EncapsulationKeySize768 + 32
	HybridCiphertextSize       = mlkem.CiphertextSize768 + 32
)

// HybridDecapsulationKey is the client side of the hybrid key
// agreement: the ML-KEM-768 decapsulation key and the X25519
// private key whose public halves form one combined
// encapsulation key.
type HybridDecapsulationKey struct {
	kem *mlkem.DecapsulationKey768
	x   *ecdh.PrivateKey
}

// GenerateHybridKey generates a fresh hybrid key pair: an
// ML-KEM-768 key pair and an X25519 key pair.
func GenerateHybridKey() (*HybridDecapsulationKey, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &HybridDecapsulationKey{kem: dk, x: x}, nil
}

// EncapsulationKey returns the combined encapsulation key: the
// ML-KEM-768 encapsulation key followed by the X25519 public
// key, the bytes a client submits as its negotiation key and
// hashes into its key bindings.
func (k *HybridDecapsulationKey) EncapsulationKey() []byte {
	out := make([]byte, 0, HybridEncapsulationKeySize)
	out = append(out, k.kem.EncapsulationKey().Bytes()...)
	out = append(out, k.x.PublicKey().Bytes()...)
	return out
}

// Decapsulate answers a combined ciphertext (see
// EncapsulateHybrid) with the combined shared secret: the
// ML-KEM shared secret followed by the X25519 shared secret.
func (k *HybridDecapsulationKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != HybridCiphertextSize {
		return nil, fmt.Errorf("hybrid ciphertext is %d bytes, want %d", len(ciphertext), HybridCiphertextSize)
	}
	kemShared, err := k.kem.Decapsulate(ciphertext[:mlkem.CiphertextSize768])
	if err != nil {
		return nil, err
	}
	peer, err := ecdh.X25519().NewPublicKey(ciphertext[mlkem.CiphertextSize768:])
	if err != nil {
		return nil, err
	}
	xShared, err := k.x.ECDH(peer)
	if err != nil {
		return nil, err
	}
	shared := make([]byte, 0, 2*mlkem.SharedKeySize)
	shared = append(shared, kemShared...)
	shared = append(shared, xShared...)
	return shared, nil
}

// ParseHybridEncapsulationKey splits a combined encapsulation
// key into its two public halves, validating both: the ML-KEM
// half must parse as an ML-KEM-768 encapsulation key. Any 32
// bytes are an X25519 public key encoding; a low-order encoding
// is caught later, when the agreement itself fails on it.
func ParseHybridEncapsulationKey(combined []byte) (*mlkem.EncapsulationKey768, *ecdh.PublicKey, error) {
	if len(combined) != HybridEncapsulationKeySize {
		return nil, nil, fmt.Errorf("hybrid encapsulation key is %d bytes, want %d", len(combined), HybridEncapsulationKeySize)
	}
	ek, err := mlkem.NewEncapsulationKey768(combined[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, nil, err
	}
	x, err := ecdh.X25519().NewPublicKey(combined[mlkem.EncapsulationKeySize768:])
	if err != nil {
		return nil, nil, err
	}
	return ek, x, nil
}

// EncapsulateHybrid performs the responder's half of the hybrid
// key agreement against a client's combined encapsulation key:
// it encapsulates to the ML-KEM half, generates an ephemeral
// X25519 key pair and runs the Diffie-Hellman leg against the
// client's X25519 half, and returns the combined shared secret
// and the combined ciphertext (the ML-KEM ciphertext followed
// by the ephemeral X25519 public key the client completes the
// Diffie-Hellman leg against). The ephemeral public key travels
// inside the ciphertext value, so everything that binds the
// ciphertext — the /auth attestation's report data above all —
// binds it too.
func EncapsulateHybrid(combined []byte) (shared, ciphertext []byte, err error) {
	ek, clientX, err := ParseHybridEncapsulationKey(combined)
	if err != nil {
		return nil, nil, err
	}
	kemShared, kemCiphertext := ek.Encapsulate()
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	xShared, err := eph.ECDH(clientX)
	if err != nil {
		return nil, nil, err
	}
	shared = make([]byte, 0, 2*mlkem.SharedKeySize)
	shared = append(shared, kemShared...)
	shared = append(shared, xShared...)
	ciphertext = make([]byte, 0, HybridCiphertextSize)
	ciphertext = append(ciphertext, kemCiphertext...)
	ciphertext = append(ciphertext, eph.PublicKey().Bytes()...)
	return shared, ciphertext, nil
}

// The other two hybrid groups of RFC 10024, SecP256r1MLKEM768
// and SecP384r1MLKEM1024, combine an ML-KEM encapsulation with
// an ECDHE exchange on a NIST curve. Their byte order is the
// ECDHE half first, the opposite of X25519MLKEM768: the
// combined encapsulation key is the curve's uncompressed
// point followed by the ML-KEM encapsulation key, the
// combined ciphertext is the responder's ephemeral point
// followed by the ML-KEM ciphertext, and the combined shared
// secret is the ECDHE shared secret (the agreement's X
// coordinate) followed by the ML-KEM shared secret.

// Combined key and ciphertext sizes of the SecP hybrids.
const (
	SecP256r1MLKEM768EncapsulationKeySize  = 65 + mlkem.EncapsulationKeySize768
	SecP256r1MLKEM768CiphertextSize        = 65 + mlkem.CiphertextSize768
	SecP384r1MLKEM1024EncapsulationKeySize = 97 + mlkem.EncapsulationKeySize1024
	SecP384r1MLKEM1024CiphertextSize       = 97 + mlkem.CiphertextSize1024
)

// SecPMLKEMDecapsulationKey is the client side of one SecP
// hybrid key agreement: the NIST curve private key and the
// ML-KEM decapsulation key whose public halves form one
// combined encapsulation key, ECDHE half first.
type SecPMLKEMDecapsulationKey struct {
	kemType string
	ec      *ecdh.PrivateKey
	kem768  *mlkem.DecapsulationKey768
	kem1024 *mlkem.DecapsulationKey1024
}

// GenerateSecPMLKEMKey generates a fresh key pair for one SecP
// hybrid negotiation type (KemTypeSecP256r1MLKEM768 or
// KemTypeSecP384r1MLKEM1024).
func GenerateSecPMLKEMKey(kemType string) (*SecPMLKEMDecapsulationKey, error) {
	switch kemType {
	case KemTypeSecP256r1MLKEM768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		x, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &SecPMLKEMDecapsulationKey{kemType: kemType, ec: x, kem768: dk}, nil
	case KemTypeSecP384r1MLKEM1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		x, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &SecPMLKEMDecapsulationKey{kemType: kemType, ec: x, kem1024: dk}, nil
	}
	return nil, fmt.Errorf("no SecP hybrid negotiation type %q", kemType)
}

// KemType returns the negotiation type this key belongs to.
func (k *SecPMLKEMDecapsulationKey) KemType() string { return k.kemType }

// pointSize is the byte length of the ECDHE half's
// uncompressed point encoding for this key's group.
func (k *SecPMLKEMDecapsulationKey) pointSize() int {
	if k.kem768 != nil {
		return 65
	}
	return 97
}

// EncapsulationKey returns the combined encapsulation key:
// the ECDHE public point followed by the ML-KEM encapsulation
// key, the bytes a client submits as its negotiation key.
func (k *SecPMLKEMDecapsulationKey) EncapsulationKey() []byte {
	var kemEK []byte
	if k.kem768 != nil {
		kemEK = k.kem768.EncapsulationKey().Bytes()
	} else {
		kemEK = k.kem1024.EncapsulationKey().Bytes()
	}
	out := make([]byte, 0, k.pointSize()+len(kemEK))
	out = append(out, k.ec.PublicKey().Bytes()...)
	out = append(out, kemEK...)
	return out
}

// Decapsulate answers a combined ciphertext (see
// encapsulateSecPMLKEM) with the combined shared secret: the
// ECDHE shared secret followed by the ML-KEM shared secret.
func (k *SecPMLKEMDecapsulationKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	pointSize := k.pointSize()
	var ctSize int
	if k.kem768 != nil {
		ctSize = SecP256r1MLKEM768CiphertextSize
	} else {
		ctSize = SecP384r1MLKEM1024CiphertextSize
	}
	if len(ciphertext) != ctSize {
		return nil, fmt.Errorf("%s ciphertext is %d bytes, want %d", k.kemType, len(ciphertext), ctSize)
	}
	peer, err := k.ec.Curve().NewPublicKey(ciphertext[:pointSize])
	if err != nil {
		return nil, fmt.Errorf("%s ciphertext point: %w", k.kemType, err)
	}
	ecShared, err := k.ec.ECDH(peer)
	if err != nil {
		return nil, err
	}
	var kemShared []byte
	if k.kem768 != nil {
		kemShared, err = k.kem768.Decapsulate(ciphertext[pointSize:])
	} else {
		kemShared, err = k.kem1024.Decapsulate(ciphertext[pointSize:])
	}
	if err != nil {
		return nil, err
	}
	shared := make([]byte, 0, len(ecShared)+len(kemShared))
	shared = append(shared, ecShared...)
	shared = append(shared, kemShared...)
	return shared, nil
}

// parseSecPMLKEMEncapsulationKey splits a combined
// encapsulation key of one SecP hybrid type into its two
// public halves, validating both: the point must lie on the
// type's curve and the ML-KEM half must parse as the type's
// encapsulation key.
func parseSecPMLKEMEncapsulationKey(kemType string, combined []byte) (*ecdh.PublicKey, interface {
	Encapsulate() (sharedKey, ciphertext []byte)
}, error) {
	switch kemType {
	case KemTypeSecP256r1MLKEM768:
		if len(combined) != SecP256r1MLKEM768EncapsulationKeySize {
			return nil, nil, fmt.Errorf("SecP256r1MLKEM768 encapsulation key is %d bytes, want %d", len(combined), SecP256r1MLKEM768EncapsulationKeySize)
		}
		point, err := ecdh.P256().NewPublicKey(combined[:65])
		if err != nil {
			return nil, nil, fmt.Errorf("SecP256r1MLKEM768 point: %w", err)
		}
		ek, err := mlkem.NewEncapsulationKey768(combined[65:])
		if err != nil {
			return nil, nil, err
		}
		return point, ek, nil
	case KemTypeSecP384r1MLKEM1024:
		if len(combined) != SecP384r1MLKEM1024EncapsulationKeySize {
			return nil, nil, fmt.Errorf("SecP384r1MLKEM1024 encapsulation key is %d bytes, want %d", len(combined), SecP384r1MLKEM1024EncapsulationKeySize)
		}
		point, err := ecdh.P384().NewPublicKey(combined[:97])
		if err != nil {
			return nil, nil, fmt.Errorf("SecP384r1MLKEM1024 point: %w", err)
		}
		ek, err := mlkem.NewEncapsulationKey1024(combined[97:])
		if err != nil {
			return nil, nil, err
		}
		return point, ek, nil
	}
	return nil, nil, fmt.Errorf("no SecP hybrid negotiation type %q", kemType)
}

// encapsulateSecPMLKEM performs the responder's half of one
// SecP hybrid key agreement against a client's combined
// encapsulation key: it generates an ephemeral curve key pair
// and runs the Diffie-Hellman leg against the client's point,
// encapsulates to the ML-KEM half, and returns the combined
// shared secret (ECDHE first) and the combined ciphertext
// (the ephemeral point followed by the ML-KEM ciphertext).
func encapsulateSecPMLKEM(kemType string) kemEncapsulator {
	return func(combined []byte) (shared, ciphertext []byte, err error) {
		clientPoint, ek, err := parseSecPMLKEMEncapsulationKey(kemType, combined)
		if err != nil {
			return nil, nil, err
		}
		eph, err := clientPoint.Curve().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		ecShared, err := eph.ECDH(clientPoint)
		if err != nil {
			return nil, nil, err
		}
		kemShared, kemCiphertext := ek.Encapsulate()
		shared = make([]byte, 0, len(ecShared)+len(kemShared))
		shared = append(shared, ecShared...)
		shared = append(shared, kemShared...)
		ciphertext = make([]byte, 0, len(eph.PublicKey().Bytes())+len(kemCiphertext))
		ciphertext = append(ciphertext, eph.PublicKey().Bytes()...)
		ciphertext = append(ciphertext, kemCiphertext...)
		return shared, ciphertext, nil
	}
}

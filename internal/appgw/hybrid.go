package appgw

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"fmt"
)

// Session key negotiation is the X25519MLKEM768 hybrid key
// agreement of RFC 10024, the one post-quantum key agreement
// TLS 1.3 standardises: the client's combined encapsulation key
// is the ML-KEM-768 encapsulation key (1184 bytes) followed by
// the X25519 public key (32 bytes), in the byte order of the
// group's key shares; the combined ciphertext answering it is
// the ML-KEM ciphertext (1088 bytes) followed by the responder's
// ephemeral X25519 public key (32 bytes); and the combined
// shared secret is the ML-KEM shared secret followed by the
// X25519 shared secret, in that order. The combined shared
// secret is what DeriveSessionKey consumes; the derivation
// itself is unchanged. A bare ML-KEM-768 key is not a
// negotiation key anywhere in this system: the pure ML-KEM
// groups stand in the TLS registry only on a draft, and only
// standardised algorithms are used.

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
// ciphertext — the /auth response digest above all — binds it
// too.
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

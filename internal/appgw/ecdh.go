package appgw

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// The ECDH session key-negotiation groups, secp256r1 and
// secp256k1, named as the TLS named groups are named. They are
// wired for public-key login registrations, whose recorded
// negotiation list may name them beside the hybrid; the OAuth
// flow does not use them and keeps the hybrid alone. The wire
// form follows the TLS key share shape the hybrid's X25519 leg
// also uses: the client's negotiation key is the uncompressed
// SEC 1 point encoding on the curve, the ciphertext answering
// it is the responder's ephemeral point in the same encoding,
// and the shared secret is the agreement's X coordinate, which
// DeriveSessionKey consumes unchanged. secp256k1 arithmetic
// comes from the decred implementation (see secp256k1.go); its
// GenerateSharedSecret returns exactly the X coordinate
// (RFC 5903), so both groups hand the derivation the same
// shape of secret.

// ECDHDecapsulationKey is the client side of one ECDH group
// agreement: the private key whose public point is the
// encapsulation key a login submits.
type ECDHDecapsulationKey struct {
	kemType string
	p256    *ecdh.PrivateKey
	k1      *secp256k1.PrivateKey
}

// GenerateECDHKey generates a fresh key pair for one ECDH
// negotiation type (KemTypeSecp256r1 or KemTypeSecp256k1).
func GenerateECDHKey(kemType string) (*ECDHDecapsulationKey, error) {
	switch kemType {
	case KemTypeSecp256r1:
		priv, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &ECDHDecapsulationKey{kemType: kemType, p256: priv}, nil
	case KemTypeSecp256k1:
		priv, err := secp256k1.GeneratePrivateKey()
		if err != nil {
			return nil, err
		}
		return &ECDHDecapsulationKey{kemType: kemType, k1: priv}, nil
	}
	return nil, fmt.Errorf("no ECDH negotiation type %q", kemType)
}

// KemType returns the negotiation type this key belongs to.
func (k *ECDHDecapsulationKey) KemType() string { return k.kemType }

// EncapsulationKey returns the public point in the
// uncompressed SEC 1 encoding, the bytes a client submits as
// its negotiation key of this type.
func (k *ECDHDecapsulationKey) EncapsulationKey() []byte {
	if k.p256 != nil {
		return k.p256.PublicKey().Bytes()
	}
	return k.k1.PubKey().SerializeUncompressed()
}

// Decapsulate answers a ciphertext (the responder's ephemeral
// point, see encapsulateSecp256r1 and encapsulateSecp256k1)
// with the shared secret, the agreement's X coordinate.
func (k *ECDHDecapsulationKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	if k.p256 != nil {
		peer, err := ecdh.P256().NewPublicKey(ciphertext)
		if err != nil {
			return nil, fmt.Errorf("secp256r1 ciphertext is not an uncompressed point on the curve: %w", err)
		}
		return k.p256.ECDH(peer)
	}
	peer, err := parseSecp256k1Point(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("secp256k1 ciphertext: %w", err)
	}
	return secp256k1.GenerateSharedSecret(k.k1, peer), nil
}

// encapsulateSecp256r1 performs the responder's half of the
// secp256r1 agreement against a client's negotiation key.
func encapsulateSecp256r1(kemKey []byte) (shared, ciphertext []byte, err error) {
	peer, err := ecdh.P256().NewPublicKey(kemKey)
	if err != nil {
		return nil, nil, fmt.Errorf("secp256r1 negotiation key is not an uncompressed point on the curve: %w", err)
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	shared, err = eph.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	return shared, eph.PublicKey().Bytes(), nil
}

// encapsulateSecp256k1 performs the responder's half of the
// secp256k1 agreement against a client's negotiation key.
func encapsulateSecp256k1(kemKey []byte) (shared, ciphertext []byte, err error) {
	peer, err := parseSecp256k1Point(kemKey)
	if err != nil {
		return nil, nil, err
	}
	eph, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return nil, nil, err
	}
	return secp256k1.GenerateSharedSecret(eph, peer), eph.PubKey().SerializeUncompressed(), nil
}

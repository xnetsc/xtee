package appgw

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"

	"github.com/cloudflare/circl/dh/x448"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// The elliptic curve Diffie-Hellman session key-negotiation
// groups: the NIST curves secp256r1, secp384r1 and secp521r1
// and the Montgomery curves x25519 and x448 of RFC 8446, and
// secp256k1, the negotiation half of the one secp256k1
// exception (see pubkey.go). All are wired for every login
// path alike: a public-key login registration may record any
// of them in its negotiation list, and an OAuth login may
// declare any of them (see handleAuth). The wire form follows
// the TLS key share shape: for the NIST curves and secp256k1
// the client's negotiation key is the uncompressed SEC 1
// point encoding on the curve and the ciphertext answering it
// is the responder's ephemeral point in the same encoding,
// with the agreement's X coordinate as the shared secret; for
// x25519 and x448 the key and the ciphertext are the raw
// 32- and 56-byte public values and the shared secret is the
// Diffie-Hellman result itself, the form RFC 7748 gives them.
// DeriveSessionKey consumes every group's secret unchanged.
//
// The NIST curves and x25519 are the standard library's
// crypto/ecdh. x448 is not in the standard library (nor in
// x/crypto); its arithmetic comes from the circl
// implementation already in the dependency set for Ed448
// (see pubkey.go), whose Shared reports the low-order public
// keys RFC 7748 Section 6.2 refuses. secp256k1 arithmetic
// comes from the decred implementation (see secp256k1.go);
// its GenerateSharedSecret returns exactly the X coordinate
// (RFC 5903), so both curve families hand the derivation the
// same shape of secret.

// ECDHDecapsulationKey is the client side of one ECDH group
// agreement: the private key whose public half is the
// negotiation key a login submits.
type ECDHDecapsulationKey struct {
	kemType string
	ec      *ecdh.PrivateKey // the standard library curves
	x448    *x448.Key        // the x448 secret key
	k1      *secp256k1.PrivateKey
}

// stdECDHCurves names the negotiation types the standard
// library's crypto/ecdh carries, by their curve.
var stdECDHCurves = map[string]ecdh.Curve{
	KemTypeSecp256r1: ecdh.P256(),
	KemTypeSecp384r1: ecdh.P384(),
	KemTypeSecp521r1: ecdh.P521(),
	KemTypeX25519:    ecdh.X25519(),
}

// GenerateECDHKey generates a fresh key pair for one ECDH
// negotiation type (the KemType* names of stdECDHCurves,
// KemTypeX448 and KemTypeSecp256k1).
func GenerateECDHKey(kemType string) (*ECDHDecapsulationKey, error) {
	if curve, ok := stdECDHCurves[kemType]; ok {
		priv, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &ECDHDecapsulationKey{kemType: kemType, ec: priv}, nil
	}
	switch kemType {
	case KemTypeX448:
		var secret x448.Key
		if _, err := rand.Read(secret[:]); err != nil {
			return nil, err
		}
		return &ECDHDecapsulationKey{kemType: kemType, x448: &secret}, nil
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

// EncapsulationKey returns the public half in the group's
// wire encoding, the bytes a client submits as its
// negotiation key of this type.
func (k *ECDHDecapsulationKey) EncapsulationKey() []byte {
	switch {
	case k.ec != nil:
		return k.ec.PublicKey().Bytes()
	case k.x448 != nil:
		var pub x448.Key
		x448.KeyGen(&pub, k.x448)
		return pub[:]
	default:
		return k.k1.PubKey().SerializeUncompressed()
	}
}

// Decapsulate answers a ciphertext (the responder's ephemeral
// public half, see the encapsulate functions below) with the
// shared secret.
func (k *ECDHDecapsulationKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	switch {
	case k.ec != nil:
		peer, err := k.ec.Curve().NewPublicKey(ciphertext)
		if err != nil {
			return nil, fmt.Errorf("%s ciphertext is not a public key of the group: %w", k.kemType, err)
		}
		return k.ec.ECDH(peer)
	case k.x448 != nil:
		if len(ciphertext) != x448.Size {
			return nil, fmt.Errorf("x448 ciphertext is %d bytes, want %d", len(ciphertext), x448.Size)
		}
		var peer, shared x448.Key
		copy(peer[:], ciphertext)
		if !x448.Shared(&shared, k.x448, &peer) {
			return nil, fmt.Errorf("x448 ciphertext is a low-order public key")
		}
		return shared[:], nil
	default:
		peer, err := parseSecp256k1Point(ciphertext)
		if err != nil {
			return nil, fmt.Errorf("secp256k1 ciphertext: %w", err)
		}
		return secp256k1.GenerateSharedSecret(k.k1, peer), nil
	}
}

// encapsulateStdECDH performs the responder's half of one of
// the standard library curve agreements against a client's
// negotiation key.
func encapsulateStdECDH(kemType string, curve ecdh.Curve) kemEncapsulator {
	return func(kemKey []byte) (shared, ciphertext []byte, err error) {
		peer, err := curve.NewPublicKey(kemKey)
		if err != nil {
			return nil, nil, fmt.Errorf("%s negotiation key is not a public key of the group: %w", kemType, err)
		}
		eph, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		shared, err = eph.ECDH(peer)
		if err != nil {
			return nil, nil, err
		}
		return shared, eph.PublicKey().Bytes(), nil
	}
}

// encapsulateX448 performs the responder's half of the x448
// agreement against a client's negotiation key.
func encapsulateX448(kemKey []byte) (shared, ciphertext []byte, err error) {
	if len(kemKey) != x448.Size {
		return nil, nil, fmt.Errorf("x448 negotiation key is %d bytes, want %d", len(kemKey), x448.Size)
	}
	var peer, secret, pub, secretShared x448.Key
	copy(peer[:], kemKey)
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, nil, err
	}
	x448.KeyGen(&pub, &secret)
	if !x448.Shared(&secretShared, &secret, &peer) {
		return nil, nil, fmt.Errorf("x448 negotiation key is a low-order public key")
	}
	return secretShared[:], pub[:], nil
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

package appgw

import (
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"strconv"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

// secp256k1 in public-key login. The curve has no TLS 1.3
// signature scheme, so its presence in the login menu is the
// one exception to the menu's TLS bar, made by the user's
// explicit ruling (2026-12-17); its names are still standard
// names, composed as the menu's other names are composed. One
// secp256k1 key serves two login signature forms, told apart
// by the registered type name exactly as one RSA key serves
// its family's hash variants: the plain form
// (LoginKeyTypeECDSASecp256k1) is ECDSA over the SHA-256
// digest of the login message with an ASN.1 DER signature, the
// form the menu's other ECDSA types carry; the Ethereum form
// (LoginKeyTypeECDSASecp256k1PersonalSign) is the personal_sign
// form of EIP-191, a recoverable signature over a Keccak-256
// digest of the prefix-wrapped login message. The registration
// names the one form a login under the key must use, the
// gateway verifies under the registered form alone, and a
// signature of the other form does not verify under it: no
// form is ever guessed or tried in turn.
//
// Neither the Go standard library nor x/crypto implements
// secp256k1 (no ECDSA, no ECDH, and the x509 parser refuses
// its keys), so the gateway parses the key's
// SubjectPublicKeyInfo itself, as it already does for the RSA
// types, and the curve arithmetic comes from the decred
// secp256k1 implementation, the one pure-Go implementation in
// general use.

var (
	oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidSecp256k1   = asn1.ObjectIdentifier{1, 3, 132, 0, 10}
)

// MarshalSecp256k1PublicKey returns the canonical byte form of
// a secp256k1 login public key: the DER SubjectPublicKeyInfo
// whose algorithm is id-ecPublicKey with the secp256k1 curve
// parameters, carrying the uncompressed SEC 1 point encoding.
// Clients build their presented key bytes with it; the gateway
// only ever parses the form.
func MarshalSecp256k1PublicKey(key *secp256k1.PublicKey) ([]byte, error) {
	params, err := asn1.Marshal(oidSecp256k1)
	if err != nil {
		return nil, err
	}
	point := key.SerializeUncompressed()
	return asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidECPublicKey,
			Parameters: asn1.RawValue{FullBytes: params},
		},
		SubjectPublicKey: asn1.BitString{
			Bytes:     point,
			BitLength: len(point) * 8,
		},
	})
}

// parseSecp256k1LoginKey parses a presented secp256k1 login
// public key in its canonical SubjectPublicKeyInfo form (see
// MarshalSecp256k1PublicKey) and returns the key, judged by the
// SPKI algorithm and curve parameters alone.
func parseSecp256k1LoginKey(pubKey []byte) (*secp256k1.PublicKey, error) {
	var spki subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(pubKey, &spki)
	if err != nil {
		return nil, fmt.Errorf("public key is not a DER SubjectPublicKeyInfo: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("public key carries %d trailing bytes after the SubjectPublicKeyInfo", len(rest))
	}
	if !spki.Algorithm.Algorithm.Equal(oidECPublicKey) {
		return nil, fmt.Errorf("SubjectPublicKeyInfo algorithm %s is not id-ecPublicKey", spki.Algorithm.Algorithm)
	}
	var curveOID asn1.ObjectIdentifier
	rest, err = asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &curveOID)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("SubjectPublicKeyInfo carries no EC curve parameters")
	}
	if !curveOID.Equal(oidSecp256k1) {
		return nil, fmt.Errorf("SubjectPublicKeyInfo curve %s is not secp256k1", curveOID)
	}
	if spki.SubjectPublicKey.BitLength%8 != 0 {
		return nil, fmt.Errorf("SubjectPublicKeyInfo public key is not a whole number of bytes")
	}
	return parseSecp256k1Point(spki.SubjectPublicKey.Bytes)
}

// parseSecp256k1Point parses the canonical secp256k1 point
// form, the uncompressed SEC 1 encoding (65 bytes), validating
// that the point lies on the curve. It is the one parser both
// the login key form (the point inside the SubjectPublicKeyInfo)
// and the secp256k1 negotiation key form (the point itself) go
// through.
func parseSecp256k1Point(point []byte) (*secp256k1.PublicKey, error) {
	if len(point) != 65 || point[0] != 0x04 {
		return nil, fmt.Errorf("secp256k1 point is not the uncompressed SEC 1 encoding")
	}
	key, err := secp256k1.ParsePubKey(point)
	if err != nil {
		return nil, fmt.Errorf("secp256k1 point does not lie on the curve: %w", err)
	}
	return key, nil
}

// verifySecp256k1Login verifies a plain-form secp256k1 login
// signature: ECDSA over the message's SHA-256 digest, the
// signature in ASN.1 DER, as the menu's other ECDSA types
// carry it.
func verifySecp256k1Login(pubKey, message, signature []byte) error {
	key, err := parseSecp256k1LoginKey(pubKey)
	if err != nil {
		return err
	}
	sig, err := k1ecdsa.ParseDERSignature(signature)
	if err != nil {
		return fmt.Errorf("secp256k1 signature is not an ASN.1 DER signature: %w", err)
	}
	digest := sha256.Sum256(message)
	if !sig.Verify(digest[:], key) {
		return fmt.Errorf("secp256k1 signature does not verify")
	}
	return nil
}

// EthPersonalSignDigest returns the digest an Ethereum
// personal_sign signature (EIP-191) over a message is made and
// verified under: Keccak-256 of the prefix byte 0x19, the
// literal text "Ethereum Signed Message:\n", the message's
// length in decimal, and the message itself. The login message
// a public-key login signs (LoginMessage) is the message this
// wraps, unchanged: the form changes the wrapping and the
// digest, never what is signed about.
func EthPersonalSignDigest(message []byte) []byte {
	h := sha3.NewLegacyKeccak256()
	_, _ = h.Write([]byte("\x19Ethereum Signed Message:\n"))
	_, _ = h.Write([]byte(strconv.Itoa(len(message))))
	_, _ = h.Write(message)
	return h.Sum(nil)
}

// verifySecp256k1PersonalSignLogin verifies an Ethereum-form
// secp256k1 login signature: the personal_sign wire form, 65
// bytes carrying r, s and the recovery value v (27 or 28) in
// that order. Verification recovers the signing key from the
// signature under the EIP-191 digest of the login message and
// requires it to be the presented key: the presented key is
// checked against the signature, never the other way around,
// and no other form is tried when recovery or the comparison
// fails.
func verifySecp256k1PersonalSignLogin(pubKey, message, signature []byte) error {
	key, err := parseSecp256k1LoginKey(pubKey)
	if err != nil {
		return err
	}
	if len(signature) != 65 {
		return fmt.Errorf("personal_sign signature is %d bytes, want 65 (r, s, v)", len(signature))
	}
	v := signature[64]
	if v != 27 && v != 28 {
		return fmt.Errorf("personal_sign signature recovery value is %d, want 27 or 28", v)
	}
	compact := make([]byte, 65)
	compact[0] = v
	copy(compact[1:], signature[:64])
	recovered, _, err := k1ecdsa.RecoverCompact(compact, EthPersonalSignDigest(message))
	if err != nil {
		return fmt.Errorf("personal_sign signature recovers no key: %w", err)
	}
	if !recovered.IsEqual(key) {
		return fmt.Errorf("personal_sign signature recovers a different key than the presented one")
	}
	return nil
}

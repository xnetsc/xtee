package appgw

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/ed448"
)

// Public-key login is the login method for deployments without
// an OAuth provider: it takes the role OAuth takes elsewhere.
// A client logs in by presenting its login public key and a
// signature with the corresponding private key over a one-time
// challenge the gateway issued. Who may log in is a contract
// fact: the registry contract holds one registration per login
// public key, keyed by the SHA-256 hash of the key's own bytes,
// recording the key's type and the session key-negotiation
// types the key may use — and the gateway reads the
// registration under the presented key's hash through the
// node's contract channel (LoginKeySource) at login time. The
// public key itself is never recorded in the contract, and no
// private key leaves its holder. The session a login creates is
// held under the key's identity handle: the hash itself
// (LoginUserID), the one name the key has everywhere.
//
// Verification runs in two steps, both complete before any
// session exists. First the presented key is checked against
// its registration: the challenge is live and unconsumed; a
// registration stands under the key's hash; the key's actual
// type — determined from the key bytes themselves, never from
// a claim — is the registered type; and the signature verifies
// under the key. Only then does key negotiation begin: the
// negotiation type the request declares must be in the
// registration's recorded list, and the presented negotiation
// key's actual type must be the declared type. A check that
// fails ends the login: nothing is negotiated, no session is
// created.

// Login key types, named as the TLS signature schemes are named
// in the TLS parameter registries: the one vocabulary the
// contract registration, the login request and the gateway's
// checks and error reports all share. The wired set is the
// signature schemes of the TLS 1.3 handshake, each an algorithm
// of a published standard, with one exception, made by the
// user's explicit ruling (2026-12-17) for this curve alone:
// secp256k1, which has no TLS 1.3 signature scheme, is wired in
// two forms, the plain ECDSA form under SHA-256
// (ecdsa_secp256k1_sha256, composed as the menu's other ECDSA
// names are composed) and the Ethereum personal_sign form of
// EIP-191 (ecdsa_secp256k1_personal_sign); both names are
// standard names, and the exception opens no other curve and
// no other form (see secp256k1.go). The menu is one menu for
// every login path: the field form's signatures, the JWT
// form's, and the OAuth providers' token signatures are all
// verified against it, and an algorithm outside it is refused
// on every path (see oauth.go). The rsa_pkcs1_* schemes
// stand in the menu on every path alike, by the user's
// ruling of 2026-12-17 ("要加都拉齐，不区分": added, aligned
// everywhere, no distinction between surfaces): TLS 1.3
// does not permit PKCS#1 v1.5 for handshake signatures, but
// the schemes are a published standard's, real issuers sign
// their tokens with them, and the menu carries them on the
// field form, the JWT form and the OAuth token verification
// without distinction. Deliberately not wired, by the
// user's rulings of 2026-12-17: the brainpool schemes (no
// implementation exists and none is to be imported); and
// mldsa44 and
// mldsa87 (not called for; mldsa65 is the wired ML-DSA size).
// Adding a type is adding one verifier and one classifier
// shape below; registrations, the challenge flow and session
// establishment do not change.
const (
	LoginKeyTypeEd25519        = "ed25519"
	LoginKeyTypeEd448          = "ed448"
	LoginKeyTypeECDSAP256      = "ecdsa_secp256r1_sha256"
	LoginKeyTypeECDSAP384      = "ecdsa_secp384r1_sha384"
	LoginKeyTypeECDSAP521      = "ecdsa_secp521r1_sha512"
	LoginKeyTypeECDSAK1        = "ecdsa_secp256k1_sha256"
	LoginKeyTypeECDSAK1Eth     = "ecdsa_secp256k1_personal_sign"
	LoginKeyTypeRSAPSSRSAE256  = "rsa_pss_rsae_sha256"
	LoginKeyTypeRSAPSSRSAE384  = "rsa_pss_rsae_sha384"
	LoginKeyTypeRSAPSSRSAE512  = "rsa_pss_rsae_sha512"
	LoginKeyTypeRSAPSSPSS256   = "rsa_pss_pss_sha256"
	LoginKeyTypeRSAPSSPSS384   = "rsa_pss_pss_sha384"
	LoginKeyTypeRSAPSSPSS512   = "rsa_pss_pss_sha512"
	LoginKeyTypeRSAPKCS1SHA256 = "rsa_pkcs1_sha256"
	LoginKeyTypeRSAPKCS1SHA384 = "rsa_pkcs1_sha384"
	LoginKeyTypeRSAPKCS1SHA512 = "rsa_pkcs1_sha512"
	LoginKeyTypeMLDSA65        = "mldsa65"
)

// Session key-negotiation types, named as the TLS named groups
// are named, under the same one-vocabulary rule: the
// registration's recorded list, the login request's declaration
// of the type it used, and the gateway's checks all use these
// names. Adding a type is adding one encapsulator and one
// classifier shape below. The wired set is the whole of the
// TLS 1.3 standard's key agreement (user ruling 2026-12-17:
// every negotiation algorithm in the TLS 1.3 standard is
// supported, on every login path alike): the ECDHE groups and
// the finite field groups of RFC 8446 and RFC 7919, and the
// three post-quantum hybrid groups of RFC 10024. The pure
// ML-KEM groups stand in the TLS registry only on a document
// that is not a published RFC and are not used. Beside the
// standard set, one exception, made by the user's explicit
// ruling (2026-12-17) for this curve alone: secp256k1, a
// registered group name (RFC 8422) with no TLS 1.3 group of
// its own, the negotiation half of the same single secp256k1
// exception as the login signature forms. The brainpool
// groups stand outside the set by the same ruling that keeps
// their signature schemes out (see the login key types
// above). The wire forms and shared secret shapes are in
// hybrid.go, ecdh.go and ffdhe.go.
const (
	KemTypeX25519MLKEM768     = "X25519MLKEM768"
	KemTypeSecP256r1MLKEM768  = "SecP256r1MLKEM768"
	KemTypeSecP384r1MLKEM1024 = "SecP384r1MLKEM1024"
	KemTypeSecp256r1          = "secp256r1"
	KemTypeSecp384r1          = "secp384r1"
	KemTypeSecp521r1          = "secp521r1"
	KemTypeX25519             = "x25519"
	KemTypeX448               = "x448"
	KemTypeSecp256k1          = "secp256k1"
	KemTypeFFDHE2048          = "ffdhe2048"
	KemTypeFFDHE3072          = "ffdhe3072"
	KemTypeFFDHE4096          = "ffdhe4096"
	KemTypeFFDHE6144          = "ffdhe6144"
	KemTypeFFDHE8192          = "ffdhe8192"
)

// pubkeyProvider is the provider name a public-key login carries
// in /auth requests and in the session record it creates.
const pubkeyProvider = "pubkey"

// LoginUserID returns the identity handle a public-key login's
// session is held under: the login public key's SHA-256 hash in
// 0x-prefixed hex, the same value the registration is keyed by.
// The key is the identity: there is no separate name for it to
// carry, and a session's user id names exactly the key whose
// holder authenticated.
func LoginUserID(pubKey []byte) string {
	h := sha256.Sum256(pubKey)
	return "0x" + hex.EncodeToString(h[:])
}

// LoginKeySource is the gateway's read channel to the login key
// registrations: the node's existing contract reading channel,
// the same one every other contract fact reaches the gateway
// through. It returns the registration the contract holds under
// a login public key's SHA-256 hash — the key type and the
// session key-negotiation types the key may use — or found
// false when no registration stands under the hash.
type LoginKeySource interface {
	LoginKey(ctx context.Context, pubKeyHash [32]byte) (keyType string, kemTypes []string, found bool, err error)
}

// SupportedLoginKeyTypes returns the login key types this
// gateway can verify, in name order.
func SupportedLoginKeyTypes() []string {
	out := make([]string, 0, len(loginKeyVerifiers))
	for name := range loginKeyVerifiers {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// SupportedKemTypes returns the session key-negotiation types
// this gateway can establish, in name order.
func SupportedKemTypes() []string {
	out := make([]string, 0, len(kemEncapsulators))
	for name := range kemEncapsulators {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// loginKeyVerifier verifies one login signature: the public
// key's canonical bytes, the signed message and the signature,
// all as presented. Each type's canonical byte form is the form
// the registration's hash is taken over.
type loginKeyVerifier func(pubKey, message, signature []byte) error

var loginKeyVerifiers = map[string]loginKeyVerifier{
	LoginKeyTypeEd25519:        verifyEd25519Login,
	LoginKeyTypeEd448:          verifyEd448Login,
	LoginKeyTypeECDSAP256:      ecdsaLoginVerifier(elliptic.P256(), sha256Digest),
	LoginKeyTypeECDSAP384:      ecdsaLoginVerifier(elliptic.P384(), sha384Digest),
	LoginKeyTypeECDSAP521:      ecdsaLoginVerifier(elliptic.P521(), sha512Digest),
	LoginKeyTypeECDSAK1:        verifySecp256k1Login,
	LoginKeyTypeECDSAK1Eth:     verifySecp256k1PersonalSignLogin,
	LoginKeyTypeRSAPSSRSAE256:  rsaPSSLoginVerifier(rsaFamilyRSAE, crypto.SHA256, sha256Digest),
	LoginKeyTypeRSAPSSRSAE384:  rsaPSSLoginVerifier(rsaFamilyRSAE, crypto.SHA384, sha384Digest),
	LoginKeyTypeRSAPSSRSAE512:  rsaPSSLoginVerifier(rsaFamilyRSAE, crypto.SHA512, sha512Digest),
	LoginKeyTypeRSAPSSPSS256:   rsaPSSLoginVerifier(rsaFamilyPSS, crypto.SHA256, sha256Digest),
	LoginKeyTypeRSAPSSPSS384:   rsaPSSLoginVerifier(rsaFamilyPSS, crypto.SHA384, sha384Digest),
	LoginKeyTypeRSAPSSPSS512:   rsaPSSLoginVerifier(rsaFamilyPSS, crypto.SHA512, sha512Digest),
	LoginKeyTypeRSAPKCS1SHA256: rsaPKCS1LoginVerifier(crypto.SHA256, sha256Digest),
	LoginKeyTypeRSAPKCS1SHA384: rsaPKCS1LoginVerifier(crypto.SHA384, sha384Digest),
	LoginKeyTypeRSAPKCS1SHA512: rsaPKCS1LoginVerifier(crypto.SHA512, sha512Digest),
	LoginKeyTypeMLDSA65:        verifyMLDSA65Login,
}

// verifyEd25519Login verifies an Ed25519 login signature. The
// canonical public key form is the raw 32-byte key.
func verifyEd25519Login(pubKey, message, signature []byte) error {
	if len(pubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("Ed25519 public key is %d bytes, want %d", len(pubKey), ed25519.PublicKeySize)
	}
	if !ed25519.Verify(ed25519.PublicKey(pubKey), message, signature) {
		return fmt.Errorf("Ed25519 signature does not verify")
	}
	return nil
}

// verifyEd448Login verifies an Ed448 login signature. The
// canonical public key form is the raw 57-byte key.
func verifyEd448Login(pubKey, message, signature []byte) error {
	if len(pubKey) != ed448.PublicKeySize {
		return fmt.Errorf("Ed448 public key is %d bytes, want %d", len(pubKey), ed448.PublicKeySize)
	}
	if !ed448.Verify(ed448.PublicKey(pubKey), message, signature, "") {
		return fmt.Errorf("Ed448 signature does not verify")
	}
	return nil
}

// Message digests for the hash-named types, in the one place
// both the ECDSA and the RSA-PSS verifiers take them from.
func sha256Digest(message []byte) []byte { h := sha256.Sum256(message); return h[:] }
func sha384Digest(message []byte) []byte { h := sha512.Sum384(message); return h[:] }
func sha512Digest(message []byte) []byte { h := sha512.Sum512(message); return h[:] }

// ecdsaLoginVerifier verifies an ECDSA login signature on one
// curve under one message digest. The canonical public key form
// is the uncompressed SEC 1 point encoding on the curve (65
// bytes on P-256, 97 on P-384, 133 on P-521); the signature is
// ASN.1 DER over the digest, as the TLS schemes carry it.
func ecdsaLoginVerifier(curve elliptic.Curve, digestOf func([]byte) []byte) loginKeyVerifier {
	return func(pubKey, message, signature []byte) error {
		x, y := elliptic.Unmarshal(curve, pubKey)
		if x == nil {
			return fmt.Errorf("public key is not an uncompressed %s point", curve.Params().Name)
		}
		key := &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
		if !ecdsa.VerifyASN1(key, digestOf(message), signature) {
			return fmt.Errorf("ECDSA %s signature does not verify", curve.Params().Name)
		}
		return nil
	}
}

// verifyMLDSA65Login verifies an ML-DSA-65 login signature. The
// canonical public key form is the raw FIPS 204 encoding.
func verifyMLDSA65Login(pubKey, message, signature []byte) error {
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubKey)
	if err != nil {
		return fmt.Errorf("public key is not an ML-DSA-65 key: %w", err)
	}
	if err := mldsa.Verify(pk, message, signature, nil); err != nil {
		return fmt.Errorf("ML-DSA-65 signature does not verify: %w", err)
	}
	return nil
}

// The RSA login key families, told apart by the algorithm of
// the key's SubjectPublicKeyInfo: the rsa_pss_rsae_* types
// carry an ordinary RSA key (algorithm rsaEncryption), the
// rsa_pss_pss_* types an RSASSA-PSS key (algorithm
// id-RSASSA-PSS). The hash in a type's name is a property of
// the signature, not of the key bytes: one RSA key serves all
// three hash variants of its family, so a key's shape
// determines its family and the signature itself, verified
// under the registered type, determines the rest.
const (
	rsaFamilyRSAE = "rsae"
	rsaFamilyPSS  = "pss"
)

var (
	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSASSAPSS     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
)

// subjectPublicKeyInfo is the DER carrier of an RSA login
// public key: the canonical byte form of every RSA type.
type subjectPublicKeyInfo struct {
	Algorithm        pkix.AlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

type rsaPublicKeyASN1 struct {
	N *big.Int
	E int
}

// parseRSALoginKey parses a presented RSA login public key in
// its canonical SubjectPublicKeyInfo form and returns the key
// and its family (rsaFamilyRSAE or rsaFamilyPSS), judged by
// the SPKI algorithm alone.
func parseRSALoginKey(pubKey []byte) (*rsa.PublicKey, string, error) {
	var spki subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(pubKey, &spki)
	if err != nil {
		return nil, "", fmt.Errorf("public key is not a DER SubjectPublicKeyInfo: %w", err)
	}
	if len(rest) != 0 {
		return nil, "", fmt.Errorf("public key carries %d trailing bytes after the SubjectPublicKeyInfo", len(rest))
	}
	var family string
	switch {
	case spki.Algorithm.Algorithm.Equal(oidRSAEncryption):
		family = rsaFamilyRSAE
	case spki.Algorithm.Algorithm.Equal(oidRSASSAPSS):
		family = rsaFamilyPSS
	default:
		return nil, "", fmt.Errorf("SubjectPublicKeyInfo algorithm %s is not an RSA algorithm", spki.Algorithm.Algorithm)
	}
	if spki.SubjectPublicKey.BitLength%8 != 0 {
		return nil, "", fmt.Errorf("SubjectPublicKeyInfo public key is not a whole number of bytes")
	}
	var inner rsaPublicKeyASN1
	rest, err = asn1.Unmarshal(spki.SubjectPublicKey.Bytes, &inner)
	if err != nil {
		return nil, "", fmt.Errorf("SubjectPublicKeyInfo does not carry an RSA public key: %w", err)
	}
	if len(rest) != 0 {
		return nil, "", fmt.Errorf("RSA public key carries %d trailing bytes", len(rest))
	}
	if inner.N == nil || inner.N.Sign() <= 0 || inner.E < 3 || inner.E%2 == 0 {
		return nil, "", fmt.Errorf("RSA public key parameters are not usable (modulus or exponent invalid)")
	}
	return &rsa.PublicKey{N: inner.N, E: inner.E}, family, nil
}

// MarshalRSAPSSPublicKey returns the canonical byte form of an
// RSA login public key under one of the rsa_pss_pss_* types:
// the DER SubjectPublicKeyInfo whose algorithm is
// id-RSASSA-PSS, with parameters restricting the key to the
// given hash — that hash for the PSS hash and for the MGF1
// hash, and a salt length equal to the hash's size — the form
// TLS carries such keys in. Clients build their presented key
// bytes with it; the gateway only ever parses the form.
func MarshalRSAPSSPublicKey(key *rsa.PublicKey, hash crypto.Hash) ([]byte, error) {
	hashOID, err := hashOID(hash)
	if err != nil {
		return nil, err
	}
	hashAlgID, err := asn1.Marshal(pkix.AlgorithmIdentifier{
		Algorithm:  hashOID,
		Parameters: asn1.RawValue{Tag: asn1.TagNull},
	})
	if err != nil {
		return nil, err
	}
	params, err := asn1.Marshal(rsaPSSParameters{
		HashAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  hashOID,
			Parameters: asn1.RawValue{Tag: asn1.TagNull},
		},
		MGF: pkix.AlgorithmIdentifier{
			Algorithm:  oidMGF1,
			Parameters: asn1.RawValue{FullBytes: hashAlgID},
		},
		SaltLength: hash.Size(),
	})
	if err != nil {
		return nil, err
	}
	inner, err := asn1.Marshal(rsaPublicKeyASN1{N: key.N, E: key.E})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidRSASSAPSS,
			Parameters: asn1.RawValue{FullBytes: params},
		},
		SubjectPublicKey: asn1.BitString{Bytes: inner, BitLength: len(inner) * 8},
	})
}

// rsaPSSParameters is the RSASSA-PSS-params structure of the
// rsa_pss_pss_* canonical form (RFC 8017 A.2.3); the trailer
// field keeps its default and is not encoded.
type rsaPSSParameters struct {
	HashAlgorithm pkix.AlgorithmIdentifier `asn1:"optional,tag:0"`
	MGF           pkix.AlgorithmIdentifier `asn1:"optional,tag:1"`
	SaltLength    int                      `asn1:"optional,tag:2"`
	TrailerField  int                      `asn1:"optional,tag:3,default:1"`
}

func hashOID(hash crypto.Hash) (asn1.ObjectIdentifier, error) {
	switch hash {
	case crypto.SHA256:
		return oidSHA256, nil
	case crypto.SHA384:
		return oidSHA384, nil
	case crypto.SHA512:
		return oidSHA512, nil
	}
	return nil, fmt.Errorf("no RSASSA-PSS hash algorithm OID for %s", hash)
}

// rsaPSSLoginVerifier verifies an RSA-PSS login signature for
// one family and hash: the presented key must be of the
// family, and the signature must verify as RSA-PSS over the
// type's digest with a salt length equal to the digest size,
// the form the TLS schemes prescribe.
func rsaPSSLoginVerifier(family string, hash crypto.Hash, digestOf func([]byte) []byte) loginKeyVerifier {
	return func(pubKey, message, signature []byte) error {
		key, fam, err := parseRSALoginKey(pubKey)
		if err != nil {
			return err
		}
		if fam != family {
			return fmt.Errorf("public key is an %s key, not an %s key", rsaFamilyName(fam), rsaFamilyName(family))
		}
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash}
		if err := rsa.VerifyPSS(key, hash, digestOf(message), signature, opts); err != nil {
			return fmt.Errorf("RSA-PSS signature does not verify: %w", err)
		}
		return nil
	}
}

// rsaPKCS1LoginVerifier verifies an RSASSA-PKCS1-v1_5 login
// signature under one hash: the presented key must be an
// ordinary rsaEncryption key (the one RSA key form that
// carries no signature-scheme restriction of its own, so the
// registered type alone names the scheme), and the signature
// must verify as PKCS#1 v1.5 over the type's digest.
func rsaPKCS1LoginVerifier(hash crypto.Hash, digestOf func([]byte) []byte) loginKeyVerifier {
	return func(pubKey, message, signature []byte) error {
		key, fam, err := parseRSALoginKey(pubKey)
		if err != nil {
			return err
		}
		if fam != rsaFamilyRSAE {
			return fmt.Errorf("public key is an %s key, not an %s key", rsaFamilyName(fam), rsaFamilyName(rsaFamilyRSAE))
		}
		if err := rsa.VerifyPKCS1v15(key, hash, digestOf(message), signature); err != nil {
			return fmt.Errorf("RSA PKCS#1 v1.5 signature does not verify: %w", err)
		}
		return nil
	}
}

func rsaFamilyName(family string) string {
	if family == rsaFamilyPSS {
		return "id-RSASSA-PSS"
	}
	return "rsaEncryption"
}

// classifyLoginKey determines a presented login public key's
// actual types from the key bytes themselves. Every supported
// type has exactly one canonical byte shape, and the shapes are
// told apart by length and form: 32 bytes for Ed25519, 57 for
// Ed448, the uncompressed point that lies on the curve for
// ECDSA (its length naming the curve), the DER
// SubjectPublicKeyInfo for RSA (its algorithm naming the
// family), the DER SubjectPublicKeyInfo carrying the secp256k1
// curve parameters for secp256k1, and the ML-DSA-65 encoding
// length with an encoding that parses for ML-DSA. Most shapes
// name exactly one type; an RSA shape names the types of the
// schemes its family carries (an rsaEncryption shape names
// six: its three hash variants under RSA-PSS and the same
// three under PKCS#1 v1.5; an id-RSASSA-PSS shape names its
// three), and a secp256k1 shape names the key's two signature
// forms, among which the registered type must stand: the
// signature, verified under that type, is what tells them
// apart. The second result is false when the bytes match no
// supported shape: such a key has no determinable type, and a
// login presenting it is refused rather than guessed at.
func classifyLoginKey(pubKey []byte) ([]string, bool) {
	switch {
	case len(pubKey) == ed25519.PublicKeySize:
		return []string{LoginKeyTypeEd25519}, true
	case len(pubKey) == ed448.PublicKeySize:
		return []string{LoginKeyTypeEd448}, true
	case isECPoint(elliptic.P256(), pubKey):
		return []string{LoginKeyTypeECDSAP256}, true
	case isECPoint(elliptic.P384(), pubKey):
		return []string{LoginKeyTypeECDSAP384}, true
	case isECPoint(elliptic.P521(), pubKey):
		return []string{LoginKeyTypeECDSAP521}, true
	}
	if _, family, err := parseRSALoginKey(pubKey); err == nil {
		if family == rsaFamilyPSS {
			return []string{LoginKeyTypeRSAPSSPSS256, LoginKeyTypeRSAPSSPSS384, LoginKeyTypeRSAPSSPSS512}, true
		}
		return []string{LoginKeyTypeRSAPSSRSAE256, LoginKeyTypeRSAPSSRSAE384, LoginKeyTypeRSAPSSRSAE512, LoginKeyTypeRSAPKCS1SHA256, LoginKeyTypeRSAPKCS1SHA384, LoginKeyTypeRSAPKCS1SHA512}, true
	}
	if _, err := parseSecp256k1LoginKey(pubKey); err == nil {
		return []string{LoginKeyTypeECDSAK1, LoginKeyTypeECDSAK1Eth}, true
	}
	if len(pubKey) == mldsa.MLDSA65().PublicKeySize() {
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubKey); err == nil {
			return []string{LoginKeyTypeMLDSA65}, true
		}
	}
	return nil, false
}

// describeLoginKeyTypes renders a classified key's actual
// types for the gateway's error reports: the one type, or the
// family's list when the shape names several.
func describeLoginKeyTypes(types []string) string {
	quoted := make([]string, len(types))
	for i, t := range types {
		quoted[i] = fmt.Sprintf("%q", t)
	}
	if len(quoted) == 1 {
		return quoted[0]
	}
	return "one of " + strings.Join(quoted, ", ")
}

// isECPoint reports whether b is the uncompressed SEC 1
// encoding of a point on the curve.
func isECPoint(curve elliptic.Curve, b []byte) bool {
	x, _ := elliptic.Unmarshal(curve, b)
	return x != nil
}

// kemEncapsulator establishes one session key negotiation: given
// the client's encapsulation key bytes of its type, it returns
// the shared secret and the ciphertext the client decapsulates.
type kemEncapsulator func(kemKey []byte) (shared, ciphertext []byte, err error)

var kemEncapsulators = map[string]kemEncapsulator{
	KemTypeX25519MLKEM768:     encapsulateX25519MLKEM768,
	KemTypeSecP256r1MLKEM768:  encapsulateSecPMLKEM(KemTypeSecP256r1MLKEM768),
	KemTypeSecP384r1MLKEM1024: encapsulateSecPMLKEM(KemTypeSecP384r1MLKEM1024),
	KemTypeSecp256r1:          encapsulateStdECDH(KemTypeSecp256r1, ecdh.P256()),
	KemTypeSecp384r1:          encapsulateStdECDH(KemTypeSecp384r1, ecdh.P384()),
	KemTypeSecp521r1:          encapsulateStdECDH(KemTypeSecp521r1, ecdh.P521()),
	KemTypeX25519:             encapsulateStdECDH(KemTypeX25519, ecdh.X25519()),
	KemTypeX448:               encapsulateX448,
	KemTypeSecp256k1:          encapsulateSecp256k1,
	KemTypeFFDHE2048:          encapsulateFFDHE(KemTypeFFDHE2048),
	KemTypeFFDHE3072:          encapsulateFFDHE(KemTypeFFDHE3072),
	KemTypeFFDHE4096:          encapsulateFFDHE(KemTypeFFDHE4096),
	KemTypeFFDHE6144:          encapsulateFFDHE(KemTypeFFDHE6144),
	KemTypeFFDHE8192:          encapsulateFFDHE(KemTypeFFDHE8192),
}

func encapsulateX25519MLKEM768(kemKey []byte) (shared, ciphertext []byte, err error) {
	return EncapsulateHybrid(kemKey)
}

// classifyKemKey determines a presented session negotiation
// key's actual type from the key bytes themselves, by the same
// rule as classifyLoginKey: the bytes must parse as the type's
// encapsulation key. A bare ML-KEM-768 encapsulation key does
// not parse as a hybrid's combined key (it lacks the other
// half) and is refused here. The combined keys are told apart
// by their total length and the curve their point lies on.
// An ECDH negotiation key is the uncompressed point, and its
// type is the curve the point lies on, secp256r1 judged before
// secp256k1. The Montgomery keys are their raw lengths. A
// finite field key is its group's fixed length with a value
// in the group's range (see ffdhe.go), and the lengths name
// the groups without overlap. The second result is false when
// they parse as no supported type.
func classifyKemKey(kemKey []byte) (string, bool) {
	if _, _, err := ParseHybridEncapsulationKey(kemKey); err == nil {
		return KemTypeX25519MLKEM768, true
	}
	if _, _, err := parseSecPMLKEMEncapsulationKey(KemTypeSecP256r1MLKEM768, kemKey); err == nil {
		return KemTypeSecP256r1MLKEM768, true
	}
	if _, _, err := parseSecPMLKEMEncapsulationKey(KemTypeSecP384r1MLKEM1024, kemKey); err == nil {
		return KemTypeSecP384r1MLKEM1024, true
	}
	if isECPoint(elliptic.P256(), kemKey) {
		return KemTypeSecp256r1, true
	}
	if isECPoint(elliptic.P384(), kemKey) {
		return KemTypeSecp384r1, true
	}
	if isECPoint(elliptic.P521(), kemKey) {
		return KemTypeSecp521r1, true
	}
	if _, err := parseSecp256k1Point(kemKey); err == nil {
		return KemTypeSecp256k1, true
	}
	switch len(kemKey) {
	case 32:
		return KemTypeX25519, true
	case 56:
		return KemTypeX448, true
	}
	for _, name := range []string{KemTypeFFDHE2048, KemTypeFFDHE3072, KemTypeFFDHE4096, KemTypeFFDHE6144, KemTypeFFDHE8192} {
		if len(kemKey) == ffdheGroups[name].size {
			if _, err := ffdheGroups[name].parsePublic(kemKey); err == nil {
				return name, true
			}
		}
	}
	return "", false
}

// ComposeLoginNonce composes the nonce a JWT-form login's
// token carries, from the three facts that form binds into
// the issuer's signature: the declared session key-negotiation
// type, the negotiation key itself and the gateway's one-time
// challenge. The composition's representation is the JWS one:
// the facts are segments joined by ".", each segment the
// base64url encoding of its content, three segments in the
// order named. The client composes this value and carries it
// to the issuer as the nonce of its login there; the issuer
// signs it into the token's nonce claim; and the gateway, the
// token's signature verified, takes the negotiation type, the
// negotiation key and the challenge back out of it (see
// jwtauth.go). The JWT form declares its negotiation in no
// other place: there are no separate claims for the type or
// the key, so what the issuer signed is the whole of the
// declaration, and nothing of it can be altered without the
// signature failing. The challenge alone is never the nonce:
// the composition binds the challenge to the one negotiation
// it was issued for. The field form does not use this
// composition: its signature covers the challenge alone
// (LoginMessage), and its negotiation type and key stay the
// loose fields they are, judged there as they always were.
func ComposeLoginNonce(kemType string, kemKey []byte, challenge string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(kemType)) + "." +
		base64.RawURLEncoding.EncodeToString(kemKey) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(challenge))
}

// ParseLoginNonce takes a composed login nonce apart into
// the three facts ComposeLoginNonce bound into it, by the
// same JWS-style representation: segments joined by ".",
// each segment base64url, three segments in the composition's
// order. A value that is not the composition (a bare
// challenge, for one) does not parse: the nonce forms are
// not interchangeable, and a token presenting the bare
// challenge as its nonce is refused.
func ParseLoginNonce(nonce string) (kemType string, kemKey []byte, challenge string, err error) {
	parts := strings.Split(nonce, ".")
	if len(parts) != 3 {
		return "", nil, "", fmt.Errorf("the nonce is not a composed login nonce: it has %d segments, want 3", len(parts))
	}
	kemTypeRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", nil, "", fmt.Errorf("the composed login nonce's negotiation type segment is not base64url: %w", err)
	}
	kemKey, err = base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", nil, "", fmt.Errorf("the composed login nonce's negotiation key segment is not base64url: %w", err)
	}
	challengeRaw, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", nil, "", fmt.Errorf("the composed login nonce's challenge segment is not base64url: %w", err)
	}
	if len(kemTypeRaw) == 0 || len(challengeRaw) == 0 {
		return "", nil, "", fmt.Errorf("the composed login nonce is incomplete")
	}
	return string(kemTypeRaw), kemKey, string(challengeRaw), nil
}

// LoginMessage returns the byte string a login key signs in
// public-key login: the login domain separator and the
// challenge, nothing else. The challenge is the gateway's own
// one-time random value, freshly issued for this login, so the
// signature proves possession of the login private key for this
// attempt and no other; in particular it binds no session key —
// session key negotiation is the session layer's own affair,
// bound by that layer's own means.
func LoginMessage(challenge string) []byte {
	return []byte("ratls-pubkey-login-v1\n" + challenge)
}

// loginChallengeTTL is how long an issued challenge stays
// usable. A challenge is also single-use: presenting it
// consumes it whether the login succeeds or not.
const loginChallengeTTL = 2 * time.Minute

type loginChallenge struct {
	expiresAt time.Time
}

// challengeStore issues and consumes the one-time challenges of
// public-key login. It is in-memory by design: a challenge is a
// short-lived fact of this gateway process, worthless once
// consumed or expired, and nothing outside the login exchange
// ever reads it.
type challengeStore struct {
	mu      sync.Mutex
	now     func() time.Time
	byValue map[string]loginChallenge
}

// issue creates a challenge and returns its value (the base64
// form the client presents back) and its expiry. A challenge is
// bound to nothing but its own freshness: the login that
// presents it proves itself against the contract registration,
// not against anything the challenge was issued to.
func (c *challengeStore) issue() (string, time.Time, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, err
	}
	value := base64.StdEncoding.EncodeToString(raw)
	expires := c.now().Add(loginChallengeTTL)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byValue == nil {
		c.byValue = make(map[string]loginChallenge)
	}
	for k, v := range c.byValue {
		if !c.now().Before(v.expiresAt) {
			delete(c.byValue, k)
		}
	}
	c.byValue[value] = loginChallenge{expiresAt: expires}
	return value, expires, nil
}

// take consumes the challenge with the presented value: the
// record is removed by being presented, so no challenge can be
// presented twice, whatever the outcome of the login that
// presented it. The second result is false when the value names
// no live challenge.
func (c *challengeStore) take(value string) (loginChallenge, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.byValue[value]
	if ok {
		delete(c.byValue, value)
	}
	return rec, ok
}

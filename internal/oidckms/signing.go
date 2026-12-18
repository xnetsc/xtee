package oidckms

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
)

// The issuer's signing algorithms. The algorithm is chosen
// once, at the signing key's creation (user rulings,
// 2026-12-18): the leader creating the key reads the value
// the contract's ratls.config.oidcSigningAlg entry names at
// that moment, or DefaultSigningAlgorithm when the contract
// carries no such entry, and the created key's state carries
// the algorithm from then on. There is no rotation and no
// later re-read: a contract change after creation does not
// move a standing key, and only clearing the state row and
// creating a fresh key applies a new value.
//
// Names are the TLS-standard signature algorithm names, the
// same names the login key registration uses (user ruling,
// 2026-12-18): the contract entry and the state row carry
// these names and no others. The JOSE algorithm name (RS256,
// ES256, ML-DSA-65) is a JOSE-registry value: it appears only
// where JOSE requires it, in the header of the tokens the
// issuer signs and in the discovery document, mapped from the
// TLS name by the table below, and is never written into the
// contract or the state row.

// DefaultSigningAlgorithm is the algorithm a creation uses
// when the contract carries no ratls.config.oidcSigningAlg
// entry at creation time (user ruling, 2026-12-18): the ECC
// value, ecdsa_secp256r1_sha256.
const DefaultSigningAlgorithm = "ecdsa_secp256r1_sha256"

// legacySigningAlgorithm is the algorithm a state row written
// before Segment 48 (which carries no algorithm) was created
// under: those rows hold an RSA-2048 key created under the
// then-fixed RS256, so they read as rsa_pkcs1_sha256.
const legacySigningAlgorithm = "rsa_pkcs1_sha256"

type algFamily int

const (
	familyRSA algFamily = iota
	familyECDSA
	familyMLDSA
)

// algSpec is one signing algorithm the issuer can create a
// key under: its TLS-standard name (the contract and state
// vocabulary), its JOSE name (the token and document
// vocabulary), the hash its signatures digest with (the RSA
// and ECDSA families; ML-DSA signs the message itself), and
// the key it generates.
type algSpec struct {
	name   string
	jose   string
	family algFamily
	hash   crypto.Hash
	curve  elliptic.Curve // ECDSA family only
}

// signingAlgorithmNames is the issuer's algorithm set in
// canonical order: exactly the contract entry's value set
// (registry.OIDCSigningAlgorithms in the registry package,
// which validates contract-carried values against it). The
// list is carried here rather than imported because this
// package is linked into the second form's library, whose
// dependency closure must not reach the registry package's
// chain client; a package test pins the two lists equal so
// they cannot drift apart.
var signingAlgorithmNames = []string{
	"rsa_pkcs1_sha256",
	"rsa_pkcs1_sha384",
	"rsa_pkcs1_sha512",
	"ecdsa_secp256r1_sha256",
	"ecdsa_secp384r1_sha384",
	"ecdsa_secp521r1_sha512",
	"mldsa65",
}

// signingSpecs is the issuer's algorithm table, keyed by the
// TLS-standard name. Its key set is exactly
// signingAlgorithmNames: the
// three RSA PKCS#1 v1.5 names over an RSA-2048 key, the three
// NIST ECDSA names, and mldsa65. The PS family is not here:
// the cloud federation documents the design rests on list the
// RS and ES families (see the package comment in config.go),
// and the set is not widened past that evidence.
var signingSpecs = map[string]algSpec{
	"rsa_pkcs1_sha256":       {name: "rsa_pkcs1_sha256", jose: "RS256", family: familyRSA, hash: crypto.SHA256},
	"rsa_pkcs1_sha384":       {name: "rsa_pkcs1_sha384", jose: "RS384", family: familyRSA, hash: crypto.SHA384},
	"rsa_pkcs1_sha512":       {name: "rsa_pkcs1_sha512", jose: "RS512", family: familyRSA, hash: crypto.SHA512},
	"ecdsa_secp256r1_sha256": {name: "ecdsa_secp256r1_sha256", jose: "ES256", family: familyECDSA, hash: crypto.SHA256, curve: elliptic.P256()},
	"ecdsa_secp384r1_sha384": {name: "ecdsa_secp384r1_sha384", jose: "ES384", family: familyECDSA, hash: crypto.SHA384, curve: elliptic.P384()},
	"ecdsa_secp521r1_sha512": {name: "ecdsa_secp521r1_sha512", jose: "ES512", family: familyECDSA, hash: crypto.SHA512, curve: elliptic.P521()},
	"mldsa65":                {name: "mldsa65", jose: "ML-DSA-65", family: familyMLDSA},
}

// specFor returns the algorithm spec of a TLS-standard name,
// or a refusal naming the value and the expected set: a name
// outside the set (a JOSE name included) creates nothing.
func specFor(name string) (algSpec, error) {
	spec, ok := signingSpecs[name]
	if !ok {
		return algSpec{}, fmt.Errorf("signing algorithm %q is not one of the TLS-standard names this issuer creates keys under: %s", name, strings.Join(signingAlgorithmNames, ", "))
	}
	return spec, nil
}

// generateKey generates a fresh signing key under the spec:
// RSA-2048 for the RSA family, the named curve for ECDSA,
// ML-DSA-65 for mldsa65.
func (spec algSpec) generateKey() (crypto.Signer, error) {
	switch spec.family {
	case familyRSA:
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, fmt.Errorf("generate the issuer signing key: %w", err)
		}
		return key, nil
	case familyECDSA:
		key, err := ecdsa.GenerateKey(spec.curve, rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate the issuer signing key: %w", err)
		}
		return key, nil
	case familyMLDSA:
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return nil, fmt.Errorf("generate the issuer signing key: %w", err)
		}
		return key, nil
	}
	return nil, fmt.Errorf("signing algorithm %s has no key generation", spec.name)
}

// checkKey reports whether a parsed private key is of the
// family and shape the spec names; a stored key of any other
// shape under the entry's algorithm is corrupt state.
func (spec algSpec) checkKey(signer crypto.Signer) error {
	switch spec.family {
	case familyRSA:
		if _, ok := signer.(*rsa.PrivateKey); !ok {
			return fmt.Errorf("the stored private key is %T, not an RSA key", signer)
		}
	case familyECDSA:
		key, ok := signer.(*ecdsa.PrivateKey)
		if !ok {
			return fmt.Errorf("the stored private key is %T, not an ECDSA key", signer)
		}
		if key.Curve != spec.curve {
			return fmt.Errorf("the stored ECDSA key is not on the curve signing algorithm %s names", spec.name)
		}
	case familyMLDSA:
		if _, ok := signer.(*mldsa.PrivateKey); !ok {
			return fmt.Errorf("the stored private key is %T, not an ML-DSA key", signer)
		}
	}
	return nil
}

// jwkFor renders the public half of a signing key as the JWK
// of the spec's key form: kty RSA with n and e, kty EC with
// crv and the fixed-width x and y coordinates, or kty AKP
// with the pub member of RFC 9964 (the raw ML-DSA-65 public
// key). The alg member is the JOSE name: the JWKS is a JOSE
// document, one of the two places the JOSE name belongs.
func (spec algSpec) jwkFor(pub crypto.PublicKey, kid string) jwk {
	out := jwk{Use: "sig", Kid: kid, Alg: spec.jose}
	switch p := pub.(type) {
	case *rsa.PublicKey:
		out.Kty = "RSA"
		out.N = base64.RawURLEncoding.EncodeToString(p.N.Bytes())
		out.E = base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.E)).Bytes())
	case *ecdsa.PublicKey:
		out.Kty = "EC"
		out.Crv = p.Curve.Params().Name
		size := (p.Curve.Params().BitSize + 7) / 8
		x := make([]byte, size)
		y := make([]byte, size)
		p.X.FillBytes(x)
		p.Y.FillBytes(y)
		out.X = base64.RawURLEncoding.EncodeToString(x)
		out.Y = base64.RawURLEncoding.EncodeToString(y)
	case *mldsa.PublicKey:
		out.Kty = "AKP"
		out.Pub = base64.RawURLEncoding.EncodeToString(p.Bytes())
	}
	return out
}

// thumbprint computes a key's kid as the RFC 7638 JWK
// thumbprint of its public half: the SHA-256 of the canonical
// required-members JSON, base64url-encoded (for the AKP form
// the required members are kty and pub, per RFC 9964). The kid
// is a pure function of the public key, so every node derives
// the same kid for the same key.
func (spec algSpec) thumbprint(pub crypto.PublicKey) string {
	var canonical string
	switch p := pub.(type) {
	case *rsa.PublicKey:
		n := base64.RawURLEncoding.EncodeToString(p.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.E)).Bytes())
		canonical = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, e, n)
	case *ecdsa.PublicKey:
		size := (p.Curve.Params().BitSize + 7) / 8
		x := make([]byte, size)
		y := make([]byte, size)
		p.X.FillBytes(x)
		p.Y.FillBytes(y)
		canonical = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`,
			p.Curve.Params().Name,
			base64.RawURLEncoding.EncodeToString(x),
			base64.RawURLEncoding.EncodeToString(y))
	case *mldsa.PublicKey:
		canonical = fmt.Sprintf(`{"kty":"AKP","pub":%q}`,
			base64.RawURLEncoding.EncodeToString(p.Bytes()))
	}
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (spec algSpec) digest(signingInput string) []byte {
	switch spec.hash {
	case crypto.SHA384:
		sum := sha512.Sum384([]byte(signingInput))
		return sum[:]
	case crypto.SHA512:
		sum := sha512.Sum512([]byte(signingInput))
		return sum[:]
	default:
		sum := sha256.Sum256([]byte(signingInput))
		return sum[:]
	}
}

// sign produces the JWS signature of the signing input under
// the spec and key, in the JOSE encoding of the algorithm:
// RSASSA-PKCS1-v1_5 for the RSA family, the fixed-width r||s
// pair for ECDSA, the FIPS 204 signature for ML-DSA (which
// signs the input itself, no digest).
func (spec algSpec) sign(signer crypto.Signer, signingInput string) ([]byte, error) {
	switch spec.family {
	case familyRSA:
		key := signer.(*rsa.PrivateKey)
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, spec.hash, spec.digest(signingInput))
		if err != nil {
			return nil, fmt.Errorf("sign the token: %w", err)
		}
		return sig, nil
	case familyECDSA:
		key := signer.(*ecdsa.PrivateKey)
		der, err := ecdsa.SignASN1(rand.Reader, key, spec.digest(signingInput))
		if err != nil {
			return nil, fmt.Errorf("sign the token: %w", err)
		}
		var parsed struct {
			R, S *big.Int
		}
		if _, err := asn1.Unmarshal(der, &parsed); err != nil {
			return nil, fmt.Errorf("sign the token: decode the ECDSA signature: %w", err)
		}
		size := (spec.curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*size)
		parsed.R.FillBytes(out[:size])
		parsed.S.FillBytes(out[size:])
		return out, nil
	case familyMLDSA:
		key := signer.(*mldsa.PrivateKey)
		sig, err := key.Sign(rand.Reader, []byte(signingInput), nil)
		if err != nil {
			return nil, fmt.Errorf("sign the token: %w", err)
		}
		return sig, nil
	}
	return nil, fmt.Errorf("signing algorithm %s cannot sign", spec.name)
}

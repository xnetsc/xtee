package appgw

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"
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
// checks and error reports all share. Adding a type is adding
// one verifier and one classifier shape below; registrations,
// the challenge flow and session establishment do not change.
const (
	LoginKeyTypeEd25519   = "ed25519"
	LoginKeyTypeECDSAP256 = "ecdsa_secp256r1_sha256"
	LoginKeyTypeMLDSA65   = "mldsa65"
)

// Session key-negotiation types, named as the TLS named groups
// are named, under the same one-vocabulary rule: the
// registration's recorded list, the login request's declaration
// of the type it used, and the gateway's checks all use these
// names. Adding a type is adding one encapsulator and one
// classifier shape below.
const (
	KemTypeMLKEM768 = "MLKEM768"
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
	LoginKeyTypeEd25519:   verifyEd25519Login,
	LoginKeyTypeECDSAP256: verifyECDSAP256Login,
	LoginKeyTypeMLDSA65:   verifyMLDSA65Login,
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

// verifyECDSAP256Login verifies an ECDSA P-256 login signature.
// The canonical public key form is the 65-byte uncompressed
// SEC 1 point encoding; the signature is ASN.1 DER over the
// SHA-256 digest of the message.
func verifyECDSAP256Login(pubKey, message, signature []byte) error {
	x, y := elliptic.Unmarshal(elliptic.P256(), pubKey)
	if x == nil {
		return fmt.Errorf("public key is not an uncompressed P-256 point")
	}
	digest := sha256.Sum256(message)
	key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	if !ecdsa.VerifyASN1(key, digest[:], signature) {
		return fmt.Errorf("ECDSA P-256 signature does not verify")
	}
	return nil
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

// classifyLoginKey determines a presented login public key's
// actual type from the key bytes themselves. Every supported
// type has exactly one canonical byte shape, and the shapes are
// told apart by length and form: 32 bytes for Ed25519, the
// 65-byte uncompressed point that lies on P-256 for ECDSA, and
// the ML-DSA-65 encoding length with an encoding that parses
// for ML-DSA. The second result is false when the bytes match
// no supported shape: such a key has no determinable type, and
// a login presenting it is refused rather than guessed at.
func classifyLoginKey(pubKey []byte) (string, bool) {
	switch {
	case len(pubKey) == ed25519.PublicKeySize:
		return LoginKeyTypeEd25519, true
	case isP256Point(pubKey):
		return LoginKeyTypeECDSAP256, true
	case len(pubKey) == mldsa.MLDSA65().PublicKeySize():
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubKey); err == nil {
			return LoginKeyTypeMLDSA65, true
		}
	}
	return "", false
}

// isP256Point reports whether b is the uncompressed SEC 1
// encoding of a point on P-256.
func isP256Point(b []byte) bool {
	x, _ := elliptic.Unmarshal(elliptic.P256(), b)
	return x != nil
}

// kemEncapsulator establishes one session key negotiation: given
// the client's encapsulation key bytes of its type, it returns
// the shared secret and the ciphertext the client decapsulates.
type kemEncapsulator func(kemKey []byte) (shared, ciphertext []byte, err error)

var kemEncapsulators = map[string]kemEncapsulator{
	KemTypeMLKEM768: encapsulateMLKEM768,
}

func encapsulateMLKEM768(kemKey []byte) (shared, ciphertext []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(kemKey)
	if err != nil {
		return nil, nil, err
	}
	shared, ciphertext = ek.Encapsulate()
	return shared, ciphertext, nil
}

// classifyKemKey determines a presented session negotiation
// key's actual type from the key bytes themselves, by the same
// rule as classifyLoginKey: the bytes must parse as the type's
// encapsulation key. The second result is false when they parse
// as no supported type.
func classifyKemKey(kemKey []byte) (string, bool) {
	if _, err := mlkem.NewEncapsulationKey768(kemKey); err == nil {
		return KemTypeMLKEM768, true
	}
	return "", false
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

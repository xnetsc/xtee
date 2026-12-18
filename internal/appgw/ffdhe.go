package appgw

import (
	"crypto/rand"
	"fmt"
	"math/big"
)

// The finite field Diffie-Hellman negotiation groups of
// RFC 7919, named as the TLS Supported Groups registry names
// them: ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144 and
// ffdhe8192. Each group is a safe prime p (the modulus of
// Appendix A of the RFC, carried verbatim in
// ffdhe_primes.go) with generator 2. The wire form follows
// the TLS key share shape: the client's negotiation key is
// its public value Y = g^x mod p in the fixed big-endian
// encoding of the prime's own length, the ciphertext
// answering it is the responder's ephemeral public value in
// the same encoding, and the shared secret is the agreement
// value in the same fixed-length encoding (leading zero
// bytes kept), which DeriveSessionKey consumes unchanged.
// A presented public value is judged by the one check
// RFC 7919 Section 5.1 prescribes for a known group: its
// length is the group's and 1 < Y < p-1. The arithmetic is
// the standard library's big-integer arithmetic; no new
// dependency carries it.

// ffdheGroup is one RFC 7919 group: its prime and the fixed
// byte length of its encodings.
type ffdheGroup struct {
	prime *big.Int
	size  int
}

// ffdheGroups holds the five groups, parsed once from the
// verbatim prime encodings of ffdhe_primes.go.
var ffdheGroups = func() map[string]*ffdheGroup {
	out := make(map[string]*ffdheGroup, len(ffdhePrimeHex))
	for name, hexPrime := range ffdhePrimeHex {
		p, ok := new(big.Int).SetString(hexPrime, 16)
		if !ok {
			panic("appgw: ffdhe prime for " + name + " does not parse")
		}
		out[name] = &ffdheGroup{prime: p, size: len(hexPrime) / 2}
	}
	return out
}()

var bigTwo = big.NewInt(2)

// parseFFDHEPublic judges a presented public value of one
// group: the encoding must be the group's fixed length and
// the value must satisfy 1 < Y < p-1.
func (g *ffdheGroup) parsePublic(b []byte) (*big.Int, error) {
	if len(b) != g.size {
		return nil, fmt.Errorf("ffdhe public value is %d bytes, want %d", len(b), g.size)
	}
	y := new(big.Int).SetBytes(b)
	if y.Cmp(bigTwo) < 0 {
		return nil, fmt.Errorf("ffdhe public value is not greater than 1")
	}
	if new(big.Int).Sub(g.prime, y).Cmp(bigTwo) < 0 {
		return nil, fmt.Errorf("ffdhe public value is not less than p-1")
	}
	return y, nil
}

// ffdhePrivate draws one private exponent of the group,
// uniform in [2, p-2].
func (g *ffdheGroup) private() (*big.Int, error) {
	// rand.Int draws from [0, p-3); adding 2 lands in
	// [2, p-2].
	max := new(big.Int).Sub(g.prime, big.NewInt(3))
	x, err := rand.Int(rand.Reader, max)
	if err != nil {
		return nil, err
	}
	return x.Add(x, bigTwo), nil
}

// ffdhePublic returns the public value of a private exponent,
// in the group's fixed-length encoding.
func (g *ffdheGroup) public(x *big.Int) []byte {
	y := new(big.Int).Exp(bigTwo, x, g.prime)
	out := make([]byte, g.size)
	y.FillBytes(out)
	return out
}

// ffdheShared returns the agreement of a private exponent
// with a peer public value, in the group's fixed-length
// encoding.
func (g *ffdheGroup) shared(x, peerY *big.Int) []byte {
	z := new(big.Int).Exp(peerY, x, g.prime)
	out := make([]byte, g.size)
	z.FillBytes(out)
	return out
}

// FFDHEKey is the client side of one finite field group
// agreement: the private exponent whose public value is the
// negotiation key a login submits.
type FFDHEKey struct {
	kemType string
	group   *ffdheGroup
	priv    *big.Int
}

// GenerateFFDHEKey generates a fresh key pair for one finite
// field negotiation type (KemTypeFFDHE2048 and its siblings).
func GenerateFFDHEKey(kemType string) (*FFDHEKey, error) {
	g, ok := ffdheGroups[kemType]
	if !ok {
		return nil, fmt.Errorf("no finite field negotiation type %q", kemType)
	}
	x, err := g.private()
	if err != nil {
		return nil, err
	}
	return &FFDHEKey{kemType: kemType, group: g, priv: x}, nil
}

// KemType returns the negotiation type this key belongs to.
func (k *FFDHEKey) KemType() string { return k.kemType }

// EncapsulationKey returns the public value in the group's
// fixed-length encoding, the bytes a client submits as its
// negotiation key of this type.
func (k *FFDHEKey) EncapsulationKey() []byte { return k.group.public(k.priv) }

// Decapsulate answers a ciphertext (the responder's ephemeral
// public value, see encapsulateFFDHE) with the shared secret.
func (k *FFDHEKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	peer, err := k.group.parsePublic(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%s ciphertext: %w", k.kemType, err)
	}
	return k.group.shared(k.priv, peer), nil
}

// encapsulateFFDHE performs the responder's half of one
// finite field group agreement against a client's negotiation
// key.
func encapsulateFFDHE(kemType string) kemEncapsulator {
	return func(kemKey []byte) (shared, ciphertext []byte, err error) {
		g := ffdheGroups[kemType]
		peer, err := g.parsePublic(kemKey)
		if err != nil {
			return nil, nil, fmt.Errorf("%s negotiation key: %w", kemType, err)
		}
		eph, err := g.private()
		if err != nil {
			return nil, nil, err
		}
		return g.shared(eph, peer), g.public(eph), nil
	}
}

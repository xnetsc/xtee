// Package releaseproof verifies a release's private data-flow certificate.
// The caller supplies the measurement from a verified SGX quote and the
// trust roots from the application distribution.
package releaseproof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

const (
	Framework = "framework"
	Business  = "business"
	Domain    = "xtee/flow/v1"
)

// Trust is fixed before building a node or shipping the client. Policy is
// the SHA-256 digest of the exact public policy file used during setup.
type Trust struct {
	Policy       string `json:"policy"`
	VerifyingKey []byte `json:"verifyingKey"`
	FrameworkKey []byte `json:"frameworkKey"`
	BusinessKey  []byte `json:"businessKey"`
}

// Evidence is public. The graph and the blinding salt stay with reviewers.
type Evidence struct {
	Commitment []byte `json:"commitment"`
	Proof      []byte `json:"proof"`
	Framework  []byte `json:"framework,omitempty"`
	Business   []byte `json:"business,omitempty"`
}

type Verifier struct {
	policy    [32]byte
	id        [32]byte
	framework ed25519.PublicKey
	business  ed25519.PublicKey
	alpha     bn254.G1Affine
	beta      bn254.G2Affine
	gamma     bn254.G2Affine
	delta     bn254.G2Affine
	k         [6]bn254.G1Affine
}

const (
	g1 = bn254.SizeOfG1AffineCompressed
	g2 = bn254.SizeOfG2AffineCompressed
)

// Accept exactly one canonical compressed point, with the curve library's
// subgroup checks. The wire format has no counts or optional extensions.
func readPoint(b []byte, p interface {
	SetBytes([]byte) (int, error)
	IsInfinity() bool
}) error {
	n, err := p.SetBytes(b)
	if err != nil || n != len(b) || p.IsInfinity() {
		return errors.New("invalid release proof point")
	}
	var canonical []byte
	switch a := p.(type) {
	case *bn254.G1Affine:
		buf := a.Bytes()
		canonical = buf[:]
	case *bn254.G2Affine:
		buf := a.Bytes()
		canonical = buf[:]
	}
	if !bytes.Equal(canonical, b) {
		return errors.New("noncanonical release proof point")
	}
	return nil
}

func New(t Trust) (*Verifier, error) {
	policy, err := hex.DecodeString(t.Policy)
	if err != nil || len(policy) != 32 || bytes.Equal(policy, make([]byte, 32)) {
		return nil, errors.New("invalid release policy digest")
	}
	if len(t.FrameworkKey) != ed25519.PublicKeySize || len(t.BusinessKey) != ed25519.PublicKeySize ||
		bytes.Equal(t.FrameworkKey, t.BusinessKey) {
		return nil, errors.New("two separate release review keys required")
	}
	v := &Verifier{
		policy:    [32]byte(policy),
		framework: bytes.Clone(t.FrameworkKey),
		business:  bytes.Clone(t.BusinessKey),
	}
	key := t.VerifyingKey
	if len(key) != (1+len(v.k))*g1+3*g2 {
		return nil, errors.New("invalid release verifying key size")
	}
	if err := readPoint(key[:g1], &v.alpha); err != nil {
		return nil, err
	}
	key = key[g1:]
	for _, p := range []*bn254.G2Affine{&v.beta, &v.gamma, &v.delta} {
		if err := readPoint(key[:g2], p); err != nil {
			return nil, err
		}
		key = key[g2:]
	}
	for i := range v.k {
		if err := readPoint(key[:g1], &v.k[i]); err != nil {
			return nil, err
		}
		key = key[g1:]
	}
	h := sha256.New()
	h.Write([]byte(Domain + "/trust"))
	h.Write(policy)
	h.Write(t.VerifyingKey)
	h.Write(v.framework)
	h.Write(v.business)
	copy(v.id[:], h.Sum(nil))
	return v, nil
}

func (v *Verifier) ID() [32]byte { return v.id }

// Inputs splits the two 256-bit identifiers losslessly into big-endian
// 128-bit limbs. Reducing either identifier modulo Fr would create aliases.
func Inputs(m, policy [32]byte, commitment []byte) ([5]*big.Int, error) {
	var x [5]*big.Int
	c := new(big.Int).SetBytes(commitment)
	if m == [32]byte{} || len(commitment) != 32 || c.Sign() == 0 || c.Cmp(fr.Modulus()) >= 0 {
		return x, errors.New("invalid release measurement or commitment")
	}
	for i, b := range [][]byte{m[:16], m[16:], policy[:16], policy[16:]} {
		x[i] = new(big.Int).SetBytes(b)
	}
	x[4] = c
	return x, nil
}

// ReviewMessage binds both independent reviews to the same private model,
// policy, circuit, reviewer set and measured image. Only sign after comparing
// the model with the complete image and recomputing the commitment.
func (v *Verifier) ReviewMessage(role string, m [32]byte, e Evidence) ([]byte, error) {
	if role != Framework && role != Business {
		return nil, errors.New("unknown release review role")
	}
	if _, err := Inputs(m, v.policy, e.Commitment); err != nil {
		return nil, err
	}
	msg := append([]byte(Domain+"/review/"+role+"\x00"), v.id[:]...)
	msg = append(msg, m[:]...)
	return append(msg, e.Commitment...), nil
}

// Verify requires both coverage reviews and the Groth16 proof.
func (v *Verifier) Verify(m [32]byte, e Evidence) error {
	for _, review := range []struct {
		role string
		key  ed25519.PublicKey
		sig  []byte
	}{{Framework, v.framework, e.Framework}, {Business, v.business, e.Business}} {
		msg, err := v.ReviewMessage(review.role, m, e)
		if err != nil {
			return err
		}
		if !ed25519.Verify(review.key, msg, review.sig) {
			return fmt.Errorf("invalid %s release review", review.role)
		}
	}
	return v.CheckProof(m, e)
}

// CheckProof verifies only the circuit statement, for use before signing.
// Relying parties must call Verify to check image coverage as well.
func (v *Verifier) CheckProof(m [32]byte, e Evidence) error {
	x, err := Inputs(m, v.policy, e.Commitment)
	if err != nil {
		return err
	}
	p := e.Proof
	if len(p) != 2*g1+g2 {
		return errors.New("invalid release proof size")
	}
	var a, c bn254.G1Affine
	var b bn254.G2Affine
	if err := readPoint(p[:g1], &a); err != nil {
		return err
	}
	if err := readPoint(p[g1:g1+g2], &b); err != nil {
		return err
	}
	if err := readPoint(p[g1+g2:], &c); err != nil {
		return err
	}
	// Standard Groth16 verification for the fixed five public inputs,
	// without auxiliary commitment wires. The build tool also checks
	// each generated proof with gnark's native verifier.
	acc := v.k[0]
	for i, scalar := range x {
		var term bn254.G1Affine
		term.ScalarMultiplication(&v.k[i+1], scalar)
		acc.Add(&acc, &term)
	}
	var alpha bn254.G1Affine
	alpha.Neg(&v.alpha)
	acc.Neg(&acc)
	c.Neg(&c)
	ok, err := bn254.PairingCheck([]bn254.G1Affine{a, alpha, acc, c}, []bn254.G2Affine{b, v.beta, v.gamma, v.delta})
	if err != nil || !ok {
		return errors.New("release flow proof failed")
	}
	return nil
}

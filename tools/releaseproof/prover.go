package main

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	groth16 "github.com/consensys/gnark/backend/groth16/bn254"
	cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/rqlite/rqlite/v10/releaseproof"
)

func compile(p *policy) (*cs.R1CS, error) {
	s, err := frontend.Compile(fr.Modulus(), r1cs.NewBuilder, &circuit{p: p})
	if err != nil {
		return nil, err
	}
	return s.(*cs.R1CS), nil
}

func trust(p *policy, vk *groth16.VerifyingKey, framework, business []byte) (releaseproof.Trust, error) {
	if len(vk.G1.K) != 6 || len(vk.CommitmentKeys) != 0 || len(vk.PublicAndCommitmentCommitted) != 0 {
		return releaseproof.Trust{}, errors.New("unexpected Groth16 verification key layout")
	}
	a, b, g, d := vk.G1.Alpha.Bytes(), vk.G2.Beta.Bytes(), vk.G2.Gamma.Bytes(), vk.G2.Delta.Bytes()
	raw := append(a[:], b[:]...)
	raw = append(raw, g[:]...)
	raw = append(raw, d[:]...)
	for _, k := range vk.G1.K {
		data := k.Bytes()
		raw = append(raw, data[:]...)
	}
	t := releaseproof.Trust{
		Policy:       hex.EncodeToString(p.digest[:]),
		VerifyingKey: raw,
		FrameworkKey: framework,
		BusinessKey:  business,
	}
	_, err := releaseproof.New(t)
	return t, err
}

func prove(p *policy, s *cs.R1CS, pk *groth16.ProvingKey, vk *groth16.VerifyingKey, m [32]byte, model model) (releaseproof.Evidence, error) {
	var e releaseproof.Evidence
	a, commitment, err := p.witness(m, model)
	if err != nil {
		return e, err
	}
	w, err := frontend.NewWitness(a, fr.Modulus())
	if err != nil {
		return e, err
	}
	proof, err := groth16.Prove(s, pk, w)
	if err != nil {
		return e, fmt.Errorf("prove release: %w", err)
	}
	pub, err := w.Public()
	if err != nil {
		return e, err
	}
	if len(proof.Commitments) != 0 {
		return e, errors.New("unexpected commitment wires")
	}
	if err := groth16.Verify(proof, vk, pub.Vector().(fr.Vector)); err != nil {
		return e, fmt.Errorf("verify generated proof: %w", err)
	}
	ar, bs, krs := proof.Ar.Bytes(), proof.Bs.Bytes(), proof.Krs.Bytes()
	e.Commitment = commitment
	e.Proof = append(ar[:], bs[:]...)
	e.Proof = append(e.Proof, krs[:]...)
	return e, nil
}

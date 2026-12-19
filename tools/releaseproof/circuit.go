// Command releaseproof builds and reviews a joint framework and application
// flow certificate. The proving tool is deliberately outside the node module.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	native "github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/rqlite/rqlite/v10/releaseproof"
)

const nodes = 16

type rules struct {
	Allowed  []uint16 `json:"allowed"`
	Required []uint16 `json:"required"`
}

type policy struct {
	Agreement string   `json:"agreement"`
	Labels    []string `json:"labels"`
	Sources   uint16   `json:"sources"`
	Forbidden uint16   `json:"forbidden"`
	Framework rules    `json:"framework"`
	Business  rules    `json:"business"`
	digest    [32]byte
}

func (p *policy) validate(raw []byte) error {
	if len(p.Labels) != nodes || p.Agreement == "" || p.Sources == 0 || p.Forbidden == 0 || p.Sources&p.Forbidden != 0 {
		return errors.New("policy needs an agreement, 16 labels and disjoint, nonempty sources and forbidden sinks")
	}
	seen := make(map[string]bool)
	for _, name := range p.Labels {
		if name == "" || seen[name] {
			return errors.New("labels must be nonempty and distinct")
		}
		seen[name] = true
	}
	for _, r := range []rules{p.Framework, p.Business} {
		if len(r.Allowed) != nodes || len(r.Required) != nodes {
			return errors.New("each rule set needs 16 allowed and required rows")
		}
		var mandatory uint16
		for i, row := range r.Required {
			if row & ^r.Allowed[i] != 0 {
				return fmt.Errorf("required edge outside policy at row %d", i)
			}
			mandatory |= row
		}
		if mandatory == 0 {
			return errors.New("each component needs at least one required edge")
		}
	}
	p.digest = sha256.Sum256(raw)
	return nil
}

type model struct {
	Framework []uint16 `json:"framework"`
	Business  []uint16 `json:"business"`
	Salt      string   `json:"salt"`
}

type circuit struct {
	Public    [5]frontend.Variable `gnark:",public"`
	Framework [nodes]frontend.Variable
	Business  [nodes]frontend.Variable
	Cut       frontend.Variable
	Salt      frontend.Variable
	p         *policy
}

func domain() *big.Int { return new(big.Int).SetBytes([]byte(releaseproof.Domain)) }

func (c *circuit) Define(api frontend.API) error {
	h, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	p := c.p
	api.AssertIsEqual(c.Public[2], new(big.Int).SetBytes(p.digest[:16]))
	api.AssertIsEqual(c.Public[3], new(big.Int).SetBytes(p.digest[16:]))
	api.ToBinary(c.Public[0], 128)
	api.ToBinary(c.Public[1], 128)
	api.ToBinary(c.Salt, 248)
	api.AssertIsDifferent(c.Salt, 0)
	h.Write(domain(), c.Public[0], c.Public[1], c.Public[2], c.Public[3], c.Salt)

	// A closed superset of all source-reachable vertices, excluding
	// forbidden sinks, witnesses non-reachability even through cycles.
	cut := api.ToBinary(c.Cut, nodes)
	for i := range nodes {
		if p.Sources&(1<<i) != 0 {
			api.AssertIsEqual(cut[i], 1)
		}
		if p.Forbidden&(1<<i) != 0 {
			api.AssertIsEqual(cut[i], 0)
		}
	}
	constrain := func(rows [nodes]frontend.Variable, r rules) {
		for i, row := range rows {
			for j, edge := range api.ToBinary(row, nodes) {
				switch {
				case r.Allowed[i]&(1<<j) == 0:
					api.AssertIsEqual(edge, 0)
				case r.Required[i]&(1<<j) != 0:
					api.AssertIsEqual(edge, 1)
				}
				api.AssertIsEqual(api.Mul(cut[i], edge, api.Sub(1, cut[j])), 0)
			}
		}
		for i := 0; i < nodes; i += 8 {
			var word frontend.Variable = 0
			for _, row := range rows[i : i+8] {
				word = api.Add(api.Mul(word, 65536), row)
			}
			h.Write(word)
		}
	}
	constrain(c.Framework, p.Framework)
	constrain(c.Business, p.Business)
	api.AssertIsEqual(h.Sum(), c.Public[4])
	return nil
}

func (p *policy) witness(m [32]byte, g model) (*circuit, []byte, error) {
	salt, err := hex.DecodeString(g.Salt)
	if err != nil || len(salt) != 31 || new(big.Int).SetBytes(salt).Sign() == 0 {
		return nil, nil, errors.New("model requires a random nonzero 31-byte salt in hex")
	}
	if len(g.Framework) != nodes || len(g.Business) != nodes {
		return nil, nil, errors.New("expected 16 rows per component")
	}
	cut := p.Sources
	for range nodes {
		for i := range nodes {
			if cut&(1<<i) != 0 {
				cut |= g.Framework[i] | g.Business[i]
			}
		}
	}
	c := &circuit{p: p, Cut: int(cut), Salt: new(big.Int).SetBytes(salt)}
	h := native.NewMiMC()
	write := func(x *big.Int) {
		var element fr.Element
		word := element.SetBigInt(x).Bytes()
		h.Write(word[:])
	}
	write(domain())
	for i, b := range [][]byte{m[:16], m[16:], p.digest[:16], p.digest[16:], salt} {
		x := new(big.Int).SetBytes(b)
		if i < 4 {
			c.Public[i] = x
		}
		write(x)
	}
	for i := range nodes {
		c.Framework[i] = int(g.Framework[i])
		c.Business[i] = int(g.Business[i])
	}
	for _, rows := range [][]uint16{g.Framework, g.Business} {
		word := new(big.Int)
		for i, row := range rows {
			word.Lsh(word, 16)
			word.Or(word, big.NewInt(int64(row)))
			if i%8 == 7 {
				write(word)
				word = new(big.Int)
			}
		}
	}
	commitment := h.Sum(nil)
	c.Public[4] = new(big.Int).SetBytes(commitment)
	return c, commitment, nil
}

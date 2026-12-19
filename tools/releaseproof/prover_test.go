package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/frontend"
	"github.com/rqlite/rqlite/v10/releaseproof"
)

func TestCircuit(t *testing.T) {
	var p policy
	data, err := readJSON("testdata/policy.json", &p)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.validate(data); err != nil {
		t.Fatal(err)
	}
	s, err := compile(&p)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d constraints", s.GetNbConstraints())
	for _, tc := range []struct {
		name   string
		mutate func(*model)
		valid  bool
	}{
		{"private dispatch and public telemetry", func(*model) {}, true},
		{"missing framework edge", func(g *model) { g.Framework[0] = 0 }, false},
		{"missing business edge", func(g *model) { g.Business[3] = 0 }, false},
		{"unapproved operation", func(g *model) { g.Business[3] |= 1 << 11 }, false},
		// Every edge is individually allowed. Only their composition
		// exposes the private result to the framework's log sink.
		{"transitive cross-component output", func(g *model) { g.Business[4] = 1 << 6 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var g model
			if _, err := readJSON("testdata/model.json", &g); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&g)
			a, _, err := p.witness([32]byte{1}, g)
			if err != nil {
				t.Fatal(err)
			}
			w, err := frontend.NewWitness(a, fr.Modulus())
			if err != nil {
				t.Fatal(err)
			}
			if err := s.IsSolved(w); (err == nil) != tc.valid {
				t.Fatalf("valid=%v, solve error: %v", tc.valid, err)
			}
			if !tc.valid {
				// The prover is free to claim any private cut.
				a.Cut = int(p.Sources)
				w, err := frontend.NewWitness(a, fr.Modulus())
				if err != nil {
					t.Fatal(err)
				}
				if s.IsSolved(w) == nil {
					t.Fatal("accepted an incomplete cut")
				}
			}
		})
	}
}

func TestRelease(t *testing.T) {
	dir := t.TempDir()
	file := func(s string) string { return filepath.Join(dir, s) }
	key := func(role string) ed25519.PrivateKey {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		data, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file(role+".pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return priv
	}
	f, b := key("framework"), key("business")
	o := options{
		policy: "testdata/policy.json", model: "testdata/model.json", measurements: "testdata/measurements.json",
		trust: file("trust.json"), vk: file("vk"), pk: file("pk"), evidence: file("unsigned.json"),
		framework: file("framework.pem"), business: file("business.pem"),
	}
	run := func(mode string) {
		t.Helper()
		if err := o.run(mode); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
	}
	run("setup")
	o.out = o.evidence
	run("prove")
	run("check")
	var changed model
	if _, err := readJSON(o.model, &changed); err != nil {
		t.Fatal(err)
	}
	changed.Framework[1] = 0
	altered := o
	altered.model = file("changed.json")
	if err := writeJSON(altered.model, changed); err != nil {
		t.Fatal(err)
	}
	if altered.run("check") == nil {
		t.Fatal("reused a proof with a different model")
	}
	altered = o
	altered.measurements = file("other.json")
	if err := writeJSON(altered.measurements, map[string]string{"node": "0x0202030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"}); err != nil {
		t.Fatal(err)
	}
	if altered.run("check") == nil {
		t.Fatal("reused a proof with a different measurement")
	}
	for role, k := range map[string]ed25519.PrivateKey{"framework": f, "business": b} {
		o.role, o.out = role, file(role+".msg")
		run("review")
		msg, err := os.ReadFile(o.out)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file(role+".sig"), ed25519.Sign(k, msg), 0600); err != nil {
			t.Fatal(err)
		}
	}
	o.framework, o.business = file("framework.sig"), file("business.sig")
	o.out = file("release.json")
	run("assemble")
	o.evidence = o.out
	run("verify")
	o.out = file("record.json")
	run("record")
	o.out = o.evidence
	var pins releaseproof.Trust
	var e releaseproof.Evidence
	if _, err := readJSON(o.trust, &pins); err != nil {
		t.Fatal(err)
	}
	if _, err := readJSON(o.out, &e); err != nil {
		t.Fatal(err)
	}
	v, err := releaseproof.New(pins)
	if err != nil {
		t.Fatal(err)
	}
	var m [32]byte
	for i := range m {
		m[i] = byte(i + 1)
	}
	for range 2 {
		if err := v.Verify(m, e); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("proof %d bytes, verifying key %d bytes", len(e.Proof), len(pins.VerifyingKey))
	if d := os.Getenv("XTEE_RELEASE_TEST_DIR"); d != "" {
		// Exercise the node's separately pinned curve library in CI.
		if err := writeJSON(filepath.Join(d, "trust.json"), pins); err != nil {
			t.Fatal(err)
		}
		if err := writeJSON(filepath.Join(d, "release.json"), e); err != nil {
			t.Fatal(err)
		}
	}
	other := m
	other[31] ^= 1
	if v.CheckProof(other, e) == nil || v.Verify(other, e) == nil {
		t.Fatal("proof accepted for another image")
	}
	bad := e
	bad.Framework = nil
	if v.Verify(m, bad) == nil {
		t.Fatal("missing framework review")
	}
	bad = e
	bad.Business = nil
	if v.Verify(m, bad) == nil {
		t.Fatal("missing business review")
	}
	bad = e
	bad.Framework, bad.Business = e.Business, e.Framework
	if v.Verify(m, bad) == nil {
		t.Fatal("swapped review roles")
	}
	bad = e
	bad.Proof = bytes.Clone(e.Proof)
	bad.Proof[0] ^= 1
	if v.Verify(m, bad) == nil {
		t.Fatal("changed proof")
	}
	bad = e
	bad.Commitment = bytes.Clone(e.Commitment)
	bad.Commitment[31] ^= 1
	if v.CheckProof(m, bad) == nil {
		t.Fatal("changed commitment")
	}
	pins.Policy = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	otherVerifier, err := releaseproof.New(pins)
	if err != nil || otherVerifier.CheckProof(m, e) == nil {
		t.Fatal("proof was not bound to the policy")
	}
}

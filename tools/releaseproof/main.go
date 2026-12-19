package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	groth16 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/rqlite/rqlite/v10/releaseproof"
)

type options struct {
	policy, model, measurements, trust, pk, vk, evidence, role, framework, business, out string
}

func main() {
	var o options
	flag.StringVar(&o.policy, "policy", "policy.json", "public policy")
	flag.StringVar(&o.model, "model", "model.json", "private model with a fresh salt")
	flag.StringVar(&o.measurements, "measurements", "measurements.json", "final Gramine measurement file")
	flag.StringVar(&o.trust, "trust", "trust.json", "pinned trust file")
	flag.StringVar(&o.pk, "pk", "proving.key", "Groth16 proving key")
	flag.StringVar(&o.vk, "vk", "verifying.key", "native Groth16 verifying key")
	flag.StringVar(&o.evidence, "evidence", "unsigned.json", "input evidence")
	flag.StringVar(&o.role, "role", "", "review role (framework or business)")
	flag.StringVar(&o.framework, "framework", "", "framework public PEM (setup) or raw signature (assemble)")
	flag.StringVar(&o.business, "business", "", "business public PEM (setup) or raw signature (assemble)")
	flag.StringVar(&o.out, "out", "", "new output file")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: releaseproof [flags] setup|prove|check|review|assemble|verify|record")
		os.Exit(2)
	}
	if err := o.run(flag.Arg(0)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func readJSON(path string, target any) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("%s: trailing data", path)
	}
	return data, nil
}

func writeNew(path string, src io.WriterTo) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = src.WriteTo(f)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeNew(path, bytes.NewReader(append(b, '\n')))
}

func readKey(path string, k io.ReaderFrom) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = k.ReadFrom(f)
	return err
}

func publicKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("expected public PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	k, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("expected Ed25519 public key")
	}
	return k, nil
}

func (o options) setup(p *policy) error {
	f, err := publicKey(o.framework)
	if err != nil {
		return err
	}
	b, err := publicKey(o.business)
	if err != nil {
		return err
	}
	s, err := compile(p)
	if err != nil {
		return err
	}
	var pk groth16.ProvingKey
	var vk groth16.VerifyingKey
	if err := groth16.Setup(s, &pk, &vk); err != nil {
		return err
	}
	t, err := trust(p, &vk, f, b)
	if err != nil {
		return err
	}
	if err := writeNew(o.pk, &pk); err != nil {
		return err
	}
	if err := writeNew(o.vk, &vk); err != nil {
		return err
	}
	return writeJSON(o.trust, t)
}

func (o options) run(mode string) error {
	var p policy
	data, err := readJSON(o.policy, &p)
	if err != nil {
		return err
	}
	if err := p.validate(data); err != nil {
		return err
	}
	if mode == "setup" {
		return o.setup(&p)
	}
	var t releaseproof.Trust
	if _, err := readJSON(o.trust, &t); err != nil {
		return err
	}
	if t.Policy != hex.EncodeToString(p.digest[:]) {
		return errors.New("policy digest differs from trust file")
	}
	v, err := releaseproof.New(t)
	if err != nil {
		return err
	}
	var measurements struct {
		Node string `json:"node"`
	}
	if _, err := readJSON(o.measurements, &measurements); err != nil {
		return err
	}
	mb, err := hex.DecodeString(strings.TrimPrefix(measurements.Node, "0x"))
	if err != nil || len(mb) != 32 || [32]byte(mb) == [32]byte{} {
		return errors.New("invalid final node measurement")
	}
	m := [32]byte(mb)
	var g model
	if mode == "prove" || mode == "review" || mode == "check" {
		if _, err := readJSON(o.model, &g); err != nil {
			return err
		}
	}
	if mode == "prove" {
		var pk groth16.ProvingKey
		var vk groth16.VerifyingKey
		if err := readKey(o.vk, &vk); err != nil {
			return err
		}
		match, err := trust(&p, &vk, t.FrameworkKey, t.BusinessKey)
		if err != nil || !bytes.Equal(match.VerifyingKey, t.VerifyingKey) {
			return errors.New("verifying key differs from the pinned key")
		}
		if err := readKey(o.pk, &pk); err != nil {
			return err
		}
		s, err := compile(&p)
		if err != nil {
			return err
		}
		e, err := prove(&p, s, &pk, &vk, m, g)
		if err != nil {
			return err
		}
		if err := v.CheckProof(m, e); err != nil {
			return err
		}
		if o.out == "" {
			o.out = "unsigned.json"
		}
		return writeJSON(o.out, e)
	}
	var e releaseproof.Evidence
	if _, err := readJSON(o.evidence, &e); err != nil {
		return err
	}
	switch mode {
	case "review", "check":
		_, commitment, err := p.witness(m, g)
		if err != nil || !bytes.Equal(commitment, e.Commitment) {
			return errors.New("reviewed model differs from proof commitment")
		}
		if err := v.CheckProof(m, e); err != nil {
			return err
		}
		if mode == "check" {
			return nil
		}
		msg, err := v.ReviewMessage(o.role, m, e)
		if err != nil {
			return err
		}
		return writeNew(o.out, bytes.NewReader(msg))
	case "assemble":
		e.Framework, err = os.ReadFile(o.framework)
		if err != nil {
			return err
		}
		e.Business, err = os.ReadFile(o.business)
		if err != nil {
			return err
		}
		if err := v.Verify(m, e); err != nil {
			return err
		}
		if o.out == "" {
			o.out = hex.EncodeToString(m[:]) + ".json"
		}
		return writeJSON(o.out, e)
	case "record":
		if err := v.Verify(m, e); err != nil {
			return err
		}
		key := releaseproof.ConfigKey(m)
		data, err := json.Marshal(e)
		if err != nil {
			return err
		}
		return writeJSON(o.out, map[string][]string{
			"keys":   {"0x" + hex.EncodeToString(key[:])},
			"values": {"0x" + hex.EncodeToString(data)},
		})
	case "verify":
		return v.Verify(m, e)
	default:
		return errors.New("unknown operation")
	}
}

// proof-bundle is the Go generator of the proof bundle of a
// proof-carrying deployment (Segment 55). It implements the
// same definitions as the packaging generator
// (docker/proof-bundle.py) for the Go-side flows: the direct
// test scripts generate bundles with it, and a conformance
// test cross-checks the two generators.
//
// Usage:
//
//	proof-bundle corehash --spec SPEC --declassification JSON
//	    --artifact FILE [--artifact FILE] --form first|second
//	    --mechanism NAME --framework-commit ID
//	    --business-proof-sha256 HEX --signer-key PEM
//	proof-bundle sign (same flags) --measurement 0xHEX --out FILE
//	proof-bundle evidence --form first|second --artifact FILE [...]
//	proof-bundle mrsigner --signer-key PEM
//	proof-bundle verify --bundle FILE
//
// corehash prints the SHA-256 of the bundle's canonical core
// form: the value a manifest render binds before the
// measurement exists. sign writes the finished bundle,
// signed with the enclave signing key. mrsigner prints the
// SGX signer hash of a key file (the value quotes for
// enclaves that key signed carry as MRSIGNER); the direct
// test scripts use it to stamp a software node file.
package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"

	"github.com/rqlite/rqlite/v10/internal/proofbundle"
)

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "proof-bundle: "+format+"\n", args...)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		fatal("usage: proof-bundle <corehash|sign|evidence|mrsigner|verify> [flags]")
	}
	mode := os.Args[1]
	flags := map[string]string{}
	var artifacts []string
	args := os.Args[2:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) < 3 || a[:2] != "--" {
			fatal("unexpected argument %q", a)
		}
		name := a[2:]
		if i+1 >= len(args) {
			fatal("flag --%s needs a value", name)
		}
		i++
		if name == "artifact" {
			artifacts = append(artifacts, args[i])
		} else {
			flags[name] = args[i]
		}
	}

	switch mode {
	case "evidence":
		entry, pkg := formInputs(flags["form"])
		var out []proofbundle.Evidence
		for _, path := range artifacts {
			ev, err := proofbundle.ExtractEvidence(path, entry, pkg)
			if err != nil {
				fatal("%v", err)
			}
			out = append(out, ev)
		}
		enc, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(enc))
	case "mrsigner":
		key := loadKey(flags["signer-key"])
		mr := proofbundle.MRSIGNEROf(&key.PublicKey)
		fmt.Println(hex.EncodeToString(mr[:]))
	case "verify":
		raw, err := os.ReadFile(flags["bundle"])
		if err != nil {
			fatal("%v", err)
		}
		b, err := proofbundle.ParseBundle(raw)
		if err != nil {
			fatal("%v", err)
		}
		if err := b.VerifySignature(); err != nil {
			fatal("%v", err)
		}
		fmt.Println("OK")
	case "corehash", "sign":
		params := generateParams(flags, artifacts)
		params.Key = loadKey(flags["signer-key"])
		if mode == "sign" {
			params.Measurement = flags["measurement"]
			if params.Measurement == "" {
				fatal("sign mode needs --measurement")
			}
			_, served, err := proofbundle.Generate(params)
			if err != nil {
				fatal("%v", err)
			}
			out := flags["out"]
			if out == "" {
				fatal("sign mode needs --out")
			}
			if err := os.WriteFile(out, served, 0o644); err != nil {
				fatal("%v", err)
			}
			fmt.Fprintf(os.Stderr, "proof-bundle: wrote %s\n", out)
			return
		}
		// corehash: the measurement does not exist yet; the
		// core form excludes it, so generating with an empty
		// measurement and hashing the core is exact.
		b, _, err := proofbundle.Generate(params)
		if err != nil {
			fatal("%v", err)
		}
		core, err := b.CoreHash()
		if err != nil {
			fatal("%v", err)
		}
		fmt.Println(hex.EncodeToString(core[:]))
	default:
		fatal("unknown mode %q", mode)
	}
}

func formInputs(form string) (entry, pkg string) {
	switch form {
	case proofbundle.FormFirst:
		return proofbundle.FirstFormEntrySymbol, proofbundle.FirstFormContractPkg
	case proofbundle.FormSecond:
		return proofbundle.SecondFormEntrySymbol, proofbundle.SecondFormContractPkg
	}
	fatal("unknown form %q (accepted: first, second)", form)
	return "", ""
}

func loadKey(path string) *rsa.PrivateKey {
	raw, err := os.ReadFile(path)
	if err != nil {
		fatal("read the enclave signing key %s: %v", path, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		fatal("the enclave signing key %s is not PEM", path)
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		fatal("parse the enclave signing key %s: %v", path, err)
	}
	k, ok := anyKey.(*rsa.PrivateKey)
	if !ok {
		fatal("the enclave signing key %s is not an RSA key", path)
	}
	return k
}

func generateParams(flags map[string]string, artifacts []string) proofbundle.GenerateParams {
	spec, err := os.ReadFile(flags["spec"])
	if err != nil {
		fatal("read the spec %s: %v", flags["spec"], err)
	}
	var list []proofbundle.DeclassificationEntry
	if text := flags["declassification"]; text != "" {
		var raw []struct {
			Data      string `json:"data"`
			Recipient string `json:"recipient"`
			Trigger   string `json:"trigger"`
		}
		dec := json.NewDecoder(strings.NewReader(text))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&raw); err != nil {
			fatal("parse the declassification declaration: %v", err)
		}
		for _, e := range raw {
			list = append(list, proofbundle.DeclassificationEntry{
				Data: e.Data, Recipient: e.Recipient, Trigger: e.Trigger,
			})
		}
	}
	return proofbundle.GenerateParams{
		Spec:              spec,
		Declassification:  list,
		Artifacts:         artifacts,
		Form:              flags["form"],
		Mechanism:         flags["mechanism"],
		FrameworkCommit:   flags["framework-commit"],
		BusinessProofHash: flags["business-proof-sha256"],
	}
}

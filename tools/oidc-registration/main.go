// Command oidc-registration renders the node's OIDC issuer
// registration information from the same environment
// configuration the node itself reads (the RATLS_OIDC_KMS
// switch and its companion variables), without a running node:
// the pre-boot surface of the same document the node serves at
// its registration endpoint, prints at every startup, and
// writes into its publish directory.
//
// The render is the node's own (internal/oidckms), from the
// same configuration source, so what this tool prints before a
// first boot is what the node prints at that boot, with one
// stated difference: no cluster state exists yet, so the
// signing key reports as not created and the two publishable
// documents render as pending; both fill in, from the same
// render, once the leader has created the key. Nothing the
// tool prints is secret.
package main

import (
	"fmt"
	"os"

	"github.com/rqlite/rqlite/v10/internal/oidckms"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "oidc-registration:", err)
		os.Exit(1)
	}
}

func run() error {
	doc, err := render()
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(doc, '\n'))
	return err
}

// render produces the registration document from the process
// environment, the pre-boot surface described in the package
// comment.
func render() ([]byte, error) {
	cfg, err := oidckms.ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, fmt.Errorf("RATLS_OIDC_KMS is not switched on; there is no issuer to render registration information for")
	}
	chain, err := oidckms.LoadTLSChain(cfg.TLSChainFile)
	if err != nil {
		return nil, err
	}
	return oidckms.RenderRegistration(cfg, chain, oidckms.KeyState{}, nil, nil,
		"Rendered by tools/oidc-registration from the environment configuration, before any node has booted: the signing key does not exist yet, so it reports as not created and the publishable documents render as pending. A running node renders the same document live from the standing state.")
}

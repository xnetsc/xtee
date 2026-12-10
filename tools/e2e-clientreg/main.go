// Command e2e-clientreg is a test helper that drives the Go
// registry client's own-measurement update: it calls
// EthRegistry.UpdateMyClientMeasurement for the account whose key
// it is given, then reads the contract's client measurement list
// back through the same registry and prints it. The caller (the
// e2e script) first registers the account's old measurement on the
// contract; after this tool runs, the new measurement must be in
// the printed list and the old one must not. Used by
// scripts/e2e-contract.sh only.
package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/rqlite/rqlite/v10/internal/registry"
)

func parseMeasurement(s string) ([32]byte, error) {
	var m [32]byte
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		return m, err
	}
	if len(b) != 32 {
		return m, fmt.Errorf("measurement %q is %d bytes, want 32", s, len(b))
	}
	copy(m[:], b)
	return m, nil
}

func contains(list [][32]byte, m [32]byte) bool {
	for _, x := range list {
		if x == m {
			return true
		}
	}
	return false
}

func run() error {
	var (
		rpc      = flag.String("rpc", "", "chain RPC URL")
		contract = flag.String("contract", "", "registry contract address")
		keyFile  = flag.String("key-file", "", "file holding the client account private key (hex)")
		oldM     = flag.String("old", "", "the caller's currently registered measurement (hex)")
		newM     = flag.String("new", "", "the measurement to update to (hex)")
	)
	flag.Parse()
	if *rpc == "" || *contract == "" || *keyFile == "" || *oldM == "" || *newM == "" {
		return fmt.Errorf("-rpc, -contract, -key-file, -old and -new are required")
	}
	oldMeas, err := parseMeasurement(*oldM)
	if err != nil {
		return err
	}
	newMeas, err := parseMeasurement(*newM)
	if err != nil {
		return err
	}
	keyHex, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	key, err := crypto.HexToECDSA(strings.TrimSpace(strings.TrimPrefix(string(keyHex), "0x")))
	if err != nil {
		return fmt.Errorf("parse private key: %w", err)
	}

	ctx := context.Background()
	reg, err := registry.NewEthRegistry(*rpc, common.HexToAddress(*contract))
	if err != nil {
		return err
	}
	before, err := reg.ClientMeasurements(ctx)
	if err != nil {
		return err
	}
	if !contains(before, oldMeas) {
		return fmt.Errorf("old measurement %s is not registered for anyone; register it first", *oldM)
	}
	chainID, err := reg.Client().ChainID(ctx)
	if err != nil {
		return err
	}
	auth, err := bind.NewKeyedTransactorWithChainID(key, chainID)
	if err != nil {
		return err
	}
	if err := reg.UpdateMyClientMeasurement(ctx, auth, newMeas); err != nil {
		return fmt.Errorf("UpdateMyClientMeasurement: %w", err)
	}
	// The transaction is broadcast, not waited on, by the helper;
	// poll the registry view until the update is visible.
	deadline := time.Now().Add(30 * time.Second)
	for {
		list, err := reg.ClientMeasurements(ctx)
		if err != nil {
			return err
		}
		if contains(list, newMeas) {
			if contains(list, oldMeas) {
				return fmt.Errorf("old measurement %s is still in the client list after the update", *oldM)
			}
			for _, m := range list {
				fmt.Printf("CLIENT_MEASUREMENT 0x%s\n", hex.EncodeToString(m[:]))
			}
			fmt.Println("CLIENTREG OK")
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("new measurement %s did not appear in the client list", *newM)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "e2e-clientreg:", err)
		os.Exit(1)
	}
}

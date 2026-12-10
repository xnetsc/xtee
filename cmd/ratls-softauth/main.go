// Command ratls-softauth creates a software quote authority and one
// node file per requested measurement. It exists for deployments and
// tests that run without SGX hardware: each process loads its node
// file as its software quote source, and all node files share one
// root, which the processes trust in addition to the Intel root.
//
// Usage:
//
//	ratls-softauth -out DIR -measurements 0xAAAA...,0xBBBB... [-names db1,db2]
//
// Writes DIR/root.pem and DIR/node-<name>.json files.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

func main() {
	out := flag.String("out", "", "output directory")
	measurements := flag.String("measurements", "", "comma-separated 32-byte hex measurements")
	names := flag.String("names", "", "comma-separated node names (default: node0, node1, ...)")
	flag.Parse()
	if *out == "" || *measurements == "" {
		fmt.Fprintln(os.Stderr, "both -out and -measurements are required")
		os.Exit(2)
	}
	auth, err := ratls.NewSoftAuthority()
	if err != nil {
		fatal(err)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*out, "root.pem"), auth.RootCertPEM, 0o644); err != nil {
		fatal(err)
	}
	ms := strings.Split(*measurements, ",")
	var ns []string
	if *names != "" {
		ns = strings.Split(*names, ",")
	}
	for i, mhex := range ms {
		m, err := registry.ParseMeasurement(strings.TrimSpace(mhex))
		if err != nil {
			fatal(err)
		}
		name := fmt.Sprintf("node%d", i)
		if i < len(ns) && ns[i] != "" {
			name = ns[i]
		}
		nf, err := auth.IssueNodeFile(m)
		if err != nil {
			fatal(err)
		}
		p := filepath.Join(*out, "node-"+name+".json")
		if err := ratls.WriteSoftNodeFile(p, nf); err != nil {
			fatal(err)
		}
		fmt.Println("wrote", p)
	}
	fmt.Println("wrote", filepath.Join(*out, "root.pem"))
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "ratls-softauth:", err)
	os.Exit(1)
}

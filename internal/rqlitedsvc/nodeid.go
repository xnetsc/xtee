package rqlitedsvc

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// The node ID of a combined (RA-TLS) node is not configuration:
// no environment variable, manifest entry, or startup parameter
// names it. It is a random value the node generates once and
// keeps in a small file in its own data directory — in the
// enclave that directory is the node's encrypted partition, the
// same directory that holds the adopted configuration's cache
// file — and reuses on later starts, purely as a management
// convenience: a stable ID makes logs and cluster membership
// readable across restarts.
//
// Nothing may assume the ID survives. The file can be lost
// while the data stays (an operator deleting just the file, a
// data directory moved on its own), and then the node simply
// generates a new ID and carries on: self-recognition compares
// announcements against the ID currently in use, the node list
// carries addresses only, a live cluster takes the node back by
// displacing its old entry at the same address, and a cold
// restart with no live cluster is covered by the peers.json
// recovery path (see recovery.go). The persisted ID is an
// optimisation of the common case, never a premise.

// nodeIDFileName is the name of the persisted node ID file,
// inside the node's data directory.
const nodeIDFileName = "ratls-node-id"

// resolveNodeID settles cfg.NodeID for a RA-TLS node whose ID
// was not set by an explicit -node-id flag. Exactly one log
// line reports the outcome, with the ID itself in it (an ID is
// not a secret):
//
//   - a saved ID is found: the line says it was loaded and is
//     in use, and names the value;
//   - no saved ID is found (no file, or an empty one): the
//     line says so, says this is an exceptional event (a first
//     start, or the saved ID was lost), and names the new
//     random ID that was generated and saved in its place;
//   - reading or saving fails: that is a different event from
//     "not found" and is never folded into it — the line names
//     the error and the disposition (startup fails, via the
//     error returned to the caller), and no ID is invented
//     over a read failure.
//
// Any other mode, and an explicitly flagged ID, are left
// exactly as parsed: standalone rqlited keeps its upstream
// behaviour, and the combined node never passes the flag (its
// entrypoint resolves the ID here instead).
func resolveNodeID(cfg *Config) error {
	if !cfg.RATLSEnable || cfg.NodeIDExplicit {
		return nil
	}
	path := filepath.Join(cfg.DataPath, nodeIDFileName)
	b, err := os.ReadFile(path)
	switch {
	case err == nil && strings.TrimSpace(string(b)) != "":
		cfg.NodeID = strings.TrimSpace(string(b))
		log.Printf("RA-TLS: node ID %s loaded from %s and in use", cfg.NodeID, path)
		return nil
	case err == nil:
		// An empty file holds no ID: the not-found branch,
		// with the reason named in its line below.
		return generateAndSaveNodeID(cfg, path, "the node ID file "+path+" is empty")
	case os.IsNotExist(err):
		return generateAndSaveNodeID(cfg, path, "no saved node ID found at "+path)
	default:
		log.Printf("RA-TLS: reading the saved node ID from %s failed: %v; startup fails here rather than inventing an ID over an unreadable file", path, err)
		return fmt.Errorf("read node ID file %s: %w", path, err)
	}
}

// generateAndSaveNodeID is the not-found branch of
// resolveNodeID: it generates a fresh random ID, persists it
// for the next start, installs it as cfg.NodeID, and reports
// the whole event in one log line. A save failure is the
// error branch, not this one: it is logged as such and
// returned, and startup fails.
func generateAndSaveNodeID(cfg *Config, path, reason string) error {
	id, err := newRandomNodeID()
	if err != nil {
		log.Printf("RA-TLS: generating a new node ID failed: %v; startup fails here", err)
		return fmt.Errorf("generate node ID: %w", err)
	}
	if err := os.MkdirAll(cfg.DataPath, 0o755); err != nil {
		log.Printf("RA-TLS: saving the generated node ID %s failed: creating the data directory %s: %v; startup fails here", id, cfg.DataPath, err)
		return fmt.Errorf("create data directory %s for the node ID file: %w", cfg.DataPath, err)
	}
	if err := os.WriteFile(path, []byte(id+"\n"), 0o600); err != nil {
		log.Printf("RA-TLS: saving the generated node ID %s to %s failed: %v; startup fails here", id, path, err)
		return fmt.Errorf("save node ID to %s: %w", path, err)
	}
	cfg.NodeID = id
	log.Printf("RA-TLS: %s (exceptional event: a first start, or the saved ID was lost); generated new node ID %s at random and saved it to %s", reason, id, path)
	return nil
}

// newRandomNodeID returns a fresh random node ID: 128 bits from
// the platform random source, hex-encoded. The ID is an
// ordering and comparison token (formation orders by it), so
// any unique string would do; random hex keeps it unguessable
// and free of any deployment meaning.
func newRandomNodeID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

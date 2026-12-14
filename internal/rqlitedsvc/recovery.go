package rqlitedsvc

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hashicorp/raft"
	"github.com/rqlite/rqlite/v10/auth"
	"github.com/rqlite/rqlite/v10/cluster"
	"github.com/rqlite/rqlite/v10/command"
	"github.com/rqlite/rqlite/v10/internal/ratlsboot"
	"github.com/rqlite/rqlite/v10/snapshot"
	rlog "github.com/rqlite/rqlite/v10/store/log"
)

// Cold-restart recovery for a stateful node whose current node
// ID is not in the configuration its data holds.
//
// A node's ID is normally stable across restarts (it is kept in
// the data directory, see nodeid.go), but nothing may assume
// that: when the ID has changed — the ID file lost, the data
// moved on its own — the configuration persisted in the Raft
// log names this node under its previous ID, and Raft gives a
// node with no vote in the committed configuration no election
// and no leader. If some of the cluster is alive, that is
// harmless: the node rejoins through the node list and the
// leader displaces the old entry at the same address. If the
// whole deployment restarted together, no leader exists to take
// that join, and every node would sit leaderless forever.
//
// The recovery path below runs before the store opens, only in
// that armed state (stored configuration present, current ID
// absent from it), and only after the normal path has had its
// chance: a bounded join probe against the stored members
// first. A live cluster takes the probe join, and no recovery
// file is written. Otherwise the node rewrites its own
// membership, pre-open, through the store's own recovery
// mechanism: it collects the other members' current IDs over
// the formation announcement channel, builds the replacement
// configuration from its stored configuration and those
// announcements, and writes it as raft/peers.json in the data
// directory, which the store reads and force-adopts at Open
// (see RecoverNode in the store package). Every node of the
// same cold restart builds the same file from the same inputs
// — its stored configuration, which the cluster committed
// identically everywhere, plus the announcements, which repeat
// for the whole window — so the files agree byte for byte and
// the re-formed cluster is the old cluster under its members'
// current IDs, data intact.

const (
	// recoveryAnnounceWindow bounds the announcement
	// collection of an armed recovery. It ends early once
	// every stored member except this node has been heard
	// from; a single-node configuration has no one to hear
	// from and does not wait at all.
	recoveryAnnounceWindow = 15 * time.Second
	// The join probe's budget: enough for a live leader to
	// answer and commit a displacement, small enough that a
	// dead deployment does not hold startup for long.
	recoveryJoinProbeAttempts = 2
	recoveryJoinProbeInterval = time.Second
)

// peersJSONPath returns the path of the recovery peers file
// the store consumes at Open: <data>/raft/peers.json.
func peersJSONPath(dataPath string) string {
	return filepath.Join(dataPath, "raft", "peers.json")
}

// readStoredConfiguration returns the latest Raft configuration
// persisted in the node's data directory: the newest snapshot's
// configuration, advanced by any configuration entries the Raft
// log holds past that snapshot. The second result is false when
// the directory holds no Raft state at all (a fresh node). The
// log store is closed before returning: the store proper opens
// it again at Open, and Bolt allows one opener at a time.
func readStoredConfiguration(dataPath string) (raft.Configuration, bool, error) {
	dbPath := filepath.Join(dataPath, "raft.db")
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return raft.Configuration{}, false, nil
		}
		return raft.Configuration{}, false, fmt.Errorf("stat raft log %s: %w", dbPath, err)
	}

	var conf raft.Configuration
	var snapIndex uint64
	snaps, err := snapshot.NewStore(filepath.Join(dataPath, "wsnapshots"))
	if err != nil {
		return raft.Configuration{}, false, fmt.Errorf("open snapshot store: %w", err)
	}
	metas, err := snaps.List()
	if err != nil {
		return raft.Configuration{}, false, fmt.Errorf("list snapshots: %w", err)
	}
	if len(metas) > 0 {
		conf = metas[0].Configuration
		snapIndex = metas[0].Index
	}

	logs, err := rlog.New(dbPath, false)
	if err != nil {
		return raft.Configuration{}, false, fmt.Errorf("open raft log %s: %w", dbPath, err)
	}
	defer logs.Close()
	fi, li, err := logs.Indexes()
	if err != nil {
		return raft.Configuration{}, false, fmt.Errorf("read raft log indexes: %w", err)
	}
	for i := max(snapIndex+1, fi); i <= li; i++ {
		var entry raft.Log
		if err := logs.GetLog(i, &entry); err != nil {
			return raft.Configuration{}, false, fmt.Errorf("read raft log entry %d: %w", i, err)
		}
		if entry.Type == raft.LogConfiguration {
			conf = raft.DecodeConfiguration(entry.Data)
		}
	}
	return conf, len(conf.Servers) > 0, nil
}

// buildRecoveredConfiguration builds the replacement
// configuration from the stored configuration and the
// announcements heard during the recovery window:
//
//   - the entry at this node's own advertised address takes
//     this node's current ID;
//   - an entry at an address that announced itself during the
//     window takes the announced ID;
//   - an entry at an address that stayed silent keeps its
//     stored ID;
//   - announcements from addresses the stored configuration
//     does not name are ignored.
//
// Entry order and suffrage are the stored configuration's, so
// two nodes applying this to the same stored configuration and
// the same announcements produce the same configuration.
func buildRecoveredConfiguration(stored raft.Configuration, selfID, selfAddr string, seen []ratlsboot.Announcement) raft.Configuration {
	announced := make(map[string]string, len(seen))
	for _, a := range seen {
		if _, ok := announced[a.Addr]; !ok {
			announced[a.Addr] = a.ID
		}
	}
	out := raft.Configuration{Servers: make([]raft.Server, 0, len(stored.Servers))}
	for _, srv := range stored.Servers {
		addr := string(srv.Address)
		if addr == selfAddr {
			srv.ID = raft.ServerID(selfID)
		} else if id, ok := announced[addr]; ok {
			srv.ID = raft.ServerID(id)
		}
		out.Servers = append(out.Servers, srv)
	}
	return out
}

// peersFileEntry is one entry of the peers file, in the shape
// raft.ReadConfigJSON reads at store Open.
type peersFileEntry struct {
	ID       string `json:"id"`
	Address  string `json:"address"`
	NonVoter bool   `json:"non_voter"`
}

// writePeersJSON writes the configuration as the recovery
// peers file in the data directory. The encoding is a pure
// function of the configuration, so every node of a cold
// restart writes byte-identical content.
func writePeersJSON(dataPath string, conf raft.Configuration) error {
	entries := make([]peersFileEntry, 0, len(conf.Servers))
	for _, srv := range conf.Servers {
		entries = append(entries, peersFileEntry{
			ID:       string(srv.ID),
			Address:  string(srv.Address),
			NonVoter: srv.Suffrage == raft.Nonvoter,
		})
	}
	b, err := json.Marshal(entries)
	if err != nil {
		return fmt.Errorf("encode recovery peers file: %w", err)
	}
	path := peersJSONPath(dataPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create recovery peers directory: %w", err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return fmt.Errorf("write recovery peers file %s: %w", path, err)
	}
	return nil
}

// describeConfiguration renders a configuration as
// "id@address, id@address" for log lines. IDs are not secrets.
func describeConfiguration(conf raft.Configuration) string {
	parts := make([]string, 0, len(conf.Servers))
	for _, srv := range conf.Servers {
		parts = append(parts, fmt.Sprintf("%s@%s", srv.ID, srv.Address))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// removeStalePeersFile deletes a peers file left behind by an
// earlier interrupted recovery. This sequence owns the peers
// file slot: a start that does not write a fresh file must not
// let a stale one steer the store's Open.
func removeStalePeersFile(dataPath, reason string) {
	path := peersJSONPath(dataPath)
	if _, err := os.Stat(path); err != nil {
		return
	}
	if err := os.Remove(path); err != nil {
		log.Printf("RA-TLS recovery: removing stale recovery file %s failed: %v", path, err)
		return
	}
	log.Printf("RA-TLS recovery: removed stale recovery file %s (%s)", path, reason)
}

// peerMeasurementText renders the verified measurement recorded
// for a peer address, for log lines, or "unknown" when the peer
// table holds none.
func peerMeasurementText(addr string) string {
	if ratlsBoot == nil || ratlsBoot.Peers == nil {
		return "unknown"
	}
	if m, ok := ratlsBoot.Peers.Get(addr); ok {
		return fmt.Sprintf("%x", m)
	}
	return "unknown"
}

// ownFieldsText renders the own-identity field suffix this
// package's peer-related log lines carry in RA-TLS mode (" (own
// node ID ..., own measurement ...)"), or nothing outside RA-TLS
// mode, where there is no measurement to name.
func ownFieldsText(cfg *Config) string {
	if !cfg.RATLSEnable || ratlsBoot == nil {
		return ""
	}
	return fmt.Sprintf(" (own node ID %s, own measurement %x)", cfg.NodeID, ratlsBoot.Identity().Measurement)
}

// joinFieldsText renders the peer and own field suffix of a
// successful join line in RA-TLS mode: the joined peer's verified
// measurement and this node's identity fields.
func joinFieldsText(cfg *Config, peerAddr string) string {
	if !cfg.RATLSEnable || ratlsBoot == nil {
		return ""
	}
	return fmt.Sprintf(", peer measurement %s%s", peerMeasurementText(peerAddr), ownFieldsText(cfg))
}

// prepareColdRestartRecovery runs the recovery decision before
// the store opens, in RA-TLS mode. It returns without touching
// anything unless the node is armed (see the file comment):
// fresh nodes and restarts under the stored ID take the normal
// path exactly as before. It never fails startup: every failure
// is logged and the node proceeds to open its store as it
// otherwise would have.
func prepareColdRestartRecovery(ctx context.Context, cfg *Config, client *cluster.Client, credStr *auth.CredentialsStore) {
	ownMeas := ratlsBoot.Identity().Measurement
	stored, ok, err := readStoredConfiguration(cfg.DataPath)
	if err != nil {
		log.Printf("RA-TLS recovery: reading the stored cluster configuration failed: %v; proceeding without recovery preparation (own node ID %s, own measurement %x)", err, cfg.NodeID, ownMeas)
		return
	}
	if !ok {
		removeStalePeersFile(cfg.DataPath, "this node holds no stored cluster configuration")
		return
	}
	for _, srv := range stored.Servers {
		if string(srv.ID) == cfg.NodeID {
			log.Printf("RA-TLS recovery: node ID %s is in the stored cluster configuration %s; normal restart path (own measurement %x)", cfg.NodeID, describeConfiguration(stored), ownMeas)
			removeStalePeersFile(cfg.DataPath, "the node ID is unchanged, so no recovery file may steer this start")
			return
		}
	}

	log.Printf("RA-TLS recovery: armed: node ID %s is not in the stored cluster configuration %s; this node is named there under a previous ID (own address %s, own measurement %x)", cfg.NodeID, describeConfiguration(stored), cfg.RaftAdv, ownMeas)

	addrs := make([]string, 0, len(stored.Servers))
	for _, srv := range stored.Servers {
		addrs = append(addrs, string(srv.Address))
	}

	// Collect the members' current IDs. Announcements repeat
	// for the whole window, so members that start a little
	// later are still heard; the window ends early once every
	// member except this node has been heard from.
	log.Printf("RA-TLS recovery: announcement window open for %s over %v (own node ID %s, own measurement %x)", recoveryAnnounceWindow, addrs, cfg.NodeID, ownMeas)
	seen := collectRecoveryAnnouncements(ctx, addrs, cfg.RaftAdv)
	for _, a := range seen {
		log.Printf("RA-TLS recovery: announcement heard: peer address %s, peer node ID %s, peer measurement %s, own node ID %s, own measurement %x", a.Addr, a.ID, peerMeasurementText(a.Addr), cfg.NodeID, ownMeas)
	}
	log.Printf("RA-TLS recovery: announcement window closed with %d announcement(s) (own node ID %s, own measurement %x)", len(seen), cfg.NodeID, ownMeas)
	if ctx.Err() != nil {
		log.Printf("RA-TLS recovery: startup context ended during the announcement window; proceeding without a recovery file")
		return
	}

	// The normal path first: if a live cluster takes this
	// node's join, its leader displaces the old entry at this
	// address, and no recovery file may be written.
	if joinee, joined := probeLiveClusterJoin(ctx, cfg, client, credStr, addrs); joined {
		log.Printf("RA-TLS recovery: the join probe joined the live cluster at %s; no recovery file written (own node ID %s, own measurement %x)", joinee, cfg.NodeID, ownMeas)
		removeStalePeersFile(cfg.DataPath, "a live cluster took this node's join")
		return
	}

	conf := buildRecoveredConfiguration(stored, cfg.NodeID, cfg.RaftAdv, seen)
	if err := writePeersJSON(cfg.DataPath, conf); err != nil {
		log.Printf("RA-TLS recovery: %v; proceeding without a recovery file (own node ID %s, own measurement %x)", err, cfg.NodeID, ownMeas)
		return
	}
	log.Printf("RA-TLS recovery: wrote %s with configuration %s; the store adopts it at open (own node ID %s, own measurement %x)", peersJSONPath(cfg.DataPath), describeConfiguration(conf), cfg.NodeID, ownMeas)
}

// collectRecoveryAnnouncements runs announcement rounds over
// the given addresses until the window closes or every address
// except this node's own has been heard from, and returns what
// was recorded. This node's own announcements are never
// recorded (the announcer filters them by node ID), so the
// result names peers only.
func collectRecoveryAnnouncements(ctx context.Context, addrs []string, selfAddr string) []ratlsboot.Announcement {
	deadline := time.Now().Add(recoveryAnnounceWindow)
	for {
		formationAnn.AnnounceOnce(ctx, addrs, announceDialTimeoutForRecovery)
		seen := formationAnn.Seen()
		heard := make(map[string]bool, len(seen))
		for _, a := range seen {
			heard[a.Addr] = true
		}
		complete := true
		for _, addr := range addrs {
			if addr != selfAddr && !heard[addr] {
				complete = false
				break
			}
		}
		if complete || time.Now().After(deadline) || ctx.Err() != nil {
			return seen
		}
		select {
		case <-ctx.Done():
			return formationAnn.Seen()
		case <-time.After(formationAnnounceRoundInterval):
		}
		if time.Now().After(deadline) {
			return formationAnn.Seen()
		}
	}
}

// announceDialTimeoutForRecovery bounds one announcement dial
// inside the recovery window; it matches the formation flow's
// per-dial bound.
const announceDialTimeoutForRecovery = 10 * time.Second

// probeLiveClusterJoin is the normal path's chance: a bounded
// join attempt against the stored members (this node's own
// address excluded: its store is not open yet, so it cannot
// take a join, not even its own). The joiner logs each
// attempt's outcome itself; this reports the overall verdict.
// Success means a live leader displaced this node's old entry
// and admitted the current ID, exactly the rejoin a stateful
// node performs after Open in the ordinary flow.
func probeLiveClusterJoin(ctx context.Context, cfg *Config, client *cluster.Client, credStr *auth.CredentialsStore, addrs []string) (string, bool) {
	targets := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a != cfg.RaftAdv {
			targets = append(targets, a)
		}
	}
	if len(targets) == 0 {
		log.Printf("RA-TLS recovery: join probe skipped: the stored configuration names no other address (own node ID %s, own address %s)", cfg.NodeID, cfg.RaftAdv)
		return "", false
	}
	probeClient := client
	if wsClusterDialer != nil {
		timeout := cfg.ClusterConnectTimeout
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		probeClient = cluster.NewClient(wsClusterDialer, timeout)
	}
	joiner := cluster.NewJoiner(probeClient, recoveryJoinProbeAttempts, recoveryJoinProbeInterval)
	joiner.SetCredentials(cluster.CredentialsFor(credStr, cfg.JoinAs))
	j, err := joiner.Do(ctx, targets, cfg.NodeID, cfg.RaftAdv, command.SuffrageNonVoterFromBool(cfg.RaftNonVoter))
	if err != nil {
		log.Printf("RA-TLS recovery: join probe against %v failed: %v; no live cluster took the join (own node ID %s, own address %s)", targets, err, cfg.NodeID, cfg.RaftAdv)
		return "", false
	}
	return j, true
}

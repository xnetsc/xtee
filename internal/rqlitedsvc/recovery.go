package rqlitedsvc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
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
// action is taken. Otherwise the node rewrites its own
// membership, pre-open, in place: it collects the other
// members' current IDs over the formation announcement
// channel, builds the replacement configuration from its
// stored configuration and those announcements, and installs
// it in the two places Raft reads a configuration from at
// startup — the snapshot metadata and the configuration
// entries of the Raft log (see rewriteStoredConfiguration).
// The store then opens exactly as it does on any restart:
// Raft restores the snapshot state, replays the log onto it,
// and takes its committed configuration from those entries,
// which now name the members under their current IDs. Every
// node of the same cold restart performs the same rewrite
// from the same inputs — its stored configuration, which the
// cluster committed identically everywhere, plus the
// announcements, which repeat for the whole window — so every
// node's stored configuration converges to the same value and
// the re-formed cluster is the old cluster under its members'
// current IDs, data intact.
//
// The rewrite deliberately does not use the store's
// peers.json recovery (RecoverNode in the store package).
// That path rebuilds the database state into a new snapshot,
// and the snapshot sink finalizes a snapshot by renaming its
// directory; Gramine's LibOS rename supports regular files
// only and answers a directory rename with ENOSYS, so on the
// encrypted volume every RecoverNode recovery dies at store
// Open. Rewriting the configuration entries needs only file
// writes, which the encrypted filesystem supports, and leaves
// the data path — snapshot restore plus log replay, the path
// every ordinary restart takes — untouched.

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

// peersJSONPath returns the path of the store's peers file:
// <data>/raft/peers.json. This package no longer writes that
// file (see the file comment); the path is still needed to
// remove files left behind by an earlier recovery mechanism,
// because a peers file present at Open steers the store into
// its RecoverNode path.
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

// rewriteStoredConfiguration installs conf as the node's
// stored cluster configuration, in place, in the places Raft
// reads a configuration from at startup:
//
//   - the metadata of every snapshot in the snapshot store
//     (Raft's startup restore takes the newest snapshot's
//     configuration as its committed and latest configuration);
//   - every configuration entry of the Raft log (startup then
//     advances the configuration through those entries in
//     index order, so the last one processed decides, and
//     every one of them now carries conf).
//
// Only file contents change: entry indexes, terms and types,
// the snapshot data, and the database itself are untouched, so
// the store's Open afterwards is an ordinary restart whose
// configuration happens to name the current IDs. It returns
// how many snapshot metadata files and how many log entries
// were rewritten. A log holding a deprecated configuration
// entry type (LogAddPeerDeprecated / LogRemovePeerDeprecated,
// which this codebase never writes) is refused rather than
// half-rewritten.
func rewriteStoredConfiguration(dataPath string, conf raft.Configuration) (int, int, error) {
	snapDir := filepath.Join(dataPath, "wsnapshots")
	snaps, err := snapshot.NewStore(snapDir)
	if err != nil {
		return 0, 0, fmt.Errorf("open snapshot store: %w", err)
	}
	metas, err := snaps.List()
	if err != nil {
		return 0, 0, fmt.Errorf("list snapshots: %w", err)
	}
	snapsRewritten := 0
	for _, meta := range metas {
		if reflect.DeepEqual(meta.Configuration, conf) {
			continue
		}
		updated := *meta
		updated.Configuration = conf
		if err := writeSnapshotMeta(snapDir, &updated); err != nil {
			return snapsRewritten, 0, err
		}
		snapsRewritten++
	}

	dbPath := filepath.Join(dataPath, "raft.db")
	logs, err := rlog.New(dbPath, false)
	if err != nil {
		return snapsRewritten, 0, fmt.Errorf("open raft log %s: %w", dbPath, err)
	}
	defer logs.Close()
	fi, li, err := logs.Indexes()
	if err != nil {
		return snapsRewritten, 0, fmt.Errorf("read raft log indexes: %w", err)
	}
	encoded := raft.EncodeConfiguration(conf)
	entriesRewritten := 0
	if li > 0 {
		for i := fi; i <= li; i++ {
			var entry raft.Log
			if err := logs.GetLog(i, &entry); err != nil {
				return snapsRewritten, entriesRewritten, fmt.Errorf("read raft log entry %d: %w", i, err)
			}
			switch entry.Type {
			case raft.LogConfiguration:
				if bytes.Equal(entry.Data, encoded) {
					continue
				}
				entry.Data = encoded
				if err := logs.StoreLog(&entry); err != nil {
					return snapsRewritten, entriesRewritten, fmt.Errorf("rewrite raft log entry %d: %w", i, err)
				}
				entriesRewritten++
			case raft.LogAddPeerDeprecated, raft.LogRemovePeerDeprecated:
				return snapsRewritten, entriesRewritten, fmt.Errorf("raft log entry %d has deprecated configuration type %v, which this recovery does not rewrite", i, entry.Type)
			}
		}
	}
	return snapsRewritten, entriesRewritten, nil
}

// writeSnapshotMeta writes one snapshot's metadata file in
// the snapshot store's own format (a JSON encoding of the
// Raft snapshot metadata, synced before close), replacing the
// file's previous contents.
func writeSnapshotMeta(snapDir string, meta *raft.SnapshotMeta) error {
	path := filepath.Join(snapDir, meta.ID, "meta.json")
	fh, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create snapshot meta file %s: %w", path, err)
	}
	if err := json.NewEncoder(fh).Encode(meta); err != nil {
		fh.Close()
		return fmt.Errorf("encode snapshot meta file %s: %w", path, err)
	}
	if err := fh.Sync(); err != nil {
		fh.Close()
		return fmt.Errorf("sync snapshot meta file %s: %w", path, err)
	}
	if err := fh.Close(); err != nil {
		return fmt.Errorf("close snapshot meta file %s: %w", path, err)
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
	// This mechanism writes no peers file, and none may
	// survive into this start: a peers file present at Open
	// would steer the store into its RecoverNode path, which
	// this recovery replaces.
	removeStalePeersFile(cfg.DataPath, "the recovery mechanism rewrites the stored configuration in place and uses no peers file")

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
	// address, and the stored configuration stays untouched.
	if joinee, joined := probeLiveClusterJoin(ctx, cfg, client, credStr, addrs); joined {
		log.Printf("RA-TLS recovery: the join probe joined the live cluster at %s; the stored configuration was not rewritten (own node ID %s, own measurement %x)", joinee, cfg.NodeID, ownMeas)
		return
	}

	conf := buildRecoveredConfiguration(stored, cfg.NodeID, cfg.RaftAdv, seen)
	snapsRewritten, entriesRewritten, err := rewriteStoredConfiguration(cfg.DataPath, conf)
	if err != nil {
		log.Printf("RA-TLS recovery: rewriting the stored cluster configuration failed: %v; proceeding without recovery (own node ID %s, own measurement %x)", err, cfg.NodeID, ownMeas)
		return
	}
	log.Printf("RA-TLS recovery: rewrote the stored cluster configuration to %s in place (snapshot metadata rewritten: %d, configuration log entries rewritten: %d); the store adopts it at open (own node ID %s, own measurement %x)", describeConfiguration(conf), snapsRewritten, entriesRewritten, cfg.NodeID, ownMeas)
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

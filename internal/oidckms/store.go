package oidckms

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appgw"
)

// State is the feature's cluster state: the issuer signing
// key set, an encoded document, empty until created. The
// state lives in the node's own database — the replicated
// store every other piece of node state uses (session keys
// live there too) — because the issuer identity is the
// cluster's, not any one node's: every node must render the
// same JWKS and sign with the same key, and a leader change
// must not change either.
type State struct {
	IssuerKey string
}

// Store persists State through the gateway's database client,
// in a single-row table of its own.
type Store struct {
	DB  appgw.DBClient
	Now func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

const stateSchema = `CREATE TABLE IF NOT EXISTS oidc_kms_state (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	issuer_key TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL DEFAULT 0
)`

// EnsureSchema creates the state table if it is absent. It is
// idempotent DDL of the same kind the session store performs on
// every node at startup, not feature data: the leader-initiated
// creation rule governs the key and the record, below.
func (s *Store) EnsureSchema(ctx context.Context) error {
	return s.DB.Execute(ctx, stateSchema)
}

// Load reads the current state. A cluster where nothing has
// been created yet reads as the zero State, not an error.
func (s *Store) Load(ctx context.Context) (*State, error) {
	_, rows, err := s.DB.Query(ctx, `SELECT issuer_key FROM oidc_kms_state WHERE id = 1`)
	if err != nil {
		return nil, err
	}
	st := &State{}
	if len(rows) == 0 {
		return st, nil
	}
	st.IssuerKey, err = textValue(rows[0][0])
	if err != nil {
		return nil, fmt.Errorf("issuer_key column: %w", err)
	}
	return st, nil
}

func textValue(v any) (string, error) {
	switch t := v.(type) {
	case string:
		return t, nil
	case []byte:
		return string(t), nil
	case nil:
		return "", nil
	default:
		return "", fmt.Errorf("unexpected type %T", v)
	}
}

func (s *Store) ensureRow(ctx context.Context) error {
	return s.DB.Execute(ctx, `INSERT OR IGNORE INTO oidc_kms_state (id) VALUES (1)`)
}

// CreateIssuerKey stores the encoded issuer key only if none
// is stored yet, and returns the value that stands afterwards:
// the caller's own encoding when its write won, or the
// existing key when another creator (a racing leader, during a
// leadership change) stored first. The caller must adopt the
// returned value either way: the cluster has exactly one
// issuer key, whichever creator's write landed first, because
// Raft serialises the two conditional writes and the second
// one's guard no longer matches.
func (s *Store) CreateIssuerKey(ctx context.Context, encoded string) (string, error) {
	if err := s.ensureRow(ctx); err != nil {
		return "", err
	}
	err := s.DB.Execute(ctx,
		`UPDATE oidc_kms_state SET issuer_key = ?, updated_at = ? WHERE id = 1 AND issuer_key = ''`,
		encoded, s.now().Unix())
	if err != nil {
		return "", err
	}
	st, err := s.Load(ctx)
	if err != nil {
		return "", err
	}
	return st.IssuerKey, nil
}

// UpdateIssuerState replaces the stored issuer state document
// and returns the value that stands afterwards. It is the
// write behind the key-rotation transitions, which are
// read-modify-write steps the leader performs on the standing
// state: each transition is derived from a fresh Load, is
// idempotent against the state it produces, and the caller
// re-reads and re-derives on its next pass, so a leadership
// change mid-rotation can lose at most the in-flight
// transition, never corrupt the set: the JWKS and the signing
// key are always rendered from the one standing document.
func (s *Store) UpdateIssuerState(ctx context.Context, encoded string) (string, error) {
	if err := s.ensureRow(ctx); err != nil {
		return "", err
	}
	err := s.DB.Execute(ctx,
		`UPDATE oidc_kms_state SET issuer_key = ?, updated_at = ? WHERE id = 1`,
		encoded, s.now().Unix())
	if err != nil {
		return "", err
	}
	st, err := s.Load(ctx)
	if err != nil {
		return "", err
	}
	return st.IssuerKey, nil
}

// IsLeader reports whether the node that owns the given
// database client currently leads the cluster, judged from the
// database service's own status: the store's leader node ID
// equals this node's ID and its Raft state is Leader. It is
// the gate on every creation in this package. An unreadable or
// malformed status is an error, and callers treat an error as
// "not known to lead", never as licence to create: creation on
// unknown leadership is exactly what the leader rule forbids.
func IsLeader(ctx context.Context, c *appgw.HTTPDBClient) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+"/status", nil)
	if err != nil {
		return false, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return false, fmt.Errorf("read database status: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("read database status: %s", resp.Status)
	}
	var status struct {
		Store struct {
			NodeID string `json:"node_id"`
			Leader struct {
				NodeID string `json:"node_id"`
			} `json:"leader"`
			Raft struct {
				State string `json:"state"`
			} `json:"raft"`
		} `json:"store"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		return false, fmt.Errorf("decode database status: %w", err)
	}
	st := status.Store
	if st.NodeID == "" {
		return false, fmt.Errorf("database status carries no node_id; leadership is unknown")
	}
	return st.Raft.State == "Leader" && st.Leader.NodeID == st.NodeID, nil
}

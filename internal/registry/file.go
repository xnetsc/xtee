package registry

import (
	"context"
	"encoding/json"
	"os"
	"sync"
)

// MemoryRegistry is an in-process Registry, for tests and direct-mode
// runs.
type MemoryRegistry struct {
	mu      sync.RWMutex
	DB      [][32]byte
	Clients [][32]byte
	Upgrade [32]byte
	HasUp   bool
}

func (r *MemoryRegistry) DBMeasurements(context.Context) ([][32]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([][32]byte{}, r.DB...), nil
}

func (r *MemoryRegistry) ClientMeasurements(context.Context) ([][32]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([][32]byte{}, r.Clients...), nil
}

func (r *MemoryRegistry) UpgradeTarget(context.Context) ([32]byte, bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.Upgrade, r.HasUp, nil
}

// Set replaces all lists.
func (r *MemoryRegistry) Set(db, clients [][32]byte, upgrade [32]byte, hasUpgrade bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.DB, r.Clients, r.Upgrade, r.HasUp = db, clients, upgrade, hasUpgrade
}

type fileFormat struct {
	DBMeasurements     []string `json:"dbMeasurements"`
	ClientMeasurements []string `json:"clientMeasurements"`
	UpgradeTarget      string   `json:"upgradeTarget,omitempty"`
}

// FileRegistry reads the lists from a JSON file on every call, so
// edits take effect on the next refresh:
//
//	{
//	  "dbMeasurements": ["0x..."],
//	  "clientMeasurements": ["0x..."],
//	  "upgradeTarget": "0x..."
//	}
type FileRegistry struct {
	Path string
}

func (r *FileRegistry) load() (*fileFormat, error) {
	b, err := os.ReadFile(r.Path)
	if err != nil {
		return nil, err
	}
	var f fileFormat
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

func parseList(xs []string) ([][32]byte, error) {
	out := make([][32]byte, 0, len(xs))
	for _, x := range xs {
		m, err := ParseMeasurement(x)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

func (r *FileRegistry) DBMeasurements(context.Context) ([][32]byte, error) {
	f, err := r.load()
	if err != nil {
		return nil, err
	}
	return parseList(f.DBMeasurements)
}

func (r *FileRegistry) ClientMeasurements(context.Context) ([][32]byte, error) {
	f, err := r.load()
	if err != nil {
		return nil, err
	}
	return parseList(f.ClientMeasurements)
}

func (r *FileRegistry) UpgradeTarget(context.Context) ([32]byte, bool, error) {
	var zero [32]byte
	f, err := r.load()
	if err != nil {
		return zero, false, err
	}
	if f.UpgradeTarget == "" {
		return zero, false, nil
	}
	m, err := ParseMeasurement(f.UpgradeTarget)
	if err != nil {
		return zero, false, err
	}
	return m, true, nil
}

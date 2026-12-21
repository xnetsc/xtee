package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"sync"

	"github.com/rqlite/rqlite/v10/internal/ratls"
)

// MemoryRegistry is an in-process Registry, for tests and direct-mode
// runs.
type MemoryRegistry struct {
	mu     sync.RWMutex
	Nodes  [][32]byte
	Pairs  map[[32]byte][32]byte
	policy *ratls.TCBPolicy
}

func (r *MemoryRegistry) NodeMeasurements(context.Context) ([][32]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([][32]byte{}, r.Nodes...), nil
}

func (r *MemoryRegistry) UpgradePairs(context.Context) (map[[32]byte][32]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return clonePairs(r.Pairs), nil
}

// Set replaces the list and the upgrade pairs.
func (r *MemoryRegistry) Set(nodes [][32]byte, pairs map[[32]byte][32]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Nodes, r.Pairs = nodes, pairs
}

// TCBPolicy returns the policy set with SetTCBPolicy; the
// boolean result is false while none is set, so this registry
// carries no policy entry.
func (r *MemoryRegistry) TCBPolicy(context.Context) (ratls.TCBPolicy, bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.policy == nil {
		return ratls.TCBPolicy{}, false, nil
	}
	return *r.policy, true, nil
}

// SetTCBPolicy sets the TCB policy this registry sources, the
// in-process form of the contract's policy entry. A nil policy
// clears it, so the registry again carries no policy entry.
func (r *MemoryRegistry) SetTCBPolicy(p *ratls.TCBPolicy) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.policy = p
}

// clonePairs copies a pairs map, so a caller cannot mutate the
// map a registry or a snapshot holds.
func clonePairs(p map[[32]byte][32]byte) map[[32]byte][32]byte {
	if len(p) == 0 {
		return nil
	}
	out := make(map[[32]byte][32]byte, len(p))
	for old, t := range p {
		out[old] = t
	}
	return out
}

// sortedPairKeys returns the pairs' current measurements in
// byte order, for deterministic encodings of the set.
func sortedPairKeys(p map[[32]byte][32]byte) [][32]byte {
	keys := make([][32]byte, 0, len(p))
	for old := range p {
		keys = append(keys, old)
	}
	sort.Slice(keys, func(i, j int) bool {
		return string(keys[i][:]) < string(keys[j][:])
	})
	return keys
}

type fileFormat struct {
	NodeMeasurements []string `json:"nodeMeasurements"`
	// UpgradePairs is the upgrade correspondence as a JSON
	// object: each key is a cluster's current measurement and
	// its value is the measurement that succeeds it.
	UpgradePairs map[string]string `json:"upgradePairs,omitempty"`
	// TCBPolicy is the deployment's TCB policy (the
	// ratls.TCBPolicy shape), the file form of the contract's
	// ratls.config.tcbPolicy entry. Absent means this source
	// carries no policy entry.
	TCBPolicy *ratls.TCBPolicy `json:"tcbPolicy,omitempty"`
}

// FileRegistry reads the list from a JSON file on every call, so
// edits take effect on the next refresh:
//
//	{
//	  "nodeMeasurements": ["0x..."],
//	  "upgradePairs": {"0x...": "0x..."},
//	  "tcbPolicy": {"allowedStatuses": ["..."], "qeAllowedStatuses": ["..."]}
//	}
//
// The tcbPolicy member is optional: a file without one carries
// no policy entry (see TCBPolicy).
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

func parsePairs(xs map[string]string) (map[[32]byte][32]byte, error) {
	if len(xs) == 0 {
		return nil, nil
	}
	out := make(map[[32]byte][32]byte, len(xs))
	seenTargets := make(map[[32]byte][32]byte, len(xs))
	for oldS, newS := range xs {
		oldM, err := ParseMeasurement(oldS)
		if err != nil {
			return nil, err
		}
		newM, err := ParseMeasurement(newS)
		if err != nil {
			return nil, err
		}
		if other, dup := seenTargets[newM]; dup && other != oldM {
			return nil, fmt.Errorf("upgrade target %s is paired to two current measurements", newS)
		}
		seenTargets[newM] = oldM
		out[oldM] = newM
	}
	return out, nil
}

// hexPairs renders a pairs map in the string form the JSON
// records carry: current measurement -> succeeding measurement,
// both 0x-prefixed hex.
func hexPairs(p map[[32]byte][32]byte) map[string]string {
	if len(p) == 0 {
		return nil
	}
	out := make(map[string]string, len(p))
	for old, t := range p {
		out[FormatMeasurement(old)] = FormatMeasurement(t)
	}
	return out
}

func (r *FileRegistry) NodeMeasurements(context.Context) ([][32]byte, error) {
	f, err := r.load()
	if err != nil {
		return nil, err
	}
	return parseList(f.NodeMeasurements)
}

func (r *FileRegistry) UpgradePairs(context.Context) (map[[32]byte][32]byte, error) {
	f, err := r.load()
	if err != nil {
		return nil, err
	}
	return parsePairs(f.UpgradePairs)
}

// TCBPolicy returns the policy the registry file carries; the
// boolean result is false when the file has no policy entry.
func (r *FileRegistry) TCBPolicy(context.Context) (ratls.TCBPolicy, bool, error) {
	f, err := r.load()
	if err != nil {
		return ratls.TCBPolicy{}, false, err
	}
	if f.TCBPolicy == nil {
		return ratls.TCBPolicy{}, false, nil
	}
	return *f.TCBPolicy, true, nil
}

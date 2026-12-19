package registry

import (
	"context"
	"fmt"
)

// ReleaseSnapshot reads membership and upgrade pairs from the same
// contract version. A login cannot fall back to an old membership list.
func (r *EthRegistry) ReleaseSnapshot(ctx context.Context) (*Snapshot, error) {
	before, err := r.ConfigVersion(ctx)
	if err != nil {
		return nil, err
	}
	nodes, pairs, err := readPair(ctx, r)
	if err != nil {
		return nil, err
	}
	after, err := r.ConfigVersion(ctx)
	if err != nil {
		return nil, err
	}
	if before != after {
		return nil, fmt.Errorf("registry changed during release lookup")
	}
	s := &Snapshot{Nodes: make(map[[32]byte]bool), Pairs: pairs}
	for _, m := range nodes {
		s.Nodes[m] = true
	}
	return s, nil
}

func (f *FollowingRegistry) ReleaseSnapshot(ctx context.Context) (*Snapshot, error) {
	reg, err := f.ensure(ctx)
	if err != nil {
		return nil, err
	}
	return reg.ReleaseSnapshot(ctx)
}

// LoginMeasurements accepts a registered baseline or its registered,
// direct successor. Upgrade synchronization alone grants no login rights.
func (s *Snapshot) LoginMeasurements(baseline [32]byte) ([]string, error) {
	if s == nil || baseline == [32]byte{} {
		return nil, fmt.Errorf("missing release baseline or registry snapshot")
	}
	var out []string
	if s.ContainsNode(baseline) {
		out = append(out, FormatMeasurement(baseline))
	}
	if target, ok := s.UpgradeTargetOf(baseline); ok && target != [32]byte{} && target != baseline && s.ContainsNode(target) {
		out = append(out, FormatMeasurement(target))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("neither the pinned release nor its upgrade target is registered")
	}
	return out, nil
}

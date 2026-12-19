package ratlsboot

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/rqlite/rqlite/v10/internal/registry"
	"github.com/rqlite/rqlite/v10/releaseproof"
	"github.com/rqlite/rqlite/v10/releaseproof/wire"
)

type releaseRegistry struct {
	pairs   map[[32]byte][32]byte
	records map[[32]byte][]byte
}

func (r *releaseRegistry) GetConfig(_ context.Context, k [32]byte) ([]byte, error) {
	return r.records[k], nil
}

func (r *releaseRegistry) NodeMeasurements(context.Context) ([][32]byte, error) {
	return nil, nil
}

func (r *releaseRegistry) UpgradePairs(context.Context) (map[[32]byte][32]byte, error) {
	return r.pairs, nil
}

func TestReleasePeerPolicy(t *testing.T) {
	dir := os.Getenv("XTEE_RELEASE_TEST_DIR")
	if dir == "" {
		t.Skip("requires prover fixture")
	}
	var target [32]byte
	for i := range target {
		target[i] = byte(i + 1)
	}
	own := [32]byte{99}
	reg := &releaseRegistry{
		pairs:   map[[32]byte][32]byte{own: target},
		records: make(map[[32]byte][]byte),
	}
	gate, err := releaseproof.NewGate(wire.Pins(), reg)
	if err != nil {
		t.Fatal(err)
	}
	h := registry.NewHolder(reg)
	refresh := func() {
		if err := h.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	refresh()
	boot := &Boot{Classifier: registry.NewNodeClassifier(own, h), releases: gate}
	check := boot.peerPolicy()
	if check(target) == nil {
		t.Fatal("upgrade pair alone must not authorize data transfer")
	}
	data, err := os.ReadFile(filepath.Join(dir, "release.json"))
	if err != nil {
		t.Fatal(err)
	}
	reg.records[releaseproof.ConfigKey(target)] = data
	if err := check(target); err != nil {
		t.Fatal(err)
	}
	reg.pairs = nil
	refresh()
	if check(target) == nil {
		t.Fatal("a cached proof kept a removed pair alive")
	}
	boot.Classifier.SetOwn(target)
	if err := check(target); err != nil {
		t.Fatal(err)
	}
	if check(own) == nil {
		t.Fatal("unpaired peer accepted")
	}
}

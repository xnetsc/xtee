package registry

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// The file sink round-trips a record: save, load, and a
// restart-equivalent reload through a fresh sink instance over
// the same path all return the record that was saved.
func TestFileConfigSinkRoundTrip(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ratls-config.json")
	want := ResolvedConfig{
		RPC: "http://127.0.0.1:8545", ChainID: 31337,
		Contract:           common.HexToAddress("0x00000000000000000000000000000000000000a1"),
		Version:            7,
		DBMeasurements:     []string{FormatMeasurement(meas(0xa1))},
		ClientMeasurements: []string{FormatMeasurement(meas(0xa2))},
		UpgradeTarget:      FormatMeasurement(meas(0xa3)),
		HasUpgradeTarget:   true,
	}
	sink := NewFileConfigSink(path)
	if got, err := sink.Load(ctx); err != nil || got != nil {
		t.Fatalf("Load before any Save = %+v, %v; want nil, nil", got, err)
	}
	if err := sink.Save(ctx, want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := sink.Load(ctx)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got == nil || !got.sameRecordAs(want) {
		t.Fatalf("Load = %+v, want %+v", got, want)
	}
	// Restart-equivalent: a new sink instance over the same file.
	again, err := NewFileConfigSink(path).Load(ctx)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if again == nil || !again.sameRecordAs(want) {
		t.Fatalf("reload = %+v, want %+v", again, want)
	}
	// A successful save leaves no temp file behind.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("temp file %s left behind after Save", e.Name())
		}
	}
}

// A stray partial temp file next to the cache (the residue of a
// crashed write) does not affect the cache: the last complete
// record is still what loads.
func TestFileConfigSinkPartialTempIgnored(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "ratls-config.json")
	sink := NewFileConfigSink(path)
	want := ResolvedConfig{RPC: "http://127.0.0.1:8545", ChainID: 31337, Version: 3}
	if err := sink.Save(ctx, want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".ratls-config-123.tmp"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := sink.Load(ctx)
	if err != nil {
		t.Fatalf("Load with a stray temp file: %v", err)
	}
	if got == nil || !got.sameRecordAs(want) {
		t.Fatalf("Load = %+v, want %+v", got, want)
	}
}

// A cache file whose contents are not a record is a loud, named
// parse failure — distinct from a missing cache file.
func TestFileConfigSinkGarbageIsLoud(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ratls-config.json")
	if err := os.WriteFile(path, []byte("not a record"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := NewFileConfigSink(path).Load(ctx)
	if err == nil {
		t.Fatalf("Load of garbage = %+v, nil; want a parse error", got)
	}
	if !strings.Contains(err.Error(), "parse configuration cache") {
		t.Fatalf("Load error = %v, want it to name the cache parse failure", err)
	}
}

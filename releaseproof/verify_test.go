package releaseproof

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type recordSource struct {
	key   [32]byte
	value []byte
	calls int
}

func (s *recordSource) GetConfig(_ context.Context, k [32]byte) ([]byte, error) {
	s.calls++
	if k != s.key {
		return nil, nil
	}
	return s.value, nil
}

func TestProverCompatibility(t *testing.T) {
	dir := os.Getenv("XTEE_RELEASE_TEST_DIR")
	if dir == "" {
		t.Skip("needs the separately built proving tool's public fixture")
	}
	read := func(path string, dst any) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, path))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, dst); err != nil {
			t.Fatal(err)
		}
	}
	var pins Trust
	var e Evidence
	read("trust.json", &pins)
	read("release.json", &e)
	v, err := New(pins)
	if err != nil {
		t.Fatal(err)
	}
	var m [32]byte
	for i := range m {
		m[i] = byte(i + 1)
	}
	if err := v.Verify(m, e); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(pins)
	if err != nil {
		t.Fatal(err)
	}
	s := &recordSource{key: ConfigKey(m)}
	gate, err := NewGate(string(raw), s)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for _, invalid := range [][]byte{nil, []byte("{}"), make([]byte, 4097)} {
		s.value = invalid
		if gate.Verify(ctx, m) == nil {
			t.Fatal("missing or malformed evidence accepted")
		}
	}
	s.value, err = json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := gate.Verify(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	if s.calls != 4 {
		t.Fatalf("expected three failures and one successful fetch, got %d", s.calls)
	}
	m[0] ^= 1
	if gate.Verify(ctx, m) == nil {
		t.Fatal("cached certificate reused across measurements")
	}
}

func TestStrictInputs(t *testing.T) {
	if _, err := New(Trust{}); err == nil {
		t.Fatal("empty trust")
	}
	for _, c := range [][]byte{nil, {1}, make([]byte, 32), make([]byte, 33)} {
		if _, err := Inputs([32]byte{1}, [32]byte{1}, c); err == nil {
			t.Fatal("accepted invalid commitment")
		}
	}
}

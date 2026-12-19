package releaseproof

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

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

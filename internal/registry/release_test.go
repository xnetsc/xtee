package registry

import (
	"slices"
	"testing"
)

func TestReleaseLoginMeasurements(t *testing.T) {
	old, next, other, later := [32]byte{1}, [32]byte{2}, [32]byte{3}, [32]byte{4}
	s := &Snapshot{
		Nodes: map[[32]byte]bool{old: true, other: true, later: true},
		Pairs: map[[32]byte][32]byte{old: next, other: later},
	}
	check := func(want ...string) {
		t.Helper()
		got, err := s.LoginMeasurements(old)
		if (len(want) == 0) != (err != nil) || !slices.Equal(got, want) {
			t.Fatalf("login measurements %v, %v, want %v", got, err, want)
		}
	}
	check(FormatMeasurement(old))
	s.Nodes[next] = true
	check(FormatMeasurement(old), FormatMeasurement(next))
	delete(s.Nodes, old)
	check(FormatMeasurement(next))
	delete(s.Pairs, old)
	check()
	if _, err := s.LoginMeasurements([32]byte{}); err == nil {
		t.Fatal("empty baseline")
	}
}

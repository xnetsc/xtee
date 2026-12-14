package ratlsboot

import (
	"reflect"
	"testing"

	"github.com/rqlite/rqlite/v10/internal/registry"
)

func entries(addrs ...string) []registry.NodeEntry {
	out := make([]registry.NodeEntry, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, registry.NodeEntry{Raft: a})
	}
	return out
}

func TestAdjudicateFormation(t *testing.T) {
	const (
		n1 = "ratls-node1:4002"
		n2 = "ratls-node2:4002"
		n3 = "ratls-node3:4002"
	)
	tests := []struct {
		name     string
		nodes    []registry.NodeEntry
		self     string
		hasState bool
		want     Formation
	}{
		{
			name: "no list at all",
			want: Formation{Mode: FormationSolo},
		},
		{
			name:  "list names only self",
			nodes: entries(n1),
			self:  n1,
			want:  Formation{Mode: FormationSolo, Designated: n1},
		},
		{
			name:     "list names only self, with state",
			nodes:    entries(n1),
			self:     n1,
			hasState: true,
			want:     Formation{Mode: FormationSolo, Designated: n1},
		},
		{
			name:  "fresh designated of two bootstraps after probing",
			nodes: entries(n1, n2),
			self:  n1,
			want:  Formation{Mode: FormationProbeThenBootstrap, Designated: n1, JoinAddrs: []string{n2}},
		},
		{
			name:  "fresh second of two joins the designated",
			nodes: entries(n1, n2),
			self:  n2,
			want:  Formation{Mode: FormationJoinDesignated, Designated: n1, JoinAddrs: []string{n1}},
		},
		{
			name:     "state wins for the designated: join all, never bootstrap",
			nodes:    entries(n1, n2),
			self:     n1,
			hasState: true,
			want:     Formation{Mode: FormationJoinAll, Designated: n1, JoinAddrs: []string{n2}},
		},
		{
			name:     "state wins for a non-designated node: join all",
			nodes:    entries(n1, n2),
			self:     n2,
			hasState: true,
			want:     Formation{Mode: FormationJoinAll, Designated: n1, JoinAddrs: []string{n1}},
		},
		{
			name:  "fresh node not in the list joins the designated",
			nodes: entries(n1, n2),
			self:  n3,
			want:  Formation{Mode: FormationJoinDesignated, Designated: n1, JoinAddrs: []string{n1}},
		},
		{
			name:  "fresh designated of three probes both others",
			nodes: entries(n1, n2, n3),
			self:  n1,
			want:  Formation{Mode: FormationProbeThenBootstrap, Designated: n1, JoinAddrs: []string{n2, n3}},
		},
		{
			name:  "fresh third of three joins only the designated, not every other",
			nodes: entries(n1, n2, n3),
			self:  n3,
			want:  Formation{Mode: FormationJoinDesignated, Designated: n1, JoinAddrs: []string{n1}},
		},
		{
			name:  "entries without a raft address take no part: only usable entry is self",
			nodes: entries("", n2),
			self:  n2,
			want:  Formation{Mode: FormationSolo, Designated: n2},
		},
		{
			name:  "entries without a raft address take no part: designation falls to the next usable entry",
			nodes: entries("", n1, n2),
			self:  n2,
			want:  Formation{Mode: FormationJoinDesignated, Designated: n1, JoinAddrs: []string{n1}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := AdjudicateFormation(tc.nodes, tc.self, tc.hasState)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("AdjudicateFormation(%v, %q, %v) = %+v, want %+v",
					tc.nodes, tc.self, tc.hasState, got, tc.want)
			}
		})
	}
}

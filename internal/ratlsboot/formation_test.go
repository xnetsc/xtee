package ratlsboot

import (
	"errors"
	"fmt"
	"testing"
)

func ann(id string, bootstrapped bool) Announcement {
	return Announcement{ID: id, Addr: id + ":4002", Bootstrapped: bootstrapped}
}

func TestDecideFormation(t *testing.T) {
	self := ann("db2", false)
	tests := []struct {
		name       string
		self       Announcement
		seen       []Announcement
		wantAction FormationAction
		wantWinner string
	}{
		{
			name:       "no announcements: self bootstraps",
			self:       self,
			seen:       nil,
			wantAction: ActionBootstrap,
			wantWinner: "db2",
		},
		{
			name:       "smaller announcer wins",
			self:       self,
			seen:       []Announcement{ann("db1", false)},
			wantAction: ActionJoinWinner,
			wantWinner: "db1",
		},
		{
			name:       "larger announcer loses",
			self:       self,
			seen:       []Announcement{ann("db3", false)},
			wantAction: ActionBootstrap,
			wantWinner: "db2",
		},
		{
			name:       "smallest of several announcers wins",
			self:       ann("db3", false),
			seen:       []Announcement{ann("db2", false), ann("db1", false)},
			wantAction: ActionJoinWinner,
			wantWinner: "db1",
		},
		{
			name:       "bootstrapped peer means an existing cluster, whatever its ID",
			self:       self,
			seen:       []Announcement{ann("db9", true)},
			wantAction: ActionJoinExisting,
			wantWinner: "db9",
		},
		{
			name:       "existing cluster outranks a smaller candidacy",
			self:       ann("db3", false),
			seen:       []Announcement{ann("db1", false), ann("db9", true)},
			wantAction: ActionJoinExisting,
			wantWinner: "db9",
		},
		{
			name:       "smallest of several existing clusters is joined",
			self:       self,
			seen:       []Announcement{ann("db9", true), ann("db5", true)},
			wantAction: ActionJoinExisting,
			wantWinner: "db5",
		},
		{
			name:       "own echo in the seen set changes nothing",
			self:       self,
			seen:       []Announcement{ann("db2", false), ann("db3", false)},
			wantAction: ActionBootstrap,
			wantWinner: "db2",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := DecideFormation(tc.self, tc.seen)
			if got.Action != tc.wantAction || got.Winner.ID != tc.wantWinner {
				t.Fatalf("DecideFormation(%s, %v) = (%d, %s), want (%d, %s)",
					tc.self.ID, tc.seen, got.Action, got.Winner.ID, tc.wantAction, tc.wantWinner)
			}
		})
	}
}

func TestDecideYield(t *testing.T) {
	tests := []struct {
		name      string
		selfID    string
		singleton bool
		committed bool
		peer      Announcement
		want      YieldDecision
	}{
		{
			name:      "smaller clean bootstrapper: yield",
			selfID:    "db2",
			singleton: true,
			committed: false,
			peer:      ann("db1", true),
			want:      YieldAbandonAndJoin,
		},
		{
			name:      "smaller bootstrapper but this node has committed data: halt",
			selfID:    "db2",
			singleton: true,
			committed: true,
			peer:      ann("db1", true),
			want:      YieldHaltCommitted,
		},
		{
			name:      "larger bootstrapper: ignore, it must yield to this node",
			selfID:    "db1",
			singleton: true,
			committed: false,
			peer:      ann("db2", true),
			want:      YieldIgnore,
		},
		{
			name:      "peer has not bootstrapped: ignore",
			selfID:    "db2",
			singleton: true,
			committed: false,
			peer:      ann("db1", false),
			want:      YieldIgnore,
		},
		{
			name:      "this node is not a lone bootstrapper: ignore",
			selfID:    "db2",
			singleton: false,
			committed: false,
			peer:      ann("db1", true),
			want:      YieldIgnore,
		},
		{
			name:      "peer is this node itself: ignore",
			selfID:    "db2",
			singleton: true,
			committed: false,
			peer:      ann("db2", true),
			want:      YieldIgnore,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := DecideYield(tc.selfID, tc.singleton, tc.committed, tc.peer)
			if got != tc.want {
				t.Fatalf("DecideYield(%s, singleton=%v, committed=%v, %v) = %d, want %d",
					tc.selfID, tc.singleton, tc.committed, tc.peer, got, tc.want)
			}
		})
	}
}

func TestFormationGate(t *testing.T) {
	g := NewFormationGate()
	if err := g.Check(); !errors.Is(err, ErrFormationPending) {
		t.Fatalf("closed gate Check() = %v, want ErrFormationPending", err)
	}
	if !IsFormationPending(fmt.Errorf("database returned 503: %w", ErrFormationPending)) {
		t.Fatal("IsFormationPending does not recognise the flattened gate refusal")
	}
	if IsFormationPending(errors.New("leader not found")) {
		t.Fatal("IsFormationPending recognises an unrelated error")
	}
	if IsFormationPending(nil) {
		t.Fatal("IsFormationPending recognises nil")
	}
	g.Settle()
	if err := g.Check(); err != nil {
		t.Fatalf("settled gate Check() = %v, want nil", err)
	}
	g.Unsettle()
	if err := g.Check(); !errors.Is(err, ErrFormationPending) {
		t.Fatalf("unsettled gate Check() = %v, want ErrFormationPending", err)
	}
}

func TestAnnounceTable(t *testing.T) {
	tab := newAnnounceTable()
	tab.record(ann("db2", false))
	tab.record(ann("db1", false))
	tab.record(ann("db2", true))
	got := tab.snapshot()
	if len(got) != 2 || got[0].ID != "db1" || got[1].ID != "db2" || !got[1].Bootstrapped {
		t.Fatalf("snapshot = %v, want db1 then db2 (bootstrapped)", got)
	}
	// A later non-bootstrapped record must not downgrade a
	// bootstrapped one.
	tab.record(ann("db2", false))
	got = tab.snapshot()
	if !got[1].Bootstrapped {
		t.Fatalf("bootstrapped record was downgraded: %v", got)
	}
	tab.clear()
	if got := tab.snapshot(); len(got) != 0 {
		t.Fatalf("snapshot after clear = %v, want empty", got)
	}
}

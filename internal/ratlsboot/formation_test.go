package ratlsboot

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/wstransport"
)

// testServerCert mints a self-signed certificate for the
// announcement round-trip test: the WSS layer needs a real TLS
// configuration on both sides before any announcement can flow.
// Peer verification is not what that test exercises — the peer
// table entries are recorded by the test's own callbacks — so
// the client side skips verification.
func testServerCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "formation-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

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

func TestMajorityThreshold(t *testing.T) {
	// The user's definition: an even count takes half plus
	// one, an odd count its natural majority; one formula,
	// listSize/2 + 1, gives both.
	want := map[int]int{1: 1, 2: 2, 3: 2, 4: 3, 5: 3, 6: 4}
	for n, w := range want {
		if got := MajorityThreshold(n); got != w {
			t.Fatalf("MajorityThreshold(%d) = %d, want %d", n, got, w)
		}
	}
}

func TestDecideFormationEarly(t *testing.T) {
	list2 := []string{"db1:4002", "db2:4002"}
	list3 := []string{"db1:4002", "db2:4002", "db3:4002"}
	list4 := []string{"db1:4002", "db2:4002", "db3:4002", "db4:4002"}
	tests := []struct {
		name       string
		self       Announcement
		seen       []Announcement
		list       []string
		wantOK     bool
		wantAction FormationAction
		wantWinner string
	}{
		{
			name:       "two of two is a majority: settle at once",
			self:       ann("db2", false),
			seen:       []Announcement{ann("db1", false)},
			list:       list2,
			wantOK:     true,
			wantAction: ActionJoinWinner,
			wantWinner: "db1",
		},
		{
			name:   "one of two is a minority: never settle early",
			self:   ann("db2", false),
			seen:   nil,
			list:   list2,
			wantOK: false,
		},
		{
			name:       "two of three is a majority: settle at once",
			self:       ann("db3", false),
			seen:       []Announcement{ann("db1", false)},
			list:       list3,
			wantOK:     true,
			wantAction: ActionJoinWinner,
			wantWinner: "db1",
		},
		{
			name:       "majority with self smallest: bootstrap",
			self:       ann("db2", false),
			seen:       []Announcement{ann("db3", false)},
			list:       list3,
			wantOK:     true,
			wantAction: ActionBootstrap,
			wantWinner: "db2",
		},
		{
			name:   "one of three is a minority: never settle early",
			self:   ann("db1", false),
			seen:   nil,
			list:   list3,
			wantOK: false,
		},
		{
			name:       "three of four is a majority: settle at once",
			self:       ann("db4", false),
			seen:       []Announcement{ann("db1", false), ann("db2", false)},
			list:       list4,
			wantOK:     true,
			wantAction: ActionJoinWinner,
			wantWinner: "db1",
		},
		{
			name:   "two of four is a minority even when the present set outranks self",
			self:   ann("db4", false),
			seen:   []Announcement{ann("db1", false)},
			list:   list4,
			wantOK: false,
		},
		{
			name:   "an off-list announcement does not advance the count",
			self:   ann("db2", false),
			seen:   []Announcement{{ID: "db0", Addr: "zz9:4002"}},
			list:   list2,
			wantOK: false,
		},
		{
			name:       "duplicate addresses count once",
			self:       ann("db3", false),
			seen:       []Announcement{ann("db1", false), {ID: "db1b", Addr: "db1:4002"}},
			list:       list3,
			wantOK:     true,
			wantAction: ActionJoinWinner,
			wantWinner: "db1",
		},
		{
			name:   "a node the list does not name earns no presence credit",
			self:   Announcement{ID: "db9", Addr: "db9:4002"},
			seen:   []Announcement{ann("db1", false)},
			list:   list2,
			wantOK: false,
		},
		{
			name:       "a bootstrapped announcement preempts below a majority",
			self:       ann("db4", false),
			seen:       []Announcement{ann("db9", true)},
			list:       list4,
			wantOK:     true,
			wantAction: ActionJoinExisting,
			wantWinner: "db9",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := DecideFormationEarly(tc.self, tc.seen, tc.list)
			if ok != tc.wantOK {
				t.Fatalf("DecideFormationEarly(%s, %v, %v) ok = %v, want %v",
					tc.self.ID, tc.seen, tc.list, ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if got.Action != tc.wantAction || got.Winner.ID != tc.wantWinner {
				t.Fatalf("DecideFormationEarly(%s, %v, %v) = (%d, %s), want (%d, %s)",
					tc.self.ID, tc.seen, tc.list, got.Action, got.Winner.ID, tc.wantAction, tc.wantWinner)
			}
		})
	}
}

func TestDecideFormationEarlySameWinnerFromEverySeat(t *testing.T) {
	// Every node holding the same majority computes the same
	// winner: the verdict run from each member's own seat
	// over the same announcements names db1, as bootstrap
	// from db1's seat and as the join target from the rest.
	list := []string{"db1:4002", "db2:4002", "db3:4002"}
	all := []Announcement{ann("db1", false), ann("db2", false), ann("db3", false)}
	for _, self := range all {
		var seen []Announcement
		for _, a := range all {
			if a.ID != self.ID {
				seen = append(seen, a)
			}
		}
		got, ok := DecideFormationEarly(self, seen, list)
		if !ok {
			t.Fatalf("seat %s: no early verdict over a full majority", self.ID)
		}
		if got.Winner.ID != "db1" {
			t.Fatalf("seat %s: winner = %s, want db1", self.ID, got.Winner.ID)
		}
		wantAction := ActionJoinWinner
		if self.ID == "db1" {
			wantAction = ActionBootstrap
		}
		if got.Action != wantAction {
			t.Fatalf("seat %s: action = %d, want %d", self.ID, got.Action, wantAction)
		}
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

// The node list carries addresses only, so AnnounceOnce dials
// every address in it, including this node's own. What keeps
// the node's own announcement out of the count is the node ID:
// the dial to the own address is answered by this node's own
// Serve, which does not answer an announcement naming its own
// ID, and a reply naming this node's ID would be rejected on
// the dial side for the same reason. A peer's announcement at
// its own address is counted normally. The verdict is the
// recorded set afterwards: exactly the peer's announcement.
func TestAnnounceOnceCountsPeersNotSelf(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	meas := [32]byte{0x5a}

	cert := testServerCert(t)
	serverCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	clientCfg := &tls.Config{InsecureSkipVerify: true} // peer verification is the callbacks' part in this test, see testServerCert

	mkNode := func(id string) (*Announcer, string) {
		boot := &Boot{Peers: ratls.NewPeerTable()}
		boot.identity.Store(&ratls.Identity{Measurement: meas})
		srv, err := wstransport.NewServer("127.0.0.1:0", "", serverCfg, clientCfg,
			func(remote string, _ *tls.ConnectionState) {
				boot.Peers.Set(remote, meas)
			})
		if err != nil {
			t.Fatal(err)
		}
		srv.SetDialPeerCallback(func(addr string, _ *tls.ConnectionState) {
			boot.Peers.Set(addr, meas)
		})
		layer := srv.Layer("/formation")
		addr := layer.Addr().String()
		a := NewAnnouncer(boot, layer, id, addr)
		go a.Serve(ctx)
		go func() { _ = srv.Serve() }()
		t.Cleanup(func() { _ = srv.Close() })
		return a, addr
	}

	self, selfAddr := mkNode("node-self")
	_, peerAddr := mkNode("node-peer")

	self.AnnounceOnce(ctx, []string{selfAddr, peerAddr}, 5*time.Second)
	seen := self.Seen()
	if len(seen) != 1 || seen[0].ID != "node-peer" || seen[0].Addr != peerAddr {
		t.Fatalf("seen = %v, want exactly the peer's announcement (the own address was dialed and its announcement not counted)", seen)
	}
}

// Without a contract follower there is no contract list to
// adopt: the locally configured list is the node list in force.
func TestBootNodesWithoutContractFollowerReturnsLocalList(t *testing.T) {
	local := []string{"local-db1:4002"}
	b := &Boot{localNodes: local}
	got := b.Nodes()
	if len(got) != 1 || got[0] != local[0] {
		t.Fatalf("Boot.Nodes without a follower = %+v, want the local list %+v", got, local)
	}
}

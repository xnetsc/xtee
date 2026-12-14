package clock

import (
	"context"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fakeNTPServer is an SNTP server on 127.0.0.1 whose clock is the
// system clock plus a settable offset. The listener is opened with
// SO_REUSEPORT and every reply is sent through a connected UDP
// socket bound to the same local address, so the reply carries the
// server's own address and port as its source.
type fakeNTPServer struct {
	conn   *net.UDPConn
	mu     sync.Mutex
	offset time.Duration
	mutate func(resp []byte)
}

func reusePortControl(network, address string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	})
	if err != nil {
		return err
	}
	return serr
}

func startFakeNTPServer(t *testing.T, offset time.Duration) *fakeNTPServer {
	t.Helper()
	return startFakeNTPServerAt(t, "127.0.0.1:0", offset)
}

// startFakeNTPServerAt is startFakeNTPServer bound to a specific
// address, for tests that kill a server and later revive one at
// the same address (the listener uses SO_REUSEPORT, so the
// replacement binds while the dead socket's address is still
// draining).
func startFakeNTPServerAt(t *testing.T, addr string, offset time.Duration) *fakeNTPServer {
	t.Helper()
	lc := net.ListenConfig{Control: reusePortControl}
	pc, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeNTPServer{conn: pc.(*net.UDPConn), offset: offset}
	go s.serve()
	t.Cleanup(func() { s.conn.Close() })
	return s
}

func (s *fakeNTPServer) addr() string { return s.conn.LocalAddr().String() }

func (s *fakeNTPServer) setOffset(d time.Duration) {
	s.mu.Lock()
	s.offset = d
	s.mu.Unlock()
}

// setMutate installs a response mutation applied to every reply
// after it is built, for tests that need a malformed or forged
// response.
func (s *fakeNTPServer) setMutate(fn func(resp []byte)) {
	s.mu.Lock()
	s.mutate = fn
	s.mu.Unlock()
}

func (s *fakeNTPServer) now() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Add(s.offset)
}

func (s *fakeNTPServer) serve() {
	buf := make([]byte, 512)
	for {
		n, addr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < ntpPacketSize {
			continue
		}
		req := buf[:n]
		var resp [ntpPacketSize]byte
		resp[0] = 0x24 // LI 0, version 4, server mode 4
		resp[1] = 1    // stratum 1
		copy(resp[24:32], req[40:48])
		putNTPTimestamp(resp[32:40], s.now())
		putNTPTimestamp(resp[40:48], s.now())
		s.mu.Lock()
		mutate := s.mutate
		s.mu.Unlock()
		if mutate != nil {
			mutate(resp[:])
		}
		d := &net.Dialer{LocalAddr: s.conn.LocalAddr(), Control: reusePortControl}
		rc, err := d.Dial("udp", addr.String())
		if err != nil {
			continue
		}
		_, _ = rc.Write(resp[:])
		rc.Close()
	}
}

// TestQueryServerResponseBinding: a response is accepted only
// when it is bound to the request that was sent — its originate
// timestamp echoes the request's (nonce-randomised) transmit
// timestamp — and only when the server presents itself as
// synchronised: leap indicator 3, a stratum outside 1..15, or a
// version other than the request's each discard the response.
// Without the binding, a single forged response that wins the
// race against the real server sets the adopted offset outright.
func TestQueryServerResponseBinding(t *testing.T) {
	// Control: an unmutated response is accepted.
	s := startFakeNTPServer(t, 0)
	if _, err := queryServer(s.addr(), 2*time.Second); err != nil {
		t.Fatalf("well-formed response rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(resp []byte)
		want   string
	}{
		{"wrong originate timestamp", func(resp []byte) { resp[24] ^= 0xff }, "does not echo"},
		{"stratum 16", func(resp []byte) { resp[1] = 16 }, "stratum 16"},
		{"leap indicator 3", func(resp []byte) { resp[0] |= 0xC0 }, "leap indicator 3"},
		{"version 3", func(resp []byte) { resp[0] = 0x1C }, "version 3"},
	}
	for _, tc := range cases {
		s := startFakeNTPServer(t, 0)
		s.setMutate(tc.mutate)
		if _, err := queryServer(s.addr(), 2*time.Second); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: expected rejection mentioning %q, got %v", tc.name, tc.want, err)
		}
	}
}

// closedAddr returns a 127.0.0.1 UDP address where nothing listens.
func closedAddr(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	addr := conn.LocalAddr().String()
	conn.Close()
	return addr
}

func TestSyncMedianOfThree(t *testing.T) {
	a := startFakeNTPServer(t, 0)
	b := startFakeNTPServer(t, 2*time.Second)
	c := startFakeNTPServer(t, 100*time.Second)
	clk := New([]string{a.addr(), b.addr(), c.addr()}, nil)
	if err := clk.Sync(); err != nil {
		t.Fatal(err)
	}
	// The median of 0s, +2s and +100s is +2s: the wild server must
	// not move the clock.
	got := clk.Now().Sub(time.Now())
	if got < 1500*time.Millisecond || got > 2500*time.Millisecond {
		t.Fatalf("coordinated offset = %v, want about +2s", got)
	}
}

func TestSyncMeanOfTwo(t *testing.T) {
	a := startFakeNTPServer(t, 0)
	b := startFakeNTPServer(t, 2*time.Second)
	clk := New([]string{a.addr(), b.addr()}, nil)
	if err := clk.Sync(); err != nil {
		t.Fatal(err)
	}
	// For two successes the adopted offset is their mean, +1s.
	got := clk.Now().Sub(time.Now())
	if got < 500*time.Millisecond || got > 1500*time.Millisecond {
		t.Fatalf("coordinated offset = %v, want about +1s", got)
	}
}

func TestSyncAllServersFail(t *testing.T) {
	clk := New([]string{closedAddr(t), closedAddr(t)}, nil)
	clk.queryTimeout = 300 * time.Millisecond
	err := clk.Sync()
	if err == nil {
		t.Fatal("Sync with all servers unreachable succeeded, want error")
	}
	if !strings.Contains(err.Error(), "all 2 configured NTP servers failed") {
		t.Fatalf("error does not name the failure: %v", err)
	}
}

// TestInitialized: with no servers configured the startup
// system-time anchor is adopted from construction; with servers
// configured the clock is uninitialised until a sync succeeds, and
// a failed sync does not initialise it.
func TestInitialized(t *testing.T) {
	if clk := New(nil, nil); !clk.Initialized() {
		t.Fatal("clock with no servers must be initialised from construction")
	}

	clk := New([]string{closedAddr(t)}, nil)
	clk.queryTimeout = 300 * time.Millisecond
	if clk.Initialized() {
		t.Fatal("clock with servers must start uninitialised")
	}
	if err := clk.Sync(); err == nil {
		t.Fatal("Sync against a dead server succeeded, want error")
	}
	if clk.Initialized() {
		t.Fatal("a failed sync must not initialise the clock")
	}

	s := startFakeNTPServer(t, 0)
	clk2 := New([]string{s.addr()}, nil)
	if clk2.Initialized() {
		t.Fatal("clock with servers must start uninitialised")
	}
	if err := clk2.Sync(); err != nil {
		t.Fatal(err)
	}
	if !clk2.Initialized() {
		t.Fatal("a successful sync must initialise the clock")
	}
}

// TestReinitialize: replacing the server set re-runs
// initialisation. A working new set re-anchors the clock and the
// initialised state returns; a new set whose servers all fail
// returns the sync error and leaves the clock uninitialised (the
// gate stays closed, exactly as before the first synchronisation);
// an empty set returns the clock to its no-server mode.
func TestReinitialize(t *testing.T) {
	a := startFakeNTPServer(t, 0)
	b := startFakeNTPServer(t, 2*time.Second)
	clk := New([]string{a.addr()}, nil)
	clk.queryTimeout = 300 * time.Millisecond
	if err := clk.Sync(); err != nil {
		t.Fatal(err)
	}
	if !clk.Initialized() {
		t.Fatal("clock must be initialised after the first sync")
	}

	if err := clk.Reinitialize([]string{b.addr()}); err != nil {
		t.Fatalf("Reinitialize to a working set: %v", err)
	}
	if !clk.Initialized() {
		t.Fatal("a successful re-initialisation must initialise the clock again")
	}
	if got := clk.Servers(); len(got) != 1 || got[0] != b.addr() {
		t.Fatalf("Servers = %v, want the replacement set", got)
	}
	if d := clk.Now().Sub(time.Now()); d < 1500*time.Millisecond || d > 2500*time.Millisecond {
		t.Fatalf("coordinated offset after re-initialisation = %v, want about +2s (the new set's offset)", d)
	}

	err := clk.Reinitialize([]string{closedAddr(t)})
	if err == nil {
		t.Fatal("Reinitialize to an unreachable set succeeded, want error")
	}
	if !strings.Contains(err.Error(), "configured NTP servers failed") {
		t.Fatalf("error does not name the NTP failure: %v", err)
	}
	if clk.Initialized() {
		t.Fatal("a failed re-initialisation must leave the clock uninitialised")
	}

	if err := clk.Reinitialize(nil); err != nil {
		t.Fatalf("Reinitialize to an empty set: %v", err)
	}
	if !clk.Initialized() {
		t.Fatal("re-initialisation to an empty set must leave the clock initialised (no-server mode)")
	}
}

func TestNowNeverMovesBackward(t *testing.T) {
	s := startFakeNTPServer(t, 10*time.Second)
	clk := New([]string{s.addr()}, nil)
	if err := clk.Sync(); err != nil {
		t.Fatal(err)
	}
	first := clk.Now()
	// A later sync adopting a much earlier wall time must not move
	// Now backward: the clamp holds at the largest returned value.
	s.setOffset(-time.Hour)
	if err := clk.Sync(); err != nil {
		t.Fatal(err)
	}
	if second := clk.Now(); second.Before(first) {
		t.Fatalf("Now moved backward: first %v, second %v", first, second)
	}
}

func TestNoServersAnchorsToSystemTime(t *testing.T) {
	clk := New(nil, nil)
	if err := clk.Sync(); err != nil {
		t.Fatal(err)
	}
	if d := clk.Now().Sub(time.Now()); d < -time.Second || d > time.Second {
		t.Fatalf("coordinated time differs from system time by %v with no servers configured", d)
	}
}

func TestWatchdogTripsOnLargeDivergence(t *testing.T) {
	fatal := make(chan error, 1)
	clk := New(nil, func(err error) { fatal <- err })
	clk.SystemNow = func() time.Time { return time.Now().Add(11 * time.Minute) }
	clk.watchdogInterval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clk.Start(ctx)
	select {
	case err := <-fatal:
		if !strings.Contains(err.Error(), "diverges") {
			t.Fatalf("fatal error does not name the divergence: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watchdog did not invoke onFatal for an 11 minute divergence")
	}
}

func TestWatchdogIgnoresSmallDivergence(t *testing.T) {
	fatal := make(chan error, 1)
	clk := New(nil, func(err error) { fatal <- err })
	clk.SystemNow = func() time.Time { return time.Now().Add(5 * time.Minute) }
	clk.watchdogInterval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clk.Start(ctx)
	// Drive several watchdog ticks directly as well as through the
	// ticker: within the limit, nothing may fire.
	clk.checkDivergence()
	select {
	case err := <-fatal:
		t.Fatalf("watchdog fired for a 5 minute divergence: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
}

// TestResyncFailureStallsAndRecovers: a background resync round
// that fails on every server is not fatal and never reaches
// onFatal (only the divergence watchdog is fatal). The clock
// becomes uninitialized instead — the gate closes — and a later
// retry round, once a server answers again, re-anchors it and
// the gate reopens. The retry rounds are driven directly here;
// the loop's fixed one-minute cadence between them is the
// package's syncRetryInterval, and the end-to-end runs prove it
// from log timestamps.
func TestResyncFailureStallsAndRecovers(t *testing.T) {
	s := startFakeNTPServer(t, 0)
	fatal := make(chan error, 1)
	clk := New([]string{s.addr()}, func(err error) { fatal <- err })
	clk.queryTimeout = 200 * time.Millisecond
	clk.resyncInterval = 10 * time.Millisecond
	if err := clk.Sync(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clk.Start(ctx)
	// Kill the only server: the next resync round fails on every
	// server. The clock must stall (uninitialized), not die.
	addr := s.addr()
	s.conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for clk.Initialized() {
		if time.Now().After(deadline) {
			t.Fatal("clock stayed initialized after its only server died")
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case err := <-fatal:
		t.Fatalf("resync failure invoked onFatal: %v", err)
	default:
	}
	// A retry round while the server is still down fails and
	// changes nothing.
	clk.retryRound(ctx)
	if clk.Initialized() {
		t.Fatal("a retry round against a dead server initialised the clock")
	}
	select {
	case err := <-fatal:
		t.Fatalf("failed retry round invoked onFatal: %v", err)
	default:
	}
	// The server returns, at a new offset: the next retry round
	// recovers the clock onto it.
	startFakeNTPServerAt(t, addr, 5*time.Second)
	clk.retryRound(ctx)
	if !clk.Initialized() {
		t.Fatal("the retry round did not recover the clock once a server answered")
	}
	if d := clk.Now().Sub(time.Now()); d < 4500*time.Millisecond || d > 5500*time.Millisecond {
		t.Fatalf("coordinated offset after recovery = %v, want about +5s (the revived server's offset)", d)
	}
	select {
	case err := <-fatal:
		t.Fatalf("recovery invoked onFatal: %v", err)
	default:
	}
}

// TestRetryRoundAdoptsListerList: while the clock is stalled, a
// retry round first consults the server lister. A lister that
// has no fresh read (ok false) leaves the round trying the list
// already in force; a lister returning a different list makes
// the round adopt it, so a configuration update naming reachable
// servers ends the stall on that round.
func TestRetryRoundAdoptsListerList(t *testing.T) {
	dead := closedAddr(t)
	clk := New([]string{dead}, nil)
	clk.queryTimeout = 200 * time.Millisecond
	if err := clk.Sync(); err == nil {
		t.Fatal("Sync against a dead server succeeded, want error")
	}

	clk.ServerLister = func(ctx context.Context) ([]string, bool) { return nil, false }
	clk.retryRound(context.Background())
	if clk.Initialized() {
		t.Fatal("a round with no fresh list initialised the clock")
	}
	if got := clk.Servers(); len(got) != 1 || got[0] != dead {
		t.Fatalf("Servers = %v, want the list already in force (%s)", got, dead)
	}

	good := startFakeNTPServer(t, 2*time.Second)
	clk.ServerLister = func(ctx context.Context) ([]string, bool) { return []string{good.addr()}, true }
	clk.retryRound(context.Background())
	if got := clk.Servers(); len(got) != 1 || got[0] != good.addr() {
		t.Fatalf("Servers = %v, want the lister's list (%s)", got, good.addr())
	}
	if !clk.Initialized() {
		t.Fatal("the round that adopted a working list did not initialise the clock")
	}
	if d := clk.Now().Sub(time.Now()); d < 1500*time.Millisecond || d > 2500*time.Millisecond {
		t.Fatalf("coordinated offset after adoption = %v, want about +2s (the adopted list's offset)", d)
	}
}

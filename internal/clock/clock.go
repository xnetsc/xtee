// Package clock provides the coordinated clock the node's
// programs use
// for every absolute-time decision: session expiry, token expiry,
// certificate validity windows, and every other expiry judgement.
//
// The clock is disciplined by NTP servers given in configuration
// (see the registry configuration keys and the bootstrap parameters
// in internal/ratlsboot). At a sync, every configured server is
// queried and the adopted offset is the median of the successful
// answers, so one wrong or slow server cannot move the clock.
//
// Internally the clock keeps an anchor: an adopted wall time paired
// with a monotonic reading. Now returns the anchor wall time plus
// the monotonic time elapsed since the anchor. After the initial
// anchor, Now never reads the system wall clock, so a later change
// of the system time cannot disturb the process's time logic. Now
// also never moves backward: it never returns a value below the
// largest value it has already returned.
//
// Failure rules: if servers are configured and a sync round (the
// initial one, a re-initialisation, or a background resync) fails
// on every server, nobody exits over it. The clock is (or becomes)
// uninitialized, so every consumer gating on Initialized refuses
// work, and the failure is retried every syncRetryInterval until
// a round succeeds: at startup the caller's gate loop retries,
// and at run time this package's background loop retries, each
// round first re-reading the freshest server list through the
// ServerLister hook when one is wired. Only a divergence watchdog
// trip is fatal: it compares the system wall clock against the
// coordinated clock once a minute, and a difference over
// MaxDivergence invokes the onFatal callback the clock was built
// with, which the services wire to a fatal log and exit. If no
// servers are configured, the clock anchors once to the system
// time at startup and runs on monotonic progression alone: no
// network traffic and no sync failure path.
package clock

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// MaxDivergence is the largest tolerated absolute difference
// between the system wall clock and the coordinated clock. The
// divergence watchdog treats a larger difference as fatal.
const MaxDivergence = 10 * time.Minute

const (
	// defaultQueryTimeout bounds each single NTP query.
	defaultQueryTimeout = 3 * time.Second
	// defaultResyncInterval is how often the background loop
	// re-synchronises against the configured servers.
	defaultResyncInterval = 5 * time.Minute
	// defaultWatchdogInterval is how often the background loop
	// compares the system wall clock against the coordinated one.
	defaultWatchdogInterval = time.Minute
	// syncRetryInterval is the fixed delay between rounds while
	// the clock is uninitialized after a failed synchronisation:
	// the background loop retries every syncRetryInterval until
	// a round succeeds. It is a fixed property of the clock
	// gate, not configuration, and nothing tunes it.
	syncRetryInterval = time.Minute

	ntpPacketSize  = 48
	ntpEpochOffset = 2208988800 // seconds from 1900-01-01 to 1970-01-01
)

// Clock is a coordinated clock. The zero value is not usable; build
// one with New.
type Clock struct {
	servers []string
	onFatal func(error)

	// SystemNow returns the system wall-clock time. It is read
	// only by the divergence watchdog (and for the one-time anchor
	// when no servers are configured); Now never consults it after
	// anchoring. It defaults to time.Now.
	SystemNow func() time.Time

	// ServerLister, when set, is consulted at the start of every
	// background retry round while the clock is uninitialized:
	// it returns the server list the round must try and true
	// when it has one (an adopted empty list is a real answer:
	// the configuration now names no NTP servers), or false when
	// the re-read failed, in which case the round proceeds with
	// the list already in force. The services wire it to a fresh
	// read of the contract configuration through the follower's
	// adoption path, so a configuration update naming reachable
	// servers reaches a stalled clock on its next round instead
	// of the clock retrying a stale list forever.
	ServerLister func(ctx context.Context) ([]string, bool)

	queryTimeout     time.Duration
	resyncInterval   time.Duration
	watchdogInterval time.Duration

	mu          sync.Mutex
	anchorWall  time.Time // adopted wall time at the anchor
	anchorMono  time.Time // monotonic reading taken at the same instant
	maxSeen     time.Time // largest value Now has ever returned
	initialized bool      // an anchor has been adopted (see Initialized)
	everSynced  bool      // a synchronisation round has succeeded at least once
}

// New builds a Clock for the given NTP server addresses (host or
// host:port; the default NTP port 123 is filled in when no port is
// present; hostnames are allowed). The clock starts out anchored to
// the system time; call Sync to discipline it against the servers
// and Start to keep it disciplined. onFatal, when non-nil, is
// invoked only when the divergence watchdog trips; it is expected
// to stop the process. A synchronisation round that fails on every
// configured server is never passed to onFatal: it leaves the
// clock uninitialized and is retried (see the package's failure
// rules).
func New(servers []string, onFatal func(error)) *Clock {
	c := &Clock{
		servers:          append([]string(nil), servers...),
		onFatal:          onFatal,
		SystemNow:        time.Now,
		queryTimeout:     defaultQueryTimeout,
		resyncInterval:   defaultResyncInterval,
		watchdogInterval: defaultWatchdogInterval,
	}
	mono := time.Now()
	c.anchorWall = mono.Round(0) // strip the monotonic reading
	c.anchorMono = mono
	c.maxSeen = c.anchorWall
	// With no servers configured, the startup system-time anchor is
	// the adopted anchor. With servers configured, the anchor is
	// provisional until a synchronisation round succeeds.
	c.initialized = len(c.servers) == 0
	return c
}

// Initialized reports whether the clock has adopted an anchor:
// with servers configured, a synchronisation round has succeeded;
// with none, the startup system-time anchor stands adopted from
// construction. Callers that must not act on undisciplined time
// (the app gateway is one) gate on this.
func (c *Clock) Initialized() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.initialized
}

// Servers returns the configured NTP server addresses.
func (c *Clock) Servers() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.servers...)
}

// Reinitialize re-runs the clock's initialisation against a new
// server set, with the same semantics as the initial
// synchronisation at startup: while the re-sync runs, the clock
// is uninitialized again (Initialized reports false, exactly as
// before the first synchronisation, so every consumer gating on
// it refuses work the same way), and on success the clock
// re-anchors to the new set's median offset and Initialized
// reports true again. An empty set re-adopts the current anchor
// with no network discipline, as at construction with no servers.
// When the new set is non-empty and every server fails,
// Reinitialize returns the sync error and the clock stays
// uninitialized; nobody exits over it: the background loop keeps
// retrying until a round succeeds (see the package's failure
// rules), and the caller only logs the failure.
func (c *Clock) Reinitialize(servers []string) error {
	c.mu.Lock()
	c.servers = append([]string(nil), servers...)
	flipped := false
	if len(c.servers) > 0 {
		flipped = c.initialized
		c.initialized = false
	} else {
		c.initialized = true
	}
	c.mu.Unlock()
	if flipped {
		log.Printf("gate clock: reinitialising against a new server list (%s); clock gate closed until it synchronises", strings.Join(servers, ", "))
	}
	return c.Sync()
}

// Now returns the current coordinated time: the anchored wall time
// plus the monotonic time elapsed since the anchor, clamped so it
// never moves backward.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.anchorWall.Add(time.Since(c.anchorMono))
	if t.Before(c.maxSeen) {
		return c.maxSeen
	}
	c.maxSeen = t
	return t
}

func (c *Clock) setAnchor(wall, mono time.Time) {
	c.mu.Lock()
	c.anchorWall = wall.Round(0)
	c.anchorMono = mono
	c.initialized = true
	c.everSynced = true
	c.mu.Unlock()
}

// Sync runs one synchronisation round against the configured
// servers and re-anchors the clock to the median offset of the
// successful answers. With no servers configured it is a no-op:
// the clock keeps the system-time anchor it started with. When
// servers are configured and every one of them fails, Sync returns
// an error naming the servers; the error is never fatal anywhere:
// the startup gate and the background loop each retry it until a
// round succeeds (see the package's failure rules).
func (c *Clock) Sync() error {
	c.mu.Lock()
	servers := append([]string(nil), c.servers...)
	c.mu.Unlock()
	if len(servers) == 0 {
		return nil
	}
	type result struct {
		off time.Duration
		err error
	}
	results := make(chan result, len(servers))
	for _, addr := range servers {
		go func(addr string) {
			off, err := queryServer(addr, c.queryTimeout)
			results <- result{off, err}
		}(addr)
	}
	var offsets []time.Duration
	var lastErr error
	for range servers {
		r := <-results
		if r.err != nil {
			lastErr = r.err
			continue
		}
		offsets = append(offsets, r.off)
	}
	if len(offsets) == 0 {
		return fmt.Errorf("all %d configured NTP servers failed (%s): %w",
			len(servers), strings.Join(servers, ", "), lastErr)
	}
	offset := median(offsets)
	mono := time.Now()
	wasInitialized := c.Initialized()
	c.mu.Lock()
	firstSync := !c.everSynced
	c.mu.Unlock()
	prevNow := c.Now()
	newNow := mono.Add(offset)
	c.setAnchor(newNow, mono)
	// The correction is part of the log's own record: this line is
	// stamped with the newly adopted coordinated time, so the
	// first synchronisation's line is the boundary between the
	// log's uncorrected segment and its coordinated one. A
	// re-synchronisation after a re-initialisation logs its own
	// form (the segment before it was coordinated under the old
	// anchor, not uncorrected), and a routine re-anchor logs
	// whenever the anchor actually moves by a whole millisecond
	// or more.
	delta := newNow.Sub(prevNow)
	switch {
	case firstSync:
		log.Printf("clock: coordinated time corrected by %+dms; log timestamps before this line are uncorrected system time, from this line they are coordinated time", delta.Milliseconds())
	case !wasInitialized:
		log.Printf("clock: coordinated time corrected by %+dms; the clock is synchronised again after re-initialisation", delta.Milliseconds())
	case delta.Milliseconds() != 0:
		log.Printf("clock: coordinated time corrected by %+dms", delta.Milliseconds())
	}
	return nil
}

// ProbeServers reports whether at least one of the given NTP
// servers answers a real query. It is the usability check for a
// candidate server list that has not been adopted yet: a list
// on which a synchronisation round would fail on every server
// is reported dead, with an error naming the servers, exactly
// as a failed Sync round names them. Probing never disciplines
// any clock; it only asks the question.
func ProbeServers(servers []string) error {
	if len(servers) == 0 {
		return fmt.Errorf("no NTP servers to probe")
	}
	results := make(chan error, len(servers))
	for _, addr := range servers {
		go func(addr string) {
			_, err := queryServer(addr, defaultQueryTimeout)
			results <- err
		}(addr)
	}
	var lastErr error
	for range servers {
		if err := <-results; err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	return fmt.Errorf("all %d probed NTP servers failed (%s): %w",
		len(servers), strings.Join(servers, ", "), lastErr)
}

// Start launches the background loops and returns immediately: a
// resync every resync interval (only when servers are configured),
// the divergence watchdog every watchdog interval, and, while the
// clock is uninitialized with servers configured, a recovery
// retry every syncRetryInterval. The loops run until ctx is done
// or the divergence watchdog invokes onFatal. Call Start once.
func (c *Clock) Start(ctx context.Context) {
	go c.run(ctx)
}

func (c *Clock) run(ctx context.Context) {
	watch := time.NewTicker(c.watchdogInterval)
	defer watch.Stop()
	// The resync ticker runs unconditionally: the server set can
	// be replaced by Reinitialize after Start, in either direction
	// (a clock built with no servers can gain a set, and a
	// disciplined clock can lose it), and the loop must follow the
	// set currently in force.
	resync := time.NewTicker(c.resyncInterval)
	defer resync.Stop()
	retry := time.NewTicker(syncRetryInterval)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-watch.C:
			c.checkDivergence()
		case <-resync.C:
			// While the clock is uninitialized the retry loop
			// owns recovery; a periodic resync here would only
			// duplicate its rounds.
			if !c.Initialized() || len(c.Servers()) == 0 {
				continue
			}
			if err := c.Sync(); err != nil {
				c.setUninitialized()
				log.Printf("gate clock: background synchronisation failed: %v; clock gate closed, retrying every %s", err, syncRetryInterval)
			}
		case <-retry.C:
			if c.Initialized() || len(c.Servers()) == 0 {
				continue
			}
			c.retryRound(ctx)
		}
	}
}

// setUninitialized marks the clock uninitialized without touching
// its anchor: Now keeps progressing from the last adopted anchor,
// but every consumer gating on Initialized refuses work until a
// synchronisation round succeeds again.
func (c *Clock) setUninitialized() {
	c.mu.Lock()
	c.initialized = false
	c.mu.Unlock()
}

// retryRound runs one recovery round while the clock is
// uninitialized: it first consults the server lister (when wired)
// for the freshest server list, adopting a changed list, then
// attempts a synchronisation. A failed round is logged and the
// loop retries after syncRetryInterval; a successful round
// re-anchors the clock (Sync does) and is logged as the recovery,
// so a stall is visible in the log from its first failed round to
// the round that ends it.
func (c *Clock) retryRound(ctx context.Context) {
	if c.ServerLister != nil {
		if list, ok := c.ServerLister(ctx); ok {
			c.mu.Lock()
			changed := !slices.Equal(list, c.servers)
			if changed {
				c.servers = append([]string(nil), list...)
				// An adopted empty list is the configuration
				// saying "no NTP servers": the clock returns
				// to its no-server mode, initialized on the
				// current anchor, exactly as Reinitialize
				// with an empty set leaves it.
				c.initialized = len(list) == 0
			}
			c.mu.Unlock()
			if changed {
				if len(list) == 0 {
					log.Printf("gate clock: NTP server list updated from the contract: the contract now configures no NTP servers")
				} else {
					log.Printf("gate clock: NTP server list updated from the contract: now %s", strings.Join(list, ", "))
				}
			}
		}
	}
	if err := c.Sync(); err != nil {
		log.Printf("gate clock: synchronisation retry failed: %v; retrying in %s", err, syncRetryInterval)
		return
	}
	log.Printf("gate clock: synchronisation retry succeeded; clock gate open, resuming")
}

// checkDivergence compares the system wall clock against the
// coordinated clock and invokes onFatal when the absolute
// difference exceeds MaxDivergence.
func (c *Clock) checkDivergence() {
	sys := c.SystemNow()
	coord := c.Now()
	diff := sys.Sub(coord)
	if diff < 0 {
		diff = -diff
	}
	if diff > MaxDivergence {
		c.fatal(fmt.Errorf("system clock diverges from the coordinated clock by %s, over the %s limit (system time %s, coordinated time %s)",
			diff.Round(time.Second), MaxDivergence,
			sys.UTC().Format(time.RFC3339), coord.UTC().Format(time.RFC3339)))
	}
}

func (c *Clock) fatal(err error) {
	if c.onFatal != nil {
		c.onFatal(err)
	}
}

// median returns the median of the given offsets. For an even
// number of values it is the mean of the two middle values.
func median(offsets []time.Duration) time.Duration {
	s := append([]time.Duration(nil), offsets...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// queryServer runs one SNTP exchange (RFC 5905) against addr and
// returns the server's clock offset relative to the local system
// clock: a positive offset means the server is ahead.
func queryServer(addr string, timeout time.Duration) (time.Duration, error) {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "123")
	}
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return 0, err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return 0, err
	}

	var req [ntpPacketSize]byte
	req[0] = 0x23 // LI 0, version 4, client mode 3
	t1 := time.Now()
	putNTPTimestamp(req[40:48], t1)
	// The transmit timestamp doubles as the exchange's nonce:
	// its low bits are randomised before sending (a sub-20µs
	// perturbation, immaterial to the offset), and the response
	// is accepted only if its originate timestamp echoes them
	// exactly. Without the binding, any forged or replayed
	// response that wins the race against the real server sets
	// the adopted offset outright.
	var nonce [2]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return 0, fmt.Errorf("randomise NTP transmit timestamp: %w", err)
	}
	copy(req[46:48], nonce[:])
	sentTx := append([]byte(nil), req[40:48]...)
	if _, err := conn.Write(req[:]); err != nil {
		return 0, err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	t4 := time.Now()
	if err != nil {
		return 0, err
	}
	if n < ntpPacketSize {
		return 0, fmt.Errorf("short NTP response from %s: %d bytes", addr, n)
	}
	resp := buf[:ntpPacketSize]
	if li := resp[0] >> 6; li == 3 {
		return 0, fmt.Errorf("NTP server %s reports leap indicator 3 (unsynchronised)", addr)
	}
	if version := (resp[0] >> 3) & 0x07; version != 4 {
		return 0, fmt.Errorf("NTP server %s answered with version %d, want 4", addr, version)
	}
	if mode := resp[0] & 0x07; mode != 4 && mode != 5 {
		return 0, fmt.Errorf("unexpected NTP mode %d from %s", mode, addr)
	}
	if resp[1] == 0 || resp[1] > 15 {
		return 0, fmt.Errorf("NTP server %s reports stratum %d (unsynchronised)", addr, resp[1])
	}
	if !bytes.Equal(resp[24:32], sentTx) {
		return 0, fmt.Errorf("NTP response from %s does not echo the request's transmit timestamp; discarding it", addr)
	}
	t2 := parseNTPTimestamp(resp[32:40]) // server receive time
	t3 := parseNTPTimestamp(resp[40:48]) // server transmit time
	if t3.Unix() == -ntpEpochOffset {
		return 0, fmt.Errorf("NTP server %s sent a zero transmit timestamp", addr)
	}
	// Standard offset formula: the average of the two one-way
	// offset estimates, which cancels the round-trip delay.
	return (t2.Sub(t1) + t3.Sub(t4)) / 2, nil
}

func putNTPTimestamp(b []byte, t time.Time) {
	binary.BigEndian.PutUint32(b[0:4], uint32(t.Unix()+ntpEpochOffset))
	binary.BigEndian.PutUint32(b[4:8], uint32((uint64(t.Nanosecond())<<32)/uint64(time.Second)))
}

func parseNTPTimestamp(b []byte) time.Time {
	sec := binary.BigEndian.Uint32(b[0:4])
	frac := binary.BigEndian.Uint32(b[4:8])
	nsec := int64((uint64(frac) * uint64(time.Second)) >> 32)
	return time.Unix(int64(sec)-ntpEpochOffset, nsec).UTC()
}

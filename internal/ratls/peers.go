package ratls

import (
	"crypto/tls"
	"net"
	"sync"
	"time"
)

// PeerRecordMaxAge bounds how long a recorded peer measurement
// is trusted. Records are refreshed by every verified connection
// (accepted or dialed), so a live peer's record never ages; a
// record older than the bound is treated as absent, because the
// address may have been reassigned to a different node since it
// was recorded.
const PeerRecordMaxAge = 5 * time.Minute

type peerRecord struct {
	measurement [32]byte
	at          time.Time
}

// PeerTable records the verified measurement of each accepted
// connection, keyed by remote address. The TLS configuration gates
// connections; the table exists so that later decisions which depend
// on who is on a connection (for example, the suffrage of a joining
// node) can be made by the code handling that connection.
type PeerTable struct {
	mu  sync.RWMutex
	m   map[string]peerRecord
	now func() time.Time
}

// NewPeerTable returns an empty PeerTable.
func NewPeerTable() *PeerTable {
	return &PeerTable{m: make(map[string]peerRecord), now: time.Now}
}

// Set records the measurement for a remote address.
func (t *PeerTable) Set(addr string, measurement [32]byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.m[addr] = peerRecord{measurement: measurement, at: t.now()}
}

// Get returns the recorded measurement for a remote address. A
// record older than PeerRecordMaxAge is treated as absent (and
// dropped).
func (t *PeerTable) Get(addr string) ([32]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r, ok := t.m[addr]
	if !ok {
		return [32]byte{}, false
	}
	if t.now().Sub(r.at) > PeerRecordMaxAge {
		delete(t.m, addr)
		return [32]byte{}, false
	}
	return r.measurement, true
}

// Callback returns a function suitable for reporting accepted TLS
// connections, for example from tcp.NewTLSMuxWithConfig. The peer's
// measurement is extracted from its (already verified) certificate
// and recorded in the table.
func (t *PeerTable) Callback(v *Verifier) func(net.Addr, tls.ConnectionState) {
	return func(addr net.Addr, state tls.ConnectionState) {
		if len(state.PeerCertificates) == 0 {
			return
		}
		if m, err := v.VerifyLeaf(state.PeerCertificates[0]); err == nil {
			t.Set(addr.String(), m)
		}
	}
}

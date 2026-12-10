package ratls

import (
	"crypto/tls"
	"net"
	"sync"
)

// PeerTable records the verified measurement of each accepted
// connection, keyed by remote address. The TLS configuration gates
// connections; the table exists so that later decisions which depend
// on who is on a connection (for example, the suffrage of a joining
// node) can be made by the code handling that connection.
type PeerTable struct {
	mu sync.RWMutex
	m  map[string][32]byte
}

// NewPeerTable returns an empty PeerTable.
func NewPeerTable() *PeerTable {
	return &PeerTable{m: make(map[string][32]byte)}
}

// Set records the measurement for a remote address.
func (t *PeerTable) Set(addr string, measurement [32]byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.m[addr] = measurement
}

// Get returns the recorded measurement for a remote address.
func (t *PeerTable) Get(addr string) ([32]byte, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	m, ok := t.m[addr]
	return m, ok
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

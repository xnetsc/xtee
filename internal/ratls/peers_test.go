package ratls

import (
	"testing"
	"time"
)

// TestPeerRecordExpiry: a peer record is trusted only within
// PeerRecordMaxAge of the verified connection that produced it;
// an older record is treated as absent, because the address may
// have been reassigned to a different node since.
func TestPeerRecordExpiry(t *testing.T) {
	tab := NewPeerTable()
	now := time.Now()
	tab.now = func() time.Time { return now }
	m := [32]byte{9}
	tab.Set("10.0.0.1:4002", m)
	if got, ok := tab.Get("10.0.0.1:4002"); !ok || got != m {
		t.Fatalf("fresh record = (%x, %v), want (%x, true)", got, ok, m)
	}
	now = now.Add(PeerRecordMaxAge + time.Second)
	if _, ok := tab.Get("10.0.0.1:4002"); ok {
		t.Fatal("expired peer record was served")
	}
	// A refreshed record is live again.
	tab.Set("10.0.0.1:4002", m)
	if _, ok := tab.Get("10.0.0.1:4002"); !ok {
		t.Fatal("refreshed peer record not served")
	}
}

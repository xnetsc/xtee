package wstransport

import "testing"

// TestLayerReportsAdvertisedAddress pins the Raft identity
// rule: a Layer must report the node's advertised address
// as its local address, because the Raft transport takes
// the node's own server address from it. Reporting the
// wildcard listener address instead records the wildcard
// in the Raft configuration, and a peer resolving the
// leader to it dials itself (write forwarding from a
// follower then fails with a permanent "not leader").
func TestLayerReportsAdvertisedAddress(t *testing.T) {
	s, err := NewServer("127.0.0.1:0", "ratls-node1:4002", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := s.Layer("/raft").Addr().String(); got != "ratls-node1:4002" {
		t.Fatalf("layer address = %q, want the advertised address", got)
	}
	if got := s.Layer("/cluster").Addr().String(); got != "ratls-node1:4002" {
		t.Fatalf("cluster layer address = %q, want the advertised address", got)
	}
	// The listening address is unchanged: the server still
	// binds the requested listen address.
	if got := s.Addr().String(); got == "ratls-node1:4002" {
		t.Fatal("server listen address must not be the advertised address")
	}

	// With no advertised address, the layer falls back to
	// the listener address.
	s2, err := NewServer("127.0.0.1:0", "", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if got, want := s2.Layer("/raft").Addr().String(), s2.Addr().String(); got != want {
		t.Fatalf("layer address = %q, want listener fallback %q", got, want)
	}
}

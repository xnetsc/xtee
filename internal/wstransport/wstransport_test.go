package wstransport

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"
)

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

// flakyListener fails Accept with the queued errors, one per
// call, then returns conn. It counts its calls.
type flakyListener struct {
	mu       sync.Mutex
	failures []error
	conn     net.Conn
	calls    int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	if len(l.failures) > 0 {
		err := l.failures[0]
		l.failures = l.failures[1:]
		return nil, err
	}
	return l.conn, nil
}

func (l *flakyListener) Close() error   { return nil }
func (l *flakyListener) Addr() net.Addr { return stringAddr("flaky") }
func (l *flakyListener) callCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls
}

// acceptEACCES is the error of the field incident, in the shape
// the net package produces it: an accept OpError wrapping the
// accept4 syscall error EACCES. http.Server classifies it as
// non-temporary and would return it, ending serving.
func acceptEACCES() error {
	return &net.OpError{Op: "accept", Net: "tcp",
		Err: &os.SyscallError{Syscall: "accept4", Err: syscall.EACCES}}
}

// TestAcceptRetryListenerRetriesTransientErrors pins the fix
// for the field defect: accept errors that are not the
// closed-listener error are absorbed and retried, so one
// transient failure cannot end acceptance.
func TestAcceptRetryListenerRetriesTransientErrors(t *testing.T) {
	c1, _ := net.Pipe()
	defer c1.Close()
	fl := &flakyListener{
		failures: []error{acceptEACCES(), acceptEACCES(), acceptEACCES()},
		conn:     c1,
	}
	l := &acceptRetryListener{Listener: fl}
	conn, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept returned an error after transient failures: %v", err)
	}
	if conn != c1 {
		t.Fatal("Accept returned the wrong connection")
	}
	if got, want := fl.callCount(), 4; got != want {
		t.Fatalf("underlying Accept called %d times, want %d (3 failures + 1 success)", got, want)
	}
}

// TestAcceptRetryListenerReturnsClosedError pins the one error
// that must still end acceptance: the closed listener, which
// is how shutdown arrives. It must be returned at once, not
// retried.
func TestAcceptRetryListenerReturnsClosedError(t *testing.T) {
	closed := fmt.Errorf("accept tcp: %w", net.ErrClosed)
	fl := &flakyListener{failures: []error{closed, closed, closed}}
	l := &acceptRetryListener{Listener: fl}
	start := time.Now()
	_, err := l.Accept()
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept error = %v, want the closed-listener error", err)
	}
	if got := fl.callCount(); got != 1 {
		t.Fatalf("underlying Accept called %d times, want 1 (no retry on close)", got)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("closed error took %v to return, want an immediate return", elapsed)
	}
}

// TestAcceptRetryListenerBackoffIsBounded pins the no-spin
// property: repeated failures are paced by the bounded backoff
// schedule, so a sustained accept failure cannot become a busy
// loop. Six failures pace out at 5+10+20+40+80+160 ms.
func TestAcceptRetryListenerBackoffIsBounded(t *testing.T) {
	c1, _ := net.Pipe()
	defer c1.Close()
	fl := &flakyListener{conn: c1}
	for i := 0; i < 6; i++ {
		fl.failures = append(fl.failures, acceptEACCES())
	}
	l := &acceptRetryListener{Listener: fl}
	start := time.Now()
	if _, err := l.Accept(); err != nil {
		t.Fatalf("Accept returned an error: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 250*time.Millisecond {
		t.Fatalf("six failures absorbed in %v, want the backoff schedule to pace them (>= ~315 ms)", elapsed)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("six failures took %v, want the bounded schedule to stay well under that", elapsed)
	}
}

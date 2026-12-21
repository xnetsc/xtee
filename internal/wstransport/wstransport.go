// Package wstransport carries node-to-node traffic over WSS
// (WebSocket over TLS). Database nodes synchronise over it: pure
// TCP is hard to route in complex network environments, while WSS
// traverses proxies and load balancers like any HTTPS traffic. The
// TLS layer is the RA-TLS configuration, so a WSS connection is
// authenticated by remote attestation exactly like a raw one.
//
// One server listens on the node port and exposes one endpoint per
// logical channel ("/raft" for Raft traffic, "/cluster" for cluster
// service traffic). Each endpoint is a Layer: a net.Listener of
// accepted connections plus a Dial function, which is the shape
// both the Raft transport and the cluster client consume.
package wstransport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// stringAddr is a net.Addr carrying a plain host:port string:
// the node's advertised address, which is a name peers dial,
// not a socket the node listens on.
type stringAddr string

func (a stringAddr) Network() string { return "tcp" }
func (a stringAddr) String() string  { return string(a) }

// Server is a WSS server sharing one TLS listener across endpoints.
type Server struct {
	ln        net.Listener
	adv       net.Addr
	tlsCfg    *tls.Config // server side
	clientCfg *tls.Config // used by the Layers' dialers
	onPeer    func(remoteAddr string, state *tls.ConnectionState)
	mux       *http.ServeMux
	srv       *http.Server

	mu         sync.Mutex
	layers     map[string]*Layer
	onDialPeer func(address string, state *tls.ConnectionState)
}

// NewServer listens on addr (TCP) and prepares a WSS server using
// serverCfg for accepted connections and clientCfg for connections
// the Layers dial. advAddr is the node's advertised address (the
// host:port peers dial, e.g. the Raft advertised address): the
// Layers report it as their local address, because the Raft
// transport takes the node's own server address from it, exactly
// as the TCP mux layer reports the advertised address it is built
// with. Reporting the raw listener address instead (a wildcard
// bind) would record the wildcard as the node's Raft address, and
// a peer resolving the leader to that address would dial itself.
// An empty advAddr falls back to the listener address. onPeer, if
// set, is called for each upgraded connection with its remote
// address and TLS state.
func NewServer(addr string, advAddr string, serverCfg, clientCfg *tls.Config, onPeer func(string, *tls.ConnectionState)) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	adv := ln.Addr()
	if advAddr != "" {
		adv = stringAddr(advAddr)
	}
	s := &Server{
		ln:        ln,
		adv:       adv,
		tlsCfg:    serverCfg,
		clientCfg: clientCfg,
		onPeer:    onPeer,
		mux:       http.NewServeMux(),
		layers:    make(map[string]*Layer),
	}
	s.srv = &http.Server{Handler: s.mux}
	return s, nil
}

// SetDialPeerCallback installs the callback invoked for every
// connection the Layers dial, with the address that was dialed
// (the peer's advertised address, exactly as it appears in the
// Raft configuration) and the verified TLS state of the
// connection. It is the dial-side counterpart of the onPeer
// callback for accepted connections: a node that dials a peer
// learns who it is talking to under the address it dialed.
func (s *Server) SetDialPeerCallback(fn func(address string, state *tls.ConnectionState)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onDialPeer = fn
}

// Layer returns the Layer for an endpoint path, registering the
// endpoint on first use. The same Layer accepts connections and
// dials peers at the same path.
func (s *Server) Layer(path string) *Layer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l, ok := s.layers[path]; ok {
		return l
	}
	l := &Layer{
		addr:   s.adv,
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
		dialer: &Dialer{TLSConfig: s.clientCfg, Path: path, OnPeer: func(address string, state *tls.ConnectionState) {
			s.mu.Lock()
			fn := s.onDialPeer
			s.mu.Unlock()
			if fn != nil {
				fn(address, state)
			}
		}},
	}
	s.layers[path] = l
	s.mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			log.Printf("WSS transport: accepting a connection on %s from %s failed: %v", path, r.RemoteAddr, err)
			return
		}
		if s.onPeer != nil {
			s.onPeer(r.RemoteAddr, r.TLS)
		}
		nc := websocket.NetConn(context.Background(), c, websocket.MessageBinary)
		if path != "/formation" {
			// The formation channel's connections are logged by
			// the announcer itself, with the announcement's own
			// fields; the transport logs the channels that have
			// no richer narrator (Raft and cluster traffic).
			log.Printf("WSS transport: accepted a connection on %s from %s", path, r.RemoteAddr)
			nc = &loggedConn{Conn: nc, desc: fmt.Sprintf("accepted on %s from %s", path, r.RemoteAddr)}
		}
		select {
		case l.conns <- nc:
		case <-l.closed:
			_ = nc.Close()
		}
	})
	return l
}

// Serve serves WSS until Close is called.
func (s *Server) Serve() error {
	err := s.srv.Serve(tls.NewListener(&acceptRetryListener{Listener: s.ln}, s.tlsCfg))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// acceptRetryListener wraps the server's listening socket so
// that a failed accept cannot end serving. http.Server.Serve
// returns on the first accept error it classifies as
// non-temporary, closing the listener on its way out, and an
// accept error is not necessarily a property of the listener:
// a one-second episode in which every socket operation in the
// process failed with EPERM, accept included, permanently cost
// a node its listener while the process stayed healthy and
// even won an election. Accept therefore treats an error as a
// failed attempt, not a verdict on the socket: it logs the
// error and retries after a bounded backoff (the schedule
// http.Server itself uses for the errors it does retry). The
// one error Accept returns is the closed-listener error, which
// is how shutdown arrives: Close closes the socket, and a
// closed socket is the one accept failure no retry can outlive.
type acceptRetryListener struct {
	net.Listener
}

const (
	acceptRetryMinDelay = 5 * time.Millisecond
	acceptRetryMaxDelay = 1 * time.Second
)

func (l *acceptRetryListener) Accept() (net.Conn, error) {
	delay := acceptRetryMinDelay
	for {
		conn, err := l.Listener.Accept()
		if err == nil {
			return conn, nil
		}
		if errors.Is(err, net.ErrClosed) {
			return nil, err
		}
		log.Printf("WSS transport: accept failed, retrying in %v: %v", delay, err)
		time.Sleep(delay)
		delay *= 2
		if delay > acceptRetryMaxDelay {
			delay = acceptRetryMaxDelay
		}
	}
}

// Close shuts the server down.
func (s *Server) Close() error {
	s.mu.Lock()
	for _, l := range s.layers {
		l.closeOnce.Do(func() { close(l.closed) })
	}
	s.mu.Unlock()
	return s.srv.Close()
}

// Addr returns the listening address.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Layer is one WSS endpoint: a net.Listener plus a Dial function.
// It satisfies the store.Layer interface and the cluster Dialer
// interface.
type Layer struct {
	addr      net.Addr
	conns     chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
	dialer    *Dialer
}

// Accept waits for the next connection on this endpoint.
func (l *Layer) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Close closes the endpoint.
func (l *Layer) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

// Addr returns the server's listening address.
func (l *Layer) Addr() net.Addr { return l.addr }

// Dial creates a connection to the same endpoint on a peer.
func (l *Layer) Dial(address string, timeout time.Duration) (net.Conn, error) {
	return l.dialer.Dial(address, timeout)
}

// Dialer dials WSS endpoints.
type Dialer struct {
	TLSConfig *tls.Config
	Path      string
	// OnPeer, if set, is called after each successful TLS
	// handshake with the address that was dialed and the
	// connection's verified TLS state. The dial is performed
	// through a DialTLSContext so the state of the exact
	// connection that will carry the WebSocket is what is
	// reported, under the exact address that was dialed.
	OnPeer func(address string, state *tls.ConnectionState)
}

// NewDialer returns a Dialer for an endpoint path.
func NewDialer(tlsCfg *tls.Config, path string) *Dialer {
	return &Dialer{TLSConfig: tlsCfg, Path: path}
}

// Dial connects to the WSS endpoint at address (host:port) and
// returns the connection as a byte stream.
func (d *Dialer) Dial(address string, timeout time.Duration) (net.Conn, error) {
	ctx := context.Background()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	tr := &http.Transport{
		TLSHandshakeTimeout: timeout,
	}
	if d.OnPeer != nil {
		// Dial the TLS connection directly so the verified state
		// of this exact connection can be reported under the
		// dialed address before the WebSocket upgrade runs over
		// it. The handshake runs the configured verification
		// (for RA-TLS, the quote-based VerifyPeerCertificate),
		// so a state is only ever reported for a peer that
		// passed it.
		tr.DialTLSContext = func(hctx context.Context, network, _ string) (net.Conn, error) {
			var nd net.Dialer
			raw, err := nd.DialContext(hctx, network, address)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(raw, d.TLSConfig)
			if err := tc.HandshakeContext(hctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			state := tc.ConnectionState()
			d.OnPeer(address, &state)
			return tc, nil
		}
	} else {
		tr.TLSClientConfig = d.TLSConfig
	}
	hc := &http.Client{Transport: tr}
	c, _, err := websocket.Dial(ctx, "wss://"+address+d.Path, &websocket.DialOptions{
		HTTPClient: hc,
	})
	if err != nil {
		return nil, fmt.Errorf("wss dial %s%s: %w", address, d.Path, err)
	}
	nc := websocket.NetConn(context.Background(), c, websocket.MessageBinary)
	if d.Path == "/formation" {
		return nc, nil
	}
	log.Printf("WSS transport: connection established to peer %s%s", address, d.Path)
	return &loggedConn{Conn: nc, desc: fmt.Sprintf("dialed to %s%s", address, d.Path)}, nil
}

// loggedConn wraps a connection so its close is recorded exactly
// once. A disconnect is an event the log must carry, and the
// transport is the one layer that sees every connection end,
// whichever side closed it and whichever channel it carried.
// Dial failures are not logged here: every caller that dials
// with context of its own (the announcer, the peer probe, the
// join paths) logs its failures itself, with its own fields.
type loggedConn struct {
	net.Conn
	once sync.Once
	desc string
}

func (c *loggedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		log.Printf("WSS transport: connection closed (%s)", c.desc)
	})
	return err
}

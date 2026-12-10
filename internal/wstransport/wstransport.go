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
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Server is a WSS server sharing one TLS listener across endpoints.
type Server struct {
	ln        net.Listener
	tlsCfg    *tls.Config // server side
	clientCfg *tls.Config // used by the Layers' dialers
	onPeer    func(remoteAddr string, state *tls.ConnectionState)
	mux       *http.ServeMux
	srv       *http.Server

	mu     sync.Mutex
	layers map[string]*Layer
}

// NewServer listens on addr (TCP) and prepares a WSS server using
// serverCfg for accepted connections and clientCfg for connections
// the Layers dial. onPeer, if set, is called for each upgraded
// connection with its remote address and TLS state.
func NewServer(addr string, serverCfg, clientCfg *tls.Config, onPeer func(string, *tls.ConnectionState)) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &Server{
		ln:        ln,
		tlsCfg:    serverCfg,
		clientCfg: clientCfg,
		onPeer:    onPeer,
		mux:       http.NewServeMux(),
		layers:    make(map[string]*Layer),
	}
	s.srv = &http.Server{Handler: s.mux}
	return s, nil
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
		addr:   s.ln.Addr(),
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
		dialer: &Dialer{TLSConfig: s.clientCfg, Path: path},
	}
	s.layers[path] = l
	s.mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		if s.onPeer != nil {
			s.onPeer(r.RemoteAddr, r.TLS)
		}
		nc := websocket.NetConn(context.Background(), c, websocket.MessageBinary)
		select {
		case l.conns <- nc:
		case <-l.closed:
			_ = nc.Close()
		}
	})
	return l
}

// Serve serves WSS until Close is called or the listener fails.
func (s *Server) Serve() error {
	err := s.srv.Serve(tls.NewListener(s.ln, s.tlsCfg))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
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
	hc := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:     d.TLSConfig,
			TLSHandshakeTimeout: timeout,
		},
	}
	c, _, err := websocket.Dial(ctx, "wss://"+address+d.Path, &websocket.DialOptions{
		HTTPClient: hc,
	})
	if err != nil {
		return nil, fmt.Errorf("wss dial %s%s: %w", address, d.Path, err)
	}
	return websocket.NetConn(context.Background(), c, websocket.MessageBinary), nil
}

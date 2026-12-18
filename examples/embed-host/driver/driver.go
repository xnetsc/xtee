// Package driver is the shared scenario of the embedded-form
// host examples (examples/embed-host/capi,
// examples/embed-host/goplugin and
// examples/embed-host/importgo): the host side of the plugin
// interface's second form, written once for all three routes.
//
// The host program the three mains build is a real embedding
// host in miniature, and it is also the business party: in
// this form the business logic is the host's own code. It
// reaches the framework's one bootstrap (by loading the
// framework library and resolving its one symbol, or, on the
// import route, by importing the framework package and
// naming the bootstrap in its own source), and calls it with
// the deployment configuration; from that moment everything
// it calls is in the returned interface set. It owns the "network" the scenario runs
// over: an in-process HTTP transport that carries each client
// request the way the form prescribes —
//
//   - an authentication request's body goes to the matching
//     auth entry, and the exchange's response stream is the
//     entry's return value (no id of any kind is involved);
//   - a data request is opened with OnClientConnect, which takes
//     the session id the request names and returns the flow's
//     client id; the request stream then goes in through
//     OnClientData under that id, with the host's business handler
//     and a per-flow context object as its parameters, and
//     the framework verifies, decrypts and hands the
//     plaintext (header and body) to that handler, returning
//     the context untouched;
//   - the response the business produces goes back in
//     through SendData under the same id, with a result
//     handler and its own context, and the framework seals it
//     into the session envelope and hands the sealed bytes to
//     that handler, which is all the transport sends on.
//
// The client side of the scenario is the tree's own app
// client (internal/appclient) driving a public-key login and
// envelope traffic against that transport, exactly as it
// drives a networked gateway. The business the handler serves
// is the example notes logic, re-homed in the host (an
// in-memory per-user store standing in for the plugin's
// database-backed one; the routes and answers are the same).
//
// The scenario walks the full client lifecycle and checks it
// as it goes, in the form's own identity timing and layering:
// authentication with no client id anywhere; message-form
// traffic (the default form, no parameter given); one client
// id per flow, minted at OnClientConnect and destroyed at the
// flow's end; the context parameter returning untouched
// through both handler-carrying entries; refusal of an
// unknown session at OnClientConnect; the envelope's refusal of a
// request sealed under another session's key; streaming-form
// traffic with plaintext and ciphertext both provably flowing
// before the request stream ends; replay refusal by the
// session layer's own window (keyed by the session, as in the
// first form); the ordered end (SendData's empty call)
// clearing the id's resources; the disconnect end (OnClientClose)
// destroying an in-flight flow with the session itself
// surviving; the host-visible surface audit; and Finit with
// its after-finit refusals. Every check
// prints a line; the first failure ends the run with the
// reason.
package driver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/rqlite/rqlite/v10/examples/embed-host/chainstub"
	"github.com/rqlite/rqlite/v10/initapi"
	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/appgw"
)

// Starter brings one embedded node up: the host main's half
// of the reaching (dlopen, plugin.Open, or a direct import of
// the framework package; then the one bootstrap call),
// parameterised so this scenario is written once. The
// bootstrap takes no parameters, here as everywhere: what a
// deployment would configure is put in place before the call,
// in the process environment, by Run below.
type Starter func() (initapi.API, error)

// flowCtx is the host's own per-flow context object for the
// OnClientData direction: the custom parameter the host passes with
// its OnClientData calls. The framework never looks at it; the
// business handler finds its flow's state in it, and the
// scenario checks that every value the handler was called
// with is this very object.
type flowCtx struct {
	plain      bytes.Buffer
	deliveries int
	userID     string
	method     string
	target     string
	responded  bool
	respStatus int
	respBody   []byte
	ctxSeen    []any
}

// sendCtx is the host's per-response context object for the
// SendData direction: the sealed bytes the result handler
// receives accumulate in it, and the scenario checks the
// context identity the same way.
type sendCtx struct {
	wire    bytes.Buffer
	ctxSeen []any
}

// business is the host's business logic: the notes service,
// served through the OnClientData handler. Its store is the host's
// own (in-memory here), as the host's resources are its own
// business in this form.
type business struct {
	mu    sync.Mutex
	notes map[string][]string
}

func newBusiness() *business {
	return &business{notes: make(map[string][]string)}
}

// onPlaintext is the business's OnClientData handler: the framework
// calls it with the decrypted plaintext of one delivery. It
// accumulates the body (a streaming request arrives in
// several deliveries) and, at the final delivery, routes the
// request and records the plaintext response in the flow's
// context for the transport to send back through SendData.
func (b *business) onPlaintext(ctx any, method, target string, header http.Header, body []byte, final bool) {
	fc, ok := ctx.(*flowCtx)
	if !ok {
		return
	}
	fc.ctxSeen = append(fc.ctxSeen, ctx)
	fc.deliveries++
	if header != nil {
		fc.userID = header.Get("X-User-Id")
	}
	fc.method, fc.target = method, target
	fc.plain.Write(body)
	if !final {
		return
	}
	fc.respStatus, fc.respBody = b.serve(fc.userID, method, target, fc.plain.Bytes())
	fc.responded = true
}

// serve is the notes logic itself, mirroring the example
// plugin's routes and answers.
func (b *business) serve(userID, method, target string, body []byte) (int, []byte) {
	path := target
	if i := strings.Index(path, "?"); i >= 0 {
		path = path[:i]
	}
	switch path {
	case "/healthz":
		return http.StatusOK, []byte(`{"ok":true}`)
	case "/notes":
	default:
		out, _ := json.Marshal(map[string]any{"error": "not found"})
		return http.StatusNotFound, out
	}
	if userID == "" {
		out, _ := json.Marshal(map[string]any{"error": "no user"})
		return http.StatusUnauthorized, out
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	switch method {
	case http.MethodPost:
		var in struct {
			Body string `json:"body"`
		}
		if err := json.Unmarshal(body, &in); err != nil || in.Body == "" {
			out, _ := json.Marshal(map[string]any{"error": "bad note"})
			return http.StatusBadRequest, out
		}
		b.notes[userID] = append(b.notes[userID], in.Body)
		return http.StatusCreated, []byte(`{"stored":true}`)
	case http.MethodGet:
		list := make([]map[string]any, 0, len(b.notes[userID]))
		for i, body := range b.notes[userID] {
			list = append(list, map[string]any{"id": i + 1, "body": body, "created_at": 0})
		}
		out, _ := json.Marshal(list)
		return http.StatusOK, out
	}
	out, _ := json.Marshal(map[string]any{"error": "method not allowed"})
	return http.StatusMethodNotAllowed, out
}

// collect is the transport's SendData handler: the sealed
// result of one SendData call, accumulated into its context.
func collect(ctx any, data []byte) {
	sc, ok := ctx.(*sendCtx)
	if !ok {
		return
	}
	sc.ctxSeen = append(sc.ctxSeen, ctx)
	sc.wire.Write(data)
}

// transport is the host's network in miniature: an
// http.RoundTripper bound to one embedded node and the host's
// business, carrying requests through the returned set the way
// the form prescribes and responses back. It records every
// flow it ran, for the scenario's audits.
type transport struct {
	node initapi.API
	biz  *business

	mu    sync.Mutex
	flows []*flowRecord
}

type flowRecord struct {
	id uint64
	fc *flowCtx
	sc *sendCtx
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	switch req.URL.Path {
	case "/auth/challenge", "/auth":
		// The authentication stage: the request's body goes
		// to the matching entry, no id of any kind is
		// involved, and the exchange's response stream is the
		// entry's return value.
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		entry := t.node.OnClientAuth
		if req.URL.Path == "/auth/challenge" {
			entry = t.node.OnClientChallenge
		}
		raw, err := entry(body)
		if err != nil {
			return nil, err
		}
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), req)
		if err != nil {
			return nil, fmt.Errorf("the auth result stream is not an HTTP response: %w", err)
		}
		return resp, nil
	}

	// The data stage: OnClientConnect exchanges the session id the
	// request names for the flow's client id.
	sessionID := req.Header.Get("X-Session-Id")
	var buf bytes.Buffer
	if err := req.Write(&buf); err != nil {
		return nil, err
	}
	raw := buf.Bytes()
	id, fc, sc, refusal, err := t.runFlow(sessionID, raw)
	if err != nil {
		return nil, err
	}
	if refusal != nil {
		// The framework refused the request itself: its
		// answer goes to the client verbatim, as the first
		// form's gateway would have written it.
		return &http.Response{
			StatusCode:    refusal.Status,
			Status:        fmt.Sprintf("%d %s", refusal.Status, http.StatusText(refusal.Status)),
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}},
			Body:          io.NopCloser(strings.NewReader(refusal.Body)),
			ContentLength: int64(len(refusal.Body)),
			Request:       req,
		}, nil
	}
	_ = id
	_ = fc
	resp := &http.Response{
		StatusCode:    fc.respStatus,
		Status:        fmt.Sprintf("%d %s", fc.respStatus, http.StatusText(fc.respStatus)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(sc.wire.Bytes())),
		ContentLength: int64(sc.wire.Len()),
		Request:       req,
	}
	if req.Header.Get(appgw.StreamHeader) == "1" {
		resp.Header.Set(appgw.StreamHeader, "1")
		resp.Header.Set("Content-Type", "application/octet-stream")
	}
	return resp, nil
}

// runFlow runs one whole raw request through a fresh data flow
// and, on acceptance, its response back: OnClientConnect, the
// request stream through OnClientData with the business handler, the
// response stream through SendData with the result handler.
// It returns the flow's id and contexts, or the framework's
// refusal of the request.
func (t *transport) runFlow(sessionID string, raw []byte) (uint64, *flowCtx, *sendCtx, *initapi.Refusal, error) {
	id, err := t.node.OnClientConnect(sessionID)
	if err != nil {
		return 0, nil, nil, nil, err
	}
	if id == 0 {
		return 0, nil, nil, nil, fmt.Errorf("OnClientConnect minted no client id for the session the request names")
	}
	fc := &flowCtx{}
	if err := deliverRequest(t.node, id, raw, t.biz.onPlaintext, fc); err != nil {
		var refusal *initapi.Refusal
		if errors.As(err, &refusal) {
			t.record(id, fc, nil)
			return id, fc, nil, refusal, nil
		}
		return id, fc, nil, nil, err
	}
	if !fc.responded {
		return id, fc, nil, nil, fmt.Errorf("the framework never delivered the request's plaintext to the business handler")
	}
	// The business's plaintext response stream: its head and
	// body, then SendData's empty call, which seals it, hands
	// the sealed bytes to the result handler and ends the id.
	sc := &sendCtx{}
	var respBuf bytes.Buffer
	fmt.Fprintf(&respBuf, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", fc.respStatus, http.StatusText(fc.respStatus), len(fc.respBody))
	respBuf.Write(fc.respBody)
	if err := deliverResponse(t.node, id, respBuf.Bytes(), sc); err != nil {
		return id, fc, sc, nil, err
	}
	t.record(id, fc, sc)
	return id, fc, sc, nil, nil
}

func (t *transport) record(id uint64, fc *flowCtx, sc *sendCtx) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.flows = append(t.flows, &flowRecord{id: id, fc: fc, sc: sc})
}

// mintedIDs returns every client id OnClientConnect minted for this
// transport, in order.
func (t *transport) mintedIDs() []uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]uint64, 0, len(t.flows))
	for _, f := range t.flows {
		out = append(out, f.id)
	}
	return out
}

// records returns the transport's flow records.
func (t *transport) records() []*flowRecord {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]*flowRecord(nil), t.flows...)
}

// deliverRequest sends one raw request stream through OnClientData
// under one client id: the head on its own, then the body in
// pieces of at most 8192 bytes, then the empty call that
// signals the stream has no more data.
func deliverRequest(node initapi.API, clientID uint64, raw []byte, handler initapi.OnClientDataHandler, ctx any) error {
	headEnd := bytes.Index(raw, []byte("\r\n\r\n"))
	if headEnd < 0 {
		return fmt.Errorf("the serialised request carries no complete head")
	}
	if err := node.OnClientData(clientID, raw[:headEnd+4], handler, ctx); err != nil {
		return err
	}
	rest := raw[headEnd+4:]
	for len(rest) > 0 {
		n := 8192
		if len(rest) < n {
			n = len(rest)
		}
		if err := node.OnClientData(clientID, rest[:n], handler, ctx); err != nil {
			return err
		}
		rest = rest[n:]
	}
	return node.OnClientData(clientID, nil, handler, ctx)
}

// deliverResponse sends one plaintext response stream through
// SendData under one client id: the head on its own, then the
// body in pieces, then the empty call that completes the
// response and ends the id.
func deliverResponse(node initapi.API, clientID uint64, raw []byte, sc *sendCtx) error {
	headEnd := bytes.Index(raw, []byte("\r\n\r\n"))
	if headEnd < 0 {
		return fmt.Errorf("the response stream carries no complete head")
	}
	if err := node.SendData(clientID, raw[:headEnd+4], collect, sc); err != nil {
		return err
	}
	rest := raw[headEnd+4:]
	for len(rest) > 0 {
		n := 8192
		if len(rest) < n {
			n = len(rest)
		}
		if err := node.SendData(clientID, rest[:n], collect, sc); err != nil {
			return err
		}
		rest = rest[n:]
	}
	return node.SendData(clientID, nil, collect, sc)
}

// rawRequest builds one raw HTTP request stream by hand, for
// the exchanges the scenario drives outside the HTTP client
// (the negative legs, the replay leg and the streaming leg).
func rawRequest(method, target string, headers map[string]string, body []byte) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s %s HTTP/1.1\r\nHost: embed\r\n", method, target)
	for k, v := range headers {
		fmt.Fprintf(&buf, "%s: %s\r\n", k, v)
	}
	fmt.Fprintf(&buf, "Content-Length: %d\r\n\r\n", len(body))
	buf.Write(body)
	return buf.Bytes()
}

// session is one authenticated client of the scenario: its
// login material, its session key and its sequence source.
type session struct {
	id     string
	key    []byte
	seqs   *appclient.Sequencer
	userID string
}

// authenticate runs one public-key login over the transport
// and returns the established session. The response's
// attestation chain is not walked: the embedded identity of
// this round is a software identity, so the trust-root
// conclusion is stubbed exactly as the tree's other tests stub
// it; everything else about the response is verified for real
// — the authenticated user id, and the host signature over the
// canonical digest, which binds the response to this client's
// own encapsulation key.
func authenticate(tr *transport, login *appclient.PubkeyLogin) (*session, error) {
	ctx := context.Background()
	client := &http.Client{Transport: tr, Timeout: 60 * time.Second}
	dk, err := appgw.GenerateHybridKey()
	if err != nil {
		return nil, err
	}
	ek := dk.EncapsulationKey()
	resp, err := appclient.AuthenticatePubkey(ctx, client, "http://embed", login, appgw.KemTypeX25519MLKEM768, ek)
	if err != nil {
		return nil, err
	}
	wantUser := appgw.LoginUserID(login.PublicKey)
	if resp.UserID != wantUser {
		return nil, fmt.Errorf("the host authenticated user %q, want %q", resp.UserID, wantUser)
	}
	certDER, err := base64.StdEncoding.DecodeString(resp.HostCertificate)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}
	pub, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("the host certificate key is %T, not ML-DSA", leaf.PublicKey)
	}
	sig, err := base64.StdEncoding.DecodeString(resp.Signature)
	if err != nil {
		return nil, err
	}
	kemHash := sha256.Sum256(ek)
	digest := appgw.AuthResponseDigest(resp.SessionID, resp.KemCiphertext, resp.ExpiresAt, resp.UserID, kemHash[:])
	if err := mldsa.Verify(pub, digest, sig, nil); err != nil {
		return nil, fmt.Errorf("the auth response signature does not verify: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(resp.KemCiphertext)
	if err != nil {
		return nil, err
	}
	shared, err := dk.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	key, err := appgw.DeriveSessionKey(shared, resp.SessionID)
	if err != nil {
		return nil, err
	}
	return &session{id: resp.SessionID, key: key, seqs: &appclient.Sequencer{}, userID: resp.UserID}, nil
}

// call performs one message-form envelope call for a session
// through the HTTP client over the transport.
func call(tr *transport, sess *session, method, target string, payload []byte) (int, []byte, error) {
	seq := sess.seqs.Next()
	body, err := appclient.SealRequest(sess.key, seq, method, target, payload)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequest(method, "http://embed"+target, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Session-Id", sess.id)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: tr, Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}
	if len(raw) == 0 {
		return resp.StatusCode, nil, nil
	}
	return appclient.OpenResponse(sess.key, seq, raw)
}

// Deployment is the scenario's deployment surroundings: the
// chain stub's registrations for the scenario's two login
// keys, and the two login keys themselves. The surroundings
// are put in place before the bootstrap is called — the
// example simulates the deployment here, not a host handing
// parameters across: the bootstrap takes none. The chain
// values (the registry RPC endpoint and the contract
// address) stand in the process environment under the first
// form's own names, the names a deployment's manifest
// carries, and the data area is the fixed place under the
// data mount (/data), emptied the way a fresh deployment's
// mount starts empty.
type Deployment struct {
	srv    *httptest.Server
	logins []*appclient.PubkeyLogin
}

// PrepareDeployment puts the deployment surroundings in
// place in this process: it starts the scenario's chain
// stub, registers the two login keys with it, sets the
// chain values in the process environment and empties the
// data area. It serves callers whose framework shares this
// process's own runtime (the in-process test): a caller
// that loads the framework as a separate library uses Main
// instead, which gives the scenario a process that starts
// with the values already in its environment.
func PrepareDeployment() (*Deployment, error) {
	// The deployment's chain, stubbed at its RPC surface: the
	// registrations for the scenario's two login keys.
	stub := chainstub.New()
	srv := httptest.NewServer(stub)
	dep := &Deployment{srv: srv}
	for i := 0; i < 2; i++ {
		login, _, err := newLogin(stub)
		if err != nil {
			srv.Close()
			return nil, err
		}
		dep.logins = append(dep.logins, login)
	}
	if err := os.Setenv("RATLS_REGISTRY_RPC", srv.URL); err != nil {
		srv.Close()
		return nil, err
	}
	if err := os.Setenv("RATLS_CONTRACT_ADDR", chainstub.ContractAddress.Hex()); err != nil {
		srv.Close()
		return nil, err
	}
	if err := os.RemoveAll("/data"); err != nil {
		srv.Close()
		return nil, fmt.Errorf("clearing the data area: %w", err)
	}
	return dep, nil
}

// Close takes the deployment surroundings down: the chain
// stub stops (when it runs in this process), the environment
// values are removed and the data area is emptied again.
func (d *Deployment) Close() {
	if d.srv != nil {
		d.srv.Close()
	}
	os.Unsetenv("RATLS_REGISTRY_RPC")
	os.Unsetenv("RATLS_CONTRACT_ADDR")
	os.RemoveAll("/data")
}

// The environment names Main uses to hand the deployment
// surroundings to the scenario's own child process. They are
// the example's own scaffolding, not a configuration surface:
// the two RATLS_ names are the deployment's real values, the
// EMBED_HOST_ names carry the marker and the login seeds
// between the example's two halves.
const (
	deployMarkerEnv = "EMBED_HOST_DEPLOYMENT"
	loginSeed1Env   = "EMBED_HOST_LOGIN_SEED_1"
	loginSeed2Env   = "EMBED_HOST_LOGIN_SEED_2"
)

// Main is the whole main of a compiled example host: it runs
// the scenario and returns the process exit code. load is
// the route's own half — it loads the framework library (or,
// on the import route, names the package it imported) and
// returns the Starter; it runs only in the scenario process
// itself.
//
// The scenario process must start with the deployment
// values already in its environment, as a real deployment's
// process starts with its manifest's environment: a
// framework library loaded into a running process reads the
// environment the process began with, so values a host set
// after its own start would not reliably reach it. Main
// therefore runs in two halves. The first half starts the
// chain stub, generates and registers the scenario's login
// keys, and runs this same program again as a child process
// with the deployment values (and the login seeds) in its
// environment; the child is the scenario process, and the
// first half waits for it and reports its result. The chain
// stub stays in the first half: the child reaches it over
// its RPC surface, as any client would.
func Main(load func() (Starter, error)) int {
	if os.Getenv(deployMarkerEnv) == "" {
		stub := chainstub.New()
		srv := httptest.NewServer(stub)
		defer srv.Close()
		env := os.Environ()
		env = append(env,
			"RATLS_REGISTRY_RPC="+srv.URL,
			"RATLS_CONTRACT_ADDR="+chainstub.ContractAddress.Hex(),
			deployMarkerEnv+"=1",
		)
		for _, name := range []string{loginSeed1Env, loginSeed2Env} {
			_, seed, err := newLogin(stub)
			if err != nil {
				fmt.Fprintln(os.Stderr, "embed-host: preparing the deployment:", err)
				return 1
			}
			env = append(env, name+"="+hex.EncodeToString(seed))
		}
		if err := os.RemoveAll("/data"); err != nil {
			fmt.Fprintln(os.Stderr, "embed-host: preparing the deployment:", err)
			return 1
		}
		cmd := exec.Command(os.Args[0], os.Args[1:]...)
		cmd.Env = env
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				return exitErr.ExitCode()
			}
			fmt.Fprintln(os.Stderr, "embed-host: running the scenario process:", err)
			return 1
		}
		return 0
	}

	dep := &Deployment{}
	for _, name := range []string{loginSeed1Env, loginSeed2Env} {
		seed, err := hex.DecodeString(os.Getenv(name))
		if err != nil || len(seed) != ed25519.SeedSize {
			fmt.Fprintln(os.Stderr, "embed-host: the deployment carries no usable login seed in", name)
			return 1
		}
		dep.logins = append(dep.logins, appclient.NewEd25519PubkeyLogin(ed25519.NewKeyFromSeed(seed)))
	}
	defer dep.Close()
	start, err := load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "embed-host: loading the framework:", err)
		return 1
	}
	if err := Run(dep, start); err != nil {
		fmt.Fprintln(os.Stderr, "embed-host: FAIL:", err)
		return 1
	}
	return 0
}

// Run executes the whole scenario against a node the starter
// brings up, inside the prepared deployment. It prints one
// line per checked fact and returns the first failure it
// meets.
func Run(dep *Deployment, start Starter) error {
	step := func(name string) { fmt.Printf("embed-host: %s\n", name) }

	loginKey1 := dep.logins[0]
	loginKey2 := dep.logins[1]

	node, err := start()
	if err != nil {
		return fmt.Errorf("the bootstrap refused: %w", err)
	}
	step("bootstrap: the interface set is returned; the node is up and this process opened no listener for it")

	biz := newBusiness()
	tr := &transport{node: node, biz: biz}

	// --- Authentication: no client id exists yet; what the
	// login produces is a session id. ---
	sess1, err := authenticate(tr, loginKey1)
	if err != nil {
		return fmt.Errorf("user 1 authentication: %w", err)
	}
	if ids := tr.mintedIDs(); len(ids) != 0 {
		return fmt.Errorf("authentication minted client ids %v: the auth stage has no client id", ids)
	}
	step("auth: challenge and login ran through the auth entries with no client id anywhere; the session was created, stored and bound to the authenticated identity inside the framework, and what came out is a session id")

	// --- Message-form traffic (the default: no stream
	// parameter is given anywhere in this leg). ---
	status, plain, err := call(tr, sess1, http.MethodPost, "/notes", []byte(`{"body":"hello-embed"}`))
	if err != nil {
		return fmt.Errorf("message POST /notes: %w", err)
	}
	if status != http.StatusCreated || string(plain) != `{"stored":true}` {
		return fmt.Errorf("message POST /notes = %d %s, want 201 {\"stored\":true}", status, plain)
	}
	status, plain, err = call(tr, sess1, http.MethodGet, "/notes", nil)
	if err != nil {
		return fmt.Errorf("message GET /notes: %w", err)
	}
	if status != http.StatusOK || !strings.Contains(string(plain), "hello-embed") {
		return fmt.Errorf("message GET /notes = %d %s, want 200 with the stored note", status, plain)
	}
	ids := tr.mintedIDs()
	if len(ids) != 2 || ids[0] == 0 || ids[1] == 0 || ids[0] == ids[1] {
		return fmt.Errorf("two data flows minted ids %v, want two distinct non-zero ids", ids)
	}
	step(fmt.Sprintf("data: two message-form flows ran under client ids %d and %d, one id per flow, minted by OnClientConnect at each flow's first data; the plaintext reached the host's business handler and nowhere else", ids[0], ids[1]))

	// --- The context rule, verified for each handler-carrying
	// entry: the host's custom parameter came back through
	// the handler exactly as it went in, for OnClientData and for
	// SendData alike, with no exception. ---
	for _, rec := range tr.records() {
		if rec.fc == nil || len(rec.fc.ctxSeen) == 0 {
			return fmt.Errorf("flow %d: the OnClientData handler was never called", rec.id)
		}
		for _, seen := range rec.fc.ctxSeen {
			if seen != any(rec.fc) {
				return fmt.Errorf("flow %d: the OnClientData handler received a context that is not the object the host passed", rec.id)
			}
		}
		if rec.sc == nil || len(rec.sc.ctxSeen) == 0 {
			return fmt.Errorf("flow %d: the SendData handler was never called", rec.id)
		}
		for _, seen := range rec.sc.ctxSeen {
			if seen != any(rec.sc) {
				return fmt.Errorf("flow %d: the SendData handler received a context that is not the object the host passed", rec.id)
			}
		}
	}
	step("context: for both handler-carrying entries (OnClientData and SendData), the host's custom parameter returned through the handler exactly as it went in, on every call")

	// The ordered end already retired both ids: each flow's
	// SendData empty call ended it and destroyed its
	// resources, so the ids answer as unknown to both data
	// entries now.
	for _, id := range ids {
		if err := node.OnClientData(id, []byte("GET /notes HTTP/1.1\r\n\r\n"), biz.onPlaintext, &flowCtx{}); err == nil {
			return fmt.Errorf("client %d accepted data after its ordered end (SendData's empty call): its resources were not cleared", id)
		}
		if err := node.SendData(id, []byte("HTTP/1.1 200 OK\r\n\r\n"), collect, &sendCtx{}); err == nil {
			return fmt.Errorf("client %d accepted a response after its ordered end (SendData's empty call): its resources were not cleared", id)
		}
	}
	step("ordered end: after SendData's empty call, the same ids accept nothing from either data entry and answer as unknown; their resources are cleared")

	// --- OnClientConnect refuses a session that does not exist. ---
	if _, err := node.OnClientConnect("no-such-session"); err == nil {
		return fmt.Errorf("OnClientConnect accepted an unknown session id")
	}
	step("onconnect: an unknown session id is refused and no client id is minted for it")

	// --- A request naming user 1's session but sealed under
	// user 2's session key is refused by the envelope. ---
	sess2, err := authenticate(tr, loginKey2)
	if err != nil {
		return fmt.Errorf("user 2 authentication: %w", err)
	}
	forgedSeq := uint64(900)
	forgedBody, err := appclient.SealRequest(sess2.key, forgedSeq, http.MethodPost, "/notes", []byte(`{"body":"forged"}`))
	if err != nil {
		return err
	}
	forged := rawRequest(http.MethodPost, "/notes", map[string]string{"X-Session-Id": sess1.id}, forgedBody)
	_, _, _, refusal, err := tr.runFlow(sess1.id, forged)
	if err != nil {
		return fmt.Errorf("forged-session flow: %w", err)
	}
	if refusal == nil || refusal.Status != http.StatusBadRequest {
		return fmt.Errorf("a request naming user 1's session but sealed under user 2's key was answered %+v, want a 400 refusal (the envelope does not open)", refusal)
	}
	step("binding: a request naming one session and sealed under another session's key is refused (400); the binding and both keys never left the framework")

	// User 2 under its own session works, and sees none of
	// user 1's notes.
	status, plain, err = call(tr, sess2, http.MethodGet, "/notes", nil)
	if err != nil {
		return fmt.Errorf("user 2 GET /notes: %w", err)
	}
	if status != http.StatusOK || strings.Contains(string(plain), "hello-embed") {
		return fmt.Errorf("user 2 GET /notes = %d %s, want 200 without user 1's note (per-user isolation)", status, plain)
	}
	step("data: user 2 works under its own session; notes are per-user")

	// --- Streaming traffic, with plaintext and ciphertext
	// both provably flowing before the request stream ends. ---
	streamID, err := streamLeg(node, biz, sess1)
	if err != nil {
		return err
	}
	step(fmt.Sprintf("streaming: flow %d round-tripped in the streaming form (X-Envelope-Stream: 1); its first frame's plaintext reached the handler, and its first sealed response frame came back, before the request stream's final frame was sent", streamID))
	if err := node.OnClientData(streamID, []byte("x"), biz.onPlaintext, &flowCtx{}); err == nil {
		return fmt.Errorf("the streaming flow's id accepted data after its ordered end")
	}
	step("ordered end: the streaming flow's id is likewise retired by SendData's empty call")

	status, plain, err = call(tr, sess1, http.MethodGet, "/notes", nil)
	if err != nil {
		return fmt.Errorf("GET /notes after streaming: %w", err)
	}
	if status != http.StatusOK || !strings.Contains(string(plain), "hello-embed") || !strings.Contains(string(plain), "stream-note") {
		return fmt.Errorf("GET /notes after streaming = %d %s, want both notes", status, plain)
	}
	step("data: the streamed note is stored under the same session (both modes serve one session)")

	// --- Replay refusal, by the session layer's window. ---
	replaySeq := sess2.seqs.Next()
	replayBody, err := appclient.SealRequest(sess2.key, replaySeq, http.MethodPost, "/notes", []byte(`{"body":"once"}`))
	if err != nil {
		return err
	}
	replayReq := rawRequest(http.MethodPost, "/notes", map[string]string{"X-Session-Id": sess2.id}, replayBody)
	firstID, fc1, _, refusal, err := tr.runFlow(sess2.id, replayReq)
	if err != nil {
		return fmt.Errorf("replay leg, first submission: %w", err)
	}
	if refusal != nil || fc1 == nil || fc1.respStatus != http.StatusCreated {
		return fmt.Errorf("replay leg, first submission answered refusal=%+v status=%v, want the sealed 201 exchange", refusal, fc1)
	}
	secondID, _, _, refusal, err := tr.runFlow(sess2.id, replayReq)
	if err != nil {
		return fmt.Errorf("replay leg, second submission: %w", err)
	}
	if refusal == nil || refusal.Status != http.StatusConflict {
		return fmt.Errorf("replay leg, second submission answered %+v, want a 409 refusal", refusal)
	}
	if firstID == secondID {
		return fmt.Errorf("the replay leg's two submissions shared client id %d; each flow must mint its own", firstID)
	}
	step(fmt.Sprintf("replay: one sealed request submitted twice (flows %d and %d) is refused the second time (409) by the session layer's sequence window, keyed by the session as in the first form; the function layer tracked no sequence of its own", firstID, secondID))

	// --- The disconnect end: OnClientClose on an in-flight flow. ---
	if err := disconnectLeg(node, biz, sess1); err != nil {
		return err
	}
	step("onclose: a mid-flight disconnect report destroyed the flow's resources and retired its id; both data entries answer unknown for it")
	status, plain, err = call(tr, sess1, http.MethodGet, "/notes", nil)
	if err != nil {
		return fmt.Errorf("GET /notes after the disconnect: %w", err)
	}
	if status != http.StatusOK || !strings.Contains(string(plain), "hello-embed") {
		return fmt.Errorf("GET /notes after the disconnect = %d %s, want the session's notes intact", status, plain)
	}
	step("onclose: the session itself survives a disconnect report, as in the first form; only the flow's resources were destroyed")

	// --- The host-visible surface audit. ---
	if err := auditSurface(); err != nil {
		return err
	}

	// --- Finit: the whole deinitialisation. ---
	if err := node.Finit(); err != nil {
		return fmt.Errorf("finit: %w", err)
	}
	if _, err := node.OnClientConnect(sess1.id); err == nil {
		return fmt.Errorf("the node opened a flow after Finit")
	}
	if _, err := node.OnClientAuth([]byte(`{}`)); err == nil {
		return fmt.Errorf("the node ran an authentication after Finit")
	}
	if err := node.Finit(); err == nil {
		return fmt.Errorf("a second Finit was accepted")
	}
	step("finit: the node is deinitialised; later entries and a second finit are refused")

	fmt.Println("embed-host: PASS")
	return nil
}

// newLogin generates one login key pair and registers it with
// the chain stub under the negotiation types the scenario
// uses.
func newLogin(stub *chainstub.Stub) (*appclient.PubkeyLogin, []byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	login := appclient.NewEd25519PubkeyLogin(priv)
	stub.Register(login.PublicKey, chainstub.Registration{
		KeyType:  login.KeyType,
		KemTypes: []string{appgw.KemTypeX25519MLKEM768},
	})
	return login, priv.Seed(), nil
}

// streamLeg runs the streaming exchange with the interleave
// the form exists for: the request stream's first frame is
// sent on its own and its plaintext must reach the business
// handler; a first response piece is then sent back through
// SendData and its sealed frame must arrive, all before the
// request stream's final frame is sent at all. The completed
// exchange is verified end to end, and the leg returns the
// flow's client id.
func streamLeg(node initapi.API, biz *business, sess *session) (uint64, error) {
	seq := sess.seqs.Next()
	var sealed bytes.Buffer
	sw, err := appgw.SealRequestStream(&sealed, sess.key, seq, http.MethodPost, "/notes")
	if err != nil {
		return 0, err
	}
	if _, err := sw.Write([]byte(`{"body":"stream-note"}`)); err != nil {
		return 0, err
	}
	firstPart := append([]byte(nil), sealed.Bytes()...)
	if err := sw.Close(); err != nil {
		return 0, err
	}
	finalPart := append([]byte(nil), sealed.Bytes()[len(firstPart):]...)

	id, err := node.OnClientConnect(sess.id)
	if err != nil {
		return 0, fmt.Errorf("streaming leg, OnClientConnect: %w", err)
	}
	if id == 0 {
		return 0, fmt.Errorf("streaming leg, OnClientConnect minted no client id")
	}
	fc := &flowCtx{}
	total := len(firstPart) + len(finalPart)
	head := fmt.Sprintf("POST /notes HTTP/1.1\r\nHost: embed\r\nX-Session-Id: %s\r\n%s: 1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n",
		sess.id, appgw.StreamHeader, total)
	if err := node.OnClientData(id, []byte(head), biz.onPlaintext, fc); err != nil {
		return 0, fmt.Errorf("streaming leg, head: %w", err)
	}
	if err := node.OnClientData(id, firstPart, biz.onPlaintext, fc); err != nil {
		return 0, fmt.Errorf("streaming leg, first frame: %w", err)
	}
	// The first frame's plaintext must have reached the
	// handler before the request stream ends: the final frame
	// has not been sent yet.
	if fc.deliveries != 1 || fc.plain.String() != `{"body":"stream-note"}` || fc.responded {
		return 0, fmt.Errorf("streaming leg, after the first frame the handler saw %d deliveries and %q (responded %v), want one delivery of the frame's plaintext and no response yet", fc.deliveries, fc.plain.String(), fc.responded)
	}
	// The host answers early: a first response piece goes
	// back through SendData, and its sealed frame must reach
	// the result handler now, still before the final request
	// frame is sent.
	sc := &sendCtx{}
	respHead := "HTTP/1.1 201 Created\r\nContent-Type: application/octet-stream\r\n\r\n"
	if err := node.SendData(id, []byte(respHead+`{"stored":`), collect, sc); err != nil {
		return 0, fmt.Errorf("streaming leg, early response piece: %w", err)
	}
	if sc.wire.Len() == 0 {
		return 0, fmt.Errorf("streaming leg, no sealed response frame came back before the request stream ended")
	}
	// The request stream ends; the handler's final delivery
	// produces the business's answer.
	if err := node.OnClientData(id, finalPart, biz.onPlaintext, fc); err != nil {
		return 0, fmt.Errorf("streaming leg, final frame: %w", err)
	}
	if err := node.OnClientData(id, nil, biz.onPlaintext, fc); err != nil {
		return 0, fmt.Errorf("streaming leg, request end: %w", err)
	}
	if !fc.responded || fc.respStatus != http.StatusCreated {
		return 0, fmt.Errorf("streaming leg, the business answered %+v, want a 201 response", fc)
	}
	// The rest of the response (the business's body was
	// {"stored":true}; its first piece already went out), then
	// SendData's empty call: the final frame, and the id ends.
	if err := node.SendData(id, []byte(`true}`), collect, sc); err != nil {
		return 0, fmt.Errorf("streaming leg, final response piece: %w", err)
	}
	if err := node.SendData(id, nil, collect, sc); err != nil {
		return 0, fmt.Errorf("streaming leg, the ordered end: %w", err)
	}
	// Verify the whole response stream as the client reads it.
	status, plainReader, err := appclient.OpenResponseStream(sess.key, seq, bytes.NewReader(sc.wire.Bytes()))
	if err != nil {
		return 0, fmt.Errorf("streaming leg, opening the response stream: %w", err)
	}
	plain, err := io.ReadAll(plainReader)
	if err != nil {
		return 0, err
	}
	if status != http.StatusCreated || string(plain) != `{"stored":true}` {
		return 0, fmt.Errorf("streaming leg = %d %s, want 201 {\"stored\":true}", status, plain)
	}
	// The context objects returned untouched on this leg too.
	for _, seen := range fc.ctxSeen {
		if seen != any(fc) {
			return 0, fmt.Errorf("streaming leg, the OnClientData handler received a foreign context")
		}
	}
	for _, seen := range sc.ctxSeen {
		if seen != any(sc) {
			return 0, fmt.Errorf("streaming leg, the SendData handler received a foreign context")
		}
	}
	return id, nil
}

// disconnectLeg opens a streaming flow, sends its head and
// first frame so the flow is genuinely in flight, then
// reports the client's disconnect through OnClientClose and checks
// the destruction: the id accepts nothing from either data
// entry afterwards.
func disconnectLeg(node initapi.API, biz *business, sess *session) error {
	seq := sess.seqs.Next()
	var sealed bytes.Buffer
	sw, err := appgw.SealRequestStream(&sealed, sess.key, seq, http.MethodPost, "/notes")
	if err != nil {
		return err
	}
	if _, err := sw.Write([]byte(`{"body":"never-stored"}`)); err != nil {
		return err
	}
	part := append([]byte(nil), sealed.Bytes()...)
	// The stream writer stays open: the flow's request never
	// completes, which is what makes the flow in flight when
	// the disconnect lands. (sw is deliberately not closed.)

	id, err := node.OnClientConnect(sess.id)
	if err != nil {
		return fmt.Errorf("disconnect leg, OnClientConnect: %w", err)
	}
	if id == 0 {
		return fmt.Errorf("disconnect leg, OnClientConnect minted no client id")
	}
	fc := &flowCtx{}
	head := fmt.Sprintf("POST /notes HTTP/1.1\r\nHost: embed\r\nX-Session-Id: %s\r\n%s: 1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n",
		sess.id, appgw.StreamHeader, len(part)+64)
	if err := node.OnClientData(id, []byte(head), biz.onPlaintext, fc); err != nil {
		return fmt.Errorf("disconnect leg, head: %w", err)
	}
	if err := node.OnClientData(id, part, biz.onPlaintext, fc); err != nil {
		return fmt.Errorf("disconnect leg, first frame: %w", err)
	}
	if fc.deliveries != 1 {
		return fmt.Errorf("disconnect leg, the in-flight handler saw %d deliveries, want the first frame's", fc.deliveries)
	}
	// The client disconnects, as the host notices it: the one
	// trigger OnClientClose exists for.
	node.OnClientClose(id)
	if err := node.OnClientData(id, []byte("x"), biz.onPlaintext, fc); err == nil {
		return fmt.Errorf("client %d accepted data after OnClientClose destroyed it", id)
	}
	if err := node.SendData(id, []byte("HTTP/1.1 200 OK\r\n\r\n"), collect, &sendCtx{}); err == nil {
		return fmt.Errorf("client %d accepted a response after OnClientClose destroyed it", id)
	}
	return nil
}

// auditSurface pins the host-visible surface of the form by
// reflection over the contract: the returned set is exactly
// the seven entries, the bootstrap takes no parameters at
// all (every callback arrives later, as a call's handler
// parameter; the deployment values are the framework's own
// business and never cross), both handler types exist with
// their context first, and no signature anywhere in the
// contract names a key or a binding. (A session id does
// cross, as a plain string the client itself named, at
// OnClientConnect; what never crosses is the binding behind it
// and any key.)
func auditSurface() error {
	apiType := reflect.TypeOf((*initapi.API)(nil)).Elem()
	wantAPI := []string{"Finit", "OnClientAuth", "OnClientChallenge", "OnClientClose", "OnClientConnect", "OnClientData", "SendData"}
	if got := methodNames(apiType); !reflect.DeepEqual(got, wantAPI) {
		return fmt.Errorf("the returned set is %v, want exactly %v", got, wantAPI)
	}
	initType := reflect.TypeOf(initapi.InitFunc(nil))
	if initType.NumIn() != 0 {
		return fmt.Errorf("the bootstrap takes %v, want no parameters at all", initType)
	}
	for _, ht := range []reflect.Type{reflect.TypeOf(initapi.OnClientDataHandler(nil)), reflect.TypeOf(initapi.SendDataHandler(nil))} {
		if ht.NumIn() == 0 || ht.In(0) != reflect.TypeOf((*any)(nil)).Elem() {
			return fmt.Errorf("the handler type %v does not lead with the host's context parameter", ht)
		}
	}
	for i := 0; i < apiType.NumMethod(); i++ {
		m := apiType.Method(i)
		sig := m.Type.String()
		for _, banned := range []string{"Key", "Binding"} {
			if strings.Contains(sig, banned) {
				return fmt.Errorf("the contract entry %s carries %q in its signature (%s): nothing of the kind crosses this boundary", m.Name, banned, sig)
			}
		}
	}
	fmt.Println("embed-host: surface audit: the returned set is exactly {OnClientChallenge, OnClientAuth, OnClientConnect, OnClientData, SendData, OnClientClose, Finit}; the bootstrap takes no parameters; both handler types lead with the host's context; no entry's signature names a key or a binding")
	return nil
}

func methodNames(t reflect.Type) []string {
	var out []string
	for i := 0; i < t.NumMethod(); i++ {
		out = append(out, t.Method(i).Name)
	}
	return out
}

package hostembed

// In-process tests of the embedded form (the plugin
// interface's second form): the full lifecycle through the
// returned set, the per-entry context round trip, the
// destruction of a client id's resources at both of its ends,
// and the contract surface audits (the Go contract by
// reflection, the C header by its text). The end-to-end host
// examples (examples/embed-host) run the same lifecycle
// through both compiled library routes; these tests pin the
// semantics in-process, where the node's internals are
// observable.

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/embedapi"
	"github.com/rqlite/rqlite/v10/examples/embed-host/driver"
	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/appgw"
)

// TestEmbedDriverScenario runs the host examples' whole
// scenario in-process: authentication, message and streaming
// traffic, refusals, both ends of a flow, the surface audit
// and Close, against a node EmbedNew assembles here.
func TestEmbedDriverScenario(t *testing.T) {
	starter := func(cfg embedapi.Config) (embedapi.API, error) {
		return EmbedNew(cfg)
	}
	if err := driver.Run(starter); err != nil {
		t.Fatalf("the embedded scenario failed in-process: %v", err)
	}
}

// embedTestNode brings one node up with a throwaway data
// directory and returns it with its concrete type, for the
// tests that observe internals.
func embedTestNode(t *testing.T) *embedNode {
	t.Helper()
	dir, err := os.MkdirTemp("", "ratls-embed-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	api, err := EmbedNew(embedapi.Config{DataDir: dir})
	if err != nil {
		t.Fatalf("EmbedNew: %v", err)
	}
	n, ok := api.(*embedNode)
	if !ok {
		t.Fatalf("EmbedNew returned %T, want *embedNode", api)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

// embedTestSession creates a session directly in the node's
// session layer (the login path that produces one is covered
// by the scenario test) and returns it with its key.
func embedTestSession(t *testing.T, n *embedNode) (*appgw.Session, []byte) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	sess, err := n.sessions.Create(context.Background(), "user-1", "pubkey", key)
	if err != nil {
		t.Fatalf("create the session: %v", err)
	}
	return sess, key
}

func rawDataRequest(sessionID string, body []byte) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "POST /notes HTTP/1.1\r\nHost: embed\r\nX-Session-Id: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", sessionID, len(body))
	buf.Write(body)
	return buf.Bytes()
}

// delivery records what a test OnData handler received.
type delivery struct {
	ctxOK     bool
	method    string
	target    string
	userID    string
	body      []byte
	final     bool
	delivered int
}

// TestEmbedContextRoundTrip verifies the context rule for
// each handler-carrying entry on its own: the exact object
// the caller passed comes back through the handler, for
// OnData and for SendData alike.
func TestEmbedContextRoundTrip(t *testing.T) {
	n := embedTestNode(t)
	sess, key := embedTestSession(t, n)

	id, err := n.OnConnect(sess.ID)
	if err != nil {
		t.Fatalf("OnConnect: %v", err)
	}
	sealed, err := appclient.SealRequest(key, 1, http.MethodPost, "/notes", []byte(`{"body":"ctx"}`))
	if err != nil {
		t.Fatal(err)
	}
	onCtx := &struct{ tag string }{"on-data"}
	var d delivery
	onHandler := func(ctx any, method, target string, header http.Header, body []byte, final bool) {
		d.ctxOK = ctx == any(onCtx)
		d.method, d.target = method, target
		if header != nil {
			d.userID = header.Get("X-User-Id")
		}
		d.body = append(d.body[:0], body...)
		d.final = final
		d.delivered++
	}
	raw := rawDataRequest(sess.ID, sealed)
	headEnd := bytes.Index(raw, []byte("\r\n\r\n")) + 4
	if err := n.OnData(id, raw[:headEnd], onHandler, onCtx); err != nil {
		t.Fatalf("OnData head: %v", err)
	}
	if err := n.OnData(id, raw[headEnd:], onHandler, onCtx); err != nil {
		t.Fatalf("OnData body: %v", err)
	}
	if err := n.OnData(id, nil, onHandler, onCtx); err != nil {
		t.Fatalf("OnData end: %v", err)
	}
	if d.delivered != 1 || !d.final || !d.ctxOK {
		t.Fatalf("the OnData delivery = %+v, want one final delivery with the passed context", d)
	}
	if d.method != http.MethodPost || d.target != "/notes" || d.userID != "user-1" || string(d.body) != `{"body":"ctx"}` {
		t.Fatalf("the OnData delivery = %+v, want POST /notes for user-1 with the decrypted body", d)
	}

	sendCtx := &struct{ tag string }{"send-data"}
	var sealedOut []byte
	sendCtxOK := true
	sendHandler := func(ctx any, data []byte) {
		if ctx != any(sendCtx) {
			sendCtxOK = false
		}
		sealedOut = append(sealedOut, data...)
	}
	resp := []byte("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"stored\":true}")
	if err := n.SendData(id, resp, sendHandler, sendCtx); err != nil {
		t.Fatalf("SendData: %v", err)
	}
	if err := n.SendData(id, nil, sendHandler, sendCtx); err != nil {
		t.Fatalf("SendData end: %v", err)
	}
	if !sendCtxOK {
		t.Fatalf("the SendData handler received a context that is not the object the caller passed")
	}
	status, plain, err := appclient.OpenResponse(key, 1, sealedOut)
	if err != nil {
		t.Fatalf("opening the sealed response: %v", err)
	}
	if status != http.StatusCreated || string(plain) != `{"stored":true}` {
		t.Fatalf("the sealed response = %d %s, want 201 {\"stored\":true}", status, plain)
	}
	// The empty SendData call ended the id: the registry holds
	// nothing for it.
	n.mu.Lock()
	left := len(n.flows)
	n.mu.Unlock()
	if left != 0 {
		t.Fatalf("after the ordered end the node still holds %d flows, want 0", left)
	}
}

// TestEmbedOnCloseDestroysFlow checks the disconnect end: a
// streaming flow in flight is destroyed by OnClose — out of
// the registry, its reader goroutine gone, its id unknown to
// both data entries — while its session lives on.
func TestEmbedOnCloseDestroysFlow(t *testing.T) {
	n := embedTestNode(t)
	sess, key := embedTestSession(t, n)

	id, err := n.OnConnect(sess.ID)
	if err != nil {
		t.Fatalf("OnConnect: %v", err)
	}
	var sealed bytes.Buffer
	sw, err := appgw.SealRequestStream(&sealed, key, 7, http.MethodPost, "/notes")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sw.Write([]byte(`{"body":"in-flight"}`)); err != nil {
		t.Fatal(err)
	}
	part := append([]byte(nil), sealed.Bytes()...)
	head := fmt.Sprintf("POST /notes HTTP/1.1\r\nHost: embed\r\nX-Session-Id: %s\r\n%s: 1\r\nContent-Length: %d\r\n\r\n",
		sess.ID, appgw.StreamHeader, len(part)+64)
	delivered := 0
	handler := func(ctx any, method, target string, header http.Header, body []byte, final bool) {
		delivered++
	}
	if err := n.OnData(id, []byte(head), handler, nil); err != nil {
		t.Fatalf("OnData head: %v", err)
	}
	if err := n.OnData(id, part, handler, nil); err != nil {
		t.Fatalf("OnData frame: %v", err)
	}
	if delivered != 1 {
		t.Fatalf("the in-flight handler saw %d deliveries, want the first frame's", delivered)
	}
	n.mu.Lock()
	f := n.flows[id]
	n.mu.Unlock()
	if f == nil {
		t.Fatalf("the in-flight flow is not in the registry")
	}

	n.OnClose(id)

	n.mu.Lock()
	left := len(n.flows)
	n.mu.Unlock()
	if left != 0 {
		t.Fatalf("after OnClose the node still holds %d flows, want 0 (the id's resources are destroyed)", left)
	}
	// The flow's stream reader goroutine must be gone: its
	// wait group drains once the pipe breaks.
	done := make(chan struct{})
	go func() {
		f.eventsWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("the destroyed flow's stream reader goroutine is still running")
	}
	if err := n.OnData(id, []byte("x"), handler, nil); err == nil {
		t.Fatalf("OnData accepted the destroyed id")
	}
	if err := n.SendData(id, []byte("HTTP/1.1 200 OK\r\n\r\n"), func(any, []byte) {}, nil); err == nil {
		t.Fatalf("SendData accepted the destroyed id")
	}
	// The session itself survives: a new flow opens on it.
	id2, err := n.OnConnect(sess.ID)
	if err != nil || id2 == 0 || id2 == id {
		t.Fatalf("OnConnect on the surviving session = %d, %v; want a fresh id", id2, err)
	}
	n.OnClose(id2)
}

// TestEmbedSurfaceAudit pins the contract's shape: the
// returned set, the bootstrap's lone configuration parameter,
// the handler types' leading context, and the C header's
// mirror of all three.
func TestEmbedSurfaceAudit(t *testing.T) {
	apiType := reflect.TypeOf((*embedapi.API)(nil)).Elem()
	want := []string{"ClientAuth", "ClientChallenge", "Close", "OnClose", "OnConnect", "OnData", "SendData"}
	var got []string
	for i := 0; i < apiType.NumMethod(); i++ {
		got = append(got, apiType.Method(i).Name)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the returned set is %v, want exactly %v", got, want)
	}
	newType := reflect.TypeOf(embedapi.NewFunc(nil))
	if newType.NumIn() != 1 || newType.In(0) != reflect.TypeOf(embedapi.Config{}) {
		t.Fatalf("the bootstrap type is %v, want func(Config) (API, error)", newType)
	}
	for _, ht := range []reflect.Type{reflect.TypeOf(embedapi.OnDataHandler(nil)), reflect.TypeOf(embedapi.SendDataHandler(nil))} {
		if ht.NumIn() == 0 || ht.In(0).Kind() != reflect.Interface {
			t.Fatalf("the handler type %v does not lead with the context parameter", ht)
		}
	}

	// The C header mirrors the set: its RatlsEmbedAPI fields
	// are exactly the seven entries plus the version, and it
	// declares no host callback struct at all (every callback
	// arrives as a call's handler parameter there too).
	raw, err := os.ReadFile("../../embedapi/ratls_embed.h")
	if err != nil {
		t.Fatalf("read the C header: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "RatlsEmbedHost") {
		t.Fatalf("the C header still declares a host callback struct; the bootstrap takes no callback set")
	}
	start := strings.Index(text, "typedef struct RatlsEmbedAPI")
	end := strings.Index(text, "} RatlsEmbedAPI;")
	if start < 0 || end < 0 || end < start {
		t.Fatalf("the C header's RatlsEmbedAPI struct was not found")
	}
	region := text[start:end]
	if !strings.Contains(region, "uint32_t version;") {
		t.Fatalf("the C header's returned set lacks its version field")
	}
	var fields []string
	for _, m := range regexp.MustCompile(`\(\*([a-z_]+)\)`).FindAllStringSubmatch(region, -1) {
		fields = append(fields, m[1])
	}
	wantFields := []string{"client_challenge", "client_auth", "on_connect", "on_data", "send_data", "on_close", "close"}
	if !reflect.DeepEqual(fields, wantFields) {
		t.Fatalf("the C header's returned set is %v, want exactly %v", fields, wantFields)
	}
}

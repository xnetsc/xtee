package libnode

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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/examples/embed-host/driver"
	"github.com/rqlite/rqlite/v10/initapi"
	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/appgw"
)

// TestDriverScenario runs the host examples' whole
// scenario in-process: authentication, message and streaming
// traffic, refusals, both ends of a flow, the surface audit
// and Finit, against a node Init assembles here.
func TestDriverScenario(t *testing.T) {
	dep, err := driver.PrepareDeployment()
	if err != nil {
		t.Fatalf("preparing the deployment: %v", err)
	}
	defer dep.Close()
	starter := func() (initapi.API, error) {
		return Init()
	}
	if err := driver.Run(dep, starter); err != nil {
		t.Fatalf("the embedded scenario failed in-process: %v", err)
	}
}

// embedTestNode brings one node up with a fresh data area
// and returns it with its concrete type, for the tests that
// observe internals. The data area is the framework's fixed
// place (/data, the deployment's data mount): the test
// empties it before the start, as a fresh deployment's mount
// starts empty, and pins the chain values of the deployment
// environment to unset, so no registration source is wired.
func embedTestNode(t *testing.T) *node {
	t.Helper()
	t.Setenv("RATLS_REGISTRY_RPC", "")
	t.Setenv("RATLS_CONTRACT_ADDR", "")
	t.Setenv("RATLS_SESSION_TTL_SECONDS", "")
	if err := os.RemoveAll("/data"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll("/data") })
	api, err := Init()
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	n, ok := api.(*node)
	if !ok {
		t.Fatalf("Init returned %T, want *node", api)
	}
	t.Cleanup(func() { _ = n.Finit() })
	return n
}

// embedTestSession creates a session directly in the node's
// session layer (the login path that produces one is covered
// by the scenario test) and returns it with its key.
func embedTestSession(t *testing.T, n *node) (*appgw.Session, []byte) {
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

// delivery records what a test OnClientData handler received.
type delivery struct {
	ctxOK     bool
	method    string
	target    string
	userID    string
	body      []byte
	final     bool
	delivered int
}

// TestContextRoundTrip verifies the context rule for
// each handler-carrying entry on its own: the exact object
// the caller passed comes back through the handler, for
// OnClientData and for SendData alike.
func TestContextRoundTrip(t *testing.T) {
	n := embedTestNode(t)
	sess, key := embedTestSession(t, n)

	id, err := n.OnClientConnect(sess.ID)
	if err != nil {
		t.Fatalf("OnClientConnect: %v", err)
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
	if err := n.OnClientData(id, raw[:headEnd], onHandler, onCtx); err != nil {
		t.Fatalf("OnClientData head: %v", err)
	}
	if err := n.OnClientData(id, raw[headEnd:], onHandler, onCtx); err != nil {
		t.Fatalf("OnClientData body: %v", err)
	}
	if err := n.OnClientData(id, nil, onHandler, onCtx); err != nil {
		t.Fatalf("OnClientData end: %v", err)
	}
	if d.delivered != 1 || !d.final || !d.ctxOK {
		t.Fatalf("the OnClientData delivery = %+v, want one final delivery with the passed context", d)
	}
	if d.method != http.MethodPost || d.target != "/notes" || d.userID != "user-1" || string(d.body) != `{"body":"ctx"}` {
		t.Fatalf("the OnClientData delivery = %+v, want POST /notes for user-1 with the decrypted body", d)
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

// TestOnClientCloseDestroysFlow checks the disconnect end: a
// streaming flow in flight is destroyed by OnClientClose — out of
// the registry, its reader goroutine gone, its id unknown to
// both data entries — while its session lives on.
func TestOnClientCloseDestroysFlow(t *testing.T) {
	n := embedTestNode(t)
	sess, key := embedTestSession(t, n)

	id, err := n.OnClientConnect(sess.ID)
	if err != nil {
		t.Fatalf("OnClientConnect: %v", err)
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
	if err := n.OnClientData(id, []byte(head), handler, nil); err != nil {
		t.Fatalf("OnClientData head: %v", err)
	}
	if err := n.OnClientData(id, part, handler, nil); err != nil {
		t.Fatalf("OnClientData frame: %v", err)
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

	n.OnClientClose(id)

	n.mu.Lock()
	left := len(n.flows)
	n.mu.Unlock()
	if left != 0 {
		t.Fatalf("after OnClientClose the node still holds %d flows, want 0 (the id's resources are destroyed)", left)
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
	if err := n.OnClientData(id, []byte("x"), handler, nil); err == nil {
		t.Fatalf("OnClientData accepted the destroyed id")
	}
	if err := n.SendData(id, []byte("HTTP/1.1 200 OK\r\n\r\n"), func(any, []byte) {}, nil); err == nil {
		t.Fatalf("SendData accepted the destroyed id")
	}
	// The session itself survives: a new flow opens on it.
	id2, err := n.OnClientConnect(sess.ID)
	if err != nil || id2 == 0 || id2 == id {
		t.Fatalf("OnClientConnect on the surviving session = %d, %v; want a fresh id", id2, err)
	}
	n.OnClientClose(id2)
}

// TestSurfaceAudit pins the contract's shape: the
// returned set, the bootstrap's zero parameters, the handler
// types' leading context, and the C header's mirror of all
// three.
func TestSurfaceAudit(t *testing.T) {
	apiType := reflect.TypeOf((*initapi.API)(nil)).Elem()
	want := []string{"ClientInfo", "FileClose", "FileDelete", "FileList", "FileOpen", "FileRead", "FileSeek", "FileSize", "FileWrite", "Finit", "JWTIssue", "JWTIssuerInfo", "JWTStatus", "OnClientAuth", "OnClientChallenge", "OnClientClose", "OnClientConnect", "OnClientData", "SendData"}
	var got []string
	for i := 0; i < apiType.NumMethod(); i++ {
		got = append(got, apiType.Method(i).Name)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the returned set is %v, want exactly %v", got, want)
	}
	initType := reflect.TypeOf(initapi.InitFunc(nil))
	if initType.NumIn() != 0 {
		t.Fatalf("the bootstrap type is %v, want func() (API, error)", initType)
	}
	for _, ht := range []reflect.Type{reflect.TypeOf(initapi.OnClientDataHandler(nil)), reflect.TypeOf(initapi.SendDataHandler(nil))} {
		if ht.NumIn() == 0 || ht.In(0).Kind() != reflect.Interface {
			t.Fatalf("the handler type %v does not lead with the context parameter", ht)
		}
	}

	// The C header mirrors the set: its RatlsAPI fields
	// are exactly the nineteen entries plus the version, and it
	// declares no host callback struct at all (every callback
	// arrives as a call's handler parameter there too).
	raw, err := os.ReadFile("../../initapi/ratls_init.h")
	if err != nil {
		t.Fatalf("read the C header: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "RatlsEmbedHost") {
		t.Fatalf("the C header still declares a host callback struct; the bootstrap takes no callback set")
	}
	start := strings.Index(text, "typedef struct RatlsAPI")
	end := strings.Index(text, "} RatlsAPI;")
	if start < 0 || end < 0 || end < start {
		t.Fatalf("the C header's RatlsAPI struct was not found")
	}
	region := text[start:end]
	if !strings.Contains(region, "uint32_t version;") {
		t.Fatalf("the C header's returned set lacks its version field")
	}
	var fields []string
	for _, m := range regexp.MustCompile(`\(\*([a-z_]+)\)`).FindAllStringSubmatch(region, -1) {
		fields = append(fields, m[1])
	}
	wantFields := []string{"on_client_challenge", "on_client_auth", "on_client_connect", "on_client_data", "send_data", "on_client_close", "finit", "jwt_status", "jwt_issue", "jwt_issuer_info", "client_info", "file_open", "file_read", "file_write", "file_close", "file_delete", "file_list", "file_seek", "file_size"}
	if !reflect.DeepEqual(fields, wantFields) {
		t.Fatalf("the C header's returned set is %v, want exactly %v", fields, wantFields)
	}
}

// TestClientInfoSessionRecord checks the ClientInfo entry
// against a session the test creates directly in the session
// layer: the answer carries the session record's own fields
// (user id and provider) and no login detail (none was
// captured, the login path not having run), and once the
// flow is destroyed — and for an id that never existed —
// the answer is the no-information result with no error.
// The full public-key detail answer is covered by the
// driver scenario (TestDriverScenario and the compiled
// examples), where a real login runs.
func TestClientInfoSessionRecord(t *testing.T) {
	n := embedTestNode(t)
	sess, _ := embedTestSession(t, n)

	id, err := n.OnClientConnect(sess.ID)
	if err != nil {
		t.Fatalf("OnClientConnect: %v", err)
	}
	info, err := n.ClientInfo(id)
	if err != nil {
		t.Fatalf("ClientInfo on a live flow: %v", err)
	}
	if info == nil {
		t.Fatalf("ClientInfo on a live flow answered no information")
	}
	if info.UserID != "user-1" || info.Provider != "pubkey" {
		t.Fatalf("ClientInfo = %+v, want the session record's user-1 / pubkey", info)
	}
	if info.Pubkey != nil || info.OAuth != nil {
		t.Fatalf("ClientInfo = %+v, want no login detail for a session created without a login", info)
	}
	n.OnClientClose(id)
	info, err = n.ClientInfo(id)
	if err != nil || info != nil {
		t.Fatalf("ClientInfo after the flow's end = (%+v, %v), want (nil, nil)", info, err)
	}
	info, err = n.ClientInfo(1 << 40)
	if err != nil || info != nil {
		t.Fatalf("ClientInfo for an unknown id = (%+v, %v), want (nil, nil)", info, err)
	}
}

// TestJWTUnconfigured checks the JWT entries on a node whose
// deployment does not enable the issuer feature: the status
// answers honestly and the other two refuse.
func TestJWTUnconfigured(t *testing.T) {
	n := embedTestNode(t)
	st, err := n.JWTStatus()
	if err != nil {
		t.Fatalf("JWTStatus: %v", err)
	}
	if st.Configured || st.Ready || st.Detail == "" {
		t.Fatalf("JWTStatus = %+v, want configured=false with a detail", st)
	}
	if _, err := n.JWTIssue("aliyun", ""); err == nil {
		t.Fatalf("JWTIssue minted on an unconfigured node")
	}
	if _, err := n.JWTIssuerInfo(); err == nil {
		t.Fatalf("JWTIssuerInfo answered on an unconfigured node")
	}
}

// TestJWTConfigured checks the JWT entries on a node whose
// deployment enables the issuer feature through the first
// form's own environment channel: the status turns ready
// once the leader creates the signing key, and a minted
// token verifies against the registration document's own
// key — the same oidckms implementation the first form's
// suite is served by.
func TestJWTConfigured(t *testing.T) {
	t.Setenv("RATLS_REGISTRY_RPC", "")
	t.Setenv("RATLS_CONTRACT_ADDR", "")
	t.Setenv("RATLS_SESSION_TTL_SECONDS", "")
	t.Setenv("RATLS_OIDC_KMS", "1")
	t.Setenv("RATLS_OIDC_ISSUER_URL", "https://embed-test.example")
	if err := os.RemoveAll("/data"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll("/data") })
	api, err := Init()
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	n, ok := api.(*node)
	if !ok {
		t.Fatalf("Init returned %T, want *node", api)
	}
	t.Cleanup(func() { _ = n.Finit() })

	var st *initapi.JWTStatus
	deadline := time.Now().Add(60 * time.Second)
	for {
		st, err = n.JWTStatus()
		if err != nil {
			t.Fatalf("JWTStatus: %v", err)
		}
		if !st.Configured {
			t.Fatalf("JWTStatus = %+v, want the feature configured", st)
		}
		if st.Ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the issuer key never became ready: %+v", st)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if st.Issuer != "https://embed-test.example" || st.KID == "" {
		t.Fatalf("the ready status = %+v, want the configured issuer URL and a key id", st)
	}
	token, err := n.JWTIssue("aliyun", "")
	if err != nil {
		t.Fatalf("JWTIssue: %v", err)
	}
	doc, err := n.JWTIssuerInfo()
	if err != nil {
		t.Fatalf("JWTIssuerInfo: %v", err)
	}
	if err := verifyTokenAgainstDocument(token, doc, st.KID); err != nil {
		t.Fatalf("the minted token does not verify: %v", err)
	}
	if _, err := n.JWTIssue("aliyun", "an-unregistered-audience"); err == nil {
		t.Fatalf("JWTIssue minted for an unregistered audience")
	}
}

// jwksFromRegistration extracts the JWKS document from the
// issuer registration document (its per-cloud sections'
// documents list, the entry of kind "jwks").
func jwksFromRegistration(registration []byte) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(registration, &doc); err != nil {
		return nil, fmt.Errorf("the registration document does not parse: %w", err)
	}
	var walk func(v any) (string, bool)
	walk = func(v any) (string, bool) {
		switch t := v.(type) {
		case map[string]any:
			if t["kind"] == "jwks" {
				if content, ok := t["content"].(string); ok && content != "" {
					return content, true
				}
			}
			for _, child := range t {
				if content, ok := walk(child); ok {
					return content, true
				}
			}
		case []any:
			for _, child := range t {
				if content, ok := walk(child); ok {
					return content, true
				}
			}
		}
		return "", false
	}
	content, ok := walk(doc)
	if !ok {
		return nil, fmt.Errorf("the registration document carries no JWKS")
	}
	return []byte(content), nil
}

// verifyTokenAgainstDocument checks one minted token's
// signature against the JWKS the registration document
// carries, and its issuer claim.
func verifyTokenAgainstDocument(token string, registration []byte, wantKID string) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fmt.Errorf("the token has %d segments, want 3", len(parts))
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return err
	}
	var header struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return err
	}
	// The deployment carries no contract value for the
	// issuer signing algorithm, so the issuer created its
	// key under the default, ecdsa_secp256r1_sha256 (ES256).
	if header.Alg != "ES256" || header.KID != wantKID {
		return fmt.Errorf("the token header = alg %q kid %q, want ES256 / %q", header.Alg, header.KID, wantKID)
	}
	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	var claims map[string]any
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		return err
	}
	if claims["iss"] != "https://embed-test.example" {
		return fmt.Errorf("the token issuer is %v", claims["iss"])
	}
	jwksRaw, err := jwksFromRegistration(registration)
	if err != nil {
		return err
	}
	var jwks struct {
		Keys []struct {
			KID string `json:"kid"`
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwksRaw, &jwks); err != nil {
		return err
	}
	var pub *ecdsa.PublicKey
	for _, k := range jwks.Keys {
		if k.KID != header.KID {
			continue
		}
		if k.Kty != "EC" || k.Crv != "P-256" {
			return fmt.Errorf("the JWKS key form = %s/%s, want EC/P-256", k.Kty, k.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return err
		}
		pub = &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}
	}
	if pub == nil {
		return fmt.Errorf("the JWKS carries no key with the token's key id")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	if len(sig) != 64 {
		return fmt.Errorf("the ES256 signature is %d bytes, want the fixed-width 64", len(sig))
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	sv := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, sv) {
		return fmt.Errorf("the token signature does not verify under the JWKS key")
	}
	return nil
}

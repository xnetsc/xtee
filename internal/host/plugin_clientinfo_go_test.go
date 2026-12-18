//go:build !race

package host

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appgw"
)

// clientInfoFixtureMain is a Go plugin project whose request
// targets coordinate two simultaneously live clients:
//
//	/hold   record own id as the held client, wait until the
//	        probing client releases it, then query own id and
//	        the probing client's id and answer with both
//	        results
//	/probe  record own id as the probing client, query own id
//	        and the held client's id (both live at that
//	        moment), answer with both results, and release the
//	        held client only once this client has ended
//	/state  answer which ids have been recorded, so the test
//	        can wait until the held client is in place
const clientInfoFixtureMain = `
package main

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/rqlite/rqlite/v10/pluginapi"
)

var (
	mu       sync.Mutex
	bufs     = map[uint64][]byte{}
	heldID   uint64
	otherID  uint64
	release  = make(chan struct{})
	released bool
)

type infoEvents struct{ api pluginapi.Framework }

func (e infoEvents) OnClientOpen(clientID uint64) error { return nil }

func (e infoEvents) OnClientClose(clientID uint64) {}

func userOf(info *pluginapi.ClientInfo) string {
	if info == nil {
		return "<nil>"
	}
	return info.UserID
}

func (e infoEvents) respond(clientID uint64, body string) error {
	resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	if err := e.api.ClientSend(clientID, []byte(resp)); err != nil {
		return err
	}
	return e.api.ClientSend(clientID, nil)
}

func (e infoEvents) OnClientData(clientID uint64, data []byte) error {
	if len(data) != 0 {
		mu.Lock()
		bufs[clientID] = append(bufs[clientID], data...)
		mu.Unlock()
		return nil
	}
	mu.Lock()
	req := string(bufs[clientID])
	delete(bufs, clientID)
	mu.Unlock()
	path := ""
	if fields := strings.Fields(req); len(fields) >= 2 {
		path = fields[1]
	}
	switch path {
	case "/state":
		mu.Lock()
		body := fmt.Sprintf("held=%d other=%d", heldID, otherID)
		mu.Unlock()
		return e.respond(clientID, body)
	case "/hold":
		mu.Lock()
		heldID = clientID
		mu.Unlock()
		select {
		case <-release:
		case <-time.After(20 * time.Second):
			return e.respond(clientID, "timeout")
		}
		mu.Lock()
		other := otherID
		mu.Unlock()
		self, err := e.api.ClientInfo(clientID)
		if err != nil {
			return err
		}
		otherInfo, err := e.api.ClientInfo(other)
		if err != nil {
			return err
		}
		return e.respond(clientID, fmt.Sprintf("self=%s other=%s", userOf(self), userOf(otherInfo)))
	case "/probe":
		mu.Lock()
		otherID = clientID
		held := heldID
		mu.Unlock()
		self, err := e.api.ClientInfo(clientID)
		if err != nil {
			return err
		}
		heldInfo, err := e.api.ClientInfo(held)
		if err != nil {
			return err
		}
		body := fmt.Sprintf("self=%s held=%s", userOf(self), userOf(heldInfo))
		// Answer first: the empty send in respond ends this
		// client and retires its id before it returns, and
		// only then is the held client released, so its query
		// for this id runs strictly after the end.
		err = e.respond(clientID, body)
		mu.Lock()
		if !released {
			released = true
			close(release)
		}
		mu.Unlock()
		return err
	}
	return e.respond(clientID, "unknown path")
}

func start(api pluginapi.Framework) (pluginapi.Events, error) {
	return infoEvents{api: api}, nil
}

var RatlsPluginStart pluginapi.StartFunc = start

func main() {}
`

// The Go form of the client information query, with two
// clients live at once: while the held client's exchange is
// still in flight, the probing client asks for the held
// client's id and must receive the held client's information,
// keyed to that id, alongside its own for its own id. Once the
// probing client has ended, the held client asking for its id
// must receive the no-information answer, while its own id
// still yields its own information.
func TestGoPluginClientInfoCrossClient(t *testing.T) {
	path := buildPluginProject(t, contractDir(t), clientInfoFixtureMain)

	repo := newInfoSessions()
	frameworkServices.sessions = repo
	defer func() { frameworkServices.sessions = nil }()

	ctx := t.Context()
	if _, err := repo.CreateWithID(ctx, "sess-a", "user-a", "google", []byte("key-a"),
		&appgw.SessionDetails{OAuth: &appgw.OAuthDetails{Claims: map[string]any{"sub": "user-a"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreateWithID(ctx, "sess-b", "user-b", "pubkey", []byte("key-b"),
		&appgw.SessionDetails{Pubkey: &appgw.PubkeyDetails{
			KeyHash:  "user-b",
			KeyType:  appgw.LoginKeyTypeEd25519,
			KemTypes: []string{appgw.KemTypeX25519MLKEM768},
		}}); err != nil {
		t.Fatal(err)
	}

	loaded, err := loadPlugin(path, PluginMechanismGoPlugin, nil)
	if err != nil {
		t.Fatalf("load Go plugin: %v", err)
	}
	transport, err := loaded.start()
	if err != nil {
		t.Fatalf("start Go plugin: %v", err)
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: transport}

	call := func(target, sessionID string) string {
		req, err := http.NewRequest(http.MethodPost, "http://business"+target, strings.NewReader("x"))
		if err != nil {
			t.Fatal(err)
		}
		if sessionID != "" {
			req.Header.Set("X-Session-Id", sessionID)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}

	// The held client goes first, in the background: its
	// exchange stays in flight inside the plugin until the
	// probing client releases it.
	heldResult := make(chan string, 1)
	go func() {
		req, err := http.NewRequest(http.MethodPost, "http://business/hold", strings.NewReader("x"))
		if err != nil {
			heldResult <- "request error: " + err.Error()
			return
		}
		req.Header.Set("X-Session-Id", "sess-a")
		resp, err := client.Do(req)
		if err != nil {
			heldResult <- "round trip error: " + err.Error()
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			heldResult <- "read error: " + err.Error()
			return
		}
		heldResult <- string(body)
	}()

	// Wait until the plugin has the held client in place.
	deadline := time.Now().Add(15 * time.Second)
	for {
		state := call("/state", "")
		if state != "" && !strings.HasPrefix(state, "held=0 ") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("held client never registered; last state %q", state)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// The probing client runs while the held one is live: its
	// own id yields its own information, the held client's id
	// yields the held client's, neither swapped nor merged.
	if got, want := call("/probe", "sess-b"), "self=user-b held=user-a"; got != want {
		t.Fatalf("probing client report = %q, want %q", got, want)
	}

	// The probing client has now ended (its response completed
	// the exchange): the held client, released, still reads
	// its own information for its own id, and the ended
	// client's id answers with no information.
	select {
	case got := <-heldResult:
		if want := "self=user-a other=<nil>"; got != want {
			t.Fatalf("held client report = %q, want %q", got, want)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("held client never completed")
	}
}

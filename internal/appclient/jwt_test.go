package appclient_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rqlite/rqlite/v10/internal/appclient"
)

// stubJWTGateway stands in for the gateway's login endpoints
// for the JWT form: it issues one fixed challenge and, on
// /auth, records the raw body and content type it received (a
// token presentation is judged by the body itself, not parsed
// into fields) before answering with a canned /auth response.
type stubJWTGateway struct {
	challenge string

	gotBody        string
	gotContentType string
}

func (g *stubJWTGateway) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/challenge", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"challenge": g.challenge, "expiresAt": 0})
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		g.gotBody = string(raw)
		g.gotContentType = r.Header.Get("Content-Type")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sessionId":      "sess-1",
			"userId":         "user-123",
			"negotiationKey": base64.StdEncoding.EncodeToString([]byte("negotiation key")),
			"attestation":    base64.StdEncoding.EncodeToString([]byte("attestation")),
		})
	})
	return mux
}

// TestAuthenticateJWT runs the client half of the JWT login
// flow: the caller fetches a challenge from the gateway (to
// carry to its issuer, outside this package), then presents
// the token it obtained, verbatim, as the /auth body.
func TestAuthenticateJWT(t *testing.T) {
	gw := &stubJWTGateway{challenge: "the-challenge"}
	ts := httptest.NewServer(gw.handler())
	defer ts.Close()

	challenge, err := appclient.FetchLoginChallenge(context.Background(), ts.Client(), ts.URL)
	if err != nil {
		t.Fatalf("FetchLoginChallenge: %v", err)
	}
	if challenge != "the-challenge" {
		t.Fatalf("challenge = %q, want the issued challenge", challenge)
	}

	token := "header.payload.signature"
	resp, err := appclient.AuthenticateJWT(context.Background(), ts.Client(), ts.URL, token)
	if err != nil {
		t.Fatalf("AuthenticateJWT: %v", err)
	}
	if resp.SessionID != "sess-1" {
		t.Fatalf("session id = %q, want sess-1", resp.SessionID)
	}
	if resp.UserID != "user-123" {
		t.Fatalf("user id = %q, want the token subject the gateway answered", resp.UserID)
	}
	if gw.gotBody != token {
		t.Fatalf("/auth body = %q, want the token presented verbatim", gw.gotBody)
	}
	if !strings.HasPrefix(gw.gotContentType, "application/jwt") {
		t.Fatalf("/auth content type = %q, want application/jwt", gw.gotContentType)
	}
}

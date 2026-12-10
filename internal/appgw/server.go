package appgw

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// Server is the framework host's app-facing HTTP server. It
// terminates OAuth authentication and the session encrypted channel,
// and forwards every other request, decrypted, in plaintext over a
// Unix socket to the business logic, returning the business logic's
// response re-encrypted into the session channel.
type Server struct {
	Verifier *OAuthVerifier
	Sessions *SessionStore
	// SocketAddr is the Unix socket address of the business logic,
	// in the form accepted by net.Dial("unix", ...). An address
	// starting with @ is an abstract socket.
	SocketAddr string

	httpClient *http.Client
}

// NewServer creates a Server forwarding to the given socket address.
func NewServer(v *OAuthVerifier, sessions *SessionStore, socketAddr string) *Server {
	return &Server{
		Verifier:   v,
		Sessions:   sessions,
		SocketAddr: socketAddr,
		httpClient: &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", socketAddr)
				},
			},
		},
	}
}

// Handler returns the HTTP handler for the app-facing listener.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/auth", s.handleAuth)
	mux.HandleFunc("/", s.handleForward)
	return mux
}

type authRequest struct {
	Provider string `json:"provider"`
	IDToken  string `json:"idToken"`
	// KemKey is the app client's ML-KEM-768 encapsulation key,
	// base64 encoded.
	KemKey string `json:"kemKey"`
}

type authResponse struct {
	SessionID     string `json:"sessionId"`
	KemCiphertext string `json:"kemCiphertext"`
	ExpiresAt     int64  `json:"expiresAt"`
}

// handleAuth performs OAuth verification and ML-KEM key agreement in
// one step, then stores the session (key, user id, expiry) in the
// database.
func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req authRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	userID, err := s.Verifier.Verify(r.Context(), req.Provider, req.IDToken)
	if err != nil {
		http.Error(w, fmt.Sprintf("authentication failed: %v", err), http.StatusUnauthorized)
		return
	}
	kemBytes, err := base64.StdEncoding.DecodeString(req.KemKey)
	if err != nil {
		http.Error(w, "bad kemKey", http.StatusBadRequest)
		return
	}
	ek, err := mlkem.NewEncapsulationKey768(kemBytes)
	if err != nil {
		http.Error(w, "bad kemKey", http.StatusBadRequest)
		return
	}
	shared, ciphertext := ek.Encapsulate()
	sessionID, err := NewSessionID()
	if err != nil {
		http.Error(w, "session create failed", http.StatusInternalServerError)
		return
	}
	sessKey, err := DeriveSessionKey(shared, sessionID)
	if err != nil {
		http.Error(w, "key derivation failed", http.StatusInternalServerError)
		return
	}
	sess, err := s.Sessions.CreateWithID(r.Context(), sessionID, userID, req.Provider, sessKey)
	if err != nil {
		http.Error(w, "session create failed", http.StatusInternalServerError)
		return
	}
	resp := authResponse{
		SessionID:     sess.ID,
		KemCiphertext: base64.StdEncoding.EncodeToString(ciphertext),
		ExpiresAt:     sess.ExpiresAt,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// handleForward decrypts the request envelope with the session key,
// forwards the plaintext request over the Unix socket, and encrypts
// the response back into the session channel.
func (s *Server) handleForward(w http.ResponseWriter, r *http.Request) {
	sessionID := r.Header.Get("X-Session-Id")
	if sessionID == "" {
		http.Error(w, "missing session", http.StatusUnauthorized)
		return
	}
	sess, err := s.Sessions.Get(r.Context(), sessionID)
	if err != nil {
		http.Error(w, "session lookup failed", http.StatusInternalServerError)
		return
	}
	if sess == nil {
		http.Error(w, "unknown or expired session", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	var plaintext []byte
	if len(body) > 0 {
		env, err := DecodeEnvelope(body)
		if err != nil {
			http.Error(w, "bad envelope", http.StatusBadRequest)
			return
		}
		plaintext, err = Open(sess.Key, env)
		if err != nil {
			http.Error(w, "decrypt failed", http.StatusBadRequest)
			return
		}
	}

	fwd, err := http.NewRequestWithContext(r.Context(), r.Method, "http://business"+r.URL.RequestURI(), bytes.NewReader(plaintext))
	if err != nil {
		http.Error(w, "build forward request failed", http.StatusInternalServerError)
		return
	}
	for k, vs := range r.Header {
		if k == "X-Session-Id" {
			continue
		}
		for _, v := range vs {
			fwd.Header.Add(k, v)
		}
	}
	fwd.Header.Set("X-User-Id", sess.UserID)
	fwd.Header.Set("X-Session-Id", sess.ID)
	resp, err := s.httpClient.Do(fwd)
	if err != nil {
		http.Error(w, fmt.Sprintf("business logic unreachable: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		http.Error(w, "read business response failed", http.StatusBadGateway)
		return
	}
	for k, vs := range resp.Header {
		// Content-Length and the hop-by-hop headers describe the
		// plaintext response, not the envelope written below; copying
		// them would corrupt the response.
		switch http.CanonicalHeaderKey(k) {
		case "Content-Length", "Transfer-Encoding", "Connection", "Date":
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	env, err := Seal(sess.Key, respBody)
	if err != nil {
		http.Error(w, "encrypt response failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	out, _ := EncodeEnvelope(env)
	_, _ = w.Write(out)
}

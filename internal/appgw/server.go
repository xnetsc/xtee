package appgw

import (
	"bytes"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"
)

// AuthSigner is the framework host's RA-TLS identity, exposed to
// the gateway only as a certificate and a signing operation. The
// gateway signs every /auth response with it, so the client can
// verify that the response, and with it the session it is about to
// use, was produced by the attested TEE it intended to talk to. The
// private key itself never leaves the identity: it exists only in
// the host process memory and is never written to disk.
type AuthSigner interface {
	// CertificateDER returns the identity certificate, DER encoded.
	CertificateDER() []byte
	// Sign signs a digest with the identity private key.
	Sign(digest []byte) ([]byte, error)
}

// AuthResponseDigest computes the digest the host signs over an
// /auth response. The signed content is canonical: the session id,
// the ML-KEM ciphertext (base64, as transmitted), the expiry, the
// user id the host authenticated, and the hash of the client's
// ML-KEM encapsulation key the session was established for, in a
// fixed textual form with a domain separator. The key hash binds
// the response to the client's own key: a captured response
// replayed into a later /auth exchange was signed for a different
// key and fails the client's verification. Clients recompute this
// digest from the response fields and their own key and verify
// the signature under the public key of the identity certificate
// carried in the same response.
func AuthResponseDigest(sessionID, kemCiphertext string, expiresAt int64, userID string, kemKeyHash []byte) []byte {
	h := sha256.New()
	fmt.Fprintf(h, "ratls-auth-response-v1\n%s\n%s\n%d\n%s\n%x\n", sessionID, kemCiphertext, expiresAt, userID, kemKeyHash)
	return h.Sum(nil)
}

// Server is the framework host's app-facing HTTP server. It
// terminates OAuth authentication and the session encrypted channel,
// and forwards every other request, decrypted, to the business
// logic through the host's plugin transport (an in-process,
// event-driven hop with no socket), returning the business logic's
// response re-encrypted into the session channel.
type Server struct {
	Verifier *OAuthVerifier
	Sessions SessionRepository
	// Signer is the host's RA-TLS identity, used to sign /auth
	// responses. It must be set before the server serves /auth;
	// without it /auth fails closed.
	Signer AuthSigner
	// ClockReady reports whether the process's coordinated clock
	// has been initialised. Every app-facing request is refused
	// with 503 until it reports true: all time in this system is
	// coordinated time, and no request is judged against a clock
	// that has not adopted an anchor. The framework host always
	// wires it to the coordinated clock; when nil, requests are
	// served (the gateway is also used in tests without one).
	ClockReady func() bool
	// Transport carries forwarded requests to the business logic.
	// The framework host supplies the plugin event transport; a nil
	// Transport makes forwarding fail closed.
	Transport http.RoundTripper

	httpClient *http.Client
}

// NewServer creates a Server forwarding through the given
// transport (the host's in-process plugin transport).
func NewServer(v *OAuthVerifier, sessions SessionRepository, transport http.RoundTripper) *Server {
	s := &Server{Verifier: v, Sessions: sessions, Transport: transport}
	if transport != nil {
		s.httpClient = &http.Client{Timeout: 60 * time.Second, Transport: transport}
	}
	return s
}

// EnvelopeHeader is the request header that may carry a request
// envelope instead of the request body: the envelope JSON,
// base64 encoded (standard encoding), exactly as EncodeEnvelope
// produces it. The gateway consults it only when the request body
// is empty; a request with a body always speaks the body form,
// and the response envelope always travels in the response body.
//
// The header form exists for browser clients. The Fetch standard
// forbids a body on GET and HEAD requests, so a browser cannot
// send a body-carried envelope on a read at all; a header is the
// one carrier a browser can attach to any method. Nothing about
// the envelope changes: the same JSON, the same sequence and
// additional-data binding, judged by the same code path. The
// header form suits the small envelopes of reads; the body form
// remains the general carrier.
const EnvelopeHeader = "X-Envelope"

// Handler returns the HTTP handler for the app-facing listener.
// Every route sits behind the coordinated-clock gate: until the
// clock reports initialised, every app-facing request is refused
// with 503, /auth and forwarded traffic alike. The outermost
// layer is the CORS handler (see corsHandler), so browser
// clients can reach the gateway at all.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/auth", s.handleAuth)
	mux.HandleFunc("/", s.handleForward)
	return corsHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.ClockReady != nil && !s.ClockReady() {
			http.Error(w, "coordinated clock not initialised", http.StatusServiceUnavailable)
			return
		}
		mux.ServeHTTP(w, r)
	}))
}

// corsHandler adds Cross-Origin Resource Sharing support to the
// gateway: a preflight (an OPTIONS request carrying an
// Access-Control-Request-Method header) is answered directly,
// and every other response to a request that carried an Origin
// header repeats that origin in Access-Control-Allow-Origin.
//
// CORS here is a reachability policy for browsers, not a
// security boundary, and adding it weakens nothing: this
// gateway's security comes from remote attestation and the
// session envelope. A request is authorised by the session key
// sealed into its envelope, never by ambient browser state —
// the gateway sets no cookies and honours no ambient credential,
// so a cross-origin page gains nothing from being allowed to
// call: without a session key it can neither read nor forge a
// single envelope. What CORS controls is only whether a browser
// will let a page served from another origin (the demo client,
// an app's web view) make the call and read the response; a
// gateway that stays silent there is not more secure, just
// unreachable from browsers.
func corsHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Add("Vary", "Origin")
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			// A preflight carries no session material and no
			// request of its own; it is answered here, ahead of
			// the clock gate and the routes.
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS")
			if headers := r.Header.Get("Access-Control-Request-Headers"); headers != "" {
				w.Header().Set("Access-Control-Allow-Headers", headers)
			}
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type authRequest struct {
	Provider string `json:"provider"`
	IDToken  string `json:"idToken"`
	// KemKey is the app client's ML-KEM-768 encapsulation key,
	// base64 encoded. The key is bound to the ID token: the token's
	// nonce claim must be the SHA-256 hash of these key bytes, so a
	// key that did not go through the OAuth flow has no relation to
	// the credential and is rejected.
	KemKey string `json:"kemKey"`
}

type authResponse struct {
	SessionID     string `json:"sessionId"`
	KemCiphertext string `json:"kemCiphertext"`
	ExpiresAt     int64  `json:"expiresAt"`
	UserID        string `json:"userId"`
	// HostCertificate is the host's RA-TLS identity certificate,
	// DER encoded and base64 wrapped, and Signature is the host's
	// ML-DSA signature over AuthResponseDigest of the fields above.
	// Together they bind this response to the attested TEE: the
	// client verifies the quote chain in the certificate, its
	// measurement, and this signature before using the session.
	HostCertificate string `json:"hostCertificate"`
	Signature       string `json:"signature"`
}

// handleAuth performs OAuth verification, key binding verification,
// and ML-KEM key agreement in one step, then stores the session
// (key, user id, expiry) in the database and returns the session
// parameters signed with the host's RA-TLS identity.
//
// The binding is the point of the flow: the client's encapsulation
// key participates in the OAuth flow itself, carried as the
// SHA-256 hash of the key bytes in the ID token's nonce claim,
// under the provider's signature. Verification is mandatory and
// happens before any encapsulation or session creation: a token
// without a nonce, or a submitted key whose hash differs from the
// nonce, is rejected, because such a key has no proven relation to
// the authenticated user.
func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.Signer == nil {
		// Fail before any session is created: a session whose
		// response cannot be signed is unusable, and creating it
		// anyway would leave a persisted session behind for a
		// failed exchange.
		http.Error(w, "auth signing is not configured", http.StatusInternalServerError)
		return
	}
	var req authRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// Every authentication failure returns the same response.
	// The detailed reason (which check failed: signature, expiry,
	// key binding, ...) is a forging oracle — it tells an attacker
	// exactly how far a forged token got — so it goes to the host
	// log only.
	authFail := func(err error) {
		log.Printf("appgw: authentication failed (provider %s, client %s): %v", req.Provider, r.RemoteAddr, err)
		http.Error(w, "authentication failed", http.StatusUnauthorized)
	}
	userID, nonce, err := s.Verifier.Verify(r.Context(), req.Provider, req.IDToken)
	if err != nil {
		authFail(err)
		return
	}
	kemBytes, err := base64.StdEncoding.DecodeString(req.KemKey)
	if err != nil {
		http.Error(w, "bad kemKey", http.StatusBadRequest)
		return
	}
	if nonce == "" {
		authFail(fmt.Errorf("token carries no key binding (nonce)"))
		return
	}
	nonceHash, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil || len(nonceHash) != sha256.Size {
		authFail(fmt.Errorf("token key binding (nonce) is not a SHA-256 hash"))
		return
	}
	keyHash := sha256.Sum256(kemBytes)
	if subtle.ConstantTimeCompare(nonceHash, keyHash[:]) != 1 {
		authFail(fmt.Errorf("submitted key does not match the key bound in the token"))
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
		UserID:        userID,
	}
	digest := AuthResponseDigest(resp.SessionID, resp.KemCiphertext, resp.ExpiresAt, resp.UserID, keyHash[:])
	sig, err := s.Signer.Sign(digest)
	if err != nil {
		// The exchange failed after the session was created:
		// remove the row, so a failed /auth leaves no session
		// behind.
		if derr := s.Sessions.Delete(r.Context(), sess.ID); derr != nil {
			log.Printf("appgw: delete session of a failed /auth exchange: %v", derr)
		}
		http.Error(w, "sign auth response failed", http.StatusInternalServerError)
		return
	}
	resp.HostCertificate = base64.StdEncoding.EncodeToString(s.Signer.CertificateDER())
	resp.Signature = base64.StdEncoding.EncodeToString(sig)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// handleForward decrypts the request envelope with the session key,
// forwards the plaintext request to the business logic through the
// plugin transport, and encrypts the response back into the
// session channel.
func (s *Server) handleForward(w http.ResponseWriter, r *http.Request) {
	sessionID := r.Header.Get("X-Session-Id")
	if sessionID == "" {
		http.Error(w, "missing session", http.StatusUnauthorized)
		return
	}
	sess, err := s.Sessions.Get(r.Context(), sessionID)
	if err != nil {
		log.Printf("appgw: session lookup against the database failed for session %s: %v; refusing the request", sessionID, err)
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
	if len(body) == 0 {
		// The header carrier (see EnvelopeHeader): with an empty
		// body, the envelope may arrive in the X-Envelope header
		// instead. This is the only form a browser can send on a
		// GET or HEAD request, whose body the Fetch standard
		// forbids outright.
		if h := r.Header.Get(EnvelopeHeader); h != "" {
			body, err = base64.StdEncoding.DecodeString(h)
			if err != nil {
				http.Error(w, "bad envelope header", http.StatusBadRequest)
				return
			}
		}
	}
	// Every forwarded request must carry a valid envelope,
	// including an empty-bodied one: the envelope is the proof of
	// session-key possession, bound to this request's method and
	// target. A request presenting only the session id is never
	// forwarded — the id alone proves nothing, and forwarding it
	// would execute the request under the session's identity on
	// the strength of an identifier.
	env, err := DecodeEnvelope(body)
	if err != nil {
		http.Error(w, "bad envelope", http.StatusBadRequest)
		return
	}
	plaintext, err := OpenRequest(sess.Key, env, r.Method, r.URL.RequestURI())
	if err != nil {
		http.Error(w, "decrypt failed", http.StatusBadRequest)
		return
	}
	reqSeq := env.Seq
	// Replay judgement happens on the authenticated sequence,
	// before anything is forwarded: a sequence the session has
	// already accepted is refused here and never reaches the
	// business logic.
	accepted, err := s.Sessions.RecordSequence(r.Context(), sess.ID, reqSeq)
	if err != nil {
		log.Printf("appgw: recording request sequence %d for session %s failed: %v; refusing the request", reqSeq, sess.ID, err)
		http.Error(w, "sequence check failed", http.StatusInternalServerError)
		return
	}
	if !accepted {
		log.Printf("appgw: rejected replayed request sequence %d", reqSeq)
		http.Error(w, "request sequence already used in this session", http.StatusConflict)
		return
	}

	fwd, err := http.NewRequestWithContext(r.Context(), r.Method, "http://business"+r.URL.RequestURI(), bytes.NewReader(plaintext))
	if err != nil {
		http.Error(w, "build forward request failed", http.StatusInternalServerError)
		return
	}
	for k, vs := range r.Header {
		// The session id and the envelope header are gateway
		// protocol, not business input: neither is forwarded. (The
		// session id is re-set below, from the session record.)
		if k == "X-Session-Id" || k == EnvelopeHeader {
			continue
		}
		for _, v := range vs {
			fwd.Header.Add(k, v)
		}
	}
	fwd.Header.Set("X-User-Id", sess.UserID)
	fwd.Header.Set("X-User-Provider", sess.Provider)
	fwd.Header.Set("X-Session-Id", sess.ID)
	if s.httpClient == nil {
		http.Error(w, "business logic unreachable: no plugin transport configured", http.StatusBadGateway)
		return
	}
	resp, err := s.httpClient.Do(fwd)
	if err != nil {
		log.Printf("appgw: forwarding the request to the business logic failed: %v; answering 502", err)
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
	// The response envelope carries the request's sequence, so
	// the client can match the response to the request it answers,
	// and the plugin's status code inside the authenticated
	// payload, so the status the client acts on is the one the
	// plugin produced, not one rewritten in transit.
	env, err = SealResponse(sess.Key, reqSeq, resp.StatusCode, respBody)
	if err != nil {
		http.Error(w, "encrypt response failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	out, _ := EncodeEnvelope(env)
	_, _ = w.Write(out)
}

package appgw

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/rqlite/rqlite/v10/internal/ratls"
)

// The /auth response carries a bare hardware attestation, obtained
// for the exchange itself: a DCAP quote whose report data is the
// SHA-512 hash of the negotiation key the response carries. The
// client verifies the quote, compares its measurement against the
// contract record, and compares its report data against the hash
// of the negotiation key it received: a negotiation key that was
// substituted on the way cannot match the report data the
// hardware signed. No certificate and no response signature are
// involved: the attestation is the proof, as data.

// Server is the framework host's app-facing HTTP server. It
// terminates client authentication — OAuth identity tokens, and
// public-key login where the deployment enables it — and the
// session encrypted channel, and forwards every other request,
// decrypted, to the business logic through the host's plugin
// transport (an in-process, event-driven hop with no socket),
// returning the business logic's response re-encrypted into the
// session channel.
type Server struct {
	Verifier *OAuthVerifier
	Sessions SessionRepository
	// LoginKeys is the source of the login key registrations
	// (see LoginKeySource): the public-key login's keys and a
	// JWT login's issuer keys both stand in it. It must be set
	// for either login to be served; without it both fail
	// closed, exactly as an OAuth provider with no
	// configuration verifies nothing.
	LoginKeys LoginKeySource
	// Now supplies the current time for the public-key login
	// challenge expiry: the host wires it to the coordinated
	// clock. When nil, the system wall clock is used.
	Now func() time.Time
	// QuoteSource obtains the hardware attestation each /auth
	// response carries: the host wires the same quote source it
	// generated its RA-TLS identity from. It must be set before
	// the server serves /auth; without it /auth fails closed.
	QuoteSource ratls.QuoteSource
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
	// ProofBundle is the deployment's proof bundle (Segment 55),
	// the canonical signed bytes the host loaded at startup from
	// the deployment package and checked against the value its
	// signed manifest binds. When set, every /auth response
	// carries it alongside the attestation; when nil, the
	// response is exactly what it was before proof bundles
	// existed.
	ProofBundle []byte

	httpClient *http.Client
	challenges *challengeStore
	// quoteMu serialises quote issuance: the attestation device
	// (Gramine's /dev/attestation/user_report_data and quote
	// files) is one shared resource, so two /auth exchanges
	// taking quotes at the same time would interleave one
	// exchange's report data with the other's quote.
	quoteMu sync.Mutex
}

// now returns the gateway's current time: Now when set, the
// system wall clock otherwise.
func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// loginChallenges returns the server's challenge store,
// creating it on first use.
func (s *Server) loginChallenges() *challengeStore {
	if s.challenges == nil {
		s.challenges = &challengeStore{now: s.now}
	}
	return s.challenges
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
	mux.HandleFunc("/auth/challenge", s.handleAuthChallenge)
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
	// KemKey is the app client's session negotiation key,
	// base64 encoded. In the public-key flow it is the
	// encapsulation key of the negotiation type the login
	// declares (KemType). In the OAuth flow it is the hybrid
	// X25519MLKEM768 combined encapsulation key, that flow's
	// one negotiation type, and the key is bound to the ID
	// token: the token's nonce claim must be the SHA-256 hash
	// of these key bytes, so a key that did not go through the
	// OAuth flow has no relation to the credential and is
	// rejected.
	KemKey string `json:"kemKey"`

	// Public-key login fields (provider "pubkey" only). PublicKey
	// is the login public key itself, base64 encoded, in its
	// type's canonical byte form; Challenge is a live challenge
	// value from /auth/challenge; Signature is the login private
	// key's signature over LoginMessage of the challenge, base64
	// encoded; KemType declares the session key-negotiation type
	// this login uses, and KemKey above is that type's
	// encapsulation key. The declarations are checked against
	// facts, never taken on trust: the registration is read under
	// the presented key's own hash, the key's type is determined
	// from its bytes, and the negotiation type must be in the
	// registration's recorded list. The OAuth flow has no
	// KemType: it declares no negotiation type, there being no
	// registered key to declare one against.
	PublicKey string `json:"publicKey"`
	KemType   string `json:"kemType"`
	Challenge string `json:"challenge"`
	Signature string `json:"signature"`
}

type authResponse struct {
	SessionID string `json:"sessionId"`
	// NegotiationKey is the node's answer to the client's
	// negotiation key: for the Diffie-Hellman groups it is the
	// node's ephemeral negotiation public key itself; for
	// ML-KEM and the hybrid groups it is the encapsulation
	// ciphertext (a hybrid's ciphertext carries the node's
	// ephemeral X25519 public key as its second half). The
	// client completes the negotiation against it with the
	// private key it kept.
	NegotiationKey string `json:"negotiationKey"`
	ExpiresAt      int64  `json:"expiresAt"`
	UserID         string `json:"userId"`
	// Attestation is the bare hardware attestation for this
	// exchange: a DCAP quote, base64 wrapped, with no
	// certificate carrier. Its report data is the SHA-512 hash
	// of the NegotiationKey bytes above.
	Attestation string `json:"attestation"`
	// ProofBundle is the deployment's proof bundle document,
	// verbatim: the canonical JSON the finalize step signed,
	// carried as a string so its bytes reach the client
	// exactly as generated. Absent when the deployment package
	// carries no bundle.
	ProofBundle string `json:"proofBundle,omitempty"`
}

// handleAuth performs one login and establishes the session it
// authenticates. The provider field selects the method: an OAuth
// provider name runs the OAuth flow below; "pubkey" runs
// public-key login (handlePubkeyAuth). Both end in the same
// session establishment (completeAuth).
//
// The OAuth flow performs OAuth verification, key binding
// verification, and session key negotiation in one step, then
// stores the session (key, user id, expiry) in the database
// and returns the session parameters with the bare hardware
// attestation binding the negotiation key. Its negotiation is
// the one fixed type, the hybrid X25519MLKEM768: no
// negotiation type declaration exists on this path, because
// the multi-type discipline rests on registering the key
// with its types and OAuth has no key registration (user
// rulings 2026-12-18, narrowing Segment 33's OAuth
// negotiation alignment; the signature-verification
// alignment stands, the token's alg being the issuer's own).
//
// The binding is the point of the flow: the client's
// encapsulation key participates in the OAuth flow itself,
// carried as the SHA-256 hash of the key bytes in the ID
// token's nonce claim, under the provider's signature.
// Verification is mandatory and
// happens before any encapsulation or session creation: a
// token without a nonce, or a submitted key whose hash differs
// from the nonce, is rejected, because such a key has no
// proven relation to the authenticated user.
func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.QuoteSource == nil {
		// Fail before any session is created: a session whose
		// response cannot carry its attestation is unusable, and
		// creating it anyway would leave a persisted session
		// behind for a failed exchange.
		http.Error(w, "attestation is not configured", http.StatusInternalServerError)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// A login body has two shapes, told apart by the body's own
	// form, never by a declared marker: a JSON object is the
	// field form (an authRequest, for either login method);
	// anything else is taken as a JWT presentation, a JWS
	// compact serialization of a token an external issuer
	// signed (handleJWTAuth). A body that parses as neither is
	// a bad request.
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		s.handleJWTAuth(w, r, trimmed)
		return
	}
	var req authRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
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
	if req.Provider == pubkeyProvider {
		s.handlePubkeyAuth(w, r, &req, authFail)
		return
	}
	userID, nonce, claims, err := s.Verifier.Verify(r.Context(), req.Provider, req.IDToken)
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
	// Key negotiation: this flow has exactly one negotiation
	// type, the hybrid X25519MLKEM768 it has always used, and
	// no declared type exists on this path. The multi-type
	// discipline of public-key login rests on registration: a
	// key's types are written into the contract when the key
	// is registered, and a login's declared type is judged
	// against that record. OAuth registers no key, so there
	// is no declaration to read and no record to judge one
	// against. The submitted key is judged as what it must
	// be, a hybrid combined encapsulation key: a key whose
	// length or composition does not parse as one is refused
	// by the encapsulation itself, as a key that does not
	// fit, not as a type that does not match.
	shared, ciphertext, err := encapsulateX25519MLKEM768(kemBytes)
	if err != nil {
		http.Error(w, "bad kemKey", http.StatusBadRequest)
		return
	}
	// The session records the verified claim set of the token
	// this login was established on: the detailed identity
	// information the framework later answers client queries
	// from (see SessionDetails).
	details := &SessionDetails{OAuth: &OAuthDetails{Claims: claims}}
	s.completeAuth(w, r, userID, req.Provider, details, shared, ciphertext)
}

// completeAuth establishes the session for an authenticated
// identity and answers the /auth exchange. Every login method
// ends here, after its own verification has passed in full:
// OAuth after the token and key binding checks, public-key login
// after the registration, key and signature checks and its key
// negotiation. It derives the session key from the shared secret
// the negotiation produced, stores the session (key, user id,
// provider, expiry, and the login's verified identity details,
// which each login method brings here in its own shape), and
// answers with the negotiation key and a bare hardware
// attestation obtained for this exchange, its report data the
// SHA-512 hash of the negotiation key bytes: the proof binds
// the negotiation key the client is about to complete the
// negotiation against, so a substituted key fails the client's
// comparison against the report data.
func (s *Server) completeAuth(w http.ResponseWriter, r *http.Request, userID, provider string, details *SessionDetails, shared, negotiationKey []byte) {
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
	sess, err := s.Sessions.CreateWithID(r.Context(), sessionID, userID, provider, sessKey, details)
	if err != nil {
		http.Error(w, "session create failed", http.StatusInternalServerError)
		return
	}
	// The attestation is obtained now, for this exchange: its
	// report data is the SHA-512 hash of the negotiation key
	// bytes, exactly filling the 64-byte report data field, the
	// same convention the identity quote's key binding uses.
	// Issuance is serialised on quoteMu: the attestation device
	// is one shared file, and two exchanges interleaving their
	// report data writes would bind each other's keys.
	reportData := sha512.Sum512(negotiationKey)
	s.quoteMu.Lock()
	quote, err := s.QuoteSource.GetQuote(reportData)
	s.quoteMu.Unlock()
	if err != nil {
		// The exchange failed after the session was created:
		// remove the row, so a failed /auth leaves no session
		// behind.
		if derr := s.Sessions.Delete(r.Context(), sess.ID); derr != nil {
			log.Printf("appgw: delete session of a failed /auth exchange: %v", derr)
		}
		http.Error(w, "attestation failed", http.StatusInternalServerError)
		return
	}
	resp := authResponse{
		SessionID:      sess.ID,
		NegotiationKey: base64.StdEncoding.EncodeToString(negotiationKey),
		ExpiresAt:      sess.ExpiresAt,
		UserID:         userID,
		Attestation:    base64.StdEncoding.EncodeToString(quote),
	}
	if s.ProofBundle != nil {
		resp.ProofBundle = string(s.ProofBundle)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

type challengeResponse struct {
	Challenge string `json:"challenge"`
	ExpiresAt int64  `json:"expiresAt"`
}

// handleAuthChallenge issues the one-time challenge of the
// challenge-based logins: a fresh random value, held in this
// gateway's memory, valid for loginChallengeTTL and consumed by
// being presented. A public-key login signs it directly; a JWT
// login's client carries it to the token's issuer, which signs
// it into the token's nonce claim. The challenge carries no
// authority by itself — it only makes the login fresh — so
// issuing one requires no credential and names no identity.
func (s *Server) handleAuthChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.LoginKeys == nil {
		// No login that consumes challenges is enabled: the
		// challenge-based logins (public-key login directly,
		// JWT login through its issuer) both read the login
		// key registrations this source serves.
		http.Error(w, "public-key login is not enabled", http.StatusNotFound)
		return
	}
	value, expires, err := s.loginChallenges().issue()
	if err != nil {
		http.Error(w, "challenge issue failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(challengeResponse{Challenge: value, ExpiresAt: expires.Unix()})
}

// handlePubkeyAuth performs public-key login, in the flow's two
// steps. First the presented login key is checked against its
// contract registration: the challenge is live; the key is
// hashed and a registration stands under the hash; the key's
// actual type, determined from its bytes, is the registered
// type; and the signature over the challenge verifies under the
// key. Only then does key negotiation begin: the negotiation
// type the request declares must be in the registration's
// recorded list, and the presented negotiation key's actual
// type must be the declared type; the session is then
// established exactly as an OAuth login establishes it, under
// the key's identity handle (LoginUserID). Any check that fails
// ends the login before any negotiation: no session is created.
func (s *Server) handlePubkeyAuth(w http.ResponseWriter, r *http.Request, req *authRequest, authFail func(error)) {
	if s.LoginKeys == nil {
		authFail(fmt.Errorf("public-key login is not enabled on this deployment"))
		return
	}
	pubKey, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if err != nil {
		http.Error(w, "bad publicKey", http.StatusBadRequest)
		return
	}
	kemBytes, err := base64.StdEncoding.DecodeString(req.KemKey)
	if err != nil {
		http.Error(w, "bad kemKey", http.StatusBadRequest)
		return
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil {
		http.Error(w, "bad signature", http.StatusBadRequest)
		return
	}
	// Step one: the presented key against its registration. The
	// challenge is consumed by being presented, before any check
	// that could be retried with it.
	rec, ok := s.loginChallenges().take(req.Challenge)
	if !ok {
		authFail(fmt.Errorf("unknown login challenge"))
		return
	}
	if !s.now().Before(rec.expiresAt) {
		authFail(fmt.Errorf("login challenge expired"))
		return
	}
	keyHash := sha256.Sum256(pubKey)
	keyType, kemTypes, found, err := s.LoginKeys.LoginKey(r.Context(), keyHash)
	if err != nil {
		log.Printf("appgw: looking up the login key registration under hash %x failed: %v; refusing the login", keyHash, err)
		http.Error(w, "login key lookup failed", http.StatusInternalServerError)
		return
	}
	if !found {
		authFail(fmt.Errorf("no login key is registered under the presented key's hash %x", keyHash))
		return
	}
	actualTypes, determinable := classifyLoginKey(pubKey)
	if !determinable {
		authFail(fmt.Errorf("the registered key type under hash %x is %q, but the presented public key's type cannot be determined: it matches no supported key type's byte shape", keyHash, keyType))
		return
	}
	if !contains(actualTypes, keyType) {
		authFail(fmt.Errorf("the registered key type under hash %x is %q, but the presented public key is actually %s", keyHash, keyType, describeLoginKeyTypes(actualTypes)))
		return
	}
	verify, ok := loginKeyVerifiers[keyType]
	if !ok {
		authFail(fmt.Errorf("registered key type %q is not supported by this gateway", keyType))
		return
	}
	if err := verify(pubKey, LoginMessage(req.Challenge), sig); err != nil {
		authFail(err)
		return
	}
	// Step two: key negotiation, under the registration's list.
	if !contains(kemTypes, req.KemType) {
		authFail(fmt.Errorf("session key type %q is not in the list registered under hash %x", req.KemType, keyHash))
		return
	}
	actualKemType, determinable := classifyKemKey(kemBytes)
	if !determinable {
		authFail(fmt.Errorf("the login declares session key type %q, but the presented negotiation key's type cannot be determined: it parses as no supported type", req.KemType))
		return
	}
	if actualKemType != req.KemType {
		authFail(fmt.Errorf("the login declares session key type %q, but the presented negotiation key is actually %q", req.KemType, actualKemType))
		return
	}
	encapsulate, ok := kemEncapsulators[req.KemType]
	if !ok {
		authFail(fmt.Errorf("session key type %q is not supported by this gateway", req.KemType))
		return
	}
	shared, ciphertext, err := encapsulate(kemBytes)
	if err != nil {
		http.Error(w, "bad kemKey", http.StatusBadRequest)
		return
	}
	// The session records the registration facts this login
	// was verified against: the key's identity handle, its
	// registered type, and the negotiation types its
	// registration records (see SessionDetails).
	kemTypesCopy := make([]string, len(kemTypes))
	copy(kemTypesCopy, kemTypes)
	details := &SessionDetails{Pubkey: &PubkeyDetails{
		KeyHash:  LoginUserID(pubKey),
		KeyType:  keyType,
		KemTypes: kemTypesCopy,
	}}
	s.completeAuth(w, r, LoginUserID(pubKey), pubkeyProvider, details, shared, ciphertext)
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
	if r.Header.Get(StreamHeader) != "" {
		// The streaming envelope mode is declared in the outer
		// header, before the body is read (see stream.go). Its
		// absence is the message mode handled below, unchanged.
		s.handleForwardStream(w, r, sess)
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

// handleForwardStream is handleForward for a request declaring
// the streaming envelope mode (see stream.go): the request body
// is a frame stream, verified frame by frame, each verified
// frame's plaintext forwarded to the business logic as it
// arrives — never collected whole at the gateway — and the
// business response is sealed and returned frame by frame the
// same way.
func (s *Server) handleForwardStream(w http.ResponseWriter, r *http.Request, sess *Session) {
	if r.Header.Get(StreamHeader) != streamHeaderValue {
		http.Error(w, "bad stream declaration", http.StatusBadRequest)
		return
	}
	if s.httpClient == nil {
		http.Error(w, "business logic unreachable: no plugin transport configured", http.StatusBadGateway)
		return
	}
	seq, sr, err := OpenRequestStream(r.Body, sess.Key, r.Method, r.URL.RequestURI())
	if err != nil {
		http.Error(w, "bad envelope stream", http.StatusBadRequest)
		return
	}
	// The first frame is verified and held before anything is
	// forwarded. Its verification authenticates the stream's
	// sequence, which is bound into every frame; the replay
	// judgement on that sequence then happens, as in the
	// message mode, before the business logic sees a byte, and
	// a replayed stream is refused whole.
	first, firstFinal, err := sr.ReadFrame()
	if err != nil {
		http.Error(w, "decrypt failed", http.StatusBadRequest)
		return
	}
	accepted, err := s.Sessions.RecordSequence(r.Context(), sess.ID, seq)
	if err != nil {
		log.Printf("appgw: recording request sequence %d for session %s failed: %v; refusing the request", seq, sess.ID, err)
		http.Error(w, "sequence check failed", http.StatusInternalServerError)
		return
	}
	if !accepted {
		log.Printf("appgw: rejected replayed request sequence %d", seq)
		http.Error(w, "request sequence already used in this session", http.StatusConflict)
		return
	}

	pr, pw := io.Pipe()
	// If the exchange ends before the request stream has been
	// consumed in full — the business logic answered early, or
	// the transport failed — closing the pipe's read side frees
	// the forwarding goroutine from a blocked write; a goroutine
	// instead blocked reading the request body is freed when
	// the server closes that body as this handler returns.
	defer pr.CloseWithError(fmt.Errorf("appgw: request stream of session %s abandoned", sess.ID))
	go forwardStreamFrames(sr, first, firstFinal, pw)

	fwd, err := http.NewRequestWithContext(r.Context(), r.Method, "http://business"+r.URL.RequestURI(), pr)
	if err != nil {
		http.Error(w, "build forward request failed", http.StatusInternalServerError)
		return
	}
	for k, vs := range r.Header {
		// The session id, the envelope header and the stream
		// declaration are gateway protocol, not business input:
		// none of them is forwarded. (The session id is re-set
		// below, from the session record.)
		if k == "X-Session-Id" || k == EnvelopeHeader || k == StreamHeader {
			continue
		}
		for _, v := range vs {
			fwd.Header.Add(k, v)
		}
	}
	fwd.Header.Set("X-User-Id", sess.UserID)
	fwd.Header.Set("X-User-Provider", sess.Provider)
	fwd.Header.Set("X-Session-Id", sess.ID)
	resp, err := s.httpClient.Do(fwd)
	if err != nil {
		log.Printf("appgw: forwarding the request to the business logic failed: %v; answering 502", err)
		http.Error(w, fmt.Sprintf("business logic unreachable: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		// As in the message mode, the hop-by-hop headers
		// describe the plaintext response, not the stream
		// written below; copying them would corrupt it.
		switch http.CanonicalHeaderKey(k) {
		case "Content-Length", "Transfer-Encoding", "Connection", "Date":
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set(StreamHeader, streamHeaderValue)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(resp.StatusCode)
	sw, err := SealResponseStream(flushWriter{w}, sess.Key, seq)
	if err != nil {
		log.Printf("appgw: starting the response stream for session %s failed: %v", sess.ID, err)
		return
	}
	// The first response frame's plaintext opens with the
	// plugin's status code, exactly as SealResponse's payload
	// carries it, followed by the first chunk of the body;
	// later chunks follow as their own frames as they are read,
	// and the stream's final frame closes it.
	var statusPrefix [2]byte
	binary.BigEndian.PutUint16(statusPrefix[:], uint16(resp.StatusCode))
	chunk := make([]byte, streamChunkSize)
	wroteStatus := false
	for {
		n, rerr := resp.Body.Read(chunk)
		if n > 0 {
			out := chunk[:n]
			if !wroteStatus {
				merged := make([]byte, 0, n+len(statusPrefix))
				merged = append(merged, statusPrefix[:]...)
				merged = append(merged, out...)
				out = merged
				wroteStatus = true
			}
			if _, werr := sw.Write(out); werr != nil {
				log.Printf("appgw: writing the response stream for session %s failed: %v", sess.ID, werr)
				return
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			// The business response broke mid-stream: the
			// response stream is left without its final
			// frame, so the client refuses it as truncated
			// rather than acting on a partial response.
			log.Printf("appgw: reading the business response for session %s failed mid-stream: %v; leaving the response stream unfinished", sess.ID, rerr)
			return
		}
	}
	if !wroteStatus {
		// An empty business body: the status code alone is
		// the first frame's plaintext.
		if _, werr := sw.Write(statusPrefix[:]); werr != nil {
			log.Printf("appgw: writing the response stream for session %s failed: %v", sess.ID, werr)
			return
		}
	}
	if err := sw.Close(); err != nil {
		log.Printf("appgw: closing the response stream for session %s failed: %v", sess.ID, err)
	}
}

// forwardStreamFrames delivers a verified request stream's
// plaintext into the pipe the plugin transport reads: the held
// first frame, then each further frame as it verifies. A frame
// that fails verification, or a stream that ends without its
// final frame, closes the pipe with that error: the business
// logic sees the client die mid-request, and no byte past the
// failed frame is ever delivered.
func forwardStreamFrames(sr *StreamReader, first []byte, firstFinal bool, pw *io.PipeWriter) {
	if len(first) > 0 {
		if _, err := pw.Write(first); err != nil {
			return
		}
	}
	if firstFinal {
		_ = pw.Close()
		return
	}
	for {
		chunk, final, err := sr.ReadFrame()
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if len(chunk) > 0 {
			if _, err := pw.Write(chunk); err != nil {
				return
			}
		}
		if final {
			_ = pw.Close()
			return
		}
	}
}

// flushWriter flushes the response after every write, so a
// sealed response frame reaches the client as soon as it is
// produced rather than when the server's write buffer fills.
type flushWriter struct{ w http.ResponseWriter }

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
	return n, err
}

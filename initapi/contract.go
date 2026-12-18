// Package initapi is the contract between an embedding main
// program (the host) and the framework in its embedded form:
// the plugin interface's second form, in which the framework
// itself is the plugin. The host loads the framework library,
// resolves the one bootstrap symbol named by InitSymbol, and
// calls it once; everything else the host may ever call comes
// back from that call in the returned API value. There is no
// other host-callable entry: nothing is fetched from the
// library afterwards, and no entry exists outside the returned
// set. All deinitialisation is the returned set's Finit.
//
// The two forms of the plugin interface differ at the edge
// only. In the first form the framework is the executable: it
// listens on a port, loads a business library, and calls its
// start entry point. In this embedded form an external main
// program owns the process and the network: it loads the
// framework library, calls the bootstrap, and drives the
// framework by function calls — client data in through OnClientData,
// data to send in through SendData, results back through the
// handlers those calls carry. The framework in this form
// opens no client-facing listener, loads no business library,
// calls no start entry point, and sends nothing anywhere: its
// database and cluster connections remain its own, exactly as
// in the first form, and the bytes it produces reach the
// network only because the host sends what the handlers hand
// it.
//
// The identity timing of this form is the first form's own,
// stage by stage. The challenge and authentication entries
// carry no client id and no session id; what a successful
// authentication produces is a session id, carried inside the
// authentication response itself, as in the first form. The
// client id belongs to the data stage alone: when the first
// data of a flow arrives, the host brings the session id to
// OnClientConnect and OnClientConnect returns the client id — the moment
// the first form's forwarding layer mints it, as it forwards
// a request — and from then on every call for that flow,
// OnClientData, SendData, OnClientClose and any per-client query alike,
// is addressed by the client id, which the flow's end
// retires. Bindings and keys never cross this boundary in
// either direction of the timing: the host presents the
// session id the client itself named (it is in the
// authentication response the host carried and in every data
// request's head), and the binding behind it stays inside the
// framework.
//
// The processing boundary of the data stage is narrow, and it
// is the first form's gateway boundary exactly. The framework
// does not interpret the body it carries: it verifies and
// decrypts it (OnClientData) or signs and encrypts it (SendData),
// and moves it. Of the request head it reads only the fields
// the envelope and session mechanisms require — the request
// line's method and target (the envelope is verified against
// them), X-Envelope-Stream (which selects the message or
// streaming form), Content-Length (the body's extent), and
// X-Envelope (the envelope's header carrier on body-less
// requests) — and on the response side only the status line
// (the status the response envelope carries). Every other
// header is not read, not judged and not altered: it passes
// through with the plaintext to the handler, as the first
// form's gateway passes it to the business logic. The
// plaintext itself leaves the framework through exactly one
// opening: the handler an OnClientData call carries.
//
// One layering rule belongs to this boundary: the function
// layer between the host and the framework (OnClientData, SendData
// and their calls) carries no anti-replay semantics, and none
// may be added to it — no sequence is tracked over the calls
// themselves. Anti-replay is the envelope and session layer's
// existing mechanism (a per-session request sequence with a
// sliding window), kept exactly as it is in that inner layer,
// where the gateway of the first form invokes it unchanged.
//
// The contract exists in two forms with identical semantics,
// one per build route, exactly as the first form's contract
// does:
//
//   - The C form, ratls_init.h in this directory, for the
//     library built with -buildmode=c-shared and loaded with
//     dlopen.
//   - This Go form, for the library built with
//     -buildmode=plugin and loaded with plugin.Open, sharing
//     the host's Go runtime.
//
// This package is its own Go module, with no dependencies, for
// the same reason the first form's contract is: plugin.Open
// verifies that every package the host and the library share
// was built from the same source with the same toolchain, and
// both sides reference this module's source identically (in
// this repository, by a replace directive to this directory).
package initapi

import (
	"fmt"
	"net/http"
)

// InitSymbol is the one symbol the host resolves in the
// library: an exported variable or function of type
// InitFunc in the library's package main. The bootstrap is
// named for what it does: it initialises the node and hands
// back the complete host-callable interface set. The
// teardown is the returned set's Finit, Init's reverse, and
// like Init it takes no parameters.
const InitSymbol = "RatlsInit"

// InitFunc is the bootstrap's type: the host calls it once,
// with no arguments, and receives the complete host-callable
// interface set. The bootstrap takes no parameters because
// the node's deployment values are the framework's own
// business, not the host's: the data area is the fixed place
// the deployment's data mount provides, and the remaining
// values (the registry chain RPC endpoint, the registry
// contract address, the session lifetime) are resolved by
// the framework itself from the same channels the first
// form's node resolves its own — the process environment
// under the first form's own names, with the first form's
// defaults. The host neither supplies those values nor sees
// them. Every callback the framework ever uses arrives later,
// as a handler parameter of the call that needs it. A
// non-nil error refuses the start: nothing was initialised
// and no API value exists.
type InitFunc func() (API, error)

// OnClientDataHandler is the callback an OnClientData call carries: the
// framework calls it to hand the host the decrypted plaintext
// of the flow's request — the one opening plaintext ever
// leaves through. context is the host's own custom parameter,
// given with the OnClientData call that produced this delivery: the
// framework does not look at it, does not change it, and hands
// it back exactly as it came. header is the request's
// plaintext header: the client's headers as received, minus
// the fields that are the framework's own protocol (the
// session id, the envelope carrier and the stream declaration
// are not business input), plus the authenticated user id,
// the user's provider and the session id as the session record
// states them — the first form's gateway builds the business
// request's header the same way. body is this delivery's
// plaintext: the whole request body in the message form (one
// delivery, final true), or one verified frame's plaintext in
// the streaming form (one delivery per frame, final true on
// the last frame's delivery). header is the full header on
// the first delivery and nil on later deliveries of the same
// flow.
type OnClientDataHandler func(context any, method, target string, header http.Header, body []byte, final bool)

// SendDataHandler is the callback a SendData call carries: the
// framework calls it to hand the host the signed and encrypted
// result of the data that SendData call carried — the bytes
// the host then sends to the client itself. context is the
// host's own custom parameter, given with that SendData call:
// the framework does not look at it, does not change it, and
// hands it back exactly as it came. In the streaming form the
// handler is called as each frame is sealed; the SendData
// call with empty data produces the stream's final frame
// through it. In the message form the one sealed envelope is
// produced by the empty SendData call, through its handler.
type SendDataHandler func(context any, data []byte)

// Refusal is an error that carries the framework's own answer
// to a request it refuses: when an entry returns a Refusal,
// the host sends Status and Body to the client verbatim (they
// are the first form's gateway answers, byte for byte) and the
// flow is over — its client id is destroyed with everything it
// carried. A refusal is not a transport failure: it is the
// request's own outcome, judged inside the framework
// (verification failed, the envelope does not open, the
// sequence was already used), delivered on the only channel
// the host can act on.
type Refusal struct {
	Status int
	Body   string
}

func (e *Refusal) Error() string {
	return fmt.Sprintf("embedded form: the request is refused with status %d: %s", e.Status, e.Body)
}

// JWTStatus is the node's OIDC issuer status, the answer of
// the JWTStatus entry: whether the issuer feature is
// configured on this node at all, and if so whether its
// signing key exists yet, which cloud registration it serves
// and the issuer URL. Configured is false when the feature
// is off (the deployment did not enable it); Ready is true
// once the signing key exists. Detail carries a plain-words
// reason whenever something is not ready. It is the first
// form's status answer, field for field.
type JWTStatus struct {
	Configured bool   `json:"configured"`
	Ready      bool   `json:"ready"`
	Cloud      string `json:"cloud"`
	Issuer     string `json:"issuer"`
	KID        string `json:"kid,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// ClientInfo is what the framework knows about the client
// behind one data flow, the answer of the ClientInfo entry:
// the session's user id and login provider, and the
// login-specific detail the session carries. It is the first
// form's client information answer, field for field and JSON
// shape for shape: exactly one of OAuth and Pubkey is set,
// matching the provider the session was established with.
type ClientInfo struct {
	UserID   string      `json:"userId"`
	Provider string      `json:"provider"`
	OAuth    *OAuthInfo  `json:"oauth,omitempty"`
	Pubkey   *PubkeyInfo `json:"pubkey,omitempty"`
}

// OAuthInfo is the login-specific detail of an
// OAuth-established session: the claims of the ID token the
// session was established with, as they arrived.
type OAuthInfo struct {
	Claims map[string]any `json:"claims"`
}

// PubkeyInfo is the login-specific detail of a
// public-key-established session: the hash of the login
// public key (the session's user id), the registered key
// type, and the key-agreement types the key is registered
// for.
type PubkeyInfo struct {
	KeyHash  string   `json:"keyHash"`
	KeyType  string   `json:"keyType"`
	KemTypes []string `json:"kemTypes"`
}

// API is the complete host-callable interface set of the
// embedded form, returned by the bootstrap. It is the whole
// set: every entry the host is allowed or required to call is
// here, and there is no host-callable entry outside it.
//
// The entries follow the client's own life, in the first
// form's timing. OnClientChallenge and OnClientAuth are the
// authentication stage: the embedded form of the first form's
// /auth/challenge and /auth paths, each a handler the host
// calls with the request's body and whose return value is
// the exchange's raw response stream; the session a login
// establishes is named inside that response, and the binding
// of the session to the authenticated identity is made
// inside the framework and never leaves it. OnClientConnect opens
// the data stage: the host brings a session id, and receives
// the flow's client id; every later entry for the flow is
// addressed by that id. OnClientData and SendData are the data
// stage's two directions, and every entry that carries a
// handler also carries the host's context parameter, which
// comes back through that handler exactly as it went in —
// no exceptions. Calls for one client or session are
// sequential (the host's own ordering responsibility, as in
// the first form); calls for different ones may be
// concurrent.
//
// Beside the client stream, the set carries the node's
// capability entries, the same capabilities the first form
// exposes to its business plugin, with the same names,
// signatures and semantics: ClientInfo, the per-client
// query; the JWT suite (JWTStatus, JWTIssue,
// JWTIssuerInfo), the node's locally signing OIDC issuer;
// and the file capability (FileOpen, FileRead, FileWrite,
// FileSeek, FileClose, FileDelete, FileList, FileSize), the
// handle-style set over the business's own file area inside
// the node's data area, served by the same store
// implementation the first form serves it from. The host
// calls them from its own business code whenever it needs
// them; they are not part of any client exchange. One
// plugin-form capability is deliberately absent: the
// generic HTTP request entry has no place in this form,
// whose host owns the network itself.
type API interface {
	// OnClientChallenge is the authentication stage's first
	// handler: the host calls it with the body of the
	// client's challenge request (the first form's
	// /auth/challenge body) and receives the exchange's raw
	// HTTP response stream (status line, headers, body) as
	// the return value. It carries no id of any kind.
	OnClientChallenge(request []byte) ([]byte, error)

	// OnClientAuth is the authentication handler: the host
	// calls it with the body of the client's login request
	// (the first form's /auth body) when the client makes
	// its authentication request, and receives the exchange's
	// raw HTTP response stream as the return value. Inside
	// this entry the framework runs the login in full —
	// challenge judgement, verification, key negotiation,
	// session creation and storage, and the binding of the
	// session to the authenticated identity. What the login
	// produces is a session id, named inside the response;
	// there is still no client id, which belongs to the data
	// stage alone.
	OnClientAuth(request []byte) ([]byte, error)

	// OnClientConnect opens a data flow: the host calls it when the
	// first data of a flow arrives, bringing the session id
	// the data names, and receives the flow's client id —
	// minted at this moment, the moment the first form's
	// forwarding layer mints its per-request id, as it begins
	// to forward. The session is judged before the id is
	// minted: an unknown or expired session id is refused
	// here, no id is minted, and the returned id is 0. Every
	// later call for this flow — OnClientData, SendData, OnClientClose —
	// is addressed by the returned id, and the flow's end
	// retires it. One call per data flow: a client that makes
	// three requests over one session opens three flows and
	// holds three client ids in turn, exactly as the first
	// form's forwarding mints one id per forwarded request.
	OnClientConnect(sessionID string) (uint64, error)

	// OnClientData is the inbound data entry: the host calls it
	// when it receives data from a client, addressed by the
	// flow's client id — one piece of the flow's request
	// stream, the raw HTTP request byte stream (head and
	// body concatenated, exactly as the host received it), in
	// pieces as they arrive. Inside the call the framework
	// does the reverse of SendData: it verifies and decrypts.
	// The session's envelope is verified against the request
	// (its method and target included) and opened with the
	// session's key, the sequence is judged against replay,
	// and the resulting plaintext — header and body — is
	// handed to the call's handler, with the call's context
	// returned through it untouched. The framework does not
	// interpret the body: it decrypts and carries it. Of the
	// head it reads only the fields the envelope and session
	// mechanisms require (the request line, X-Envelope-Stream,
	// Content-Length, X-Envelope); every other header passes
	// to the handler unexamined. A call with empty data
	// signals that the request stream has no more data: the
	// framework completes the request from what arrived (a
	// short or undecodable envelope is then refused). A
	// refusal of the request itself is returned as a Refusal
	// error, and the flow is destroyed with it; any other
	// error reports the edge's own failure. In the message
	// form the handler is called once, when the request is
	// complete; in the streaming form it is called per
	// verified frame, as the frames arrive.
	OnClientData(clientID uint64, data []byte, handler OnClientDataHandler, context any) error

	// SendData is the outbound data entry: the host calls it
	// with data it wants sent to the flow's client, addressed
	// by the client id — one piece of the plaintext response
	// byte stream (response head and body concatenated,
	// exactly as the host produced it), in pieces as the host
	// produces them. Inside the call the framework does, as
	// needed, the signing and the encryption: the response is
	// sealed into the session's envelope under the request's
	// sequence, and the sealed bytes are handed to the call's
	// handler, with the call's context returned through it
	// untouched, for the host to send. Of the response the
	// framework reads only the status line (the status the
	// envelope carries); the response's headers are the
	// host's own and do not enter the envelope. A call with
	// empty data ends the client id: the response is
	// completed (in the message form the accumulated response
	// is sealed now and handed through this call's handler;
	// in the streaming form the stream's final frame is),
	// everything the id carried is destroyed, the id is
	// retired, and the host does not call OnClientConnect for it
	// again — any later call or query for it finds nothing.
	// SendData requires the flow's request to have been
	// accepted first (its sequence is what the response is
	// sealed under): a SendData call before that is refused
	// with an error.
	SendData(clientID uint64, data []byte, handler SendDataHandler, context any) error

	// OnClientClose is the disconnect report, and nothing else:
	// the host calls it when the framework is disconnected
	// by the client behind a flow, as the host itself
	// notices the disconnect. It is not a general close
	// action — a flow that ends in order ends through
	// SendData's empty call, and the two triggers are never
	// mixed. On the call, everything the client id carries
	// is destroyed and the id is retired: any later call or
	// query for it finds nothing. The session the flow
	// served is the database's record and lives by its own
	// lifetime, exactly as in the first form, where a
	// disconnect ends the forwarded request, never the
	// session.
	OnClientClose(clientID uint64)

	// ClientInfo answers what the framework knows about the
	// client behind one live data flow, addressed by the
	// flow's client id: the session's user id and login
	// provider, and the login-specific detail the session
	// carries (the ID token's claims for an OAuth session,
	// the registered key facts for a public-key session).
	// The answer's shape is the first form's, field for
	// field. A client id that names no live flow — unknown,
	// or retired by the flow's end — is not an error: the
	// answer is nil with a nil error, the same no-information
	// answer the first form gives for a client that is gone.
	ClientInfo(clientID uint64) (*ClientInfo, error)

	// JWTStatus reports the state of the node's OIDC issuer
	// suite: whether the feature is configured on this node
	// at all, and if so whether its signing key exists yet,
	// which cloud registration it serves and the issuer URL.
	// It answers in every state, including unconfigured —
	// the status itself says so.
	JWTStatus() (*JWTStatus, error)

	// JWTIssue mints a fresh JSON Web Token, signed locally
	// by the node's own issuer key, for the named cloud
	// registration ("aliyun" or "aws"; empty means the
	// default). The audience, when given, must be the
	// registered client ID: role trust policies pin the
	// audience, so minting for another is refused. The
	// returned string is the compact JWS. When the issuer
	// feature is not configured on this node, the call is
	// refused with an error saying so.
	JWTIssue(cloud, audience string) (string, error)

	// JWTIssuerInfo returns the issuer registration
	// information document: the same render the node's
	// registration endpoint serves and its publish directory
	// carries — the issuer URL, the token endpoint, the JWKS
	// with the current signing key, and the per-cloud role
	// registration material. It is how a cloud account's role
	// trust policy gets pointed at this node. When the
	// issuer feature is not configured on this node, the
	// call is refused with an error saying so.
	JWTIssuerInfo() ([]byte, error)

	// FileOpen opens the named file inside the business's
	// file area and returns its handle. It is the Go form of
	// file_open. The file capability is a handle-style set
	// of eight operations (FileOpen, FileRead, FileWrite,
	// FileClose, FileDelete, FileList, FileSeek, FileSize)
	// over one designated directory, the business's own file
	// area inside the node's data area, encrypted by where
	// it sits (the data area is the encrypted mount). In
	// this form the area is the fixed place inside the
	// node's data area the framework keeps for it, the
	// counterpart of the first form's deployment-designated
	// directory; the same store implementation serves both
	// forms, so the semantics are the first form's exactly.
	//
	// There is no path in this interface: the host names a
	// file, never a location, and the framework joins the
	// name to the area's root itself. Name validation is the
	// fence, and it is a hard boundary: an empty name, "."
	// or "..", a name carrying a forward or backward path
	// separator, or a name carrying an embedded NUL is
	// refused outright, and a symbolic link planted inside
	// the area is not followed. flags carries one access
	// mode (O_RDONLY, O_WRONLY or O_RDWR) plus any of
	// O_CREAT, O_TRUNC and O_APPEND, at their standard
	// values.
	FileOpen(name string, flags int) (uint64, error)

	// FileRead reads up to len(buf) bytes from the handle's
	// current position into buf and returns the number of
	// bytes read, 0 at end of file. It is the Go form of
	// file_read.
	FileRead(handle uint64, buf []byte) (int, error)

	// FileWrite writes data at the handle's current position
	// and returns the number of bytes written. It is the Go
	// form of file_write.
	FileWrite(handle uint64, data []byte) (int, error)

	// FileClose closes the handle; the handle is void from
	// this call. It is the Go form of file_close.
	FileClose(handle uint64) error

	// FileDelete deletes the named file from the file area.
	// It is the Go form of file_delete.
	FileDelete(name string) error

	// FileList lists the file area: the file names in it,
	// names only, sorted. It is the Go form of file_list.
	FileList() ([]string, error)

	// FileSeek sets the handle's read/write position and
	// returns the new position. whence is one of the Seek*
	// constants: the offset is taken from the start of the
	// file, from the current position, or from the end of
	// the file. A seek whose resulting position would be
	// negative fails and leaves the position unchanged; a
	// seek past the end of the file succeeds, a read there
	// returns end of file at once, and a write there extends
	// the file with a zero-filled gap. It is the Go form of
	// file_seek.
	FileSeek(handle uint64, offset int64, whence int) (int64, error)

	// FileSize returns the current size of the handle's
	// file in bytes. It is the Go form of file_size.
	FileSize(handle uint64) (int64, error)

	// Finit is the whole deinitialisation, Init's reverse:
	// it retires every live flow and binding, stops the
	// node's services and releases its resources, in the
	// reverse of the bootstrap's assembly. After Finit,
	// every entry of this set fails, and Finit itself fails
	// on a second call. Like Init it takes no parameters.
	Finit() error
}

// The open flags for FileOpen, at their standard values:
// the access mode is one of the first three, combined with
// any of the rest. They are the os package's flag values,
// and the RATLS_O_* constants of the C form. They are the
// first form's constants, name for name and value for value.
const (
	O_RDONLY = 0
	O_WRONLY = 1
	O_RDWR   = 2
	O_CREAT  = 0o100
	O_TRUNC  = 0o1000
	O_APPEND = 0o2000
)

// The seek bases for FileSeek, at their standard values:
// the io package's SeekStart, SeekCurrent and SeekEnd, and
// the RATLS_SEEK_* constants of the C form.
const (
	SeekStart   = 0
	SeekCurrent = 1
	SeekEnd     = 2
)

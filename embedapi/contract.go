// Package embedapi is the contract between an embedding main
// program (the host) and the framework in its embedded form:
// the plugin interface's second form, in which the framework
// itself is the plugin. The host loads the framework library,
// resolves the one bootstrap symbol named by NewSymbol, and
// calls it once; everything else the host may ever call comes
// back from that call in the returned API value. There is no
// other host-callable entry: nothing is fetched from the
// library afterwards, and no entry exists outside the returned
// set. All deinitialisation is the returned set's Close.
//
// The two forms of the plugin interface differ at the edge
// only. In the first form the framework is the executable: it
// listens on a port, loads a business library, and calls its
// start entry point. In this embedded form an external main
// program owns the process and the network: it loads the
// framework library, calls the bootstrap, and drives the
// framework by function calls — client data in through OnData,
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
// OnConnect and OnConnect returns the client id — the moment
// the first form's forwarding layer mints it, as it forwards
// a request — and from then on every call for that flow,
// OnData, SendData, OnClose and any per-client query alike,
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
// decrypts it (OnData) or signs and encrypts it (SendData),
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
// opening: the handler an OnData call carries.
//
// One layering rule belongs to this boundary: the function
// layer between the host and the framework (OnData, SendData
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
//   - The C form, ratls_embed.h in this directory, for the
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
package embedapi

import (
	"fmt"
	"net/http"
)

// NewSymbol is the one symbol the host resolves in the
// embedded library: an exported variable or function of type
// NewFunc in the library's package main. It is the bootstrap
// the user's shape calls init; the name is a constructor name
// because Go reserves "init" for package initialisers, which
// have a fixed signature, take no arguments, return nothing,
// and cannot be called — a callable bootstrap that hands back
// an interface set is a constructor in Go terms. The teardown
// the user's shape calls finit is the returned set's Close,
// the standard Go lifecycle name (io.Closer). The concepts are
// unchanged; only the names follow the language.
const NewSymbol = "RatlsEmbedNew"

// NewFunc is the bootstrap's type: the host calls it once with
// the deployment configuration, and receives the complete
// host-callable interface set. The host gives nothing else at
// the bootstrap — every callback the framework ever uses
// arrives later, as a handler parameter of the call that
// needs it. A non-nil error refuses the start: nothing was
// initialised and no API value exists.
type NewFunc func(cfg Config) (API, error)

// Config is the embedded node's deployment configuration, the
// values the manifest and environment carry in the first form,
// handed across at the bootstrap instead. It is plain data,
// identical in both contract forms (the C form passes it as a
// JSON object with these field names).
type Config struct {
	// DataDir is the node's data area: its database files,
	// its database socket and its node identity live under
	// it. It is required.
	DataDir string `json:"dataDir"`
	// RegistryRPC is the JSON-RPC URL of the chain the login
	// key registrations are read from, and ContractAddr is
	// the registry contract's address. Together they enable
	// public-key login, read through the same contract
	// channel the first form's gateway uses. Both empty
	// leaves the method unconfigured, and login attempts
	// then fail closed.
	RegistryRPC  string `json:"registryRpc"`
	ContractAddr string `json:"contractAddr"`
	// SessionTTLSeconds is the session lifetime; zero takes
	// the first form's default of 86400.
	SessionTTLSeconds int `json:"sessionTtlSeconds"`
}

// OnDataHandler is the callback an OnData call carries: the
// framework calls it to hand the host the decrypted plaintext
// of the flow's request — the one opening plaintext ever
// leaves through. context is the host's own custom parameter,
// given with the OnData call that produced this delivery: the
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
type OnDataHandler func(context any, method, target string, header http.Header, body []byte, final bool)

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

// API is the complete host-callable interface set of the
// embedded form, returned by the bootstrap. It is the whole
// set: every entry the host is allowed or required to call is
// here, and there is no host-callable entry outside it.
//
// The entries follow the client's own life, in the first
// form's timing. ClientChallenge and ClientAuth are the
// authentication stage: the embedded form of the first form's
// /auth/challenge and /auth paths, each a handler the host
// calls with the request's body and whose return value is
// the exchange's raw response stream; the session a login
// establishes is named inside that response, and the binding
// of the session to the authenticated identity is made
// inside the framework and never leaves it. OnConnect opens
// the data stage: the host brings a session id, and receives
// the flow's client id; every later entry for the flow is
// addressed by that id. OnData and SendData are the data
// stage's two directions, and every entry that carries a
// handler also carries the host's context parameter, which
// comes back through that handler exactly as it went in —
// no exceptions. Calls for one client or session are
// sequential (the host's own ordering responsibility, as in
// the first form); calls for different ones may be
// concurrent.
type API interface {
	// ClientChallenge is the authentication stage's first
	// handler: the host calls it with the body of the
	// client's challenge request (the first form's
	// /auth/challenge body) and receives the exchange's raw
	// HTTP response stream (status line, headers, body) as
	// the return value. It carries no id of any kind.
	ClientChallenge(request []byte) ([]byte, error)

	// ClientAuth is the authentication handler: the host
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
	ClientAuth(request []byte) ([]byte, error)

	// OnConnect opens a data flow: the host calls it when the
	// first data of a flow arrives, bringing the session id
	// the data names, and receives the flow's client id —
	// minted at this moment, the moment the first form's
	// forwarding layer mints its per-request id, as it begins
	// to forward. The session is judged before the id is
	// minted: an unknown or expired session id is refused
	// here, no id is minted, and the returned id is 0. Every
	// later call for this flow — OnData, SendData, OnClose —
	// is addressed by the returned id, and the flow's end
	// retires it. One call per data flow: a client that makes
	// three requests over one session opens three flows and
	// holds three client ids in turn, exactly as the first
	// form's forwarding mints one id per forwarded request.
	OnConnect(sessionID string) (uint64, error)

	// OnData is the inbound data entry: the host calls it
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
	OnData(clientID uint64, data []byte, handler OnDataHandler, context any) error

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
	// retired, and the host does not call OnConnect for it
	// again — any later call or query for it finds nothing.
	// SendData requires the flow's request to have been
	// accepted first (its sequence is what the response is
	// sealed under): a SendData call before that is refused
	// with an error.
	SendData(clientID uint64, data []byte, handler SendDataHandler, context any) error

	// OnClose is the disconnect report, and nothing else:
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
	OnClose(clientID uint64)

	// Close is the whole deinitialisation (the user's
	// finit): it retires every live flow and binding, stops
	// the node's services and releases its resources, in the
	// reverse of the bootstrap's assembly. After Close,
	// every entry of this set fails, and Close itself fails
	// on a second call.
	Close() error
}

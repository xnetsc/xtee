// Package pluginapi is the contract between the trusted
// framework host and the business logic it loads, in Go form.
//
// The contract exists in two forms with identical semantics,
// one per loading mechanism:
//
//   - The C form, ratls_plugin.h in this directory, for the C
//     API mechanism: the business library is built with
//     -buildmode=c-shared, loaded with dlopen, and speaks the C
//     ABI declared there. That mechanism is the original one and
//     is unchanged.
//   - This Go form, for the Go plugin mechanism: the business
//     library is an independent Go project built with
//     -buildmode=plugin and loaded with plugin.Open, so it runs
//     in the host's own Go runtime instead of bringing a second
//     one. The host looks up the symbol named by StartSymbol and
//     calls it with a Framework; the plugin returns its Events.
//
// This package is its own Go module, with no dependencies, so a
// business plugin project depends on exactly this contract and
// on nothing else of the host's tree. plugin.Open verifies that
// every package the host and the plugin share was built from
// the same source with the same toolchain and the same build
// settings; both sides therefore reference this module's source
// identically (in this repository, by a replace directive to
// this directory), which makes the shared packages identical by
// construction rather than by version bookkeeping.
package pluginapi

// StartSymbol is the symbol the framework host looks up in a
// Go plugin: an exported variable or function of type StartFunc
// in the plugin's package main.
const StartSymbol = "RatlsPluginStart"

// StartFunc is the Go form of the C entry point
// RatlsPluginStart: the host calls it once, after loading the
// plugin, with the framework services. The plugin returns its
// event callbacks. A non-nil error aborts the host's startup,
// exactly as a non-zero return does in the C form.
type StartFunc func(api Framework) (Events, error)

// Framework is the Go form of RatlsFrameworkAPI: the trusted
// services the framework provides to the business logic. The
// object the host passes to StartFunc is valid for the lifetime
// of the process, and its methods are safe to call concurrently
// for different clients (calls for one client are the caller's
// own ordering responsibility), as in the C form.
type Framework interface {
	// DBExecute runs one write SQL statement. params are bound
	// to the statement's ? placeholders; nil sends no
	// parameters. It is the Go form of db_execute.
	DBExecute(sql string, params []any) error

	// DBQuery runs one read SQL statement, with the same
	// parameter binding as DBExecute, and returns the result
	// in the shape db_query returns as JSON: column names and
	// rows of generic values (numbers as float64, NULL as
	// nil).
	DBQuery(sql string, params []any) (*QueryResult, error)

	// HTTPRequest performs one outbound HTTP request through
	// the framework and returns its status, headers and body.
	// It is the Go form of http_request; a nil body sends no
	// request body.
	HTTPRequest(method, url string, headers map[string]string, body []byte) (*HTTPResult, error)

	// NowUnixNano returns the current coordinated time as
	// Unix nanoseconds: the same value the C form's
	// now_unix_nano callback returns. Business logic that
	// needs absolute time takes it from here, never from the
	// system clock.
	NowUnixNano() int64

	// ClientSend pushes response bytes for a client: the raw
	// HTTP response byte stream, sent to that client in call
	// order. It may be called any number of times. A call
	// with empty data is the end of the client, exactly as in
	// the C form's client_send: the host ends the client
	// connection on receiving it and retires the client id,
	// the host delivers no further events for it (not even
	// close), and further sends for it fail.
	ClientSend(clientID uint64, data []byte) error

	// FrameworkReady reports whether the framework is
	// initialised: it returns true once the database is
	// started and the framework's SQL channel can accept
	// business calls, so that a call like the schema
	// creation a library performs in its start function
	// would actually land; it returns false while that is
	// not so (the database still starting, the cluster
	// still forming and its write gate closed, the store
	// not ready). It may be called at any time. It is the
	// Go form of framework_ready.
	FrameworkReady() bool

	// ClientInfo returns the verified identity information
	// of the client with the given id: the facts the host
	// itself verified when that client's session was
	// established, stored in the session's record at login
	// and read back from it here, never assembled from the
	// client's requests. A client id names one forwarded
	// request for its whole life, from the open event until
	// the client ends; the information is queryable exactly
	// while the client lives, and an id always yields its
	// own client's information, never another's. A nil
	// result with a nil error reports that the client has
	// no verified information: the id is unknown or already
	// ended, or no authenticated session stands behind the
	// client. It is the Go form of client_info.
	ClientInfo(clientID uint64) (*ClientInfo, error)

	// JWTStatus reports the state of the JWT interface
	// suite: the framework host as the cluster's OIDC
	// identity provider. The host's part is exactly three
	// things: it provides the documents an identity provider
	// must provide for registration (JWTIssuerInfo), it signs
	// locally and returns the JWT (JWTIssue), and it
	// maintains the keys and certificates signing requires.
	// What the business logic does with a token after
	// issuance is its own business: the host exchanges
	// nothing and calls no cloud API, and verification is
	// not a suite entry (whoever holds the JWKS verifies
	// with it themselves). The suite is purely local: no
	// method performs a network action, and no method hands
	// out key material. When the feature is not configured
	// on this node, JWTStatus still answers, with Configured
	// false, and the other suite methods fail with an error
	// saying so. It is the Go form of jwt_status.
	JWTStatus() (*JWTStatus, error)

	// JWTIssue signs a fresh JWT locally and returns it.
	// cloud names the registration the token is for,
	// "aliyun" or "aws"; empty takes the issuer's registered
	// values, which are the same for both clouds. audience
	// is the token's aud; empty takes the registered client
	// ID, and any other value is refused, because the role
	// trust policies pin the audience. Tokens live five
	// minutes. The signing key never leaves the host; only
	// the signed token crosses. It is the Go form of
	// jwt_issue.
	JWTIssue(cloud, audience string) (string, error)

	// JWTIssuerInfo returns the registration information
	// document: everything an operator registers this issuer
	// with, per cloud, rendered from the same source as the
	// node's registration endpoint, its startup print and
	// its publish-directory files. The document is JSON text
	// and contains no secret material. It is the Go form of
	// jwt_issuer_info.
	JWTIssuerInfo() ([]byte, error)

	// HTTPRequestFull is the generic HTTP callback's
	// complete form: the Go form of http_request_full. Like
	// HTTPRequest it is a separate, purely generic framework
	// function, unrelated to the JWT suite: one ordinary HTTP
	// request out, the response back, no signing, no
	// credential injection, nothing cloud-shaped, and no
	// host-side restriction on the destination. Signing a
	// cloud request with credentials the library itself
	// holds is the library's own local computation; this
	// method adds nothing for it. The differences from
	// HTTPRequest are the shape: the body is arbitrary bytes
	// in both directions, and the TLS options are given in
	// full generic form, per request: caPEM is the request's
	// own TLS trust roots (a PEM bundle, or nil to use the
	// host's default roots) — an endpoint served by a
	// private CA, a dedicated KMS instance endpoint being
	// the standing example, is reachable only with its CA
	// named here — and clientCertPEM with clientKeyPEM are
	// the request's own client certificate and private key
	// (PEM, both or neither), presented when the endpoint
	// asks for one and used for that request's connection
	// only. The TLS shape is the general one, not cut to
	// any one cloud's needs.
	HTTPRequestFull(method, url string, headers map[string]string, body []byte, caPEM []byte, clientCertPEM []byte, clientKeyPEM []byte) (*HTTPResult, error)

	// FileOpen opens the named file inside the plugin data
	// directory and returns its handle. It is the Go form of
	// file_open. The plugin file capability is a handle-style
	// set of eight operations (FileOpen, FileRead, FileWrite,
	// FileClose, FileDelete, FileList, FileSeek, FileSize) over one designated
	// directory, the business library's own file area inside
	// the node's data area, encrypted by where it sits (the
	// data area is the encrypted mount). The deployment
	// designates the directory; when it does not, the
	// capability does not exist and every method fails with
	// an error saying so.
	//
	// There is no path in this interface: the library names a
	// file, never a location, and the host joins the name to
	// the area's root itself. Name validation is the fence,
	// and it is a hard boundary: an empty name, "." or "..",
	// a name carrying a forward or backward path separator,
	// or a name carrying an embedded NUL is refused
	// outright, and a symbolic link planted inside the area
	// is not followed. flags carries one access mode
	// (O_RDONLY, O_WRONLY or O_RDWR) plus any of O_CREAT,
	// O_TRUNC and O_APPEND, at their standard values.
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

	// FileDelete deletes the named file from the plugin data
	// directory. It is the Go form of file_delete.
	FileDelete(name string) error

	// FileList lists the plugin data directory: the file
	// names in it, names only, sorted. It is the Go form of
	// file_list.
	FileList() ([]string, error)

	// FileSeek sets the handle's read/write position and
	// returns the new position. whence is one of the
	// Seek* constants: the offset is taken from the
	// start of the file, from the current position, or from
	// the end of the file. A seek whose resulting position
	// would be negative fails and leaves the position
	// unchanged; a seek past the end of the file succeeds, a
	// read there returns end of file at once, and a write
	// there extends the file with a zero-filled gap. It is
	// the Go form of file_seek.
	FileSeek(handle uint64, offset int64, whence int) (int64, error)

	// FileSize returns the current size of the handle's
	// file in bytes. It is the Go form of file_size.
	FileSize(handle uint64) (int64, error)
}

// ClientInfo is the verified identity information of one
// client: the Go form of the JSON object client_info returns.
// UserID is the session's identity handle and Provider the
// login method that established it: an OAuth provider's name
// ("google", "apple", "demo") or "pubkey". Exactly one of
// OAuth and Pubkey is set, the one matching the method.
type ClientInfo struct {
	UserID   string      `json:"userId"`
	Provider string      `json:"provider"`
	OAuth    *OAuthInfo  `json:"oauth,omitempty"`
	Pubkey   *PubkeyInfo `json:"pubkey,omitempty"`
}

// OAuthInfo is the identity information of a client that
// logged in with OAuth: the claim set of the ID token the
// host verified at login, carried as the token carried it
// (subject, issuer, and whatever further claims the token
// held, numbers as float64 as in QueryResult).
type OAuthInfo struct {
	Claims map[string]any `json:"claims"`
}

// PubkeyInfo is the identity information of a client that
// logged in with a public key: the facts of the key's
// contract registration, read at login. KeyHash is the
// SHA-256 hash of the login public key in the 0x-prefixed
// hex form that is also the session's user id, KeyType the
// key's registered type, and KemTypes the session
// key-negotiation types its registration records.
type PubkeyInfo struct {
	KeyHash  string   `json:"keyHash"`
	KeyType  string   `json:"keyType"`
	KemTypes []string `json:"kemTypes"`
}

// The open flags for FileOpen, at their standard values:
// the access mode is one of the first three, combined with
// any of the rest. They are the os package's flag values,
// and the RATLS_O_* constants of the C form.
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

// JWTStatus is the status answer of the JWT interface suite:
// the Go form of the JSON object jwt_status returns. (The
// cloud-assigned provider and role ARNs are not part of it:
// they belong to the business plugin's own configuration,
// never to the host, which only signs.)
type JWTStatus struct {
	Configured bool   `json:"configured"`
	Ready      bool   `json:"ready"`
	Cloud      string `json:"cloud"`
	Issuer     string `json:"issuer"`
	KID        string `json:"kid,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// QueryResult is the result of DBQuery: the Go form of the JSON
// object db_query returns, {"columns":[...],"rows":[[...],...]}.
type QueryResult struct {
	Columns []string `json:"columns"`
	Rows    [][]any  `json:"rows"`
}

// HTTPResult is the result of HTTPRequest: the Go form of the
// JSON object http_request returns,
// {"status":200,"headers":{...},"body":"..."}, with the body
// carried as bytes.
type HTTPResult struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    []byte            `json:"body"`
}

// Events is the Go form of RatlsPluginEvents: the event
// callbacks the business logic returns from its start function.
// All three must be provided. Event order is guaranteed per
// client id; events for different clients may be delivered
// concurrently, so the callbacks must be safe under concurrent
// calls.
type Events interface {
	// OnClientOpen reports that a client arrived, carrying
	// only the host-assigned client id. A nil return accepts
	// the client; a non-nil return refuses it, and the host
	// ends it without further events.
	OnClientOpen(clientID uint64) error

	// OnClientData delivers content for a client id, called
	// as many times as content arrives. The content is the
	// raw HTTP request byte stream: request head and body
	// concatenated, in the order the host received them. The
	// host does not parse the stream; the business logic
	// parses it itself. A call with empty data only marks the
	// request body complete: the client id stays usable and
	// the business logic answers through ClientSend as usual;
	// it carries no closing meaning. A non-nil return kills
	// the client: the host stops delivering its events and
	// ends it.
	OnClientData(clientID uint64, data []byte) error

	// OnClientClose is the dedicated termination callback:
	// the host calls it when the client actively disconnects
	// or the connection fails, to tell the business logic
	// the client is dead. The id is void from that moment:
	// neither side uses it again and no more events arrive
	// for it. It is never the business logic's own closing
	// (the logic ends a client itself with an empty
	// ClientSend, which does not produce this callback).
	OnClientClose(clientID uint64)
}

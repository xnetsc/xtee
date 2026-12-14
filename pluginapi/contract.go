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

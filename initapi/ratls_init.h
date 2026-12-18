/* ratls_init.h: the interface between an embedding main
 * program (the host) and the framework in its embedded form,
 * the plugin interface's second form: the framework itself is
 * the plugin.
 *
 * The host loads the framework library, resolves the one
 * bootstrap symbol RatlsInit, and calls it once, with no
 * arguments. Everything else the host may ever call comes
 * back from that call in the
 * returned RatlsAPI. There is no other host-callable
 * entry: nothing is fetched from the library afterwards (no
 * further dlsym), and no entry exists outside the returned
 * set. All deinitialisation is the returned set's finit
 * entry. The host gives no callback set at the bootstrap:
 * every callback the framework ever uses arrives later, as a
 * handler parameter of the call that needs it, together with
 * the host's own context parameter for that call, which the
 * framework does not look at, does not change, and hands back
 * through the handler exactly as it came.
 *
 * The naming follows the Go contract in contract.go, whose
 * semantics this header mirrors exactly: the bootstrap is
 * named for what it does, initialising the node — Init in
 * the Go form, RatlsInit here; the teardown is the
 * returned set's finit, Init's reverse, and like Init it
 * takes no parameters. The bootstrap itself takes no
 * parameters either: the node's deployment values are the
 * framework's own business, resolved by the framework from
 * the same channels the first form's node resolves its
 * own — the process environment under the first form's own
 * names, and the data area at its fixed place under the
 * deployment's data mount. The host neither supplies those
 * values nor sees them.
 *
 * In this form the framework opens no client-facing listener,
 * loads no business library, calls no start entry point, and
 * sends nothing anywhere. The host owns the process and the
 * network: it drives the framework by function calls (client
 * data in through on_client_data, data to send in through send_data,
 * results back through the handlers those calls carry), and
 * the bytes the framework produces reach the network only
 * because the host sends what the handlers hand it. The
 * framework's database and cluster connections remain its
 * own, as in the first form.
 *
 * The identity timing is the first form's own, stage by
 * stage. The challenge and auth entries carry no client id
 * and no session id; what a successful auth produces is a
 * session id, carried inside the auth response itself. The
 * client id belongs to the data stage alone: when the first
 * data of a flow arrives, the host brings the session id to
 * on_client_connect and on_client_connect returns the client id — the
 * moment the first form's forwarding layer mints its
 * per-request id — and from then on every call for that flow
 * is addressed by the client id, which the flow's end
 * retires. Bindings and keys never cross this boundary: the
 * host presents the session id the client itself named, and
 * the binding behind it stays inside the framework.
 *
 * The processing boundary of the data stage is the first
 * form's gateway boundary exactly. The framework does not
 * interpret the body it carries: it verifies and decrypts it
 * (on_client_data) or signs and encrypts it (send_data), and moves
 * it. Of the request head it reads only the fields the
 * envelope and session mechanisms require (the request
 * line's method and target, X-Envelope-Stream, Content-Length
 * and X-Envelope); every other header passes with the
 * plaintext to the handler unexamined. The plaintext leaves
 * the framework through exactly one opening: the handler an
 * on_client_data call carries. This function layer carries no
 * anti-replay semantics of its own and none may be added to
 * it: anti-replay is the envelope and session layer's
 * existing mechanism (a per-session request sequence with a
 * sliding window), kept as it is in that inner layer.
 */
#ifndef RATLS_INIT_H
#define RATLS_INIT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The handler an on_client_data call carries: the framework calls
 * it to hand the host the decrypted plaintext of the flow's
 * request — the one opening plaintext ever leaves through.
 * context is the host's own custom parameter, given with the
 * on_client_data call that produced this delivery: the framework
 * does not look at it, does not change it, and hands it back
 * exactly as it came. method and target are the request's,
 * verified against its envelope. headers is the request's
 * plaintext header block (header lines, CRLF-separated, no
 * request line) on the first delivery of a flow, and NULL on
 * later deliveries: the client's headers as received, minus
 * the framework's own protocol fields, plus the
 * authenticated user id, provider and session id as the
 * session record states them, in "X-User-Id:",
 * "X-User-Provider:" and "X-Session-Id:" lines. body is this
 * delivery's plaintext: the whole request body in the
 * message form (one delivery, final set), or one verified
 * frame's plaintext in the streaming form (one delivery per
 * frame, final set on the last frame's delivery). The
 * buffers are valid only for the duration of the call. */
typedef void (*RatlsOnClientDataHandler)(void *context,
                                        const char *method,
                                        const char *target,
                                        const char *headers,
                                        const void *body,
                                        size_t body_len,
                                        int final);

/* The handler a send_data call carries: the framework calls
 * it to hand the host the signed and encrypted result of the
 * data that send_data call carried — the bytes the host then
 * sends to the client itself. context is the host's own
 * custom parameter, given with that send_data call, handed
 * back exactly as it came. The data is valid only for the
 * duration of the call. */
typedef void (*RatlsSendDataHandler)(void *context,
                                          const void *data,
                                          size_t len);

/* The complete host-callable interface set of the embedded
 * form, returned by RatlsInit. Every field must be set.
 * Calls for one client or session are sequential; calls for
 * different ones may be concurrent. Every entry that carries
 * a handler also carries the host's context parameter, which
 * comes back through that handler exactly as it went in —
 * no exceptions. */
typedef struct RatlsAPI {
  /* API version. Currently 3: version 1 was the
   * client-stream set alone; version 2 appends the
   * capability entries (jwt_status, jwt_issue,
   * jwt_issuer_info, client_info) after finit; version 3
   * appends the file capability entries (file_open,
   * file_read, file_write, file_close, file_delete,
   * file_list, file_seek, file_size) after client_info.
   * New fields are only ever appended. */
  uint32_t version;

  /* The authentication stage's first handler: the body of
   * the client's challenge request (the first form's
   * /auth/challenge body) in, and the exchange's raw HTTP
   * response stream (status line, headers, body) out in
   * *resp_out, a buffer the host frees with free(). It
   * carries no id of any kind. Returns 0 on success;
   * non-zero, with *err_out set the same way, when the edge
   * itself refuses (the node is closed). An authentication
   * failure is not an edge refusal: it is the response's own
   * status, inside the returned stream. */
  int (*on_client_challenge)(const void *request, size_t len,
                          char **resp_out, char **err_out);

  /* The authentication handler: the body of the client's
   * login request (the first form's /auth body) in, the
   * exchange's raw HTTP response stream out, as
   * on_client_challenge. Inside this entry the framework runs
   * the login in full (challenge judgement, verification,
   * key negotiation, session creation and storage, and the
   * binding of the session to the authenticated identity).
   * What the login produces is a session id, named inside
   * the response; there is still no client id. */
  int (*on_client_auth)(const void *request, size_t len,
                     char **resp_out, char **err_out);

  /* Opens a data flow: the host calls it when the first
   * data of a flow arrives, bringing the session id the data
   * names (a NUL-terminated string), and receives the flow's
   * client id, minted at this moment — the moment the first
   * form's forwarding layer mints its per-request id, as it
   * begins to forward. The session is judged before the id
   * is minted: an unknown or expired session id is refused
   * and the return is 0, no flow existing. Every later call
   * for this flow (on_client_data, send_data, on_client_close) is
   * addressed by the returned id, and the flow's end retires
   * it. One call per data flow. */
  uint64_t (*on_client_connect)(const char *session_id);

  /* The inbound data entry: the host calls it when it
   * receives data from a client, addressed by the flow's
   * client id — one piece of the flow's request stream, the
   * raw HTTP request byte stream (head and body
   * concatenated, exactly as the host received it), in
   * pieces as they arrive. Inside the call the framework
   * does the reverse of send_data: it verifies and
   * decrypts. The session's envelope is verified against the
   * request (its method and target included) and opened with
   * the session's key, the sequence is judged against replay
   * by the envelope layer's own mechanism, and the resulting
   * plaintext (header and body) is handed to the call's
   * handler, with the call's context returned through it
   * untouched. A call with len 0 signals the request stream
   * has no more data. Returns 0 when the piece was accepted.
   * On a refusal of the request itself the return is the
   * refusal's HTTP status (400, 409 or 500) and
   * *refusal_out, when not NULL, is set to the refusal's
   * body text (a static string the host sends verbatim and
   * does not free); the flow is destroyed with it. Any other
   * non-zero return is -1, an edge failure (the flow is
   * unknown, or the node is closed). */
  int (*on_client_data)(uint64_t client_id, const void *data,
                 size_t len, RatlsOnClientDataHandler handler,
                 void *context, const char **refusal_out);

  /* The outbound data entry: the host calls it with data it
   * wants sent to the flow's client, addressed by the client
   * id — one piece of the plaintext response byte stream
   * (response head and body concatenated, exactly as the
   * host produced it), in pieces as the host produces them.
   * Inside the call the framework does, as needed, the
   * signing and the encryption: the response is sealed into
   * the session's envelope under the request's sequence, and
   * the sealed bytes are handed to the call's handler, with
   * the call's context returned through it untouched, for
   * the host to send. Of the response the framework reads
   * only the status line. A call with len 0 ends the client
   * id: the response is completed (in the message form the
   * accumulated response is sealed now and handed through
   * this call's handler; in the streaming form the stream's
   * final frame is), everything the id carried is destroyed,
   * and the id is retired. Returns 0 on success, non-zero
   * when the flow is unknown, its request was not accepted
   * yet, or the node is closed. */
  int (*send_data)(uint64_t client_id, const void *data,
                   size_t len, RatlsSendDataHandler handler,
                   void *context);

  /* The disconnect report, and nothing else: the host calls
   * it when the framework is disconnected by the client
   * behind a flow, as the host itself notices the disconnect.
   * It is not a general close action — a flow that ends in
   * order ends through send_data's len 0 call, and the two
   * triggers are never mixed. On the call, everything the
   * client id carries is destroyed and the id is retired:
   * any later call or query for it finds nothing. The
   * session the flow served lives by its own lifetime, as in
   * the first form. The return value is ignored. */
  int (*on_client_close)(uint64_t client_id);

  /* The whole deinitialisation, Init's reverse: retires
   * every live flow and binding, stops the node's services
   * and releases its resources. After this call every entry
   * of this set fails, this one included (a second call
   * fails). Like Init it takes no parameters. */
  int (*finit)(void);

  /* Reports the state of the node's OIDC issuer suite as a
   * JSON document in *result_json_out (a buffer the host
   * frees with free()): whether the feature is configured on
   * this node at all, and if so whether its signing key
   * exists yet, which cloud registration it serves and the
   * issuer URL. It answers in every state, including
   * unconfigured — the document itself says so. Returns 0
   * on success; non-zero, with *err_out set the same way,
   * when the edge itself refuses (the node is closed). */
  int (*jwt_status)(char **result_json_out, char **err_out);

  /* Mints a fresh JSON Web Token, signed locally by the
   * node's own issuer key, for the named cloud registration
   * ("aliyun" or "aws"; an empty string means the default).
   * The audience, when given, must be the registered client
   * ID: role trust policies pin the audience, so minting for
   * another is refused. The compact JWS lands in *token_out
   * (a buffer the host frees with free()). Returns 0 on
   * success; non-zero, with *err_out set the same way, when
   * the issuer feature is not configured on this node or
   * the minting is refused. */
  int (*jwt_issue)(const char *cloud, const char *audience,
                   char **token_out, char **err_out);

  /* Returns the issuer registration information document in
   * *result_json_out (a buffer the host frees with free()):
   * the same render the node's registration endpoint serves
   * and its publish directory carries — the issuer URL, the
   * token endpoint, the JWKS with the current signing key,
   * and the per-cloud role registration material. Returns 0
   * on success; non-zero, with *err_out set the same way,
   * when the issuer feature is not configured on this node. */
  int (*jwt_issuer_info)(char **result_json_out, char **err_out);

  /* Answers what the framework knows about the client
   * behind one live data flow, addressed by the flow's
   * client id, as a JSON document in *info_json_out (a
   * buffer the host frees with free()): the session's user
   * id and login provider, and the login-specific detail the
   * session carries. A client id that names no live flow —
   * unknown, or retired by the flow's end — is not an
   * error: the return is 0 and *info_json_out is NULL, the
   * no-information answer. Returns non-zero, with *err_out
   * set the same way, only when the edge itself fails. */
  int (*client_info)(uint64_t client_id, char **info_json_out,
                     char **err_out);

  /* The file capability: a handle-style set of eight
   * operations over one designated directory, the
   * business's own file area inside the node's data area,
   * encrypted by where it sits (the data area is the
   * encrypted mount). In this form the area is the fixed
   * place inside the node's data area the framework keeps
   * for it, the counterpart of the first form's
   * deployment-designated directory; the same store
   * implementation serves both forms, so the semantics are
   * the first form's exactly.
   *
   * There is no path in this interface: the host names a
   * file, never a location, and the framework joins the
   * name to the area's root itself. Name validation is the
   * fence, and it is a hard boundary: an empty name, "." or
   * "..", a name carrying a forward or backward path
   * separator, or a name carrying an embedded NUL is
   * refused outright, and a symbolic link planted inside
   * the area is refused too: the host has no way to create
   * one through this interface, so the framework does not
   * follow one found there.
   *
   * The entries are plain local file work: they call
   * nothing back into the host, so they are safe to call
   * from inside handler callbacks, and safe concurrently
   * for different files (operations on one handle are the
   * caller's own ordering responsibility, as with client
   * sends). */

  /* open(2) for the named file inside the file area:
   * flags is the standard flag set (the access mode
   * RATLS_O_RDONLY, RATLS_O_WRONLY or RATLS_O_RDWR, plus
   * RATLS_O_CREAT, RATLS_O_TRUNC and RATLS_O_APPEND; no
   * other flags are admitted). Returns the handle, or -1
   * on failure with *err_out set. */
  int64_t (*file_open)(const char *name, int flags,
                       char **err_out);

  /* read(2): up to count bytes from the handle's current
   * position into buf. Returns the number of bytes read, 0
   * at end of file, or -1 on failure with *err_out set. */
  ssize_t (*file_read)(uint64_t handle, void *buf,
                       size_t count, char **err_out);

  /* write(2): count bytes from buf at the handle's current
   * position. Returns the number of bytes written, or -1
   * on failure with *err_out set. */
  ssize_t (*file_write)(uint64_t handle, const void *buf,
                        size_t count, char **err_out);

  /* close(2). The handle is void from this call: further
   * operations on it fail. Returns 0 on success, -1 on
   * failure with *err_out set. */
  int (*file_close)(uint64_t handle, char **err_out);

  /* unlink(2) for the named file in the file area. Returns
   * 0 on success, -1 on failure with *err_out set; deleting
   * a name that does not exist fails. */
  int (*file_delete)(const char *name, char **err_out);

  /* The area listing: on success *result_json_out holds a
   * JSON array of the file names in the file area, names
   * only, sorted, freed with free(): ["a.txt","b.txt"].
   * Returns 0 on success, -1 on failure with *err_out
   * set. */
  int (*file_list)(char **result_json_out, char **err_out);

  /* lseek(2): set the handle's read/write position.
   * whence is RATLS_SEEK_SET, RATLS_SEEK_CUR or
   * RATLS_SEEK_END. Returns the new position, or -1 on
   * failure with *err_out set. A seek whose resulting
   * position would be negative fails and leaves the
   * position unchanged; a seek past the end of the file
   * succeeds, a read there returns end of file at once,
   * and a write there extends the file with a zero-filled
   * gap. */
  int64_t (*file_seek)(uint64_t handle, int64_t offset,
                       int whence, char **err_out);

  /* The handle's file size in bytes: fstat(2)'s st_size.
   * Returns the size, or -1 on failure with *err_out
   * set. */
  int64_t (*file_size)(uint64_t handle, char **err_out);
} RatlsAPI;

/* The open flags for file_open, at their standard
 * (Linux) values: the access mode is one of the first
 * three, combined with any of the rest. */
#define RATLS_O_RDONLY 0
#define RATLS_O_WRONLY 1
#define RATLS_O_RDWR   2
#define RATLS_O_CREAT  0100
#define RATLS_O_TRUNC  01000
#define RATLS_O_APPEND 02000

/* The seek bases for file_seek, at their standard
 * values: where the offset is taken from. */
#define RATLS_SEEK_SET 0
#define RATLS_SEEK_CUR 1
#define RATLS_SEEK_END 2

/* The one entry point the host resolves after loading the
 * library. It takes no arguments: the node's deployment
 * values are the framework's own business, resolved inside
 * from the framework's own channels, and the host neither
 * supplies them nor sees them. On success the entry point
 * stores a pointer to the library's RatlsAPI in *api_out
 * (valid until its finit entry is called) and returns 0.
 * On failure it returns non-zero and, when err_out is not
 * NULL, stores in *err_out a message the host frees with
 * free(). */
typedef int (*RatlsInitFunc)(const RatlsAPI **api_out,
                                 char **err_out);

#define RATLS_INIT_NAME "RatlsInit"

#ifdef __cplusplus
}
#endif

#endif /* RATLS_INIT_H */

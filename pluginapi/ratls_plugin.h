/* ratls_plugin.h: the interface between the trusted framework host
 * and a business-logic shared library, version 2.
 *
 * The framework stays stable; the business logic in the shared
 * library can change at any time. The framework loads the library,
 * calls RatlsPluginStart once, and provides trusted services
 * (database storage through SQL, outbound network) through
 * RatlsFrameworkAPI. In return the library hands the framework a
 * set of event callbacks (RatlsPluginEvents).
 *
 * There is no socket between the framework and the business logic.
 * App requests reach the business logic as a connection-style
 * event stream, in process:
 *
 *   - onClientOpen: a client arrived. The event carries only the
 *     host-assigned client id.
 *   - onClientData: content for a client id, called as many times as
 *     content arrives. The content is the raw HTTP request byte
 *     stream: request head and body concatenated, in the order
 *     the host received them. The host does not parse the stream
 *     and does not split head from body; the business logic
 *     parses it itself. Returning non-zero kills that client:
 *     the host stops delivering its events and ends it.
 *   - onClientClose: the dedicated termination callback. The host calls
 *     it when the client actively disconnects or the connection
 *     fails, to tell the library the client is dead. The id is
 *     void from that moment: neither side uses it again, and no
 *     more events arrive for it. It is a separate function
 *     pointer, never folded into data: an empty data call only
 *     marks the request body complete (the id stays usable) and
 *     must not be read as termination.
 *
 * Both stream directions use the one stream prototype,
 * RatlsStreamFunc: the host's data event and the framework's
 * client_send entry are the same function shape. The len 0 call
 * is NOT symmetric, however. In the host-to-library direction it
 * only means the client's request body is fully delivered: the
 * client id stays usable, the library processes the request as
 * usual and answers through client_send; the empty data call
 * carries no closing meaning at all. Only in the
 * library-to-host direction does a len 0 call retire the id:
 * when the business logic calls client_send with len 0, the
 * response is fully sent and the host actively ends that client
 * connection rather than leaving it hanging. There is no
 * separate end-notification entry.
 *
 * Event order is guaranteed per client id. Events for different
 * clients may be delivered concurrently, so the event callbacks
 * must be safe under concurrent calls, and the framework's client
 * entries are likewise safe to call concurrently for different
 * clients (calls for one client are the caller's own ordering
 * responsibility).
 */
#ifndef RATLS_PLUGIN_H
#define RATLS_PLUGIN_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The one stream prototype, shared by both directions of the
 * client hop: delivers bytes for a client id, in order. What a
 * call with len 0 (data may be NULL) means depends on the
 * direction: from the host (the data event) it only marks the
 * request body complete and the id stays usable; from the
 * library (client_send) it retires the id, see client_send
 * below. Returns 0 on success; a non-zero return from the data
 * event kills the client, and a non-zero return from client_send
 * means the client is unknown or already ended. */
typedef int (*RatlsStreamFunc)(uint64_t client_id, const void *data,
                               size_t len);

typedef struct RatlsFrameworkAPI {
  /* API version. Currently 9. New fields are only ever appended. */
  uint32_t version;

  /* Execute a write SQL statement. params_json is a JSON array of
   * values bound to ? placeholders, or NULL for no parameters.
   * Returns 0 on success. On failure returns non-zero and sets
   * *err_out to a message the caller frees with free_string. */
  int (*db_execute)(const char *sql, const char *params_json,
                    char **err_out);

  /* Execute a read SQL statement. On success *result_json_out holds
   * {"columns":[...],"rows":[[...],...]}, freed with free_string. */
  int (*db_query)(const char *sql, const char *params_json,
                  char **result_json_out, char **err_out);

  /* Perform an outbound HTTP request through the framework.
   * headers_json is a JSON object of header name to value, or NULL.
   * body may be NULL. On success *result_json_out holds
   * {"status":200,"headers":{...},"body":"..."} as JSON text, freed
   * with free_string. */
  int (*http_request)(const char *method, const char *url,
                      const char *headers_json, const char *body,
                      char **result_json_out, char **err_out);

  /* Free a string allocated by the framework. */
  void (*free_string)(char *s);

  /* The current coordinated time as Unix nanoseconds. The
   * framework keeps a coordinated clock disciplined by the
   * configured NTP servers, and every absolute time inside the
   * framework (session expiry, token expiry, certificate validity)
   * is taken from it. Business logic that needs absolute time
   * must take it from here, never from the system clock, whose
   * later changes cannot disturb the coordinated clock. */
  int64_t (*now_unix_nano)(void);

  /* Push response bytes for a client: the raw HTTP response byte
   * stream, sent to that client in call order. May be called any
   * number of times. A call with len 0 is the end of the client:
   * the host ends the client connection on receiving it, and the
   * client id is retired from that moment: the host delivers no
   * further events for it (not even close), and the business
   * logic must not send for it again; further sends fail. */
  RatlsStreamFunc client_send;

  /* Whether the framework is initialised. Returns non-zero
   * once the database is started and the framework's SQL
   * channel can accept business calls, so that a call like
   * the schema creation a library performs in its start entry
   * point would actually land; returns 0 while that is not
   * so (the database still starting, the cluster still
   * forming and its write gate closed, the store not ready).
   * May be called at any time. */
  int (*framework_ready)(void);

  /* Look up the verified identity information of one client:
   * the facts the host itself verified when that client's
   * session was established, stored in the session's record at
   * login and read back from it here, never assembled from the
   * client's requests. A client id names one forwarded request
   * for its whole life, from the open event until the client
   * ends; the information is queryable exactly while the
   * client lives, and an id always yields its own client's
   * information, never another's.
   *
   * On success returns 0, and *info_json_out holds the
   * information as JSON text, freed with free_string:
   *
   *   {"userId":"...","provider":"...",
   *    "oauth":{"claims":{...}}}                 (OAuth login)
   *   {"userId":"0x...","provider":"pubkey",
   *    "pubkey":{"keyHash":"0x...","keyType":"...",
   *              "kemTypes":["...", ...]}}       (public-key login)
   *
   * userId is the session's identity handle and provider the
   * login method that established it: an OAuth provider's name
   * ("google", "apple", "demo") or "pubkey". Exactly one of
   * the two method objects is present. oauth.claims is the
   * claim set of the ID token the host verified at login,
   * carried as the token carried it (subject, issuer, and
   * whatever further claims the token held). pubkey.keyHash is
   * the SHA-256 hash of the login public key in the 0x-prefixed
   * hex form that is also the session's user id, keyType the
   * key's registered type, and kemTypes the session
   * key-negotiation types its registration records.
   *
   * When the client has no verified information — the id is
   * unknown or already ended, or no authenticated session
   * stands behind the client — the call still returns 0 and
   * *info_json_out is NULL: absence is a normal answer, not a
   * failure. On failure returns non-zero and sets *err_out to
   * a message the caller frees with free_string. */
  int (*client_info)(uint64_t client_id, char **info_json_out,
                     char **err_out);

  /* The JWT interface suite: the framework host as the
   * cluster's OIDC identity provider, exposed to the business
   * logic. The host's part is exactly three things: it
   * provides the documents an identity provider must provide
   * for registration (jwt_issuer_info), it signs locally and
   * returns the JWT (jwt_issue), and it maintains the keys
   * and certificates signing requires (no entry: that is the
   * host's internal work). What the business logic does with
   * a token after issuance is its own business, not the
   * host's: the host exchanges nothing and calls no cloud
   * API. Verification is not a suite entry either: whoever
   * holds the JWKS verifies with it themselves. The suite is
   * purely local: no entry performs a network action, and no
   * entry ever hands out key material. Entries are safe to
   * call concurrently and from inside event callbacks: they
   * call nothing back into the library. When the feature is
   * not configured on this node (the deployment did not
   * switch it on), jwt_status still answers, with
   * "configured":false, and the other entries fail with an
   * error saying so. */

  /* The suite's status: whether the signing capability is
   * configured and ready, which cloud the issuer is
   * registered with, and the registered values registration
   * handed back (the provider and role ARNs), surfaced for
   * the business logic's own exchange. On success
   * *result_json_out holds {"configured":bool,"ready":bool,
   * "cloud":"aliyun","issuer":"...","kid":"...",
   * "provider_arn":"...","role_arn":"...","detail":"..."}
   * (fields that do not apply are omitted), freed with
   * free_string. */
  int (*jwt_status)(char **result_json_out, char **err_out);

  /* Sign a fresh JWT locally and return it in *token_out
   * (freed with free_string). cloud names the registration
   * the token is for, "aliyun" or "aws"; NULL or empty takes
   * the issuer's registered values, which are the same for
   * both clouds. audience is the token's aud; NULL or empty
   * takes the registered client ID, and any other value is
   * refused: the role trust policies pin the audience.
   * Tokens live five minutes. The signing key never leaves
   * the host; only the signed token crosses. */
  int (*jwt_issue)(const char *cloud, const char *audience,
                   char **token_out, char **err_out);

  /* The registration information document: everything an
   * operator registers this issuer with, per cloud, rendered
   * from the same source as the node's registration
   * endpoint, its startup print and its publish-directory
   * files. On success *result_json_out holds the document as
   * JSON text, freed with free_string. It contains no secret
   * material. */
  int (*jwt_issuer_info)(char **result_json_out, char **err_out);

  /* The generic HTTP callback's complete form. Like
   * http_request above — a separate, purely generic
   * framework function, unrelated to the JWT suite — it takes
   * one ordinary HTTP request and brings the response back:
   * no signing, no credential injection, nothing cloud-shaped,
   * and no host-side restriction on the destination: any URL
   * the library names is fetched. Signing a cloud request
   * with credentials the library itself holds is the
   * library's own local computation; this entry adds nothing
   * for it. The differences from http_request are the shape:
   * the request body is arbitrary bytes (body may be NULL
   * when body_len is 0), and the TLS options are given in
   * full generic form, per request: ca_pem is the request's
   * own TLS trust roots (a PEM bundle, or NULL to use the
   * host's default roots) — an endpoint served by a private
   * CA, a dedicated KMS instance endpoint being the standing
   * example, is reachable only with its CA named here — and
   * client_cert_pem with client_key_pem are the request's
   * own client certificate and private key (PEM, both or
   * neither), presented when the endpoint asks for one and
   * used for that request's connection only. The TLS shape
   * is the general one, not cut to any one cloud's needs.
   * headers_json is a JSON object of header name to value,
   * or NULL. On success *result_json_out holds
   * {"status":200,"headers":{...},"body_base64":"..."} as
   * JSON text, freed with free_string: the response body is
   * base64 because it, too, is arbitrary bytes. */
  int (*http_request_full)(const char *method, const char *url,
                           const char *headers_json,
                           const void *body, size_t body_len,
                           const char *ca_pem,
                           const char *client_cert_pem,
                           const char *client_key_pem,
                           char **result_json_out, char **err_out);

  /* The plugin file capability: eight operations over one
   * designated directory, the business library's own file
   * area inside the node's data area. The area is encrypted
   * by where it sits: the node's data area is the encrypted
   * mount, and the plugin's directory is a dedicated
   * subdirectory of it. The deployment designates the
   * directory; when it does not, the capability does not
   * exist and every entry fails with an error saying so.
   *
   * The operations are the standard ones, in the standard
   * form (POSIX): open, read, write, lseek, close, unlink,
   * a directory listing, and the file size fstat reports.
   * Their parameters keep the standard count, order and
   * meaning. The deviations are only what carrying them
   * over this callback table requires, and they are exactly
   * these: a handle is a uint64_t the host assigns, not an
   * int file descriptor; errors travel as the table's
   * err_out string, not as a return of -1 with errno (the
   * value-returning entries still return -1 on failure,
   * with *err_out set); file_size returns fstat's st_size
   * alone, the table carrying no struct; and file_list
   * returns the whole directory at once as a JSON array of
   * names, the table's whole-result carriage (as db_query
   * returns a whole result set), where POSIX iterates
   * readdir entries. Nothing else differs.
   *
   * There is no path in this interface. The library names a
   * file, never a location: a name is a single plain file
   * name, and the host joins it to the area's root itself.
   * Name validation is the fence, and it is a hard boundary:
   * an empty name, "." or "..", a name carrying a forward or
   * backward path separator, or a name carrying an embedded
   * NUL is refused outright. A symbolic link planted inside
   * the area is refused too: the library has no way to
   * create one through this interface, so the host does not
   * follow one found there.
   *
   * The entries are plain local file work: they call
   * nothing back into the library, so they are safe to call
   * from inside event callbacks, and safe concurrently for
   * different files (operations on one handle are the
   * caller's own ordering responsibility, as with client
   * sends). */

  /* open(2) for the named file inside the plugin data
   * directory: flags is the standard flag set (the access
   * mode RATLS_O_RDONLY, RATLS_O_WRONLY or RATLS_O_RDWR,
   * plus RATLS_O_CREAT, RATLS_O_TRUNC and RATLS_O_APPEND;
   * no other flags are admitted). Returns the handle, or
   * -1 on failure with *err_out set. */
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

  /* unlink(2) for the named file in the plugin data
   * directory. Returns 0 on success, -1 on failure with
   * *err_out set; deleting a name that does not exist
   * fails. */
  int (*file_delete)(const char *name, char **err_out);

  /* The directory listing: on success *result_json_out
   * holds a JSON array of the file names in the plugin
   * data directory, names only, sorted, freed with
   * free_string: ["a.txt","b.txt"]. Returns 0 on success,
   * -1 on failure with *err_out set. */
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
   * Returns the size, or -1 on failure with *err_out set. */
  int64_t (*file_size)(uint64_t handle, char **err_out);

} RatlsFrameworkAPI;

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

/* The event callbacks the business logic returns from
 * RatlsPluginStart. All three must be set. */
typedef struct RatlsPluginEvents {
  /* Events version. Currently 2. */
  uint32_t version;

  /* A client arrived. Return 0 to accept the client, non-zero
   * to refuse it (the host then ends it without further events). */
  int (*onClientOpen)(uint64_t client_id);

  /* Raw HTTP request bytes for a client, in order: head and body
   * concatenated, exactly as the host received them. A call with
   * len 0 only marks the request body complete: the client id
   * stays usable and the library answers through client_send as
   * usual. Return 0 to continue, non-zero to kill this client. */
  RatlsStreamFunc onClientData;

  /* Termination callback: the connection was broken from the
   * client or network side (the client went away, or the
   * connection failed). It is never the library's own closing:
   * the library ends a client itself with an empty client_send,
   * which does not produce this callback. The id is void from
   * this moment on and no more events arrive for it. The return
   * value is ignored. */
  int (*onClientClose)(uint64_t client_id);
} RatlsPluginEvents;

/* The one entry point the framework calls after loading the
 * library. api is valid for the lifetime of the process. On
 * success the entry point stores a pointer to the library's
 * RatlsPluginEvents in *events_out (the pointed-to struct must
 * stay valid for the lifetime of the process) and returns 0.
 * A non-zero return aborts the host's startup. */
typedef int (*RatlsPluginStartFunc)(const RatlsFrameworkAPI *api,
                                    const RatlsPluginEvents **events_out);

#define RATLS_PLUGIN_START_NAME "RatlsPluginStart"

#ifdef __cplusplus
}
#endif

#endif /* RATLS_PLUGIN_H */

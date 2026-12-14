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
  /* API version. Currently 3. New fields are only ever appended. */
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
} RatlsFrameworkAPI;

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

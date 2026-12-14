/* ratls_plugin.h: the stable interface between the trusted framework
 * host and a business-logic shared library.
 *
 * The framework stays stable; the business logic in the shared
 * library can change at any time. The framework loads the library,
 * calls RatlsPluginStart once, and provides trusted services
 * (database storage through SQL, outbound network) through
 * RatlsFrameworkAPI. The business logic listens on the given Unix
 * socket address as an HTTP server and receives the framework's
 * decrypted app requests there in plaintext.
 */
#ifndef RATLS_PLUGIN_H
#define RATLS_PLUGIN_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RatlsFrameworkAPI {
  /* API version. Currently 1. New fields are only ever appended. */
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
} RatlsFrameworkAPI;

/* The one entry point the framework calls after loading the library.
 * socket_addr is the Unix socket address the business logic must
 * listen on as an HTTP server; a leading @ denotes an abstract
 * socket. api is valid for the lifetime of the process. Return 0 on
 * success, non-zero if startup failed.
 *
 * A successful return is the readiness signal: it must mean the
 * business logic is already listening on socket_addr and accepting
 * connections. The framework does not probe the socket to check;
 * it starts forwarding requests as soon as Start has returned, so
 * a library that returns success before it is accepting breaks
 * that contract. */
typedef int (*RatlsPluginStartFunc)(const char *socket_addr,
                                    const RatlsFrameworkAPI *api);

#define RATLS_PLUGIN_START_NAME "RatlsPluginStart"

#ifdef __cplusplus
}
#endif

#endif /* RATLS_PLUGIN_H */

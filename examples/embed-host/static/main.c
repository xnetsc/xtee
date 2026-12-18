/* embed-host-static: the embedded-form host example for the
 * static build route.
 *
 * The framework library is built once as a C archive:
 *
 *   go build -tags "ratls_embed ratls_embed_capi" \
 *       -buildmode=c-archive -o libratls-embed.a ./cmd/ratls
 *
 * and this host program is then compiled with that archive
 * linked into the host binary itself:
 *
 *   gcc -I<repo>/embedapi main.c libratls-embed.a \
 *       -lm -lpthread -ldl -o embed-host-static
 *
 * There is no dlopen, no dlsym and no library path argument:
 * the bootstrap symbol RatlsEmbedNew is declared here from
 * the contract header (embedapi/ratls_embed.h) and called
 * directly, and everything else the host may call comes back
 * in the RatlsEmbedAPI table that call returns, exactly as
 * on the dynamic routes. At run time the host is one binary;
 * no framework library file exists beside it.
 *
 * The host is a C program on purpose: a static archive
 * carries its own Go runtime, and two Go runtimes cannot be
 * statically linked into one process (the cgo glue symbols
 * collide at link time, and a forced link crashes before
 * main; measured in Segment 37). A host written in Go uses
 * one of the dynamic routes (examples/embed-host/capi or
 * goplugin); a host that links the archive is written in a
 * language that brings no Go runtime of its own.
 *
 * The scenario this example runs is the part of the shared
 * scenario a C host can drive through the C table alone:
 * bootstrap the node from a configuration JSON, take one
 * login challenge through the returned table's
 * client_challenge entry, and close the node through the
 * table's close entry. The full client scenario (login,
 * sealed traffic, replay and binding refusals) is driven by
 * the Go host examples through the shared driver
 * (examples/embed-host/driver), whose client side is Go;
 * nothing in this file re-implements it.
 *
 * Usage: embed-host-static            (no arguments)
 * The node's data directory is $EMBED_STATIC_DATA_DIR when
 * set, else a fresh directory under $TMPDIR (the enclave
 * manifest sets TMPDIR to the data mount, so in-enclave runs
 * keep the node's data there).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "ratls_embed.h"

/* The one bootstrap symbol, linked in from the archive. Its
 * declaration follows the contract header's
 * RatlsEmbedNewFunc exactly. */
extern int RatlsEmbedNew(const char *config_json,
                         const RatlsEmbedAPI **api_out,
                         char **err_out);

static int fail(const char *what, const char *detail) {
    fprintf(stderr, "embed-host: FAIL: %s%s%s\n", what,
            detail ? ": " : "", detail ? detail : "");
    return 1;
}

int main(int argc, char **argv) {
    if (argc != 1) {
        fprintf(stderr, "usage: embed-host-static (no arguments; the framework library is linked in)\n");
        return 2;
    }

    /* The node's data directory: the caller's scratch when
     * named, else a fresh temporary directory. */
    char data_dir[512];
    const char *named = getenv("EMBED_STATIC_DATA_DIR");
    if (named && named[0]) {
        snprintf(data_dir, sizeof data_dir, "%s", named);
        mkdir(data_dir, 0755);
    } else {
        const char *tmp = getenv("TMPDIR");
        snprintf(data_dir, sizeof data_dir, "%s/embed-host-static-XXXXXX",
                 (tmp && tmp[0]) ? tmp : "/tmp");
        if (!mkdtemp(data_dir)) {
            return fail("creating the data directory", "mkdtemp");
        }
    }

    /* The deployment configuration, in the contract's JSON
     * shape. The registry values name the login key
     * registration source; the challenge leg below is served
     * by the node in-process and never calls it. */
    char config[1024];
    snprintf(config, sizeof config,
             "{\"dataDir\":\"%s\",\"registryRpc\":\"http://127.0.0.1:8545\","
             "\"contractAddr\":\"0x0000000000000000000000000000000000000001\"}",
             data_dir);

    const RatlsEmbedAPI *api = NULL;
    char *err = NULL;
    if (RatlsEmbedNew(config, &api, &err) != 0) {
        int rc = fail("the bootstrap refused the configuration", err);
        free(err);
        return rc;
    }
    if (!api || !api->client_challenge || !api->client_auth ||
        !api->on_connect || !api->on_data || !api->send_data ||
        !api->on_close || !api->close) {
        return fail("the returned interface set is incomplete", NULL);
    }
    printf("embed-host: static route: bootstrap ok (interface set complete, version %d)\n",
           api->version);

    /* One login challenge through the returned table. The
     * response is the gateway's raw answer stream: a status
     * line, headers and the JSON body carrying the
     * challenge. */
    char *resp = NULL;
    err = NULL;
    if (api->client_challenge(NULL, 0, &resp, &err) != 0) {
        int rc = fail("client_challenge refused", err);
        free(err);
        return rc;
    }
    if (!resp || !strstr(resp, "200") || !strstr(resp, "\"challenge\"")) {
        int rc = fail("client_challenge did not answer with a challenge",
                      resp ? resp : "(no response)");
        free(resp);
        return rc;
    }
    printf("embed-host: static route: client_challenge answered with a challenge\n");
    free(resp);

    if (api->close() != 0) {
        return fail("close refused (already closed)", NULL);
    }
    printf("embed-host: static route scenario: bootstrap, client_challenge, close\n");
    printf("embed-host: PASS\n");
    return 0;
}

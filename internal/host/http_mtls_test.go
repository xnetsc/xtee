package host

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The per-request client certificate of http_request_full,
// covered against an endpoint that requires mutual TLS: with
// only the trust root the handshake is refused, as it must
// be; with the client certificate and key carried on the
// request it succeeds. The TLS options are per request and
// general in form: nothing about them is specific to any
// cloud. The Go-form half lives in http_mtls_go_test.go.

// mtlsServer stands up an HTTPS endpoint under a test CA that
// requires and verifies a client certificate, and returns the
// material a caller needs: the CA PEM (the trust root), and a
// CA-issued client certificate and key PEM pair.
type mtlsServer struct {
	url           string
	caPEM         string
	clientCertPEM string
	clientKeyPEM  string
}

func newMTLSServer(t *testing.T) *mtlsServer {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fixture-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(cn string, server bool) (certPEM, keyPEM string, pair tls.Certificate) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		if server {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.DNSNames = []string{"localhost"}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
		pair, err = tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if err != nil {
			t.Fatal(err)
		}
		return certPEM, keyPEM, pair
	}
	_, _, serverPair := issue("localhost", true)
	clientCertPEM, clientKeyPEM, _ := issue("fixture-client", false)

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "no client certificate", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte("mtls-ok"))
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{serverPair},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = srv.Close() })
	return &mtlsServer{
		url:           "https://" + ln.Addr().String() + "/",
		caPEM:         string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		clientCertPEM: clientCertPEM,
		clientKeyPEM:  clientKeyPEM,
	}
}

const httpMTLSFixtureC = `
#include "ratls_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const RatlsFrameworkAPI *fw;
static int answered;

static void respond(uint64_t client_id, const char *body) {
	char resp[65536];
	int n = snprintf(resp, sizeof resp,
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\n\r\n%s",
		strlen(body), body);
	fw->client_send(client_id, resp, (size_t)n);
	fw->client_send(client_id, NULL, 0);
}

static int ev_open(uint64_t client_id) { (void)client_id; answered = 0; return 0; }

static int ev_data(uint64_t client_id, const void *data, size_t len) {
	(void)data;
	if (len != 0) return 0;
	if (answered) return 0;
	answered = 1;
	const char *url = getenv("RATLS_TEST_MTLS_URL");
	const char *ca = getenv("RATLS_TEST_CA_PEM");
	const char *cert = getenv("RATLS_TEST_CLIENT_CERT_PEM");
	const char *key = getenv("RATLS_TEST_CLIENT_KEY_PEM");
	char *result = NULL, *err = NULL;
	int rc1 = fw->http_request_full("GET", url, NULL, NULL, 0, ca, NULL, NULL, &result, &err);
	if (result) fw->free_string(result);
	if (err) fw->free_string(err);
	result = NULL; err = NULL;
	int rc2 = fw->http_request_full("GET", url, NULL, NULL, 0, ca, cert, key, &result, &err);
	if (rc2 != 0) {
		char body[1024];
		snprintf(body, sizeof body, "nocert_rc=%d withcert failed: %s", rc1, err ? err : "?");
		if (err) fw->free_string(err);
		respond(client_id, body);
		return 0;
	}
	int has_ok = strstr(result, "bXRscy1vaw==") != NULL; /* base64 of mtls-ok */
	const char *sp = strstr(result, "\"status\":");
	int status = sp ? atoi(sp + 9) : 0;
	fw->free_string(result);
	char body[1024];
	snprintf(body, sizeof body, "nocert_rc=%d status=%d body_ok=%d", rc1, status, has_ok);
	respond(client_id, body);
	return 0;
}

static int ev_close(uint64_t client_id) { (void)client_id; return 0; }

static RatlsPluginEvents events = {2, ev_open, ev_data, ev_close};

int RatlsPluginStart(const RatlsFrameworkAPI *api, const RatlsPluginEvents **events_out) {
	fw = api;
	*events_out = &events;
	return 0;
}
`

func TestHTTPRequestFullMTLSCFixture(t *testing.T) {
	ms := newMTLSServer(t)
	frameworkServices.net = &http.Client{Timeout: 10 * time.Second}
	frameworkServices.db = nil
	t.Setenv("RATLS_TEST_MTLS_URL", ms.url)
	t.Setenv("RATLS_TEST_CA_PEM", ms.caPEM)
	t.Setenv("RATLS_TEST_CLIENT_CERT_PEM", ms.clientCertPEM)
	t.Setenv("RATLS_TEST_CLIENT_KEY_PEM", ms.clientKeyPEM)
	pluginPath := buildCFixture(t, httpMTLSFixtureC, "httpmtlsfixture")
	transport, err := loadAndStartPlugin(pluginPath, nil)
	if err != nil {
		t.Fatalf("load plugin: %v", err)
	}
	body := driveFixture(t, transport)
	if !strings.Contains(body, "nocert_rc=1") {
		t.Fatalf("body = %q, want the no-client-certificate call to be refused (nocert_rc=1)", body)
	}
	if !strings.Contains(body, "status=200") || !strings.Contains(body, "body_ok=1") {
		t.Fatalf("body = %q, want status=200 and body_ok=1", body)
	}
}

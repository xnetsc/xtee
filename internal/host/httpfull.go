package host

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"time"
)

// httpRequestFull performs the generic HTTP callback's
// complete form (see the contract): one ordinary request out,
// the response back, arbitrary bytes in both directions, and
// the per-request TLS options in full: a trust root bundle,
// and a client certificate and key for endpoints that ask for
// one. It is deliberately plain: no signing, no credential
// handling of the cloud kind, no destination restriction —
// the request goes where the business library addressed it. A
// request that names TLS material gets a transport built for
// that request alone; a request that names none uses the
// framework's shared client.
func httpRequestFull(method, url string, headers map[string]string, body, caPEM, clientCertPEM, clientKeyPEM []byte) (int, map[string]string, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := frameworkServices.net
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if len(caPEM) > 0 || len(clientCertPEM) > 0 || len(clientKeyPEM) > 0 {
		tlsCfg := &tls.Config{}
		if len(caPEM) > 0 {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return 0, nil, nil, fmt.Errorf("the request's ca_pem holds no parseable certificate; pass the PEM bundle of the CA that serves the endpoint")
			}
			tlsCfg.RootCAs = pool
		}
		if (len(clientCertPEM) > 0) != (len(clientKeyPEM) > 0) {
			return 0, nil, nil, fmt.Errorf("the request's client certificate and client key must be given together, or neither")
		}
		if len(clientCertPEM) > 0 {
			pair, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
			if err != nil {
				return 0, nil, nil, fmt.Errorf("the request's client certificate and key do not form a pair: %w", err)
			}
			tlsCfg.Certificates = []tls.Certificate{pair}
		}
		client = &http.Client{
			Timeout:   30 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return 0, nil, nil, err
	}
	respHeaders := make(map[string]string, len(resp.Header))
	for k := range resp.Header {
		respHeaders[k] = resp.Header.Get(k)
	}
	return resp.StatusCode, respHeaders, b, nil
}

// Package appclient provides the app client side of session
// establishment with a framework host: obtaining an ID token bound
// to a freshly generated ML-KEM key, and verifying the host's
// attestation binding on the /auth response before the session is
// used. It is shared by the test and benchmark tools; a production
// app client performs exactly the same steps.
package appclient

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

// KeyBindingNonce computes the nonce that binds an ML-KEM-768
// encapsulation key to an ID token: the base64url encoding (no
// padding) of the SHA-256 hash of the key bytes. The client places
// this value in the OAuth flow, the provider signs it into the
// token, and the host checks the submitted key against it.
func KeyBindingNonce(encapsulationKey []byte) string {
	h := sha256.Sum256(encapsulationKey)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// FetchBoundToken asks a token endpoint for an ID token carrying
// the key binding for the given encapsulation key. In production
// the token comes from the OAuth provider's flow, which echoes the
// nonce the client supplied; the test minter (tools/e2e-jwks)
// takes it as the "nonce" query parameter of its /token endpoint.
func FetchBoundToken(ctx context.Context, client *http.Client, mintURL string, encapsulationKey []byte) (string, error) {
	u := mintURL + "?nonce=" + KeyBindingNonce(encapsulationKey)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch bound token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("fetch bound token: %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// Sequencer issues the sequence numbers for one session's
// envelopes. Numbers start at 1 and are handed out atomically, so
// concurrent requests of the session never share one; the order
// in which requests arrive at the host does not matter, only that
// no number is used twice.
type Sequencer struct {
	next atomic.Uint64
}

// Next returns the session's next sequence number.
func (s *Sequencer) Next() uint64 { return s.next.Add(1) }

// SealRequest seals one request payload into the wire form of
// the session envelope under the given sequence number, bound to
// the request's method and target (path plus query): the
// envelope proves key possession for exactly this request, and
// the gateway refuses it for any other.
func SealRequest(key []byte, seq uint64, method, target string, payload []byte) ([]byte, error) {
	env, err := appgw.SealRequest(key, seq, method, target, payload)
	if err != nil {
		return nil, err
	}
	return appgw.EncodeEnvelope(env)
}

// OpenResponse decrypts a response envelope body and returns the
// plugin's status code and the response body. The response must
// carry the sequence of the request it answers; a response
// sealed under any other sequence is refused before decryption.
// The status comes from inside the authenticated payload, so it
// is the status the plugin produced, not one rewritten in
// transit.
func OpenResponse(key []byte, wantSeq uint64, body []byte) (int, []byte, error) {
	env, err := appgw.DecodeEnvelope(body)
	if err != nil {
		return 0, nil, fmt.Errorf("response is not an envelope: %w", err)
	}
	if env.Seq != wantSeq {
		return 0, nil, fmt.Errorf("response sequence %d does not match request sequence %d", env.Seq, wantSeq)
	}
	return appgw.OpenResponse(key, env)
}

// SealRequestStream returns a reader emitting the wire form
// of a streaming-mode request (see appgw.StreamHeader) whose
// plaintext is read from the given reader: the plaintext is
// sealed frame by frame as it is produced, bound to the
// request's sequence, method and target exactly as SealRequest
// binds a message envelope, and the stream's frames follow the
// source's own write pieces. The caller sends the returned
// reader as the request body and declares the mode with the
// appgw.StreamHeader header; a request sent without that header
// is judged a message-mode request and refused, and one sent
// with it but carrying a message envelope is refused the same
// way — the header and the body form must agree.
func SealRequestStream(key []byte, seq uint64, method, target string, plaintext io.Reader) (io.Reader, error) {
	return appgw.SealRequestStreamReader(plaintext, key, seq, method, target)
}

// OpenResponseStream opens a streaming-mode response body: it
// verifies the stream's preamble and first frame and returns
// the plugin's status code — carried inside the first frame's
// authenticated plaintext, as in the message mode — and a
// reader over the response plaintext. The reader releases each
// frame's plaintext as that frame arrives and verifies, so the
// caller reads the head of the response while the host is
// still producing its tail; a stream that ends before its
// final frame, or whose frames stop verifying, surfaces as a
// read error, never as a clean end of stream. The stream must
// answer the request with sequence wantSeq: a stream sealed
// for any other sequence is refused before its first frame is
// opened.
func OpenResponseStream(key []byte, wantSeq uint64, body io.Reader) (int, io.Reader, error) {
	seq, sr, err := appgw.OpenResponseStream(body, key)
	if err != nil {
		return 0, nil, fmt.Errorf("response is not a stream envelope: %w", err)
	}
	if seq != wantSeq {
		return 0, nil, fmt.Errorf("response sequence %d does not match request sequence %d", seq, wantSeq)
	}
	first, _, err := sr.ReadFrame()
	if err != nil {
		return 0, nil, fmt.Errorf("response stream does not open: %w", err)
	}
	if len(first) < 2 {
		return 0, nil, fmt.Errorf("appgw: response payload of %d bytes carries no status code", len(first))
	}
	status := int(binary.BigEndian.Uint16(first[:2]))
	return status, &streamBodyReader{head: first[2:], rest: sr}, nil
}

// streamBodyReader serves the remainder of a response stream's
// first frame, then the stream itself.
type streamBodyReader struct {
	head []byte
	rest *appgw.StreamReader
}

func (r *streamBodyReader) Read(p []byte) (int, error) {
	if len(r.head) > 0 {
		n := copy(p, r.head)
		r.head = r.head[n:]
		return n, nil
	}
	return r.rest.Read(p)
}

// AuthResponse is the framework host's /auth response.
type AuthResponse struct {
	SessionID       string `json:"sessionId"`
	KemCiphertext   string `json:"kemCiphertext"`
	ExpiresAt       int64  `json:"expiresAt"`
	UserID          string `json:"userId"`
	HostCertificate string `json:"hostCertificate"`
	Signature       string `json:"signature"`
}

// Verify checks the response's attestation binding, in full:
//
//  1. the carried identity certificate is a valid RA-TLS
//     certificate: self-signed, carrying a quote whose signature
//     chain verifies and anchors at the Intel SGX Root CA (in
//     tests, at the software authority's root, accepted through
//     the verifier's anchor hook when extraRootPEM names it),
//     whose report data binds the certificate's public key, and
//     whose DCAP collateral, fetched from the PCS endpoint at
//     collateralURL (the default Intel PCS endpoint when empty)
//     and evaluated in full, passes
//     (ratls.Verifier.VerifyLeaf). The platform TCB policy the
//     collateral is evaluated against is the embedding app's own
//     deployment configuration, supplied as policy (the same
//     policy value the deployment's nodes take from the registry
//     contract's ratls.config.tcbPolicy entry or its bootstrap
//     value); a nil policy applies the verifier's strict default,
//     which accepts only fully up to date platforms;
//  2. the certificate's measurement is in the expected set;
//  3. the authenticated user id is the expected one;
//  4. the response signature verifies under the certificate's
//     ML-DSA public key over the canonical response digest, which
//     covers the hash of THIS client's encapsulation key
//     (ownKemKey): a response signed for another client's key —
//     for example a captured response replayed into a later
//     exchange — fails here.
//
// Any failure means the response did not provably come from the
// attested TEE the client intended to talk to, and the session
// must be refused. Later traffic needs no such check: only the
// TEE knows the session password, so traffic that decrypts under
// it is thereby proven to come from the TEE (and the reverse for
// requests).
func (r *AuthResponse) Verify(extraRootPEM []byte, collateralURL string, expected []string, wantUserID string, ownKemKey []byte, policy *ratls.TCBPolicy) error {
	certDER, err := base64.StdEncoding.DecodeString(r.HostCertificate)
	if err != nil {
		return fmt.Errorf("host certificate is not base64: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil {
		return fmt.Errorf("response signature is not base64: %w", err)
	}
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("parse host certificate: %w", err)
	}
	v := &ratls.Verifier{Collateral: ratls.NewHTTPCollateralProvider(collateralURL)}
	if policy != nil {
		v.Policy = func() (ratls.TCBPolicy, bool) { return *policy, true }
	}
	if len(extraRootPEM) > 0 {
		block, _ := pem.Decode(extraRootPEM)
		if block == nil {
			return fmt.Errorf("extra root is not PEM")
		}
		rootCert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("parse extra root: %w", err)
		}
		v.AnchorHook = func() *x509.Certificate { return rootCert }
	}
	m, err := v.VerifyLeaf(leaf)
	if err != nil {
		return fmt.Errorf("host attestation: %w", err)
	}
	if len(expected) == 0 {
		return fmt.Errorf("no expected host measurements configured")
	}
	known := false
	for _, s := range expected {
		want, err := registry.ParseMeasurement(s)
		if err != nil {
			return fmt.Errorf("expected measurement: %w", err)
		}
		if want == m {
			known = true
			break
		}
	}
	if !known {
		return fmt.Errorf("host measurement %s is not in the expected set", registry.FormatMeasurement(m))
	}
	if wantUserID != "" && r.UserID != wantUserID {
		return fmt.Errorf("host authenticated user %q, want %q", r.UserID, wantUserID)
	}
	pub, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("host certificate key is %T, not ML-DSA", leaf.PublicKey)
	}
	kemKeyHash := sha256.Sum256(ownKemKey)
	digest := appgw.AuthResponseDigest(r.SessionID, r.KemCiphertext, r.ExpiresAt, r.UserID, kemKeyHash[:])
	if err := mldsa.Verify(pub, digest, sig, nil); err != nil {
		return fmt.Errorf("auth response signature does not verify: %w", err)
	}
	return nil
}

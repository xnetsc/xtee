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
	"fmt"
	"io"
	"net/http"
	"strings"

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
//     chain verifies against the roots (the Intel root plus any
//     extra root PEM, in tests the software authority's root), and
//     whose report data binds the certificate's public key
//     (ratls.Verifier.VerifyLeaf);
//  2. the certificate's measurement is in the expected set;
//  3. the authenticated user id is the expected one;
//  4. the response signature verifies under the certificate's
//     ML-DSA public key over the canonical response digest.
//
// Any failure means the response did not provably come from the
// attested TEE the client intended to talk to, and the session
// must be refused. Later traffic needs no such check: only the
// TEE knows the session password, so traffic that decrypts under
// it is thereby proven to come from the TEE (and the reverse for
// requests).
func (r *AuthResponse) Verify(extraRootPEM []byte, expected []string, wantUserID string) error {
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
	var extras [][]byte
	if len(extraRootPEM) > 0 {
		extras = append(extras, extraRootPEM)
	}
	roots, err := ratls.DefaultRoots(extras...)
	if err != nil {
		return err
	}
	v := &ratls.Verifier{Roots: roots}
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
	digest := appgw.AuthResponseDigest(r.SessionID, r.KemCiphertext, r.ExpiresAt, r.UserID)
	if err := mldsa.Verify(pub, digest, sig, nil); err != nil {
		return fmt.Errorf("auth response signature does not verify: %w", err)
	}
	return nil
}

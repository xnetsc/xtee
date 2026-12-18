// Package oidckms makes the node its own OpenID Connect identity
// provider. The host's whole part in the feature is signing
// (user rulings, 2026-12-17): it keeps the cluster's signing
// key, signs tokens locally, and produces the issuer documents
// and registration material that holding the key yields. What
// a token is spent on — exchanging it for cloud credentials,
// calling KMS, using keys — is the business plugin's own work,
// done with the JWT interface suite (service.go) and the
// framework's generic HTTP callback; this package contains no
// cloud client and makes no cloud call.
//
// The shape, link by link:
//
//   - The node is the issuer. A single RSA signing key exists for
//     the whole cluster: it is created once, by the leader, and
//     kept as replicated state in the node's own database, so
//     every node renders the same discovery document and the
//     same JWKS, byte for byte, and every node signs tokens
//     locally with that one key. A token minted on one node
//     verifies against the JWKS published by any other. The
//     node takes no public inbound traffic at all: the
//     discovery document and the JWKS are the only things the
//     clouds must fetch, and they are public documents, so the
//     node produces them as publishable artifacts and the
//     deployment places them on static hosting at the issuer
//     address; the clouds fetch them there, never from a node.
//   - The issuer is registered once, by the operator, as an OIDC
//     identity provider in Alibaba Cloud RAM (the same values
//     also fill an AWS IAM OIDC provider; the design takes the
//     intersection of the two clouds' federation requirements,
//     strictest on every axis). Registration is a one-time
//     operator act: the node never holds account-level
//     credentials, it only publishes what registration needs
//     (see register.go).
//   - At run time the business plugin asks the host, through
//     the JWT interface suite, for a freshly signed token, and
//     spends it itself: it calls STS and KMS through the
//     framework's generic HTTP callback, with whatever
//     credentials the exchange hands it, all on the plugin's
//     side of the boundary. The host signs; it does not
//     exchange, and it does not call KMS.
//
// Persistence discipline (user ruling, 2026-12-17): creating new
// persistent data in this feature is leader-initiated, exactly
// as Raft writes are. The signing key's first generation and
// its rotation transitions happen only on the node that
// currently leads; the conditional store writes below
// additionally guarantee that even a leadership race produces
// exactly one stored key set, the loser adopting the winner's.
// Reading state and signing tokens are local operations on
// every node.
//
// The design values are the intersection of Alibaba Cloud RAM's
// and AWS IAM's OIDC federation requirements, each axis at its
// strictest (checked against both clouds' official documents on
// 2026-12-17; the comparison is recorded in Segment 27 of
// ~/workspace/sgx-test/ROUND2-STATUS.md):
//
//   - Signature: RS256 over an RSA-2048 key. AWS documents
//     RS256/384/512 and ES256/384/512; Alibaba publishes no
//     algorithm list for federation tokens and every official
//     Alibaba example and Alibaba-operated issuer uses RS256,
//     so RS256 is the only algorithm evidenced on both sides.
//   - Claims: iss, sub, aud, iat, exp, jti, integer seconds.
//     Both clouds validate iss and aud, both offer sub as a
//     trust-policy condition key.
//   - Token lifetime: five minutes. Alibaba rejects tokens
//     whose iat is older than the provider's issuance limit
//     (configurable 1 to 168 hours, 12 by default) and AWS
//     requires an unexpired exp; five minutes is inside every
//     bound with room for clock skew.
//   - Token length: both clouds cap the token parameter at
//     20,000 characters; a token of this shape is a few hundred.
//   - Issuer URL: https, at most 255 characters, no query,
//     fragment or user information (both clouds), and no
//     explicit port (AWS: the URL "should not contain a port
//     number"; taken strictly, the port is the scheme default).
//   - Exchange bounds the plugin's side observes: a session
//     duration of 900 seconds to the role's maximum, and
//     session-name character sets that both admit "ratls-node"
//     (Alibaba: letters, digits, . @ - _; AWS: word characters
//     and = , . @ -). These are recorded here because the
//     token's shape must leave the plugin's exchange inside
//     them; the exchange itself is the plugin's.
package oidckms

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Config is the feature's configuration, read from the
// environment channel the host already uses for its optional
// features (the RATLS_PUBKEY_LOGIN switch is the model). The
// feature is absent unless the switch is on; when it is on,
// every required value must be present and valid, because a
// half-configured credential chain would otherwise fail later
// and further from its cause.
type Config struct {
	// IssuerURL is the issuer identifier: the iss claim of every
	// token, the base the discovery document and JWKS are served
	// under, and the value registered in RAM and IAM.
	IssuerURL string
	// ClientID is the audience: the aud claim of every token and
	// the client ID registered with the providers.
	ClientID string
	// Subject is the sub claim of every token: the stable
	// cluster identity the role trust policies pin.
	Subject string
	// ProviderARN is the Alibaba RAM ARN of the registered OIDC
	// identity provider. It is assigned by RAM when the provider
	// is created, so it is a feedback value, not an
	// operator-chosen one: the registration information states
	// where it comes from and that it goes here. The host never
	// spends it — the business plugin does, in its own
	// AssumeRoleWithOIDC call — the node carries it so the
	// value is surfaced to the plugin through the JWT suite's
	// status answer and the issuer information, and so the
	// rendered trust policy names the real principal once it is
	// known. The node runs with it still empty.
	ProviderARN string
	// RoleARN is the Alibaba RAM role the tokens assume: also a
	// feedback value, assigned by RAM when the role is created,
	// carried and surfaced exactly as ProviderARN is.
	RoleARN string
	// TLSChainFile names a PEM file holding the TLS certificate
	// chain served at the issuer address, leaf first: the chain
	// of the static hosting that serves the published discovery
	// document and JWKS (the node itself serves nothing
	// publicly). Certificates are public material; the chain is
	// read so the registration information can carry the chain's
	// SHA-1 fingerprints, which both clouds' registration forms
	// require and which only the chain itself determines.
	TLSChainFile string
	// PublishDir is the directory the node writes the two
	// publishable issuer artifacts into — the discovery document
	// and the JWKS, rendered from the cluster's current issuer
	// state. The deployment copies them to the static hosting
	// at the issuer address whenever they change; the node's
	// registration information and runbook say exactly where
	// they go.
	PublishDir string
	// RotateKey is the operator's rotation directive: when set
	// at a start, the leader begins a signing-key rotation on
	// that start (a new key joins the published set; signing
	// switches to it only after the new JWKS is verified live
	// at the issuer address, and the old key leaves the set
	// after its tokens have all expired). It is a start-time
	// directive in the environment, like every other operator
	// input this product takes; leaving it set is harmless, a
	// rotation already in flight is not doubled.
	RotateKey bool
}

// ConfigFromEnv reads the feature configuration from the
// process environment. It returns (nil, nil) when the feature
// is not switched on: an unconfigured deployment has no issuer,
// no endpoints and no credential flow, exactly as if the
// feature did not exist.
func ConfigFromEnv() (*Config, error) {
	return parseConfig(os.Getenv)
}

func parseConfig(getenv func(string) string) (*Config, error) {
	if v := getenv("RATLS_OIDC_KMS"); v != "" {
		on, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("RATLS_OIDC_KMS: %w", err)
		}
		if !on {
			return nil, nil
		}
	} else {
		return nil, nil
	}
	c := &Config{
		IssuerURL:    strings.TrimSuffix(getenv("RATLS_OIDC_ISSUER_URL"), "/"),
		ClientID:     getenv("RATLS_OIDC_CLIENT_ID"),
		Subject:      getenv("RATLS_OIDC_SUBJECT"),
		ProviderARN:  getenv("RATLS_OIDC_PROVIDER_ARN"),
		RoleARN:      getenv("RATLS_OIDC_ROLE_ARN"),
		TLSChainFile: getenv("RATLS_OIDC_TLS_CHAIN"),
		PublishDir:   getenv("RATLS_OIDC_PUBLISH_DIR"),
	}
	if v := getenv("RATLS_OIDC_ROTATE_KEY"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("RATLS_OIDC_ROTATE_KEY: %w", err)
		}
		c.RotateKey = b
	}
	required := []struct {
		name  string
		value string
		what  string
	}{
		{"RATLS_OIDC_ISSUER_URL", c.IssuerURL, "the issuer URL: the iss of every token this node signs and the address RAM and IAM register and fetch discovery and JWKS from"},
		{"RATLS_OIDC_CLIENT_ID", c.ClientID, "the client ID: the aud of every token and the client ID registered with the providers"},
		{"RATLS_OIDC_SUBJECT", c.Subject, "the subject: the sub of every token, the stable identity the role trust policies pin"},
		{"RATLS_OIDC_TLS_CHAIN", c.TLSChainFile, "the path of the PEM file holding the TLS certificate chain served at the issuer address, needed to compute the SHA-1 fingerprints both clouds' registration forms require"},
		{"RATLS_OIDC_PUBLISH_DIR", c.PublishDir, "the directory the node writes the publishable discovery document and JWKS into, for the deployment to place on the static hosting at the issuer address"},
	}
	for _, r := range required {
		if r.value == "" {
			return nil, fmt.Errorf("%s is not set: RATLS_OIDC_KMS is on, and %s is required for the credential chain; set it, or switch RATLS_OIDC_KMS off to run without the feature", r.name, r.what)
		}
	}
	if err := validateIssuerURL(c.IssuerURL); err != nil {
		return nil, fmt.Errorf("RATLS_OIDC_ISSUER_URL: %w", err)
	}
	if err := validateClientID(c.ClientID); err != nil {
		return nil, fmt.Errorf("RATLS_OIDC_CLIENT_ID: %w", err)
	}
	if len(c.Subject) > 128 || strings.ContainsAny(c.Subject, " \t\r\n") {
		return nil, fmt.Errorf("RATLS_OIDC_SUBJECT: the subject must be a single token of at most 128 characters without whitespace, got %q", c.Subject)
	}
	return c, nil
}

// validateIssuerURL enforces the issuer URL form both clouds'
// registration rules share, at their strictest: https, at most
// 255 characters, no user information, query or fragment, and
// no explicit port.
func validateIssuerURL(raw string) error {
	if len(raw) > 255 {
		return fmt.Errorf("the issuer URL is %d characters; both RAM and IAM cap it at 255", len(raw))
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("not a valid URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("the issuer URL must begin with https://, got scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("the issuer URL has no host")
	}
	if u.User != nil {
		return fmt.Errorf("the issuer URL must not carry user information")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return fmt.Errorf("the issuer URL must not carry a query string")
	}
	if u.Fragment != "" {
		return fmt.Errorf("the issuer URL must not carry a fragment")
	}
	if p := u.Port(); p != "" {
		return fmt.Errorf("the issuer URL must not carry an explicit port (got %s): IAM's provider URL rules say the URL should not contain a port number, so the issuer must be served on the https default port", p)
	}
	return nil
}

// validateClientID enforces Alibaba's client ID format, the
// stricter of the two clouds' (IAM sets no format, only a 255
// character cap): at most 128 characters, letters, digits and
// the specials . - _ : /, not starting with a special.
func validateClientID(id string) error {
	if len(id) > 128 {
		return fmt.Errorf("the client ID is %d characters; RAM caps a client ID at 128", len(id))
	}
	const specials = ".-_:/"
	for i, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune(specials, r):
			if i == 0 {
				return fmt.Errorf("the client ID must not start with the special character %q (RAM's format rule)", r)
			}
		default:
			return fmt.Errorf("the client ID contains %q; RAM allows letters, digits and the specials . - _ : / only", r)
		}
	}
	return nil
}

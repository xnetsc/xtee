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
//   - The node is the issuer. A single signing key exists for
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
// as Raft writes are. The signing key's generation happens
// only on the node that currently leads; the conditional
// store write below additionally guarantees that even a
// leadership race produces exactly one stored key, the loser
// adopting the winner's. Reading state and signing tokens
// are local operations on every node.
//
// The design values are the intersection of Alibaba Cloud RAM's
// and AWS IAM's OIDC federation requirements, each axis at its
// strictest (checked against both clouds' official documents on
// 2026-12-17; the comparison is recorded in Segment 27 of
// ~/workspace/sgx-test/ROUND2-STATUS.md):
//
//   - Signature: the algorithm is chosen at the signing key's
//     creation, not fixed (user ruling, 2026-12-18; Segment 27
//     shipped it fixed at RS256, and this is the recorded
//     change). The leader creating the key reads the contract's
//     ratls.config.oidcSigningAlg entry — a TLS-standard
//     algorithm name, the login key registration's names — or
//     the default ecdsa_secp256r1_sha256 when the contract
//     carries no entry, and the created key's state carries
//     the algorithm from then on; the creatable set is the
//     three rsa_pkcs1 names over an RSA-2048 key, the three
//     ecdsa names, and mldsa65 (see signing.go). The evidence
//     the original fixed choice rested on stands as history:
//     AWS documents RS256/384/512 and ES256/384/512; Alibaba
//     publishes no algorithm list for federation tokens and
//     every official Alibaba example and Alibaba-operated
//     issuer uses RS256, so RS256 was the only algorithm
//     evidenced on both sides. That evidence now bounds
//     nothing but the PS family's exclusion from the set; the
//     acceptance of any non-RS256 algorithm by a cloud's
//     federation is not evidenced (the Segment 27 real-cloud
//     run measured RS256 only).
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

// The feature's fixed values. The client ID and the subject
// are alignment strings: the clouds impose no constraint on
// their values beyond their forms, and both sides of the
// federation must merely carry the same ones, so the node
// fixes them itself and prints them in the registration
// information for the operator to copy into the cloud
// registrations (user ruling, 2026-12-17). They are not
// configuration, and no environment variable names them.
const (
	// ClientID is the audience: the aud claim of every token
	// and the client ID registered with the providers.
	ClientID = "ratls-node-client"
	// Subject is the sub claim of every token: the stable
	// cluster identity the role trust policies pin.
	Subject = "ratls-node-cluster"
)

// PublishDirName is the fixed name of the publish directory
// inside the node's configuration cache area: the directory
// the node writes the two publishable issuer artifacts
// into — the discovery document and the JWKS, rendered from
// the cluster's current issuer state. The deployment copies
// them to the static hosting at the issuer address whenever
// they change; the node's registration information and
// runbook say exactly where they go. The location is fixed,
// not configured (user ruling, 2026-12-17): the host joins
// this name to the configuration cache's directory and sets
// the result as Config.PublishDir.
const PublishDirName = "oidc-publish"

// Config is the feature's configuration. The environment
// surface is exactly two values (user rulings, 2026-12-17):
// the RATLS_OIDC_KMS switch and the issuer URL, both reaching
// the process as environment passthrough, never baked into a
// measured manifest, because neither is security material.
// Everything else the feature needs is either fixed by the
// node (the client ID and subject above), fixed by place
// (the publish directory), the cluster's own state (the
// signing key, generated once by the leader under the
// algorithm the contract's configuration names at that
// moment; there is no rotation), or the business plugin's own
// business (the cloud-assigned ARNs the registration hands
// back go to the plugin's configuration, never to the host:
// the host only signs and never uses them). The signing
// algorithm is deliberately not environment configuration:
// it is a contract configuration entry, read through the
// node's contract-following channel at the key's creation
// (see KeyManager.SigningAlgSource), so it is not a field
// here.
type Config struct {
	// IssuerURL is the issuer identifier: the iss claim of every
	// token, the base the discovery document and JWKS are served
	// under, and the value registered in RAM and IAM.
	IssuerURL string
	// PublishDir is the publish directory's full path, set by
	// the host from the configuration cache's directory and
	// PublishDirName; it is never read from the environment.
	PublishDir string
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
		IssuerURL: strings.TrimSuffix(getenv("RATLS_OIDC_ISSUER_URL"), "/"),
	}
	if c.IssuerURL == "" {
		return nil, fmt.Errorf("RATLS_OIDC_ISSUER_URL is not set: RATLS_OIDC_KMS is on, and the issuer URL (the iss of every token this node signs and the address RAM and IAM register and fetch discovery and JWKS from) is required for the credential chain; set it, or switch RATLS_OIDC_KMS off to run without the feature")
	}
	if err := validateIssuerURL(c.IssuerURL); err != nil {
		return nil, fmt.Errorf("RATLS_OIDC_ISSUER_URL: %w", err)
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

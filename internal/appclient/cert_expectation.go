package appclient

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

// This file builds the certificate expectation an app-side
// consumer verifies a node's RA-TLS identity certificate
// against (see ratls.CertExpectation): the cluster's
// signing key, and the certificate information the contract
// records for it.
//
// The contract is the sole authority for both halves (user
// rulings, 2027-01-02): the key is the one the issuer's
// JWKS names — the same public key the contract-side
// registration stands behind — and the recorded bundle is
// read from the contract's ratls.config.oidcIssuerCert
// entry through the client's own registry channel. The app
// pre-trusts no CA root and holds no information of its
// own: everything this builder returns is a cache of the
// contract's record and of the issuer's published key,
// refreshed on the cache's TTL like the fingerprint set
// beside it (see FingerprintCache), and verification
// correctness never depends on the cache beyond what the
// registry read channel itself guarantees.

// JWKSSource fetches the issuer's JWKS document: the bytes
// the node's issuer serves at its documents endpoint (the
// same document the publish directory carries). The
// builder parses the cluster's signing key out of it.
type JWKSSource func(ctx context.Context) ([]byte, error)

// CertExpectationCache builds and caches the certificate
// expectation from a registry channel and a JWKS source.
type CertExpectationCache struct {
	// TTL is how long a built expectation stays in use
	// before the next build fetches again. Zero selects
	// DefaultFingerprintCacheTTL, the fingerprint set's
	// interval: the two caches of contract-side state share
	// one freshness rule.
	TTL time.Duration
	// Now supplies the current time for cache expiry and
	// for the recorded certificate's force judgement. When
	// nil, time.Now is used.
	Now func() time.Time

	reg  registry.Registry
	jwks JWKSSource

	mu     sync.Mutex
	loaded bool
	at     time.Time
	exp    ratls.CertExpectation
	has    bool
}

// NewCertExpectationCache creates a cache reading the
// recorded certificate bundle from reg (when reg is a
// registry.OIDCIssuerCertSource) and the cluster's signing
// key from jwks.
func NewCertExpectationCache(reg registry.Registry, jwks JWKSSource) *CertExpectationCache {
	return &CertExpectationCache{reg: reg, jwks: jwks}
}

func (c *CertExpectationCache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *CertExpectationCache) ttl() time.Duration {
	if c.TTL > 0 {
		return c.TTL
	}
	return DefaultFingerprintCacheTTL
}

// Expectation returns the certificate expectation in
// force, building it from the registry and the JWKS first
// when nothing is cached or the cached state has expired.
// The second result is false when no expectation can be
// built — the JWKS names no key (the issuer has not
// created one yet): a consumer then has nothing to judge
// certificates against beyond attestation, and says so
// rather than judging against an empty key. A build
// failure (a registry read error, a malformed JWKS, a
// malformed recorded bundle) is an error, never a silent
// absence: the consumer hears that its trust anchor could
// not be read.
func (c *CertExpectationCache) Expectation(ctx context.Context) (ratls.CertExpectation, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loaded || c.now().Sub(c.at) >= c.ttl() {
		if err := c.fetchLocked(ctx); err != nil {
			return ratls.CertExpectation{}, false, err
		}
	}
	return c.exp, c.has, nil
}

func (c *CertExpectationCache) fetchLocked(ctx context.Context) error {
	jwks, err := c.jwks(ctx)
	if err != nil {
		return fmt.Errorf("fetch the issuer JWKS for the certificate expectation: %w", err)
	}
	key, err := ParseJWKSClusterKey(jwks)
	if err != nil {
		return err
	}
	c.exp = ratls.CertExpectation{}
	c.has = false
	if key != nil {
		c.exp.PublicKey = key
		c.has = true
		if src, ok := c.reg.(registry.OIDCIssuerCertSource); ok {
			certs, present, err := src.OIDCIssuerCert(ctx)
			if err != nil {
				return fmt.Errorf("fetch the contract's issuer certificate entry for the certificate expectation: %w", err)
			}
			if present && len(certs) > 0 && ratls.RecordedCertInForce(certs[0], key, c.now()) {
				c.exp.Recorded = certs[0]
				for _, cert := range certs {
					c.exp.ChainDER = append(c.exp.ChainDER, cert.Raw)
				}
			}
		}
	}
	c.at = c.now()
	c.loaded = true
	return nil
}

// ParseJWKSClusterKey parses the cluster's signing key out
// of an issuer JWKS document: the document carries exactly
// one key (the issuer has one signing key), in the JWK form
// of its family — EC with crv and the x/y coordinates, RSA
// with n and e, or AKP (RFC 9964) with the raw ML-DSA-65
// public key. It returns nil, with no error, for a document
// carrying no keys: the state before the key exists. Any
// other malformed content is an error by name.
func ParseJWKSClusterKey(jwks []byte) (crypto.PublicKey, error) {
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
			N   string `json:"n"`
			E   string `json:"e"`
			Pub string `json:"pub"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwks, &doc); err != nil {
		return nil, fmt.Errorf("parse the issuer JWKS for the certificate expectation: %w", err)
	}
	if len(doc.Keys) == 0 {
		return nil, nil
	}
	if len(doc.Keys) > 1 {
		return nil, fmt.Errorf("the issuer JWKS carries %d keys; the issuer has exactly one signing key", len(doc.Keys))
	}
	k := doc.Keys[0]
	decode := func(name, s string) ([]byte, error) {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("the issuer JWKS key's %s is not base64url: %w", name, err)
		}
		return b, nil
	}
	switch k.Kty {
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("the issuer JWKS key names the EC curve %q, which this system does not use", k.Crv)
		}
		xb, err := decode("x", k.X)
		if err != nil {
			return nil, err
		}
		yb, err := decode("y", k.Y)
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}, nil
	case "RSA":
		nb, err := decode("n", k.N)
		if err != nil {
			return nil, err
		}
		eb, err := decode("e", k.E)
		if err != nil {
			return nil, err
		}
		e := new(big.Int).SetBytes(eb)
		if !e.IsInt64() || e.Int64() < 2 {
			return nil, fmt.Errorf("the issuer JWKS key's RSA exponent is not a usable value")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(e.Int64())}, nil
	case "AKP":
		raw, err := decode("pub", k.Pub)
		if err != nil {
			return nil, err
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if err != nil {
			return nil, fmt.Errorf("the issuer JWKS key's AKP public key is not an ML-DSA-65 key: %w", err)
		}
		return pub, nil
	default:
		return nil, fmt.Errorf("the issuer JWKS key has kty %q, which this system does not use", k.Kty)
	}
}

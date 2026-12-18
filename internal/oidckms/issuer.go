package oidckms

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// signingAlgorithm is the JWT signature algorithm of every
// token this issuer mints: RS256, the intersection value of
// the two clouds' requirements (see the package comment).
const signingAlgorithm = "RS256"

// tokenLifetime is the lifetime of a minted token: five
// minutes, inside both clouds' bounds with room for clock skew
// (see the package comment).
const tokenLifetime = 5 * time.Minute

// retireMargin is how long a replaced signing key stays in the
// published set after its successor starts signing: every
// token the old key signed has expired (five minutes) and
// verifiers' JWKS caches have had a conservative hour to pick
// up the enlarged set. It is an operational overlap, not a
// cloud requirement.
const retireMargin = time.Hour

// Path suffixes under the issuer base. The discovery document
// and the JWKS are published artifacts (see PublishArtifacts);
// the same suffixes, served from the static hosting, are where
// the clouds fetch them. On the node's own listener they are
// the operator's copy source, alongside the registration
// document and the per-cloud document copies.
const (
	discoverySuffix    = "/.well-known/openid-configuration"
	jwksSuffix         = "/.well-known/jwks.json"
	registrationSuffix = "/registration-info"
	documentsPrefix    = "/documents/"
)

// Artifact file names in the publish directory (the node's
// local allowed area for this feature). Names carry their
// cloud (user ruling, 2026-12-17): the two clouds' sets never
// share a file name, and a name alone says which cloud a file
// belongs to. The discovery and JWKS contents are identical
// between the sets — they are one issuer's protocol documents,
// valid for both clouds — and each set carries its own full
// copy under its own name, so an operator handling one cloud
// never has to look at the other cloud's set.
const (
	AliyunRegistrationFile = "aliyun-registration.json"
	AWSRegistrationFile    = "aws-registration.json"
	AliyunDiscoveryFile    = "aliyun-openid-configuration.json"
	AWSDiscoveryFile       = "aws-openid-configuration.json"
	AliyunJWKSFile         = "aliyun-jwks.json"
	AWSJWKSFile            = "aws-jwks.json"
)

// issuerState is the cluster's issuer state document, stored
// as the issuer_key value of the state row: the set of signing
// keys and which of them currently signs. A key is in the
// published set (and so in the JWKS) from its PublishedAt until
// its RetiredAt. Rotation is three transitions over this
// document, each leader-initiated: a new key is published
// (appended, not yet signing), then activated once the
// enlarged JWKS is verified live at the issuer address, then
// the old key is retired after the overlap. At every instant
// the JWKS and the signing key are rendered from this one
// document, so they can never disagree.
type issuerState struct {
	Version    int         `json:"version"`
	SigningKID string      `json:"signing_kid"`
	Keys       []issuerKey `json:"keys"`
}

type issuerKey struct {
	KID         string `json:"kid"`
	PrivateKey  string `json:"private_key"` // base64 (standard) PKCS#8 DER
	PublishedAt int64  `json:"published_at"`
	ActivatedAt int64  `json:"activated_at,omitempty"`
	RetiredAt   int64  `json:"retired_at,omitempty"`
}

func (st *issuerState) key(kid string) *issuerKey {
	for i := range st.Keys {
		if st.Keys[i].KID == kid {
			return &st.Keys[i]
		}
	}
	return nil
}

// pendingKey returns the published-but-not-yet-signing key of
// an in-flight rotation, if any.
func (st *issuerState) pendingKey() *issuerKey {
	for i := range st.Keys {
		k := &st.Keys[i]
		if k.RetiredAt == 0 && k.ActivatedAt == 0 {
			return k
		}
	}
	return nil
}

// publishedKeys returns the keys the JWKS carries, in state
// order (oldest first), which is also the order they were
// published in.
func (st *issuerState) publishedKeys() []issuerKey {
	var out []issuerKey
	for _, k := range st.Keys {
		if k.RetiredAt == 0 {
			out = append(out, k)
		}
	}
	return out
}

// Issuer is the node's OIDC issuer: a live view over the
// cluster's issuer state in the store. Every read goes to the
// store, so what any node renders — discovery, JWKS,
// registration information — is the standing state at that
// moment, never a cached copy (user ruling, 2026-12-17), and
// every node renders byte-identical documents from it.
type Issuer struct {
	cfg   *Config
	store *Store
	chain *TLSChain

	// Now supplies the current time: the host wires it to the
	// coordinated clock, so token times and rotation times are
	// judged on coordinated time like everything else the node
	// serves.
	Now func() time.Time

	mu      sync.Mutex
	lastRaw string
	parsed  map[string]*rsa.PrivateKey
}

func NewIssuer(cfg *Config, store *Store, chain *TLSChain) *Issuer {
	return &Issuer{cfg: cfg, store: store, chain: chain, parsed: map[string]*rsa.PrivateKey{}}
}

func (iss *Issuer) now() time.Time {
	if iss.Now != nil {
		return iss.Now()
	}
	return time.Now()
}

// loadState reads and decodes the standing issuer state, or
// returns nil when none has been created yet.
func (iss *Issuer) loadState(ctx context.Context) (*issuerState, error) {
	st, err := iss.store.Load(ctx)
	if err != nil {
		return nil, err
	}
	if st.IssuerKey == "" {
		return nil, nil
	}
	var out issuerState
	if err := json.Unmarshal([]byte(st.IssuerKey), &out); err != nil {
		return nil, fmt.Errorf("decode the stored issuer state: %w; the state is corrupt and no key is invented over it — clear the oidc_kms_state row's issuer_key to have the leader create a fresh issuer (every registration that names the old key set then has to be redone)", err)
	}
	return &out, nil
}

func encodeIssuerState(st *issuerState) (string, error) {
	b, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// privateKey parses (and caches) the RSA private key of one
// state entry.
func (iss *Issuer) privateKey(k *issuerKey) (*rsa.PrivateKey, error) {
	iss.mu.Lock()
	defer iss.mu.Unlock()
	if key, ok := iss.parsed[k.KID]; ok {
		return key, nil
	}
	der, err := base64.StdEncoding.DecodeString(k.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("decode the stored private key for kid %s: %w", k.KID, err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse the stored private key for kid %s: %w", k.KID, err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("the stored private key for kid %s is %T, not an RSA key", k.KID, parsed)
	}
	iss.parsed[k.KID] = key
	return key, nil
}

// KeyState reports the live signing-key state for the
// registration information.
func (iss *Issuer) KeyState(ctx context.Context) (KeyState, error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return KeyState{}, err
	}
	if st == nil || st.SigningKID == "" {
		return KeyState{}, nil
	}
	return KeyState{Exists: true, KID: st.SigningKID}, nil
}

// newKey generates a fresh RSA-2048 signing key and its state
// entry, unpublished and inactive; the caller places it.
func (iss *Issuer) newKey() (*issuerKey, *rsa.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, fmt.Errorf("generate the issuer signing key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("encode the issuer signing key: %w", err)
	}
	return &issuerKey{
		KID:        jwkThumbprint(&key.PublicKey),
		PrivateKey: base64.StdEncoding.EncodeToString(der),
	}, key, nil
}

// CreateInitialKey creates the cluster's first issuer key and
// stores it through the store's conditional write, adopting
// whatever stands afterwards. Leader-gated by its only caller.
func (iss *Issuer) CreateInitialKey(ctx context.Context) (string, error) {
	entry, _, err := iss.newKey()
	if err != nil {
		return "", err
	}
	now := iss.now().Unix()
	entry.PublishedAt = now
	entry.ActivatedAt = now
	st := &issuerState{Version: 1, SigningKID: entry.KID, Keys: []issuerKey{*entry}}
	enc, err := encodeIssuerState(st)
	if err != nil {
		return "", err
	}
	standing, err := iss.store.CreateIssuerKey(ctx, enc)
	if err != nil {
		return "", err
	}
	adopted, err := decodeIssuerState(standing)
	if err != nil {
		return "", err
	}
	return adopted.SigningKID, nil
}

func decodeIssuerState(enc string) (*issuerState, error) {
	var st issuerState
	if err := json.Unmarshal([]byte(enc), &st); err != nil {
		return nil, fmt.Errorf("decode the stored issuer state: %w", err)
	}
	return &st, nil
}

// BeginRotation appends a new published-but-not-signing key to
// the standing state and returns its kid. A rotation already in
// flight is not doubled: the pending key's kid is returned.
func (iss *Issuer) BeginRotation(ctx context.Context) (string, error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return "", err
	}
	if st == nil {
		return "", fmt.Errorf("no issuer key exists yet; rotation has nothing to rotate from")
	}
	if p := st.pendingKey(); p != nil {
		return p.KID, nil
	}
	entry, _, err := iss.newKey()
	if err != nil {
		return "", err
	}
	entry.PublishedAt = iss.now().Unix()
	st.Keys = append(st.Keys, *entry)
	enc, err := encodeIssuerState(st)
	if err != nil {
		return "", err
	}
	if _, err := iss.store.UpdateIssuerState(ctx, enc); err != nil {
		return "", err
	}
	return entry.KID, nil
}

// ActivatePending makes the pending key the signing key. The
// caller (provisioning) has already verified the pending key
// is live in the JWKS at the issuer address; this transition
// only records the switch.
func (iss *Issuer) ActivatePending(ctx context.Context) (string, error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return "", err
	}
	if st == nil {
		return "", fmt.Errorf("no issuer key exists yet")
	}
	p := st.pendingKey()
	if p == nil {
		return "", fmt.Errorf("no pending key to activate")
	}
	p.ActivatedAt = iss.now().Unix()
	st.SigningKID = p.KID
	enc, err := encodeIssuerState(st)
	if err != nil {
		return "", err
	}
	if _, err := iss.store.UpdateIssuerState(ctx, enc); err != nil {
		return "", err
	}
	return p.KID, nil
}

// RetireDueKeys retires every published key that no longer
// signs and whose successor has signed for longer than the
// token lifetime plus the retirement margin: by then every
// token it issued has expired. It returns the retired kids.
func (iss *Issuer) RetireDueKeys(ctx context.Context) ([]string, error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, nil
	}
	signing := st.key(st.SigningKID)
	if signing == nil || signing.ActivatedAt == 0 {
		return nil, nil
	}
	cutoff := signing.ActivatedAt + int64((tokenLifetime+retireMargin)/time.Second)
	now := iss.now().Unix()
	if now < cutoff {
		return nil, nil
	}
	var retired []string
	for i := range st.Keys {
		k := &st.Keys[i]
		if k.RetiredAt == 0 && k.KID != st.SigningKID && k.ActivatedAt != 0 {
			k.RetiredAt = now
			retired = append(retired, k.KID)
		}
	}
	if len(retired) == 0 {
		return nil, nil
	}
	enc, err := encodeIssuerState(st)
	if err != nil {
		return nil, err
	}
	if _, err := iss.store.UpdateIssuerState(ctx, enc); err != nil {
		return nil, err
	}
	return retired, nil
}

// PendingKID returns the kid of the rotation's pending key, or
// "" when no rotation is in flight.
func (iss *Issuer) PendingKID(ctx context.Context) (string, error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return "", err
	}
	if st == nil {
		return "", nil
	}
	if p := st.pendingKey(); p != nil {
		return p.KID, nil
	}
	return "", nil
}

// jwkThumbprint computes a key's kid as the RFC 7638 JWK
// thumbprint of its public half: the SHA-256 of the canonical
// required-members JSON, base64url-encoded. The kid is a pure
// function of the public key, so every node derives the same
// kid for the same key.
func jwkThumbprint(pub *rsa.PublicKey) string {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	canonical := fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, e, n)
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type jwksDoc struct {
	Keys []jwk `json:"keys"`
}

type discoveryDoc struct {
	Issuer                           string   `json:"issuer"`
	JWKSURI                          string   `json:"jwks_uri"`
	ResponseTypesSupported           []string `json:"response_types_supported"`
	SubjectTypesSupported            []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
	ClaimsSupported                  []string `json:"claims_supported"`
}

// renderJWKS renders the JWKS document for the published key
// set of a state, deterministically: the same state renders
// the same bytes on every node.
func (iss *Issuer) renderJWKS(st *issuerState) ([]byte, error) {
	doc := jwksDoc{}
	for _, k := range st.publishedKeys() {
		key, err := iss.privateKey(&k)
		if err != nil {
			return nil, err
		}
		pub := &key.PublicKey
		doc.Keys = append(doc.Keys, jwk{
			Kty: "RSA",
			Use: "sig",
			Kid: k.KID,
			Alg: signingAlgorithm,
			N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		})
	}
	return json.Marshal(doc)
}

func (iss *Issuer) renderDiscovery() ([]byte, error) {
	doc := discoveryDoc{
		Issuer:                           iss.cfg.IssuerURL,
		JWKSURI:                          iss.cfg.IssuerURL + jwksSuffix,
		ResponseTypesSupported:           []string{"id_token"},
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: []string{signingAlgorithm},
		ClaimsSupported:                  []string{"sub", "aud", "iss", "iat", "exp", "jti"},
	}
	return json.Marshal(doc)
}

// Documents renders the two publishable issuer documents from
// the standing state. Both are nil when no key has been
// created yet: there is no JWKS to publish before the first
// key exists, and a discovery document pointing at one would
// be a false statement.
func (iss *Issuer) Documents(ctx context.Context) (discovery, jwks []byte, err error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return nil, nil, err
	}
	if st == nil || len(st.publishedKeys()) == 0 {
		return nil, nil, nil
	}
	jwks, err = iss.renderJWKS(st)
	if err != nil {
		return nil, nil, err
	}
	discovery, err = iss.renderDiscovery()
	if err != nil {
		return nil, nil, err
	}
	return discovery, jwks, nil
}

const registrationGeneratedFrom = "Rendered live by the node from its current configuration, the TLS chain served at the issuer address, and the cluster's standing issuer state, on every rendering."

// Registration renders the registration information document
// (both clouds' sections) from the live configuration, chain,
// key state and documents.
func (iss *Issuer) Registration(ctx context.Context) ([]byte, error) {
	ks, err := iss.KeyState(ctx)
	if err != nil {
		return nil, err
	}
	discovery, jwks, err := iss.Documents(ctx)
	if err != nil {
		return nil, err
	}
	return RenderRegistration(iss.cfg, iss.chain, ks, discovery, jwks, registrationGeneratedFrom)
}

// RegistrationSections renders the two per-cloud sections of
// the registration information separately: the exact bytes the
// startup print shows in each cloud's block and the exact
// bytes of that cloud's registration file.
func (iss *Issuer) RegistrationSections(ctx context.Context) (aliyun, aws []byte, err error) {
	ks, err := iss.KeyState(ctx)
	if err != nil {
		return nil, nil, err
	}
	discovery, jwks, err := iss.Documents(ctx)
	if err != nil {
		return nil, nil, err
	}
	a, w, _, err := renderRegistrationSets(iss.cfg, iss.chain, ks, discovery, jwks, registrationGeneratedFrom)
	return a, w, err
}

// Mint signs a fresh token with the cluster's current signing
// key, locally, on whichever node is asked: the key is
// replicated state, so no node ever fetches a token from
// another (user ruling, 2026-12-17).
func (iss *Issuer) Mint(ctx context.Context) (string, error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return "", err
	}
	if st == nil || st.SigningKID == "" {
		return "", fmt.Errorf("the issuer signing key has not been created yet; the leader creates it in provisioning")
	}
	entry := st.key(st.SigningKID)
	if entry == nil {
		return "", fmt.Errorf("the stored issuer state names signing key %s, which is not in its key set", st.SigningKID)
	}
	key, err := iss.privateKey(entry)
	if err != nil {
		return "", err
	}
	now := iss.now()
	var jti [16]byte
	if _, err := rand.Read(jti[:]); err != nil {
		return "", err
	}
	header := map[string]any{"alg": signingAlgorithm, "kid": entry.KID, "typ": "JWT"}
	claims := map[string]any{
		"iss": iss.cfg.IssuerURL,
		"sub": iss.cfg.Subject,
		"aud": iss.cfg.ClientID,
		"iat": now.Unix(),
		"exp": now.Add(tokenLifetime).Unix(),
		"jti": hex.EncodeToString(jti[:]),
	}
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signing := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign the token: %w", err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// issuerPathPrefix is the path prefix the issuer's own paths
// live under on the node's listener: the path component of the
// issuer URL.
func (iss *Issuer) issuerPathPrefix() string {
	u, err := url.Parse(iss.cfg.IssuerURL)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(u.Path, "/")
}

// Handler wraps the gateway handler with this feature's
// operator endpoints, all read-only and all rendered live per
// request: the registration document (one JSON, both clouds'
// sections), and the per-cloud document copies whose bytes are
// the publishable artifacts themselves. These are the
// operator's copy source on the node's own listener; the
// clouds never call them — they fetch the published copies
// from the static hosting at the issuer address.
func (iss *Issuer) Handler(next http.Handler) http.Handler {
	prefix := iss.issuerPathPrefix()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			next.ServeHTTP(w, r)
			return
		}
		switch r.URL.Path {
		case prefix + registrationSuffix:
			body, err := iss.Registration(r.Context())
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			writeJSON(w, body)
		case prefix + documentsPrefix + AliyunDiscoveryFile,
			prefix + documentsPrefix + AWSDiscoveryFile:
			discovery, _, err := iss.Documents(r.Context())
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if discovery == nil {
				http.Error(w, "the issuer signing key has not been created yet; there is no discovery document to publish", http.StatusServiceUnavailable)
				return
			}
			writeJSON(w, discovery)
		case prefix + documentsPrefix + AliyunJWKSFile,
			prefix + documentsPrefix + AWSJWKSFile:
			_, jwks, err := iss.Documents(r.Context())
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if jwks == nil {
				http.Error(w, "the issuer signing key has not been created yet; there is no JWKS to publish", http.StatusServiceUnavailable)
				return
			}
			writeJSON(w, jwks)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

func writeJSON(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// PublishArtifacts renders the feature's six output files from
// the standing state and writes those whose content changed
// into the publish directory (the node's local allowed area
// for this feature): the two per-cloud registration files and
// the two documents under each cloud's name. Every file is
// written from the same renders the endpoint returns and the
// startup print shows, so the three surfaces cannot drift. It
// returns the names of the files it (re)wrote, so the caller
// can log the change an operator must re-publish from.
func (iss *Issuer) PublishArtifacts(ctx context.Context) ([]string, error) {
	aliyun, aws, err := iss.RegistrationSections(ctx)
	if err != nil {
		return nil, err
	}
	discovery, jwks, err := iss.Documents(ctx)
	if err != nil {
		return nil, err
	}
	files := []struct {
		name string
		body []byte
	}{
		{AliyunRegistrationFile, aliyun},
		{AWSRegistrationFile, aws},
		{AliyunDiscoveryFile, discovery},
		{AWSDiscoveryFile, discovery},
		{AliyunJWKSFile, jwks},
		{AWSJWKSFile, jwks},
	}
	if err := os.MkdirAll(iss.cfg.PublishDir, 0o755); err != nil {
		return nil, fmt.Errorf("create the publish directory %s: %w", iss.cfg.PublishDir, err)
	}
	var changed []string
	for _, f := range files {
		if f.body == nil {
			continue
		}
		path := filepath.Join(iss.cfg.PublishDir, f.name)
		if cur, err := os.ReadFile(path); err == nil && string(cur) == string(f.body) {
			continue
		}
		if err := writeFileAtomic(path, f.body, 0o644); err != nil {
			return changed, fmt.Errorf("write %s: %w", path, err)
		}
		changed = append(changed, f.name)
	}
	return changed, nil
}

// writeFileAtomic writes a file by renaming a temporary sibling
// over it, so a reader (or a publisher copying the file out)
// never sees a half-written document.
func writeFileAtomic(path string, body []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

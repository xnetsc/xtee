package oidckms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rqlite/rqlite/v10/internal/ratls"
)

// tokenLifetime is the lifetime of a minted token: five
// minutes, inside both clouds' bounds with room for clock skew
// (see the package comment).
const tokenLifetime = 5 * time.Minute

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
// as the issuer_key value of the state row: the one signing
// key, the algorithm it was created under, and the issuer
// documents generated with it. The key's lifecycle is
// creation only (user ruling, 2026-12-17): the leader
// generates it once, it is stored here as replicated state,
// and the cluster signs with it from then on; there is no
// rotation.
//
// The documents are part of the creation act, not a standing
// render (user ruling, 2026-12-18): they are generated once,
// in the same act that generates the key and reads the
// contract's signing algorithm entry, and stored here beside
// the key. Every outlet — the startup print, the publish
// directory, the registration endpoint — serves the stored
// bytes verbatim and never renders again; a fresh set of
// documents exists only when a fresh key is created over a
// cleared state row. Documents are a deterministic derivation
// of the key, so a state row that carries a key but no
// documents (every row written before Segment 48) has them
// re-derived from its key on read: that is recovery, not
// generation — it creates nothing, stores nothing, and can
// never produce a new key (user ruling, 2026-12-18).
type issuerState struct {
	Version   int              `json:"version"`
	Key       issuerKey        `json:"key"`
	Documents *issuerDocuments `json:"documents,omitempty"`
	// IssuedCert is the CA-issued certificate bundle for
	// the key (the PEM text of the bundle as placed),
	// written back into the state by whichever node found
	// it placed in its publish directory (user ruling,
	// 2027-01-02: a certificate that stands only in one
	// node's local placement never reaches the others, so
	// the discovering node writes it back into the table
	// through the normal write logic). It certifies this
	// state's key only: a state encoded by a fresh key
	// creation carries none, so the certificate is deleted
	// in the same act that creates a new key (user ruling,
	// 2027-01-02), and the write-back's compare-and-swap
	// on the exact standing encoding keeps a write based
	// on a replaced key's state from landing over the new
	// key's.
	IssuedCert string `json:"issuedCert,omitempty"`
	// CandidateCert is the next certificate bundle for
	// the key, written back from a placement exactly as
	// IssuedCert is, while IssuedCert still stands: the
	// alternation's overlap (user ruling, 2027-01-02: the
	// old certificate is deleted only after the new one
	// is fully ready, and until then the old keeps being
	// used). The candidate displaces nothing; the switch
	// act (SwitchToCandidate) moves it into IssuedCert
	// and deletes the old bundle in the same act, when
	// the switch's conditions stand. A state with no
	// serving certificate takes a placement directly into
	// IssuedCert: there is no old to alternate with.
	CandidateCert string `json:"candidateCert,omitempty"`
	// CertVersion is the certificate version this key was
	// created under, fixed into the state in the creation
	// act from the value the key manager read off the
	// contract's certificate-version marker at that moment
	// (the rotation ruling, 2027-01-02). A later divergence
	// between the contract's marker and this value is what
	// tells the cluster to replace the key; the state's own
	// value never changes under a standing key.
	CertVersion string `json:"certVersion,omitempty"`
}

type issuerKey struct {
	KID string `json:"kid"`
	// Algorithm is the TLS-standard name of the signing
	// algorithm this key was created under (see signing.go).
	// Rows written before Segment 48 carry no algorithm: they
	// hold an RSA-2048 key created under the then-fixed RS256
	// and read as rsa_pkcs1_sha256 (see issuerKey.algorithm).
	Algorithm  string `json:"algorithm,omitempty"`
	PrivateKey string `json:"private_key"` // base64 (standard) PKCS#8 DER
	CreatedAt  int64  `json:"created_at"`
}

// algorithm returns the key's signing algorithm name: the
// stored name, or the legacy name for a row written before
// the algorithm was recorded.
func (k *issuerKey) algorithm() string {
	if k.Algorithm == "" {
		return legacySigningAlgorithm
	}
	return k.Algorithm
}

// spec returns the key's algorithm spec. A stored name
// outside the table is corrupt state, not a fallback case.
func (k *issuerKey) spec() (algSpec, error) {
	spec, err := specFor(k.algorithm())
	if err != nil {
		return algSpec{}, fmt.Errorf("the stored issuer key names %v; the state is corrupt and no key is invented over it — clear the oidc_kms_state row's issuer_key to have the leader create a fresh issuer (every registration that names the old key set then has to be redone)", err)
	}
	return spec, nil
}

// issuerDocuments is the document set generated with the
// signing key at its creation and stored beside it: the two
// publishable documents and the registration information in
// its three byte forms (the two per-cloud sections and the
// combined document). The outlets serve these bytes; see
// issuerState.
type issuerDocuments struct {
	Discovery          string `json:"discovery"`
	JWKS               string `json:"jwks"`
	RegistrationAliyun string `json:"registration_aliyun"`
	RegistrationAWS    string `json:"registration_aws"`
	RegistrationFull   string `json:"registration_full"`
	// CSR is the certificate signing request for the
	// signing key (see csr.go), in PEM form, generated in
	// the act that created the key — or completed into a
	// standing state by the leader afterwards
	// (Issuer.CompleteCSR), since every state created
	// before the CSR existed carries none. It is part of
	// the stored documents under the same rule as the
	// rest: the outlets serve these bytes verbatim.
	CSR string `json:"csr,omitempty"`
}

// Issuer is the node's OIDC issuer: a live view over the
// cluster's issuer state in the store. Every read goes to the
// store, so what any node serves — discovery, JWKS,
// registration information — is the standing state at that
// moment, never a cached copy (user ruling, 2026-12-17), and
// every node serves byte-identical documents from it: the
// documents stored with the key at its creation.
type Issuer struct {
	cfg   *Config
	store *Store

	// Now supplies the current time: the host wires it to the
	// coordinated clock, so token times are
	// judged on coordinated time like everything else the node
	// serves.
	Now func() time.Time

	mu     sync.Mutex
	parsed map[string]crypto.Signer
}

func NewIssuer(cfg *Config, store *Store) *Issuer {
	return &Issuer{cfg: cfg, store: store, parsed: map[string]crypto.Signer{}}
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

// signerKey parses (and caches) the private key of one state
// entry, checking it against the entry's algorithm: a key of
// any other shape under the entry's algorithm is corrupt
// state.
func (iss *Issuer) signerKey(k *issuerKey) (crypto.Signer, error) {
	spec, err := k.spec()
	if err != nil {
		return nil, err
	}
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
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("the stored private key for kid %s is %T, which cannot sign", k.KID, parsed)
	}
	if err := spec.checkKey(signer); err != nil {
		return nil, fmt.Errorf("kid %s: %w", k.KID, err)
	}
	iss.parsed[k.KID] = signer
	return signer, nil
}

// KeyState reports the live signing-key state for the
// registration information.
func (iss *Issuer) KeyState(ctx context.Context) (KeyState, error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return KeyState{}, err
	}
	if st == nil {
		return KeyState{}, nil
	}
	ks := KeyState{Exists: true, KID: st.Key.KID, Algorithm: st.Key.algorithm(), CertVersion: st.CertVersion}
	ks.HasCSR = st.Documents != nil && st.Documents.CSR != ""
	return ks, nil
}

// newKey generates the signing key under the spec and its
// state entry; the caller stores it.
func (iss *Issuer) newKey(spec algSpec) (*issuerKey, crypto.Signer, error) {
	key, err := spec.generateKey()
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("encode the issuer signing key: %w", err)
	}
	return &issuerKey{
		KID:        spec.thumbprint(key.Public()),
		Algorithm:  spec.name,
		PrivateKey: base64.StdEncoding.EncodeToString(der),
	}, key, nil
}

// CreateKey creates the cluster's issuer key under the named
// signing algorithm — the value the caller read from the
// contract's signing algorithm entry, or the default — and
// generates the issuer documents with it, storing key,
// algorithm and documents through the store's conditional
// write in one act and adopting whatever stands afterwards.
// This is the one place documents are generated (user
// ruling, 2026-12-18): generation happens only here, where
// no key exists yet. Leader-gated by its only caller. It is
// the key's one creation: the stored key is the signing key
// for the issuer's whole life. The state this creation
// encodes is fresh and carries no issued certificate: a
// certificate certifies the key it was issued to, so any
// creation of a new key — the first creation, or the
// re-creation the contract's certificate-version marker
// drives when its version no longer matches the standing
// key's (user rulings, 2027-01-02) — deletes the table's
// certificate in the same act, and the documents this
// creation generates carry the new key's own certificate
// signing request. The creation binds the certificate
// version the caller read off the contract's marker into
// the state beside the key, and every output of the
// creation — the registration renders, the print, the
// publish files — carries it with the key's material
// (user ruling, 2027-01-02: the version information comes
// out together with the creation's outputs).
func (iss *Issuer) CreateKey(ctx context.Context, algName, certVersion string) (string, error) {
	spec, err := specFor(algName)
	if err != nil {
		return "", err
	}
	entry, _, err := iss.newKey(spec)
	if err != nil {
		return "", err
	}
	entry.CreatedAt = iss.now().Unix()
	st := &issuerState{Version: 2, Key: *entry, CertVersion: certVersion}
	docs, err := iss.generateDocuments(st)
	if err != nil {
		return "", err
	}
	st.Documents = docs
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
	return adopted.Key.KID, nil
}

// generateDocuments produces the document set of a state
// whose key has just been created: the two publishable
// documents rendered from the key, and the registration
// information rendered from them. It runs only inside
// CreateKey, over the about-to-be-stored state; the
// registration render's inputs are that state and this
// issuer's configuration, so the stored documents are the
// same bytes the pre-Segment-48 live render produced for the
// same key.
func (iss *Issuer) generateDocuments(st *issuerState) (*issuerDocuments, error) {
	jwks, err := iss.renderJWKS(st)
	if err != nil {
		return nil, err
	}
	spec, err := st.Key.spec()
	if err != nil {
		return nil, err
	}
	discovery, err := iss.renderDiscovery(spec.jose)
	if err != nil {
		return nil, err
	}
	ks := KeyState{Exists: true, KID: st.Key.KID, Algorithm: st.Key.algorithm(), CertVersion: st.CertVersion}
	csr, err := iss.renderCSRForState(st)
	if err != nil {
		return nil, err
	}
	ks.HasCSR = true
	aliyun, aws, full, err := renderRegistrationSets(iss.cfg, ks, discovery, jwks, []byte(csr), registrationGeneratedFrom)
	if err != nil {
		return nil, err
	}
	return &issuerDocuments{
		Discovery:          string(discovery),
		JWKS:               string(jwks),
		RegistrationAliyun: string(aliyun),
		RegistrationAWS:    string(aws),
		RegistrationFull:   string(full),
		CSR:                csr,
	}, nil
}

// renderCSRForState renders the certificate signing
// request for a state's key: the request CreateKey stores
// with the documents, and CompleteCSR stores into a
// standing state that predates it. The CSR is a function
// of the key and the issuer configuration (see
// renderCSR); rendering it creates no key and changes no
// state.
func (iss *Issuer) renderCSRForState(st *issuerState) (string, error) {
	key, err := iss.signerKey(&st.Key)
	if err != nil {
		return "", err
	}
	return renderCSR(iss.cfg, key)
}

// csrForState returns the CSR a state serves: the stored
// one when the documents carry it, and otherwise one
// rendered from the key on this read. The rendered form
// is the recovery path, as in deriveDocuments: it
// creates nothing and stores nothing, and it serves a
// standing key that predates the CSR (or whose
// completion has not landed yet) with a valid request
// for its key; once the leader's completion act stores
// one, every surface serves the stored bytes.
func (iss *Issuer) csrForState(st *issuerState) (string, error) {
	if st.Documents != nil && st.Documents.CSR != "" {
		return st.Documents.CSR, nil
	}
	return iss.renderCSRForState(st)
}

// CSR returns the certificate signing request of the
// standing state, in PEM form. It is nil when no key has
// been created yet: there is no key to certify, and a
// request naming one would be a false statement.
func (iss *Issuer) CSR(ctx context.Context) ([]byte, error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, nil
	}
	csr, err := iss.csrForState(st)
	if err != nil {
		return nil, err
	}
	return []byte(csr), nil
}

// SigningKey returns the standing signing key itself, for
// the one consumer outside this package that must sign
// with the cluster's key rather than with a token it
// mints: the node's RA-TLS identity, whose certificate
// is generated under this key once the key stands (see
// internal/ratlsboot). The second result is false when
// no key has been created yet. The key never leaves the
// process: the caller is the node's own identity
// generation, in-process.
func (iss *Issuer) SigningKey(ctx context.Context) (crypto.Signer, bool, error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return nil, false, err
	}
	if st == nil {
		return nil, false, nil
	}
	key, err := iss.signerKey(&st.Key)
	if err != nil {
		return nil, false, err
	}
	return key, true, nil
}

// IssuedCert returns the CA-issued certificate bundle
// for the standing key: the issued certificate first,
// then the chain toward the root, the root last when the
// bundle carries one. The bundle's standing source is
// the issuer state itself, which carries the bundle
// cluster-wide once a node has written a placement back
// into it (PropagatePlacedCert); a node whose state
// carries none yet reads its own locally placed file
// (IssuerCertFile in the publish directory). The second
// result is false when neither source holds a bundle. A
// bundle that does not parse wholly as certificates is
// an error by name: a malformed placement is a defect to
// surface, never a silent absence. Whether the bundle is
// in force — its first certificate matching a pair of
// the contract's information record for the standing
// key, inside its window — is the consumer's judgement,
// made where the record and the key are (see
// internal/ratls PlacedCertInForce and
// internal/ratlsboot).
func (iss *Issuer) IssuedCert(ctx context.Context) ([]*x509.Certificate, bool, error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return nil, false, err
	}
	if st != nil && st.IssuedCert != "" {
		certs, err := ratls.ParseCertificateBundle([]byte(st.IssuedCert))
		if err != nil {
			return nil, false, fmt.Errorf("the issuer certificate carried in the state is malformed: %w", err)
		}
		return certs, true, nil
	}
	return iss.placedCert()
}

// placedCert reads the locally placed bundle alone (see
// IssuedCert for the full read).
func (iss *Issuer) placedCert() ([]*x509.Certificate, bool, error) {
	raw, ok, err := iss.placedCertPEM()
	if err != nil || !ok {
		return nil, ok, err
	}
	certs, err := ratls.ParseCertificateBundle(raw)
	if err != nil {
		return nil, false, fmt.Errorf("the placed issuer certificate %s is malformed: %w", filepath.Join(iss.cfg.PublishDir, IssuerCertFile), err)
	}
	return certs, true, nil
}

// placedCertPEM reads the placed bundle's exact bytes.
func (iss *Issuer) placedCertPEM() ([]byte, bool, error) {
	path := filepath.Join(iss.cfg.PublishDir, IssuerCertFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read the placed issuer certificate %s: %w", path, err)
	}
	return raw, true, nil
}

// PlacedCertOutcome is the result of one write-back pass
// (PropagatePlacedCert).
type PlacedCertOutcome int

const (
	// PlacedCertNone: nothing was written by this pass
	// and the state does not carry the placed
	// certificate: no certificate is placed on this node,
	// no key stands yet, or a racing write landed first
	// (a later pass retries).
	PlacedCertNone PlacedCertOutcome = iota
	// PlacedCertCarried: the state already carries the
	// placed certificate.
	PlacedCertCarried
	// PlacedCertWritten: the placed certificate was
	// written back into the state by this pass, into the
	// serving slot (no serving certificate stood).
	PlacedCertWritten
	// PlacedCertCandidate: the placed certificate was
	// written back into the state's candidate slot by
	// this pass; the serving certificate stands.
	PlacedCertCandidate
	// PlacedCertForeign: the placed certificate does not
	// certify the standing key and was refused the write.
	PlacedCertForeign
)

// PropagatePlacedCert writes this node's locally placed
// certificate bundle back into the issuer state, so every
// node obtains it by the state's own replication (user
// ruling, 2027-01-02: a certificate that stands only in
// one node's local placement never reaches the others, so
// any node that finds a placed certificate corresponding
// to the JWKS key writes it back into the table through
// the normal write logic). The write happens only when
// the placed bundle's first certificate certifies the
// standing key: a certificate for any other key is never
// written. The write is the store's compare-and-swap on
// the exact standing encoding (Store.CompleteIssuerState),
// the same write the CSR completion uses: a racing write
// or a state change in between (a new key created, whose
// state carries no certificate) leaves whatever stands
// afterwards, and the outcome reports what stands — the
// placed certificate carried, or not.
func (iss *Issuer) PropagatePlacedCert(ctx context.Context) (PlacedCertOutcome, [32]byte, error) {
	var zero [32]byte
	raw, ok, err := iss.placedCertPEM()
	if err != nil {
		return PlacedCertNone, zero, err
	}
	if !ok {
		return PlacedCertNone, zero, nil
	}
	chain, err := ratls.ParseCertificateBundle(raw)
	if err != nil {
		return PlacedCertNone, zero, fmt.Errorf("the placed issuer certificate %s is malformed: %w", filepath.Join(iss.cfg.PublishDir, IssuerCertFile), err)
	}
	fp := ratls.CertificateFingerprint(chain[0])
	rawState, err := iss.store.Load(ctx)
	if err != nil {
		return PlacedCertNone, zero, err
	}
	if rawState.IssuerKey == "" {
		return PlacedCertNone, zero, nil
	}
	st, err := decodeIssuerState(rawState.IssuerKey)
	if err != nil {
		return PlacedCertNone, zero, err
	}
	key, err := iss.signerKey(&st.Key)
	if err != nil {
		return PlacedCertNone, zero, err
	}
	keyDER, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return PlacedCertNone, zero, err
	}
	certDER, err := x509.MarshalPKIXPublicKey(chain[0].PublicKey)
	if err != nil {
		return PlacedCertNone, zero, err
	}
	if !bytes.Equal(keyDER, certDER) {
		return PlacedCertForeign, fp, nil
	}
	// The alternation's slot choice: a placement matching
	// the serving certificate or the standing candidate
	// is already carried; with no serving certificate the
	// placement takes the serving slot (there is no old
	// to alternate with); otherwise it takes the
	// candidate slot and the serving certificate stands.
	carries := func(field string) bool {
		if field == "" {
			return false
		}
		carried, err := ratls.ParseCertificateBundle([]byte(field))
		return err == nil && ratls.CertificateFingerprint(carried[0]) == fp
	}
	if carries(st.IssuedCert) || carries(st.CandidateCert) {
		return PlacedCertCarried, fp, nil
	}
	toCandidate := st.IssuedCert != ""
	if toCandidate {
		st.CandidateCert = string(raw)
	} else {
		st.IssuedCert = string(raw)
	}
	enc, err := encodeIssuerState(st)
	if err != nil {
		return PlacedCertNone, zero, err
	}
	standing, err := iss.store.CompleteIssuerState(ctx, rawState.IssuerKey, enc)
	if err != nil {
		return PlacedCertNone, zero, err
	}
	adopted, err := decodeIssuerState(standing)
	if err != nil {
		return PlacedCertNone, zero, err
	}
	if toCandidate {
		if carries(adopted.CandidateCert) {
			return PlacedCertCandidate, fp, nil
		}
		return PlacedCertNone, fp, nil
	}
	if carries(adopted.IssuedCert) {
		return PlacedCertWritten, fp, nil
	}
	return PlacedCertNone, fp, nil
}

// CandidateCert returns the state's candidate certificate
// bundle (see issuerState.CandidateCert): the bundle a
// renewal placed and the write-back carried into the
// table, standing ready beside the serving certificate.
// The second result is false when no candidate stands.
// The candidate's source is the table alone: it exists
// as cluster state or not at all, which is what makes
// its readiness judgement the same on every node.
func (iss *Issuer) CandidateCert(ctx context.Context) ([]*x509.Certificate, bool, error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return nil, false, err
	}
	if st == nil || st.CandidateCert == "" {
		return nil, false, nil
	}
	certs, err := ratls.ParseCertificateBundle([]byte(st.CandidateCert))
	if err != nil {
		return nil, false, fmt.Errorf("the candidate issuer certificate carried in the state is malformed: %w", err)
	}
	return certs, true, nil
}

// SwitchToCandidate moves the candidate certificate into
// the serving slot and deletes the old serving bundle
// from the state in the same act (the alternation's
// switch, user rulings 2027-01-02: the old is truly
// deleted only after the new has successfully served,
// under the combined conditions the switch's owner
// judges; this act is the deletion's node-side half, and
// the old pair's deletion from the contract is executed
// through the contract-calls deletion operation). The
// write is the store's compare-and-swap on the exact
// standing encoding, and the result reports whether the
// standing state carries the candidate as its serving
// certificate when the call returns.
func (iss *Issuer) SwitchToCandidate(ctx context.Context) (bool, error) {
	rawState, err := iss.store.Load(ctx)
	if err != nil {
		return false, err
	}
	if rawState.IssuerKey == "" {
		return false, nil
	}
	st, err := decodeIssuerState(rawState.IssuerKey)
	if err != nil {
		return false, err
	}
	if st.CandidateCert == "" {
		return false, nil
	}
	candidate, err := ratls.ParseCertificateBundle([]byte(st.CandidateCert))
	if err != nil {
		return false, fmt.Errorf("the candidate issuer certificate carried in the state is malformed: %w", err)
	}
	fp := ratls.CertificateFingerprint(candidate[0])
	st.IssuedCert = st.CandidateCert
	st.CandidateCert = ""
	enc, err := encodeIssuerState(st)
	if err != nil {
		return false, err
	}
	standing, err := iss.store.CompleteIssuerState(ctx, rawState.IssuerKey, enc)
	if err != nil {
		return false, err
	}
	adopted, err := decodeIssuerState(standing)
	if err != nil {
		return false, err
	}
	if adopted.IssuedCert == "" {
		return false, nil
	}
	serving, err := ratls.ParseCertificateBundle([]byte(adopted.IssuedCert))
	if err != nil {
		return false, err
	}
	return ratls.CertificateFingerprint(serving[0]) == fp, nil
}

// CompleteCSR stores a certificate signing request into
// a standing state whose documents carry none — every
// state created before the CSR existed — so that from
// then on every surface serves the one stored request,
// as it does for a state created with one. The write is
// the store's compare-and-swap on the exact standing
// bytes (Store.CompleteIssuerState): a racing
// completion, or a state change in between, leaves
// whatever stands afterwards, and this call adopts it.
// It reports whether the standing state carries a CSR
// when it returns. Completing a state whose documents
// are absent altogether first regenerates the full
// document set from the key, as creation would have
// stored it; the key is never touched.
func (iss *Issuer) CompleteCSR(ctx context.Context) (bool, error) {
	raw, err := iss.store.Load(ctx)
	if err != nil {
		return false, err
	}
	if raw.IssuerKey == "" {
		return false, nil
	}
	st, err := decodeIssuerState(raw.IssuerKey)
	if err != nil {
		return false, err
	}
	if st.Documents != nil && st.Documents.CSR != "" {
		return true, nil
	}
	if st.Documents == nil {
		docs, err := iss.generateDocuments(st)
		if err != nil {
			return false, err
		}
		st.Documents = docs
	} else {
		csr, err := iss.renderCSRForState(st)
		if err != nil {
			return false, err
		}
		docs := *st.Documents
		// The stored registration documents embed the
		// document set as rendered at creation, without a
		// CSR; re-render them with the completed CSR so
		// the stored bytes carry it like a created
		// state's do.
		ks := KeyState{Exists: true, KID: st.Key.KID, Algorithm: st.Key.algorithm(), HasCSR: true, CertVersion: st.CertVersion}
		aliyun, aws, full, err := renderRegistrationSets(iss.cfg, ks,
			[]byte(docs.Discovery), []byte(docs.JWKS), []byte(csr), registrationGeneratedFrom)
		if err != nil {
			return false, err
		}
		docs.RegistrationAliyun = string(aliyun)
		docs.RegistrationAWS = string(aws)
		docs.RegistrationFull = string(full)
		docs.CSR = csr
		st.Documents = &docs
	}
	enc, err := encodeIssuerState(st)
	if err != nil {
		return false, err
	}
	standing, err := iss.store.CompleteIssuerState(ctx, raw.IssuerKey, enc)
	if err != nil {
		return false, err
	}
	adopted, err := decodeIssuerState(standing)
	if err != nil {
		return false, err
	}
	return adopted.Documents != nil && adopted.Documents.CSR != "", nil
}

// deriveDocuments re-derives the two publishable documents
// from a standing key whose state row carries no stored
// documents (a row written before Segment 48). This is the
// recovery path of the 2026-12-18 ruling: the documents are
// a deterministic derivation of the key, so re-deriving them
// restores exactly the bytes creation produced, in memory
// only — it creates nothing, stores nothing, and never
// touches the key.
func (iss *Issuer) deriveDocuments(st *issuerState) (discovery, jwks []byte, err error) {
	spec, err := st.Key.spec()
	if err != nil {
		return nil, nil, err
	}
	jwks, err = iss.renderJWKS(st)
	if err != nil {
		return nil, nil, err
	}
	discovery, err = iss.renderDiscovery(spec.jose)
	if err != nil {
		return nil, nil, err
	}
	return discovery, jwks, nil
}

func decodeIssuerState(enc string) (*issuerState, error) {
	var st issuerState
	if err := json.Unmarshal([]byte(enc), &st); err != nil {
		return nil, fmt.Errorf("decode the stored issuer state: %w", err)
	}
	return &st, nil
}

type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	// RSA form.
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`
	// EC form.
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	// AKP form (RFC 9964): the raw public key.
	Pub string `json:"pub,omitempty"`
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

// renderJWKS renders the JWKS document for the state's
// signing key, in the key form of the key's algorithm. It
// runs only where documents are produced from a key: inside
// the creation act (generateDocuments) and on the recovery
// path (deriveDocuments). The outlets never call it.
func (iss *Issuer) renderJWKS(st *issuerState) ([]byte, error) {
	spec, err := st.Key.spec()
	if err != nil {
		return nil, err
	}
	key, err := iss.signerKey(&st.Key)
	if err != nil {
		return nil, err
	}
	doc := jwksDoc{Keys: []jwk{spec.jwkFor(key.Public(), st.Key.KID)}}
	return json.Marshal(doc)
}

// renderDiscovery renders the discovery document naming the
// one signing algorithm (its JOSE name) the issuer's key was
// created under.
func (iss *Issuer) renderDiscovery(joseAlg string) ([]byte, error) {
	doc := discoveryDoc{
		Issuer:                           iss.cfg.IssuerURL,
		JWKSURI:                          iss.cfg.IssuerURL + jwksSuffix,
		ResponseTypesSupported:           []string{"id_token"},
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: []string{joseAlg},
		ClaimsSupported:                  []string{"sub", "aud", "iss", "iat", "exp", "jti"},
	}
	return json.Marshal(doc)
}

// Documents returns the two publishable issuer documents of
// the standing state. Both are nil when no key has been
// created yet: there is no JWKS to publish before the first
// key exists, and a discovery document pointing at one would
// be a false statement. For a state that carries its
// documents (every state created since Segment 48) the
// stored bytes are returned verbatim: the outlets serve what
// creation generated, never a fresh render (user ruling,
// 2026-12-18). For a state whose row carries a key but no
// documents (a pre-Segment-48 row) the documents are
// re-derived from the key on this read — recovery, per
// deriveDocuments.
func (iss *Issuer) Documents(ctx context.Context) (discovery, jwks []byte, err error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return nil, nil, err
	}
	if st == nil {
		return nil, nil, nil
	}
	if st.Documents != nil {
		return []byte(st.Documents.Discovery), []byte(st.Documents.JWKS), nil
	}
	return iss.deriveDocuments(st)
}

const registrationGeneratedFrom = "Generated by the leader in the act that created the cluster's signing key, and stored with the key in the cluster state; every surface serves the stored document. A node that has not created a key yet renders the pending form of the same document from its configuration."

// Registration returns the registration information document
// (both clouds' sections). For a state that carries its
// documents the stored document is returned verbatim (user
// ruling, 2026-12-18: the outlets serve what creation
// generated). Before any key exists it renders the pending
// form from the live configuration and key state, and for a
// pre-Segment-48 state (a key but no stored documents) it
// renders from the key state and the recovered documents —
// the same bytes creation under this code produces for that
// key, assembled on the recovery path.
func (iss *Issuer) Registration(ctx context.Context) ([]byte, error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return nil, err
	}
	if st != nil && st.Documents != nil {
		return []byte(st.Documents.RegistrationFull), nil
	}
	ks, err := iss.KeyState(ctx)
	if err != nil {
		return nil, err
	}
	discovery, jwks, err := iss.Documents(ctx)
	if err != nil {
		return nil, err
	}
	csr, err := iss.CSR(ctx)
	if err != nil {
		return nil, err
	}
	return RenderRegistration(iss.cfg, ks, discovery, jwks, csr, registrationGeneratedFrom)
}

// RegistrationSections returns the two per-cloud sections of
// the registration information separately: the exact bytes the
// startup print shows in each cloud's block and the exact
// bytes of that cloud's registration file. The stored
// sections are served verbatim when the state carries them,
// under the same rule as Registration.
func (iss *Issuer) RegistrationSections(ctx context.Context) (aliyun, aws []byte, err error) {
	st, err := iss.loadState(ctx)
	if err != nil {
		return nil, nil, err
	}
	if st != nil && st.Documents != nil {
		return []byte(st.Documents.RegistrationAliyun), []byte(st.Documents.RegistrationAWS), nil
	}
	ks, err := iss.KeyState(ctx)
	if err != nil {
		return nil, nil, err
	}
	discovery, jwks, err := iss.Documents(ctx)
	if err != nil {
		return nil, nil, err
	}
	csr, err := iss.CSR(ctx)
	if err != nil {
		return nil, nil, err
	}
	a, w, _, err := renderRegistrationSets(iss.cfg, ks, discovery, jwks, csr, registrationGeneratedFrom)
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
	if st == nil {
		return "", fmt.Errorf("the issuer signing key has not been created yet; the leader creates it in provisioning")
	}
	entry := &st.Key
	spec, err := entry.spec()
	if err != nil {
		return "", err
	}
	key, err := iss.signerKey(entry)
	if err != nil {
		return "", err
	}
	now := iss.now()
	var jti [16]byte
	if _, err := rand.Read(jti[:]); err != nil {
		return "", err
	}
	header := map[string]any{"alg": spec.jose, "kid": entry.KID, "typ": "JWT"}
	claims := map[string]any{
		"iss": iss.cfg.IssuerURL,
		"sub": Subject,
		"aud": ClientID,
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
	sig, err := spec.sign(key, signing)
	if err != nil {
		return "", err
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
// operator endpoints, all read-only and all served per
// request from the standing state: the registration document
// (one JSON, both clouds' sections), and the per-cloud
// document copies whose bytes are the publishable artifacts
// themselves. These are the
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
		case prefix + documentsPrefix + AliyunCSRFile,
			prefix + documentsPrefix + AWSCSRFile:
			csr, err := iss.CSR(r.Context())
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if csr == nil {
				http.Error(w, "the issuer signing key has not been created yet; there is no certificate signing request to publish", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", CSRContentType)
			_, _ = w.Write(csr)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

func writeJSON(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// PublishArtifacts writes the feature's eight output files
// from the standing state's documents and writes those whose
// content changed into the publish directory (the node's
// local allowed area for this feature): the two per-cloud
// registration files and the two documents under each cloud's
// name. Every file is written from the same stored documents
// the endpoint returns and the startup print shows, so the
// three surfaces cannot drift. A file that is missing — the
// publish directory lost, or not yet written — is written
// from the state's documents (for a pre-Segment-48 state,
// from the documents recovered from its key): that is the
// recovery of a lost copy, not a generation (user ruling,
// 2026-12-18). It returns the names of the files it (re)wrote,
// so the caller can log the change an operator must
// re-publish from.
func (iss *Issuer) PublishArtifacts(ctx context.Context) ([]string, error) {
	aliyun, aws, err := iss.RegistrationSections(ctx)
	if err != nil {
		return nil, err
	}
	discovery, jwks, err := iss.Documents(ctx)
	if err != nil {
		return nil, err
	}
	csr, err := iss.CSR(ctx)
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
		{AliyunCSRFile, csr},
		{AWSCSRFile, csr},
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

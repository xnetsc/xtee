package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/rqlite/rqlite/v10/internal/clock"
	"github.com/rqlite/rqlite/v10/internal/ratls"
)

// Contract-held configuration keys. The contract is the highest
// trust anchor: once a reader has read configuration from the
// contract, that configuration replaces the manifest and environment
// values it started from, permanently, and the reader keeps
// following the contract from then on.
var (
	// KeyRPC holds the RPC endpoint (UTF-8 string) readers should
	// use for the chain the active contract lives on.
	KeyRPC = crypto.Keccak256Hash([]byte("ratls.config.rpc"))
	// KeyChainID holds the chain id (uint256, big-endian) of that
	// chain.
	KeyChainID = crypto.Keccak256Hash([]byte("ratls.config.chainId"))
	// KeyNodes holds the node list (UTF-8 JSON): an array of
	// "host:port" strings, the advertised Raft addresses of the
	// cluster nodes. The list carries addresses only, never
	// node IDs: a node's ID is its own affair (generated and
	// kept by the node itself), so no configuration source can
	// name it, and no reader decides from this list which entry
	// is itself — self-recognition lives at the formation
	// announcement layer, where a peer's announced ID is
	// compared against the ID the node is currently running.
	// An address here names a connection target and nothing
	// more. Node addresses never carry a scheme in
	// configuration: node-to-node synchronisation is always WSS,
	// supplied by the programs. Like every configuration entry
	// it follows the same resolution rules: the manifest at
	// bootstrap, the contract once read, the local cache file
	// as the persisted record.
	//
	// The node list has one precedence rule of its own (it
	// applies to this entry only, not to the other entries):
	// the locally configured list — the value written into the
	// local configuration from the environment at build and
	// finalize time — governs only while no contract list has
	// been adopted: before the contract has been read, and
	// while the contract's entry is absent or an empty list.
	// The first non-empty contract list read is adopted and
	// persisted into the configuration cache, and from then on
	// the persisted copy governs, refreshed from the contract
	// on the follow cadence; the local value is never read
	// again. Only a run from an initial state (no persisted
	// configuration) returns to the local list. See
	// FollowingRegistry.Nodes.
	KeyNodes = crypto.Keccak256Hash([]byte("ratls.config.nodes"))
	// KeyTCBPolicy holds the TCB policy for DCAP collateral
	// verification (UTF-8 JSON, the ratls.TCBPolicy shape). It is
	// an ordinary configuration entry: it is written with setConfig
	// like every other entry, and because setConfig increments the
	// contract's configuration version, a policy change moves the
	// resolved configuration identity (ResolvedConfig.ID) exactly
	// like an RPC or node list change. There is no separate
	// mechanism for it.
	KeyTCBPolicy = crypto.Keccak256Hash([]byte("ratls.config.tcbPolicy"))
	// KeyNTPServers holds the NTP server list for the coordinated
	// clock (UTF-8 JSON): an array of server address strings, each
	// a host or host:port with the host allowed to be a domain
	// name. It follows the same resolution rules as every other
	// entry: the manifest at bootstrap, the contract once read, the
	// local cache file as the persisted record.
	KeyNTPServers = crypto.Keccak256Hash([]byte("ratls.config.ntpServers"))
	// KeyCollateralURL holds the base URL of the PCS endpoint
	// DCAP collateral is fetched from (UTF-8 string), for example
	// the Intel PCS endpoint. It is an ordinary configuration
	// entry, resolved exactly like the RPC entry: manifest or
	// environment at bootstrap, the contract once read. Collateral
	// is always fetched and evaluated; this entry only names the
	// endpoint it is fetched from.
	KeyCollateralURL = crypto.Keccak256Hash([]byte("ratls.config.collateralUrl"))
	// KeyPCCSURL holds the PCCS URL DCAP quotes are generated
	// against (UTF-8 string): the endpoint the quote provider
	// library fetches the platform's PCK certificate chain from,
	// for example the Intel PCS endpoint's certification API
	// root. It is a separate entry from the collateral URL, not
	// the same entry reused: the two name the same service for
	// two different consumers in two different shapes. The
	// collateral entry is a base URL the node's own verifier
	// appends the collateral document paths to; this entry is
	// the full versioned API root the quote provider (which
	// runs outside the enclave, inside the container's AESM
	// service) is configured with, and adopting it takes effect
	// by re-pointing that service, not by rebuilding an
	// in-process resource. It is otherwise an ordinary
	// configuration entry: manifest or environment at bootstrap,
	// the contract once read.
	KeyPCCSURL = crypto.Keccak256Hash([]byte("ratls.config.pccsUrl"))
	// KeyOIDCSigningAlg holds the signing algorithm the node's
	// OIDC issuer creates its signing key under (UTF-8 string):
	// one of OIDCSigningAlgorithms, named with the TLS-standard
	// type names, the same names the login key registration
	// uses (user ruling, 2026-12-18: the value written into the
	// contract is a TLS-standard name, so an operator setting
	// the entry knows exactly what to write; the JOSE algorithm
	// name exists only inside the tokens and documents the
	// issuer itself produces, mapped by the issuer, and never
	// appears here). It is an ordinary configuration entry,
	// read and adopted under the same rules as every other
	// entry. Its one consumer reads it at a single moment: the
	// leader creating the issuer key reads the value in force
	// then (the default in oidckms when the entry is absent),
	// and the created key's state row carries the algorithm
	// from then on; a later change to this entry does not move
	// a standing key.
	KeyOIDCSigningAlg = crypto.Keccak256Hash([]byte("ratls.config.oidcSigningAlg"))
	// KeyOIDCIssuerCert holds the certificate information of
	// the OIDC cluster signing key: a set of information
	// pairs keyed by certificate fingerprint (see
	// ParseOIDCIssuerCert), each pair the information of a
	// certificate a CA issued for that key together with
	// its root's information when the record carries one —
	// the root is optional in a pair, several pairs
	// coexist, and a pair is deleted by its fingerprint.
	// The entry carries information only, never a
	// certificate body: the body is placed on the nodes as
	// a file (the CSR it answers is served with the JWKS,
	// see internal/oidckms), and the entry is the trust
	// anchor a client verifies the nodes' RA-TLS identity
	// certificates against (see internal/ratls): while a
	// pair stands in force for the key, a node holding the
	// matching placed certificate generates its identity
	// certificates under it, and clients trace the
	// presented chain back to its pair; while no pair
	// stands in force, the identity certificates are
	// self-signed under the same key. It is an ordinary
	// configuration entry, read and adopted under the same
	// rules as every other entry.
	KeyOIDCIssuerCert = crypto.Keccak256Hash([]byte("ratls.config.oidcIssuerCert"))
	// KeyCABundleURL and KeyCABundleHash together publish the
	// contract's own CA root bundle: the URL the bundle's
	// standalone bytes are fetched from, and the SHA-256 of
	// those bytes. They are one item in two entries, because a
	// URL alone would make whoever serves it a trust root: the
	// hash is what the fetched bytes are verified against
	// before they are adopted, so the pair names a pinned
	// bundle at a movable location. The consumer (the node's
	// CA bundle manager, internal/cabundle) merges the adopted
	// bundle with the deployment's pristine local bundle and
	// serves the union at the system CA location; the contract
	// bundle is a runtime-adopted value and never enters any
	// manifest or trusted file, so changing it changes no
	// measurement. The pair is an ordinary configuration item:
	// both entries are written with setConfig like every other
	// entry, and a state carrying only one of them is malformed
	// configuration, rejected by name.
	KeyCABundleURL  = crypto.Keccak256Hash([]byte("ratls.config.caBundleUrl"))
	KeyCABundleHash = crypto.Keccak256Hash([]byte("ratls.config.caBundleHash"))
)

// OIDCSigningAlgorithms is the value set of the
// ratls.config.oidcSigningAlg entry: the TLS-standard
// signature algorithm names the node's OIDC issuer can create
// its signing key under. Each name is the TLS registry name of
// the algorithm, identical to the login key type name of the
// same algorithm: the three RSA PKCS#1 v1.5 names (an RSA-2048
// key), the three NIST ECDSA names (P-256, P-384, P-521) and
// mldsa65 (ML-DSA-65). The PS family is not in the set: the
// cloud federation documents the issuer design rests on list
// the RS and ES families (see internal/oidckms), and the set
// is not widened past that evidence.
var OIDCSigningAlgorithms = []string{
	"rsa_pkcs1_sha256",
	"rsa_pkcs1_sha384",
	"rsa_pkcs1_sha512",
	"ecdsa_secp256r1_sha256",
	"ecdsa_secp384r1_sha384",
	"ecdsa_secp521r1_sha512",
	"mldsa65",
}

// SetLocalNodes installs the locally configured node list: the
// value the deployment's local configuration carries (written
// from the environment at build and finalize time). It is the
// node list's bootstrap value only — see Nodes for the
// precedence it takes part in. It is set once, before the first
// resolution, and never changes afterwards.
func (f *FollowingRegistry) SetLocalNodes(nodes []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.localNodes = slices.Clone(nodes)
}

// Nodes returns the node list in force, under the node list's
// own precedence (see KeyNodes): the adopted contract state's
// non-empty list governs once that state has been adopted —
// the list is part of the resolved configuration, persisted
// through the configuration sink in the same cache record as
// every other adopted state. While no contract list has been
// adopted (the contract not yet read, or its entry absent, or
// its entry an empty list), the adopted record's persisted
// list governs when one exists, and the locally configured
// list governs otherwise. A malformed contract entry fails
// loudly: it is a defect to fix, not an empty list to fall
// back from.
func (f *FollowingRegistry) Nodes(ctx context.Context) ([]string, error) {
	_, _ = f.ensure(ctx)
	if it, ok := f.adoptedItems(ctx); ok && it != nil {
		if it.nodesErr != nil {
			return nil, it.nodesErr
		}
		if it.nodesSet {
			return slices.Clone(it.nodes), nil
		}
	}
	if adopted := f.adoptedNodes(ctx); len(adopted) > 0 {
		return adopted, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.localNodes), nil
}

// adoptedNodes returns the node list of the adopted
// configuration: the in-memory resolved record's list when one
// has been adopted, otherwise the persisted record's — the copy
// in this service's encrypted partition, which governs from a
// restart until a contract read refreshes it.
func (f *FollowingRegistry) adoptedNodes(ctx context.Context) []string {
	f.mu.Lock()
	if f.resolved != nil && len(f.resolved.Nodes) > 0 {
		nodes := slices.Clone(f.resolved.Nodes)
		f.mu.Unlock()
		return nodes
	}
	f.mu.Unlock()
	saved, err := f.loadSavedLocked(ctx)
	if err == nil && saved != nil && len(saved.Nodes) > 0 {
		return slices.Clone(saved.Nodes)
	}
	return nil
}

// ParseNodeList parses the contract node list value: a JSON
// array of advertised Raft address strings. Every entry must
// be a non-empty host:port: an entry of any other shape is
// malformed configuration and is rejected by name. Addresses
// are passed through unchanged: the host part may be a domain
// name (the deployment form, so manifests can pin names and
// only DNS answers change) or an IP, and name resolution
// happens in the system resolver at connection time.
func ParseNodeList(b []byte) ([]string, error) {
	var nodes []string
	if err := json.Unmarshal(b, &nodes); err != nil {
		return nil, fmt.Errorf("parse contract node list: %w", err)
	}
	for i, n := range nodes {
		if n == "" {
			return nil, fmt.Errorf("parse contract node list: entry %d is empty: malformed configuration", i)
		}
		if _, _, err := net.SplitHostPort(n); err != nil {
			return nil, fmt.Errorf("parse contract node list: entry %d %q is not a host:port address: malformed configuration", i, n)
		}
	}
	return nodes, nil
}

// ParseTCBPolicy parses a contract TCB policy value.
func ParseTCBPolicy(b []byte) (ratls.TCBPolicy, error) {
	var p ratls.TCBPolicy
	if err := json.Unmarshal(b, &p); err != nil {
		return ratls.TCBPolicy{}, fmt.Errorf("parse contract TCB policy: %w", err)
	}
	return p, nil
}

// TCBPolicy returns the TCB policy of the adopted
// configuration. The second result is false when the adopted
// contract state carries no policy entry.
func (f *FollowingRegistry) TCBPolicy(ctx context.Context) (ratls.TCBPolicy, bool, error) {
	if _, err := f.ensure(ctx); err != nil {
		if _, ok := f.Resolved(); !ok {
			return ratls.TCBPolicy{}, false, err
		}
	}
	it, ok := f.adoptedItems(ctx)
	if !ok || it == nil {
		return ratls.TCBPolicy{}, false, nil
	}
	if it.tcbErr != nil {
		return ratls.TCBPolicy{}, false, it.tcbErr
	}
	if !it.tcbSet {
		return ratls.TCBPolicy{}, false, nil
	}
	p, err := ParseTCBPolicy([]byte(it.tcb))
	if err != nil {
		return ratls.TCBPolicy{}, false, err
	}
	return p, true, nil
}

// ParseNTPServers parses the contract NTP server list value: a
// JSON array of address strings, each a host or host:port (the
// default NTP port is filled in by the clock package when no port
// is present; the host part may be a domain name). An empty entry
// or an entry containing whitespace is rejected: a malformed list
// must fail loudly rather than silently discipline the clock
// against the wrong servers.
func ParseNTPServers(b []byte) ([]string, error) {
	var servers []string
	if err := json.Unmarshal(b, &servers); err != nil {
		return nil, fmt.Errorf("parse contract NTP server list: %w", err)
	}
	for _, s := range servers {
		if s == "" || strings.ContainsAny(s, " \t\r\n") {
			return nil, fmt.Errorf("parse contract NTP server list: invalid server address %q", s)
		}
	}
	return servers, nil
}

// NTPServers returns the NTP server list of the adopted
// configuration. The second result is false when the adopted
// contract state carries no NTP server entry, in which case the
// caller keeps its bootstrap list. An entry that is present but
// an empty list returns an empty list with the second result
// true: the contract value wins, and it says no NTP servers.
func (f *FollowingRegistry) NTPServers(ctx context.Context) ([]string, bool, error) {
	if _, err := f.ensure(ctx); err != nil {
		if _, ok := f.Resolved(); !ok {
			return nil, false, err
		}
	}
	it, ok := f.adoptedItems(ctx)
	if !ok || it == nil {
		return nil, false, nil
	}
	if it.ntpErr != nil {
		return nil, false, it.ntpErr
	}
	if !it.ntpSet {
		return nil, false, nil
	}
	return slices.Clone(it.ntp), true, nil
}

// ParseCollateralURL parses a contract collateral URL value: a
// single base URL string. Whitespace anywhere in the value is
// rejected: a malformed entry must fail loudly rather than send
// collateral fetches to the wrong endpoint.
func ParseCollateralURL(b []byte) (string, error) {
	s := string(b)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("parse contract collateral URL: invalid value %q", s)
	}
	return s, nil
}

// ParsePCCSURL parses a contract PCCS URL value: a single URL
// string, under the same rule as the collateral URL. A malformed
// entry must fail loudly rather than point quote generation at
// the wrong endpoint.
func ParsePCCSURL(b []byte) (string, error) {
	s := string(b)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("parse contract PCCS URL: invalid value %q", s)
	}
	return s, nil
}

// ParseOIDCSigningAlg parses a contract OIDC signing
// algorithm value: exactly one of OIDCSigningAlgorithms, the
// TLS-standard names. A JOSE algorithm name (RS256, ES256,
// ML-DSA-65) or any other value is malformed configuration
// here and is rejected by name, with the expected set named:
// the contract carries TLS names only (user ruling,
// 2026-12-18).
func ParseOIDCSigningAlg(b []byte) (string, error) {
	s := string(b)
	for _, name := range OIDCSigningAlgorithms {
		if s == name {
			return s, nil
		}
	}
	return "", fmt.Errorf("parse contract OIDC signing algorithm: %q is not one of the TLS-standard names %s", s, strings.Join(OIDCSigningAlgorithms, ", "))
}

// The contract OIDC issuer certificate entry's value is
// a set of certificate information pairs, keyed by
// certificate fingerprint (user rulings, 2027-01-02): each
// pair is the information of a certificate a CA issued
// for the cluster's signing key, together with the
// information of that certificate's root when the record
// carries one, and several pairs coexist — a renewal
// records its pair beside the standing one, and a pair is
// deleted by its fingerprint. One certificate's
// information is its public key (PKIX, base64), its
// fingerprint (the SHA-256 of its DER, lower-case hex)
// and its validity window (Unix seconds). The certificate
// body is never in the entry: a certificate is far too
// large for the contract, and the body is placed on the
// nodes as a file (see internal/oidckms); what the
// contract carries is the information a verifier judges
// the placed and presented certificates against. The set
// is one JSON object, fingerprint hex as its keys, inside
// the one existing entry: the keying is the record's own
// structure, because the follower reads a fixed entry set
// and no consumer can enumerate per-fingerprint contract
// keys.
type issuerCertInfoJSON struct {
	Pub string `json:"pub"`
	FP  string `json:"fp"`
	NB  int64  `json:"nb"`
	NA  int64  `json:"na"`
}

type issuerCertPairJSON struct {
	Cert issuerCertInfoJSON  `json:"cert"`
	Root *issuerCertInfoJSON `json:"root,omitempty"`
}

func issuerCertInfoFromJSON(ij issuerCertInfoJSON) (ratls.IssuerCertInfo, error) {
	der, err := base64.StdEncoding.DecodeString(ij.Pub)
	if err != nil {
		return ratls.IssuerCertInfo{}, fmt.Errorf("its public key is not base64: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return ratls.IssuerCertInfo{}, fmt.Errorf("its public key does not parse: %w", err)
	}
	canon, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil || !bytes.Equal(canon, der) {
		return ratls.IssuerCertInfo{}, fmt.Errorf("its public key is not in canonical PKIX form")
	}
	fp, err := hex.DecodeString(ij.FP)
	if err != nil || len(fp) != 32 {
		return ratls.IssuerCertInfo{}, fmt.Errorf("its fingerprint %q is not a SHA-256 in hex", ij.FP)
	}
	if ij.NA <= ij.NB {
		return ratls.IssuerCertInfo{}, fmt.Errorf("its validity window [%d, %d] is empty", ij.NB, ij.NA)
	}
	var info ratls.IssuerCertInfo
	info.PublicKey = pub
	info.PublicKeyDER = der
	copy(info.Fingerprint[:], fp)
	info.NotBefore = time.Unix(ij.NB, 0).UTC()
	info.NotAfter = time.Unix(ij.NA, 0).UTC()
	return info, nil
}

func issuerCertInfoToJSON(info ratls.IssuerCertInfo) issuerCertInfoJSON {
	return issuerCertInfoJSON{
		Pub: base64.StdEncoding.EncodeToString(info.PublicKeyDER),
		FP:  hex.EncodeToString(info.Fingerprint[:]),
		NB:  info.NotBefore.Unix(),
		NA:  info.NotAfter.Unix(),
	}
}

// ParseOIDCIssuerCert parses a contract OIDC issuer
// certificate value: the set of certificate information
// pairs described above, keyed by certificate
// fingerprint. It returns the set keyed by the
// fingerprint each pair's key names, having validated
// that the key is that pair's certificate fingerprint,
// that every public key parses in canonical form, and
// that every window is non-empty. An empty set (the
// value {}) is a standing record of no pairs, not an
// absence. A malformed value is refused whole, and the
// follower carries the parse error on the adopted item
// like every other parse failure in this file.
func ParseOIDCIssuerCert(b []byte) (map[[32]byte]ratls.IssuerCertPair, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var raw map[string]issuerCertPairJSON
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("parse contract OIDC issuer certificate information: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("parse contract OIDC issuer certificate information: the entry holds content after its record set")
	}
	set := make(map[[32]byte]ratls.IssuerCertPair, len(raw))
	for key, pj := range raw {
		keyBytes, err := hex.DecodeString(key)
		if err != nil || len(keyBytes) != 32 {
			return nil, fmt.Errorf("parse contract OIDC issuer certificate information: the record key %q is not a certificate fingerprint in hex", key)
		}
		cert, err := issuerCertInfoFromJSON(pj.Cert)
		if err != nil {
			return nil, fmt.Errorf("parse contract OIDC issuer certificate information: the pair under %s: %w", key, err)
		}
		var fp [32]byte
		copy(fp[:], keyBytes)
		if cert.Fingerprint != fp {
			return nil, fmt.Errorf("parse contract OIDC issuer certificate information: the pair under %s carries the certificate fingerprint %s", key, hex.EncodeToString(cert.Fingerprint[:]))
		}
		pair := ratls.IssuerCertPair{Cert: cert}
		if pj.Root != nil {
			root, err := issuerCertInfoFromJSON(*pj.Root)
			if err != nil {
				return nil, fmt.Errorf("parse contract OIDC issuer certificate information: the root of the pair under %s: %w", key, err)
			}
			pair.Root = &root
		}
		set[fp] = pair
	}
	return set, nil
}

// EncodeOIDCIssuerCert renders a set of certificate
// information pairs as a contract OIDC issuer certificate
// value, in the form ParseOIDCIssuerCert reads: one JSON
// object, fingerprint hex as its keys (the encoding's map
// order is the JSON encoder's sorted key order, so one
// set has one encoding). It is the form the operator's
// tool writes (see tools/contract-calls).
func EncodeOIDCIssuerCert(set map[[32]byte]ratls.IssuerCertPair) ([]byte, error) {
	raw := make(map[string]issuerCertPairJSON, len(set))
	for fp, pair := range set {
		pj := issuerCertPairJSON{Cert: issuerCertInfoToJSON(pair.Cert)}
		if pair.Root != nil {
			rj := issuerCertInfoToJSON(*pair.Root)
			pj.Root = &rj
		}
		raw[hex.EncodeToString(fp[:])] = pj
	}
	return json.Marshal(raw)
}

// OIDCSigningAlg returns the OIDC issuer signing algorithm of
// the adopted configuration: the algorithm a leader creating
// the issuer key now would create it under. The second result
// is false when the adopted contract state carries no signing
// algorithm entry, in which case the consumer uses its
// default. A standing issuer key is not governed by this
// value: the key's own state row carries the algorithm it was
// created under, and this entry is read only at creation.
func (f *FollowingRegistry) OIDCSigningAlg(ctx context.Context) (string, bool, error) {
	if _, err := f.ensure(ctx); err != nil {
		if _, ok := f.Resolved(); !ok {
			return "", false, err
		}
	}
	it, ok := f.adoptedItems(ctx)
	if !ok || it == nil {
		return "", false, nil
	}
	if it.oidcAlgErr != nil {
		return "", false, it.oidcAlgErr
	}
	if !it.oidcAlgSet {
		return "", false, nil
	}
	return it.oidcAlg, true, nil
}

// OIDCIssuerCert returns the adopted contract state's OIDC
// issuer certificate information set: the pairs of the
// KeyOIDCIssuerCert entry, keyed by certificate
// fingerprint. The second result is false when the adopted
// contract state carries no such entry; an entry carrying
// the empty set reports an empty set standing, which is a
// different state (every pair deleted). The set is
// returned as recorded, without a force judgement:
// whether a pair is in force (issued for the standing key,
// unexpired) is the consumers' call, made where the key
// and the clock are (see internal/ratls).
func (f *FollowingRegistry) OIDCIssuerCert(ctx context.Context) (map[[32]byte]ratls.IssuerCertPair, bool, error) {
	if _, err := f.ensure(ctx); err != nil {
		if _, ok := f.Resolved(); !ok {
			return nil, false, err
		}
	}
	it, ok := f.adoptedItems(ctx)
	if !ok || it == nil {
		return nil, false, nil
	}
	if it.oidcIssuerCertErr != nil {
		return nil, false, it.oidcIssuerCertErr
	}
	if !it.oidcIssuerCertSet {
		return nil, false, nil
	}
	set := make(map[[32]byte]ratls.IssuerCertPair, len(it.oidcIssuerCert))
	for fp, pair := range it.oidcIssuerCert {
		set[fp] = pair
	}
	return set, true, nil
}

// ParseCABundleURL parses a contract CA bundle URL value: a
// single URL string, under the same rule as the collateral
// URL. A malformed entry must fail loudly rather than send
// the bundle fetch to the wrong endpoint.
func ParseCABundleURL(b []byte) (string, error) {
	s := string(b)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("parse contract CA bundle URL: invalid value %q", s)
	}
	return s, nil
}

// ParseCABundleHash parses a contract CA bundle hash value:
// the SHA-256 of the bundle's standalone bytes, as hex (an
// 0x prefix is accepted; the stored form is bare lower-case
// hex). Anything that is not exactly 32 bytes of hex is
// malformed configuration and is rejected by name.
func ParseCABundleHash(b []byte) ([32]byte, error) {
	var out [32]byte
	s := strings.TrimPrefix(string(b), "0x")
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return out, fmt.Errorf("parse contract CA bundle hash: %q is not a 32-byte SHA-256 in hex", string(b))
	}
	copy(out[:], raw)
	return out, nil
}

// CABundle returns the contract CA bundle pair of the adopted
// configuration: the URL the bundle's standalone bytes are
// fetched from and the SHA-256 those bytes must hash to. The
// second result is false when the adopted contract state
// carries neither entry, in which case no contract bundle is
// in force and the consumer keeps the local bundle alone. A
// state carrying exactly one of the pair is malformed — a URL
// with no hash would make its server a trust root, and a hash
// with no URL names bytes nobody can fetch — and is reported
// as an error, never as a partial adoption.
func (f *FollowingRegistry) CABundle(ctx context.Context) (string, [32]byte, bool, error) {
	var zero [32]byte
	if _, err := f.ensure(ctx); err != nil {
		if _, ok := f.Resolved(); !ok {
			return "", zero, false, err
		}
	}
	it, ok := f.adoptedItems(ctx)
	if !ok || it == nil {
		return "", zero, false, nil
	}
	if it.caURLErr != nil {
		return "", zero, false, it.caURLErr
	}
	if it.caHashErr != nil {
		return "", zero, false, it.caHashErr
	}
	if it.caURLSet != it.caHashSet {
		return "", zero, false, fmt.Errorf("the contract carries only one of the CA bundle entries (URL present: %v, hash present: %v); the pair is adopted whole or not at all", it.caURLSet, it.caHashSet)
	}
	if !it.caURLSet {
		return "", zero, false, nil
	}
	return it.caURL, it.caHash, true, nil
}

// PCCSURL returns the PCCS URL of the adopted configuration:
// the endpoint quote generation fetches the PCK certificate
// chain from. The second result is false when the adopted
// contract state carries no PCCS URL entry, in which case the
// caller keeps its bootstrap value.
func (f *FollowingRegistry) PCCSURL(ctx context.Context) (string, bool, error) {
	if _, err := f.ensure(ctx); err != nil {
		if _, ok := f.Resolved(); !ok {
			return "", false, err
		}
	}
	it, ok := f.adoptedItems(ctx)
	if !ok || it == nil {
		return "", false, nil
	}
	if it.pccsErr != nil {
		return "", false, it.pccsErr
	}
	if !it.pccsSet {
		return "", false, nil
	}
	return it.pccs, true, nil
}

// CollateralURL returns the PCS endpoint base URL of the
// adopted configuration. The second result is false when the
// adopted contract state carries no collateral URL entry, in
// which case the caller keeps its bootstrap value.
func (f *FollowingRegistry) CollateralURL(ctx context.Context) (string, bool, error) {
	if _, err := f.ensure(ctx); err != nil {
		if _, ok := f.Resolved(); !ok {
			return "", false, err
		}
	}
	it, ok := f.adoptedItems(ctx)
	if !ok || it == nil {
		return "", false, nil
	}
	if it.collErr != nil {
		return "", false, it.collErr
	}
	if !it.collSet {
		return "", false, nil
	}
	return it.coll, true, nil
}

// configItems is the outcome of reading the eight configuration
// entries (node list, NTP server list, TCB policy, collateral
// URL, PCCS URL, OIDC signing algorithm, CA bundle URL and CA
// bundle hash) from one contract state. Each entry's outcome is
// independent: the parsed value and its presence, or the error
// its read or parse produced. An entry read that failed (the
// per-entry Read flag) is a transient outcome — the next read
// retries it — while a parse failure is a property of the
// contract state itself and stands until the state changes.
type configItems struct {
	nodes     []string
	nodesSet  bool // a non-empty, well-formed list is present
	nodesErr  error
	nodesRead bool   // the entry read itself failed
	nodesRaw  []byte // the entry's raw value, when its read succeeded

	ntp     []string
	ntpSet  bool // the entry is present (its list may be empty)
	ntpErr  error
	ntpRead bool

	tcb     string
	tcbSet  bool
	tcbErr  error
	tcbRead bool

	coll     string
	collSet  bool
	collErr  error
	collRead bool

	pccs     string
	pccsSet  bool
	pccsErr  error
	pccsRead bool

	oidcAlg     string
	oidcAlgSet  bool
	oidcAlgErr  error
	oidcAlgRead bool

	oidcIssuerCert     map[[32]byte]ratls.IssuerCertPair
	oidcIssuerCertRaw  []byte
	oidcIssuerCertSet  bool
	oidcIssuerCertErr  error
	oidcIssuerCertRead bool

	caURL     string
	caURLSet  bool
	caURLErr  error
	caURLRead bool

	caHash     [32]byte
	caHashSet  bool
	caHashErr  error
	caHashRead bool
}

// readFailed reports whether any entry's read failed.
func (it *configItems) readFailed() bool {
	return it.nodesRead || it.ntpRead || it.tcbRead || it.collRead || it.pccsRead || it.oidcAlgRead || it.oidcIssuerCertRead || it.caURLRead || it.caHashRead
}

// firstReadFailure returns the entry name and error of the
// first entry whose read failed.
func (it *configItems) firstReadFailure() (string, error) {
	switch {
	case it.nodesRead:
		return "node list", it.nodesErr
	case it.ntpRead:
		return "NTP server list", it.ntpErr
	case it.tcbRead:
		return "TCB policy", it.tcbErr
	case it.collRead:
		return "collateral URL", it.collErr
	case it.pccsRead:
		return "PCCS URL", it.pccsErr
	case it.oidcAlgRead:
		return "OIDC signing algorithm", it.oidcAlgErr
	case it.oidcIssuerCertRead:
		return "OIDC issuer certificate", it.oidcIssuerCertErr
	case it.caURLRead:
		return "CA bundle URL", it.caURLErr
	default:
		return "CA bundle hash", it.caHashErr
	}
}

// clean reports whether every entry was read and parsed: the
// only outcome under which the entries may be persisted as the
// adopted record's own (see adoptedItems).
func (it *configItems) clean() bool {
	return !it.readFailed() &&
		it.nodesErr == nil && it.ntpErr == nil && it.tcbErr == nil && it.collErr == nil && it.pccsErr == nil && it.oidcAlgErr == nil && it.oidcIssuerCertErr == nil && it.caURLErr == nil && it.caHashErr == nil
}

// itemsEqual reports whether two reads of the configuration
// entries agree on every entry's outcome: its presence, its
// read-failure flag, the presence of a parse failure, and its
// value. Error texts are not compared: two endpoints failing
// the same entry's read produce different transport errors for
// the same outcome, and a parse failure is a deterministic
// property of the entry's bytes, so presence is the outcome.
func itemsEqual(a, b *configItems) bool {
	return a.nodesSet == b.nodesSet && a.nodesRead == b.nodesRead && (a.nodesErr == nil) == (b.nodesErr == nil) &&
		bytes.Equal(a.nodesRaw, b.nodesRaw) && slices.Equal(a.nodes, b.nodes) &&
		a.ntpSet == b.ntpSet && a.ntpRead == b.ntpRead && (a.ntpErr == nil) == (b.ntpErr == nil) && slices.Equal(a.ntp, b.ntp) &&
		a.tcbSet == b.tcbSet && a.tcbRead == b.tcbRead && (a.tcbErr == nil) == (b.tcbErr == nil) && a.tcb == b.tcb &&
		a.collSet == b.collSet && a.collRead == b.collRead && (a.collErr == nil) == (b.collErr == nil) && a.coll == b.coll &&
		a.pccsSet == b.pccsSet && a.pccsRead == b.pccsRead && (a.pccsErr == nil) == (b.pccsErr == nil) && a.pccs == b.pccs &&
		a.oidcAlgSet == b.oidcAlgSet && a.oidcAlgRead == b.oidcAlgRead && (a.oidcAlgErr == nil) == (b.oidcAlgErr == nil) && a.oidcAlg == b.oidcAlg &&
		a.oidcIssuerCertSet == b.oidcIssuerCertSet && a.oidcIssuerCertRead == b.oidcIssuerCertRead && (a.oidcIssuerCertErr == nil) == (b.oidcIssuerCertErr == nil) && bytes.Equal(a.oidcIssuerCertRaw, b.oidcIssuerCertRaw) &&
		a.caURLSet == b.caURLSet && a.caURLRead == b.caURLRead && (a.caURLErr == nil) == (b.caURLErr == nil) && a.caURL == b.caURL &&
		a.caHashSet == b.caHashSet && a.caHashRead == b.caHashRead && (a.caHashErr == nil) == (b.caHashErr == nil) && a.caHash == b.caHash
}

// readItems reads the nine configuration entries from one
// contract binding and parses each. Every entry is attempted
// independently: one entry's failure never masks another's
// outcome.
func readItems(ctx context.Context, reg *EthRegistry) *configItems {
	it := &configItems{}
	if b, err := reg.GetConfig(ctx, KeyNodes); err != nil {
		it.nodesErr, it.nodesRead = err, true
	} else if len(b) > 0 {
		it.nodesRaw = b
		nodes, err := ParseNodeList(b)
		if err != nil {
			it.nodesErr = err
		} else if len(nodes) > 0 {
			it.nodes, it.nodesSet = nodes, true
		}
	}
	if b, err := reg.GetConfig(ctx, KeyNTPServers); err != nil {
		it.ntpErr, it.ntpRead = err, true
	} else if len(b) > 0 {
		servers, err := ParseNTPServers(b)
		if err != nil {
			it.ntpErr = err
		} else {
			it.ntp, it.ntpSet = servers, true
		}
	}
	if b, err := reg.GetConfig(ctx, KeyTCBPolicy); err != nil {
		it.tcbErr, it.tcbRead = err, true
	} else if len(b) > 0 {
		if _, err := ParseTCBPolicy(b); err != nil {
			it.tcbErr = err
		} else {
			it.tcb, it.tcbSet = string(b), true
		}
	}
	if b, err := reg.GetConfig(ctx, KeyCollateralURL); err != nil {
		it.collErr, it.collRead = err, true
	} else if len(b) > 0 {
		u, err := ParseCollateralURL(b)
		if err != nil {
			it.collErr = err
		} else {
			it.coll, it.collSet = u, true
		}
	}
	if b, err := reg.GetConfig(ctx, KeyPCCSURL); err != nil {
		it.pccsErr, it.pccsRead = err, true
	} else if len(b) > 0 {
		u, err := ParsePCCSURL(b)
		if err != nil {
			it.pccsErr = err
		} else {
			it.pccs, it.pccsSet = u, true
		}
	}
	if b, err := reg.GetConfig(ctx, KeyOIDCSigningAlg); err != nil {
		it.oidcAlgErr, it.oidcAlgRead = err, true
	} else if len(b) > 0 {
		a, err := ParseOIDCSigningAlg(b)
		if err != nil {
			it.oidcAlgErr = err
		} else {
			it.oidcAlg, it.oidcAlgSet = a, true
		}
	}
	if b, err := reg.GetConfig(ctx, KeyOIDCIssuerCert); err != nil {
		it.oidcIssuerCertErr, it.oidcIssuerCertRead = err, true
	} else if len(b) > 0 {
		certs, err := ParseOIDCIssuerCert(b)
		if err != nil {
			it.oidcIssuerCertErr = err
		} else {
			it.oidcIssuerCert, it.oidcIssuerCertRaw, it.oidcIssuerCertSet = certs, slices.Clone(b), true
		}
	}
	if b, err := reg.GetConfig(ctx, KeyCABundleURL); err != nil {
		it.caURLErr, it.caURLRead = err, true
	} else if len(b) > 0 {
		u, err := ParseCABundleURL(b)
		if err != nil {
			it.caURLErr = err
		} else {
			it.caURL, it.caURLSet = u, true
		}
	}
	if b, err := reg.GetConfig(ctx, KeyCABundleHash); err != nil {
		it.caHashErr, it.caHashRead = err, true
	} else if len(b) > 0 {
		h, err := ParseCABundleHash(b)
		if err != nil {
			it.caHashErr = err
		} else {
			it.caHash, it.caHashSet = h, true
		}
	}
	return it
}

// applyTo merges the entries into a resolved configuration
// record being built for the contract state the entries were
// read from. An entry the state carries replaces the record's;
// an entry it does not carry leaves the record's alone (the
// consumer keeps the value already in force, exactly as it
// does when a live read reports the entry absent).
func (it *configItems) applyTo(cfg *ResolvedConfig) {
	if it.nodesSet {
		cfg.Nodes = slices.Clone(it.nodes)
	}
	if it.ntpSet {
		cfg.NTPServers = slices.Clone(it.ntp)
		cfg.HasNTPServers = true
	}
	if it.tcbSet {
		cfg.TCBPolicy = it.tcb
		cfg.HasTCBPolicy = true
	}
	if it.collSet {
		cfg.CollateralURL = it.coll
		cfg.HasCollateralURL = true
	}
	if it.pccsSet {
		cfg.PCCSURL = it.pccs
		cfg.HasPCCSURL = true
	}
	if it.oidcAlgSet {
		cfg.OIDCSigningAlg = it.oidcAlg
		cfg.HasOIDCSigningAlg = true
	}
	if it.oidcIssuerCertSet {
		cfg.OIDCIssuerCert = string(it.oidcIssuerCertRaw)
		cfg.HasOIDCIssuerCert = true
	}
	if it.caURLSet && it.caHashSet {
		cfg.CABundleURL = it.caURL
		cfg.CABundleHash = hex.EncodeToString(it.caHash[:])
		cfg.HasCABundle = true
	}
}

// itemsFromRecord reconstructs the entry outcomes of a record
// whose entries were read when the record was adopted
// (ItemsRead): the values the record carries, with no errors —
// a record only earns ItemsRead when every entry read and
// parsed, so no outcome is missing.
func itemsFromRecord(cfg *ResolvedConfig) *configItems {
	it := &configItems{}
	if len(cfg.Nodes) > 0 {
		it.nodes, it.nodesSet = slices.Clone(cfg.Nodes), true
	}
	if cfg.HasNTPServers {
		it.ntp, it.ntpSet = slices.Clone(cfg.NTPServers), true
	}
	if cfg.HasTCBPolicy {
		it.tcb, it.tcbSet = cfg.TCBPolicy, true
	}
	if cfg.HasCollateralURL {
		it.coll, it.collSet = cfg.CollateralURL, true
	}
	if cfg.HasPCCSURL {
		it.pccs, it.pccsSet = cfg.PCCSURL, true
	}
	if cfg.HasOIDCSigningAlg {
		it.oidcAlg, it.oidcAlgSet = cfg.OIDCSigningAlg, true
	}
	if cfg.HasOIDCIssuerCert {
		if certs, err := ParseOIDCIssuerCert([]byte(cfg.OIDCIssuerCert)); err == nil {
			it.oidcIssuerCert, it.oidcIssuerCertRaw, it.oidcIssuerCertSet = certs, []byte(cfg.OIDCIssuerCert), true
		}
	}
	if cfg.HasCABundle {
		if h, err := ParseCABundleHash([]byte(cfg.CABundleHash)); err == nil {
			it.caURL, it.caURLSet = cfg.CABundleURL, true
			it.caHash, it.caHashSet = h, true
		}
	}
	return it
}

// ResolvedConfig is the configuration a reader has resolved from the
// contract: where the active contract is, and how to reach its
// chain. It is persisted to the service's local cache file, so a
// restarted reader dials the contract state it last saw first
// instead of its manifest pointer.
type ResolvedConfig struct {
	RPC      string         `json:"rpc"`
	ChainID  uint64         `json:"chainId"`
	Contract common.Address `json:"contract"`
	// Version is the contract's configuration version at the time
	// this configuration was resolved. Versions only ever increase.
	Version uint64 `json:"version"`
	// The measurement list and upgrade pairs from the same
	// contract read, persisted with the configuration so the cache
	// record holds everything the version comparison needs. They
	// are not part of the configuration identity
	// (see ID): the identity binds where the configuration came
	// from and its version, and the list is read from that same
	// contract state.
	NodeMeasurements []string `json:"nodeMeasurements,omitempty"`
	// UpgradePairs is the upgrade correspondence in the JSON
	// object form: current measurement -> succeeding measurement.
	UpgradePairs map[string]string `json:"upgradePairs,omitempty"`
	// Nodes is the contract node list adopted with this
	// configuration, persisted in the same record so the list
	// in force survives restarts in the service's encrypted
	// partition. Empty means no contract list has been adopted
	// into this record; the locally configured list then
	// governs (see Nodes).
	Nodes []string `json:"nodes,omitempty"`
	// The remaining configuration entries adopted with this
	// configuration: the NTP server list, the TCB policy, the
	// collateral URL, the PCCS URL, the OIDC signing
	// algorithm, the OIDC issuer certificate information set and the CA bundle pair, each with its presence flag (an entry
	// the contract does not carry is absent, and the consumer
	// keeps its bootstrap or last resolved value, exactly as a
	// live read reporting absence would leave it). The entries
	// are part of the adopted record, not read live past it:
	// the configuration in force is the adopted one, so a
	// contract state that has not been adopted (a candidate
	// version the adoption gate rejected, see walkLocked)
	// never leaks its entries to consumers through a getter.
	NTPServers        []string `json:"ntpServers,omitempty"`
	HasNTPServers     bool     `json:"hasNtpServers,omitempty"`
	TCBPolicy         string   `json:"tcbPolicy,omitempty"`
	HasTCBPolicy      bool     `json:"hasTcbPolicy,omitempty"`
	CollateralURL     string   `json:"collateralUrl,omitempty"`
	HasCollateralURL  bool     `json:"hasCollateralUrl,omitempty"`
	PCCSURL           string   `json:"pccsUrl,omitempty"`
	HasPCCSURL        bool     `json:"hasPccsUrl,omitempty"`
	OIDCSigningAlg    string   `json:"oidcSigningAlg,omitempty"`
	HasOIDCSigningAlg bool     `json:"hasOidcSigningAlg,omitempty"`
	// OIDCIssuerCert is the adopted OIDC issuer certificate
	// information set (see KeyOIDCIssuerCert), persisted as
	// the record-set text the contract entry carries.
	// HasOIDCIssuerCert records that the adopted state
	// carried the entry.
	OIDCIssuerCert    string `json:"oidcIssuerCert,omitempty"`
	HasOIDCIssuerCert bool   `json:"hasOidcIssuerCert,omitempty"`
	// CABundleURL and CABundleHash are the contract CA bundle
	// pair (see KeyCABundleURL): the URL the bundle's bytes are
	// fetched from and the SHA-256 of those bytes, the hash
	// rendered as lower-case hex. HasCABundle records that the
	// adopted state carried both entries; a state carrying
	// only one is malformed and never lands here (see
	// CABundle).
	CABundleURL  string `json:"caBundleUrl,omitempty"`
	CABundleHash string `json:"caBundleHash,omitempty"`
	HasCABundle  bool   `json:"hasCaBundle,omitempty"`
	// ItemsRead records that the configuration entries above
	// were read from the contract state this record names (its
	// contract at its version) and are complete as read: every
	// entry was fetched and parsed. A record without it (one
	// written before the entries were part of the record, or
	// adopted without a read of the entries) is completed by
	// the first getter that needs the entries (see
	// adoptedItems).
	ItemsRead bool `json:"itemsRead,omitempty"`
}

// sameCoreAs reports whether two resolved configurations agree on
// the fields that make up the configuration identity.
func (c ResolvedConfig) sameCoreAs(o ResolvedConfig) bool {
	return c.RPC == o.RPC && c.ChainID == o.ChainID && c.Contract == o.Contract && c.Version == o.Version
}

// sameRecordAs reports whether two resolved configurations are the
// same record in full: the identity fields and the persisted
// measurement list and upgrade pairs.
func (c ResolvedConfig) sameRecordAs(o ResolvedConfig) bool {
	return c.sameCoreAs(o) &&
		slices.Equal(c.NodeMeasurements, o.NodeMeasurements) &&
		maps.Equal(c.UpgradePairs, o.UpgradePairs) &&
		slices.Equal(c.Nodes, o.Nodes) &&
		slices.Equal(c.NTPServers, o.NTPServers) &&
		c.HasNTPServers == o.HasNTPServers &&
		c.TCBPolicy == o.TCBPolicy &&
		c.HasTCBPolicy == o.HasTCBPolicy &&
		c.CollateralURL == o.CollateralURL &&
		c.HasCollateralURL == o.HasCollateralURL &&
		c.PCCSURL == o.PCCSURL &&
		c.HasPCCSURL == o.HasPCCSURL &&
		c.OIDCSigningAlg == o.OIDCSigningAlg &&
		c.HasOIDCSigningAlg == o.HasOIDCSigningAlg &&
		c.CABundleURL == o.CABundleURL &&
		c.CABundleHash == o.CABundleHash &&
		c.HasCABundle == o.HasCABundle &&
		c.ItemsRead == o.ItemsRead
}

// endpointText renders an endpoint URL for the log as scheme and
// host only: RPC and collateral URLs routinely embed credentials
// (API keys in the query string above all), and the log carries
// the endpoint's identity, never its secrets.
func endpointText(raw string) string {
	if raw == "" {
		return "(none)"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(unparseable endpoint)"
	}
	return u.Scheme + "://" + u.Host
}

func stringListText(ss []string) string {
	if len(ss) == 0 {
		return "(none)"
	}
	return strings.Join(ss, ",")
}

// pairsText renders an upgrade pairs record deterministically:
// the pairs sorted by current measurement, each rendered as
// "old -> new", so two records of the same correspondence
// render identically whatever order they were assembled in.
func pairsText(p map[string]string) string {
	if len(p) == 0 {
		return "(none)"
	}
	olds := make([]string, 0, len(p))
	for old := range p {
		olds = append(olds, old)
	}
	sort.Strings(olds)
	parts := make([]string, 0, len(olds))
	for _, old := range olds {
		parts = append(parts, old+" -> "+p[old])
	}
	return strings.Join(parts, ",")
}

func optStringText(present bool, v string) string {
	if !present {
		return "(absent)"
	}
	return v
}

func tcbPolicyText(present bool, v string) string {
	if !present {
		return "(absent)"
	}
	return fmt.Sprintf("present (%d bytes)", len(v))
}

// logConfigAdoption records the adoption of next over prev in the
// log, so a configuration change can be replayed from the log
// alone. A first adoption (prev nil) is one line naming the whole
// configuration and where it came from. A re-adoption logs one
// line per item whose value changed: which item, from what, to
// what, and the source the new value was adopted from. Secret
// material never appears: endpoint URLs are reduced to scheme
// and host, and the TCB policy is named by presence and size
// only, never by its text.
func logConfigAdoption(prev *ResolvedConfig, next *ResolvedConfig, source string) {
	if prev == nil {
		log.Printf("RA-TLS: configuration adopted from %s: contract %s, chain ID %d, RPC endpoint %s, version %d",
			source, next.Contract, next.ChainID, rpcText(next.RPC), next.Version)
		prev = &ResolvedConfig{}
	} else {
		if prev.Contract != next.Contract {
			log.Printf("RA-TLS: configuration item changed: contract (successor adopted): %s -> %s (source: %s, configuration version %d -> %d)",
				prev.Contract, next.Contract, source, prev.Version, next.Version)
		}
		if prev.RPC != next.RPC {
			log.Printf("RA-TLS: configuration item changed: RPC endpoint: %s -> %s (source: %s, contract %s, version %d)",
				rpcText(prev.RPC), rpcText(next.RPC), source, next.Contract, next.Version)
		}
		if prev.ChainID != next.ChainID {
			log.Printf("RA-TLS: configuration item changed: chain ID: %d -> %d (source: %s, contract %s, version %d)",
				prev.ChainID, next.ChainID, source, next.Contract, next.Version)
		}
		if prev.Version != next.Version && prev.Contract == next.Contract {
			log.Printf("RA-TLS: configuration item changed: configuration version: %d -> %d (source: %s, contract %s)",
				prev.Version, next.Version, source, next.Contract)
		}
	}
	item := func(name, oldV, newV string) {
		if oldV != newV {
			log.Printf("RA-TLS: configuration item changed: %s: %s -> %s (source: %s, contract %s, version %d)",
				name, oldV, newV, source, next.Contract, next.Version)
		}
	}
	// The measurement list and the upgrade pairs are part of
	// every level adoption itself, so they are always compared.
	item("node measurements", stringListText(prev.NodeMeasurements), stringListText(next.NodeMeasurements))
	item("upgrade pairs", pairsText(prev.UpgradePairs), pairsText(next.UpgradePairs))
	// The remaining entries are compared only when the new
	// record actually carries them read (ItemsRead): a level
	// adopted without its entries has not changed them, it
	// merely has not read them yet, and the fill that completes
	// the record logs them when they land.
	if next.ItemsRead {
		item("node list", stringListText(prev.Nodes), stringListText(next.Nodes))
		item("NTP servers", optStringText(prev.HasNTPServers, stringListText(prev.NTPServers)), optStringText(next.HasNTPServers, stringListText(next.NTPServers)))
		item("TCB policy", tcbPolicyText(prev.HasTCBPolicy, prev.TCBPolicy), tcbPolicyText(next.HasTCBPolicy, next.TCBPolicy))
		item("collateral URL", optStringText(prev.HasCollateralURL, endpointText(prev.CollateralURL)), optStringText(next.HasCollateralURL, endpointText(next.CollateralURL)))
		item("PCCS URL", optStringText(prev.HasPCCSURL, endpointText(prev.PCCSURL)), optStringText(next.HasPCCSURL, endpointText(next.PCCSURL)))
		item("OIDC signing algorithm", optStringText(prev.HasOIDCSigningAlg, prev.OIDCSigningAlg), optStringText(next.HasOIDCSigningAlg, next.OIDCSigningAlg))
		item("CA bundle", caBundleText(prev), caBundleText(next))
	}
}

// caBundleText renders a record's CA bundle pair for the
// adoption log: the URL reduced to scheme and host like every
// endpoint, and the hash in full (it is a public pin, not a
// secret).
func caBundleText(c *ResolvedConfig) string {
	if !c.HasCABundle {
		return "(absent)"
	}
	return endpointText(c.CABundleURL) + " sha256 " + c.CABundleHash
}

func hexMeasurements(ms [][32]byte) []string {
	if len(ms) == 0 {
		return nil
	}
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = FormatMeasurement(m)
	}
	return out
}

func parseHexMeasurements(ss []string) ([][32]byte, error) {
	out := make([][32]byte, 0, len(ss))
	for _, s := range ss {
		m, err := ParseMeasurement(s)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// listCache is the last known copy of the measurement list and
// the upgrade pairs, from a successful contract read or from the
// persisted record.
type listCache struct {
	nodes [][32]byte
	pairs map[[32]byte][32]byte
}

func (c *listCache) applyTo(cfg *ResolvedConfig) {
	cfg.NodeMeasurements = hexMeasurements(c.nodes)
	cfg.UpgradePairs = hexPairs(c.pairs)
}

func listCacheFrom(cfg *ResolvedConfig) (*listCache, error) {
	if len(cfg.NodeMeasurements) == 0 && len(cfg.UpgradePairs) == 0 {
		return nil, nil
	}
	nodes, err := parseHexMeasurements(cfg.NodeMeasurements)
	if err != nil {
		return nil, err
	}
	pairs, err := parsePairs(cfg.UpgradePairs)
	if err != nil {
		return nil, err
	}
	return &listCache{nodes: nodes, pairs: pairs}, nil
}

func (c *listCache) equal(o *listCache) bool {
	if c == nil || o == nil {
		return c == o
	}
	if len(c.nodes) != len(o.nodes) || !maps.Equal(c.pairs, o.pairs) {
		return false
	}
	for i := range c.nodes {
		if c.nodes[i] != o.nodes[i] {
			return false
		}
	}
	return true
}

// ID is the configuration identity: two nodes may connect only
// when the configuration they resolved from the contract is the
// same, which is checked by comparing IDs during the RA-TLS
// handshake. The identity covers the whole accepted state a
// peer's behaviour depends on: the chain id and contract address
// (which instance this is), the configuration version, the node
// measurement list, and the upgrade pairs. Two resolutions of
// the same contract state therefore have the same identity even
// at equal versions with different lists, and different lists or
// pairs at the same version are different configurations. The
// RPC endpoint string is NOT part of the identity: the same
// contract state read through a different endpoint spelling, or
// a different endpoint serving the same chain, is the same
// configuration.
func (c ResolvedConfig) ID() [32]byte {
	nodes := slices.Clone(c.NodeMeasurements)
	sort.Strings(nodes)
	// The pairs enter the identity in a deterministic encoding:
	// sorted by current measurement, each pair rendered
	// "old->new" in lower case, so the same correspondence in a
	// different order is the same configuration.
	pairs := make([]string, 0, len(c.UpgradePairs))
	for old, t := range c.UpgradePairs {
		pairs = append(pairs, strings.ToLower(old)+"->"+strings.ToLower(t))
	}
	sort.Strings(pairs)
	canon := fmt.Sprintf("chainId=%d;contract=%s;version=%d;nodes=%s;upgradePairs=%s",
		c.ChainID, strings.ToLower(c.Contract.Hex()), c.Version, strings.Join(nodes, ","), strings.Join(pairs, ","))
	return sha256.Sum256([]byte(canon))
}

// ConfigSink persists the resolved configuration record. The
// production sink is a local file in the service's own encrypted
// directory (see FileConfigSink).
type ConfigSink interface {
	Save(ctx context.Context, cfg ResolvedConfig) error
	Load(ctx context.Context) (*ResolvedConfig, error)
}

// FollowingRegistry is a Registry that reads the measurement lists
// from the active registry contract, following contract migration:
// when the contract names a successor, the successor becomes the
// active contract, and any RPC or chain configuration the contracts
// carry replaces the reader's current values. Resolved state is
// persisted through the sink, when one is set.
//
// Once a configuration has been adopted from a live read, a newer
// version does not overwrite it on sight: the candidate is first
// validated entry by entry (see validateCandidate) and adopted
// only if every entry proves usable; a candidate that fails any
// check is not adopted and the adopted configuration stays in
// force. The first live adoption is not gated — there is no
// adopted configuration to protect yet, and the startup gates
// govern it instead.
//
// The bootstrap RPC, chain id, and contract address are only a
// starting point (from the manifest, or from the environment where
// the manifest has no entry). Once the contract is readable, the
// contract-side configuration and the configuration persisted in
// the database are compared, and the one with the higher version
// is the resolved configuration: when the contract side is higher
// (or the two are equal), the contract side is adopted and, where
// it differs from the persisted record, written back over it; when
// the persisted record is higher, the persisted state is adopted
// and the lower contract state is never written over it. When the
// contract cannot be read at all, the persisted configuration is
// the fallback.
type FollowingRegistry struct {
	bootstrapRPC      string
	bootstrapChainID  uint64
	bootstrapContract common.Address

	sink atomic.Pointer[configSinkHolder]

	// liveResolved is set only when a configuration has been
	// adopted from a live contract read. Adopting a persisted
	// record never sets it: the cache is a first-dial pointer and
	// a version comparison party, never a substitute for a live
	// contract connection.
	liveResolved atomic.Bool

	mu         sync.Mutex
	active     *EthRegistry
	resolved   *ResolvedConfig
	resolvedAt time.Time
	// localNodes is the locally configured node list, the node
	// list's bootstrap value. It governs only until a contract
	// list is adopted and persisted; see Nodes.
	localNodes []string
	// items, itemsKey and itemsDone are the configuration
	// entries of the adopted contract state (itemsKey names
	// it), read and latched by adoptedItems, or latched
	// directly by the adoption of a validated candidate.
	// itemsDone is set only by an attempt in which every entry
	// read completed; a failed read is retried by the next
	// getter.
	items     *configItems
	itemsKey  itemsKey
	itemsDone bool
	// fillStale and fillStaleKey name an adopted state whose
	// entries can never be filled from the live contract
	// because the contract has moved past it to an unadopted
	// candidate: versions only increase, so the contract will
	// never present that state again (see adoptedItems).
	fillStale    bool
	fillStaleKey itemsKey
	// fillLogged and fillLogKey bound the fill-miss log line
	// (see logFillMiss) to once per adopted state.
	fillLogged bool
	fillLogKey itemsKey
	// probeNTP, probeCollateral and probePCCS are the candidate
	// adoption gate's live usability probes (see
	// validateCandidate). They are fields so tests can stand in
	// for the network.
	probeNTP        func(servers []string) error
	probeCollateral func(ctx context.Context, url string) error
	probePCCS       func(ctx context.Context, url string) error
	// maxVersion is the highest configuration version ever adopted
	// (or loaded from the sink). A resolution below it is a
	// rollback and is never adopted.
	maxVersion uint64
	// cached holds the last known measurement lists, served when
	// the contract cannot be read.
	cached *listCache
	// cycle holds the successor cycle that terminated a walk
	// during the most recent COMPLETED resolution, in walk order
	// with the first address repeated at the end to close the
	// loop, or nil when the last completed resolution met no
	// cycle. A failed resolution never touches it: the record of
	// a misconfiguration an operator must fix is not erased by a
	// later outage. See DetectedCycle.
	cycle []common.Address
	// rollbackSeen, rollbackFloor and rollbackOK record the most
	// recent rollback a walk detected: a level presenting a
	// configuration version (rollbackSeen) below the highest
	// version this follower has adopted (rollbackFloor). See
	// DetectedRollback.
	rollbackSeen  uint64
	rollbackFloor uint64
	rollbackOK    bool
	// truncated records that the most recent completed walk was
	// cut short by the hop budget after having adopted a level:
	// it settled on the adopted level, but the chain was not
	// followed to its end. See DetectedTruncation.
	truncated bool
	// savedOK records whether the current resolved state has been
	// persisted through the sink; a failed save is retried on the
	// next resolution even when nothing changed.
	savedOK bool
}

type configSinkHolder struct{ sink ConfigSink }

// itemsKey names one contract state: the contract address and
// the configuration version. The configuration entries are a
// function of the state, so outcomes read for one key are
// never served for another.
type itemsKey struct {
	contract common.Address
	version  uint64
}

// NewFollowingRegistry creates a FollowingRegistry starting from the
// given bootstrap location.
func NewFollowingRegistry(rpcURL string, chainID uint64, addr common.Address) *FollowingRegistry {
	return &FollowingRegistry{
		bootstrapRPC:      rpcURL,
		bootstrapChainID:  chainID,
		bootstrapContract: addr,
		probeNTP:          clock.ProbeServers,
		probeCollateral:   probeCollateralEndpoint,
		probePCCS:         probeCollateralEndpoint,
	}
}

// probeCollateralEndpoint reports whether the endpoint a URL
// entry names answers an HTTP request at all: any response, of
// any status, proves the endpoint is live; a transport failure
// is the unusable case. It serves both URL entries (collateral
// and PCCS). The documents themselves are fetched and
// evaluated by their consumers on every use; what a candidate
// configuration must prove here is only that the endpoint it
// names exists and answers.
func probeCollateralEndpoint(ctx context.Context, baseURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// SetConfigSink sets the persistence sink. It may be called after
// construction. A
// state adopted before the sink was installed has not been
// persisted through it (adoptions without a sink mark the state
// as saved, there being nothing to save to), so installing a sink
// re-arms the save: the next adoption persists the then-current
// state through the new sink even when nothing changed.
func (f *FollowingRegistry) SetConfigSink(s ConfigSink) {
	f.sink.Store(&configSinkHolder{sink: s})
	f.mu.Lock()
	f.savedOK = false
	f.mu.Unlock()
}

// LiveResolved reports whether a configuration has been adopted
// from a live contract read in this process. It is the startup
// gate's success condition: a process may connect to databases
// and serve only once this is true.
func (f *FollowingRegistry) LiveResolved() bool { return f.liveResolved.Load() }

// Resolve performs one full first-resolution try against the
// current boot pointer (the cache record's pointer when a cache
// record exists, the last resolved location once one exists, else
// the manifest bootstrap pointer), bypassing the resolution
// interval cache. It is the startup gate's single attempt.
func (f *FollowingRegistry) Resolve(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.resolveLocked(ctx)
}

// Resolved returns the current resolved configuration, if a contract
// read has succeeded yet.
func (f *FollowingRegistry) Resolved() (ResolvedConfig, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.resolved == nil {
		return ResolvedConfig{}, false
	}
	return *f.resolved, true
}

// adoptedItems returns the configuration entries of the adopted
// contract state, reading and latching them on first use. The
// entry getters serve the adopted state's entries, never a live
// read past it: a contract state that has not been adopted has
// no entries in force, whatever it currently carries. The
// second result is false when nothing has been adopted. When
// the adopted record already carries its entries (ItemsRead),
// they are served from the record. Otherwise they are read
// once from the adopted contract: an attempt in which every
// entry read completed is latched for the state, and a clean
// outcome (every entry read and parsed) is also merged into
// the record and persisted, so the entries survive restarts in
// the same record as the rest of the adopted state. The read is
// bracketed by the contract's configuration version (see the
// code): entries are attributed to the adopted state only while
// the contract stands at that state's version, so an unadopted
// candidate's entries are never served as the adopted
// configuration's. An attempt with a failed entry read is not
// latched — the next getter
// retries it — but its per-entry outcomes are still returned
// for this call, so each getter sees its own entry's result
// exactly as a live read would have given it. A nil outcome
// with a true second result means the adopted state moved
// while its entries were being read; the getter then serves
// its fallback (the persisted record, the value in force),
// never the superseded state's entries.
// itemsReadOutcome is one complete adopted-items read: the
// configuration version before the entries, the entries, and
// the version after them.
type itemsReadOutcome struct {
	before uint64
	items  *configItems
	after  uint64
}

func itemsReadOutcomesEqual(a, b *itemsReadOutcome) bool {
	return a.before == b.before && a.after == b.after && itemsEqual(a.items, b.items)
}

// readAdoptedItems performs the adopted state's bracketed
// entries read as one complete read unit: through the
// dual-endpoint selection when the adopted configuration's
// endpoint value carries several endpoints, and through the
// active binding when it carries one (or does not parse, in
// which case the active binding is the standing read path).
func (f *FollowingRegistry) readAdoptedItems(ctx context.Context, rpc string, reg *EthRegistry) (*itemsReadOutcome, error) {
	unit := func(ctx context.Context, reg *EthRegistry) (*itemsReadOutcome, error) {
		before, err := reg.ConfigVersion(ctx)
		if err != nil {
			return nil, err
		}
		it := readItems(ctx, reg)
		after, err := reg.ConfigVersion(ctx)
		if err != nil {
			return nil, err
		}
		return &itemsReadOutcome{before: before, items: it, after: after}, nil
	}
	endpoints, perr := parseEndpoints(rpc)
	if perr != nil || len(endpoints) <= 1 {
		return unit(ctx, reg)
	}
	return dualRead(ctx, "adopted configuration entries", endpoints, reg.ContractAddr(),
		func(ctx context.Context, reg *EthRegistry, endpoint string) (*itemsReadOutcome, error) {
			return unit(ctx, reg)
		},
		dualOptions[*itemsReadOutcome]{equal: itemsReadOutcomesEqual})
}

func (f *FollowingRegistry) adoptedItems(ctx context.Context) (*configItems, bool) {
	f.mu.Lock()
	if f.resolved == nil {
		f.mu.Unlock()
		return nil, false
	}
	key := itemsKey{contract: f.resolved.Contract, version: f.resolved.Version}
	if f.itemsDone && f.itemsKey == key {
		it := f.items
		f.mu.Unlock()
		return it, true
	}
	if f.resolved.ItemsRead {
		it := itemsFromRecord(f.resolved)
		f.items, f.itemsKey, f.itemsDone = it, key, true
		f.mu.Unlock()
		return it, true
	}
	if f.fillStale && f.fillStaleKey == key {
		f.mu.Unlock()
		return nil, true
	}
	reg := f.active
	rpc := f.resolved.RPC
	f.mu.Unlock()
	if reg == nil {
		return nil, true
	}
	// The entries are read from the adopted contract, bracketed
	// by two reads of its configuration version: they are the
	// adopted state's entries only if the contract stood at
	// the adopted version throughout the read. Versions only
	// ever increase, so a version that matches on both sides
	// was never left in between. A contract that has moved
	// past the adopted version is presenting an unadopted
	// candidate, and its entries are never attributed to the
	// adopted state; nor can they ever be, so the state is
	// marked stale and the fill is not retried for it. A
	// contract still behind the adopted version (a persisted
	// record ahead of the chain) may catch up, so that fill is
	// left to a later call. The bracketed read is one complete
	// read unit, run under the dual-endpoint selection when
	// the adopted configuration carries several endpoints.
	out, err := f.readAdoptedItems(ctx, rpc, reg)
	if err != nil {
		f.logFillMiss(key, "RA-TLS: reading the contract version to fill the adopted configuration's (version %d) entries failed: %v; the fill is retried on a later call", key.version, err)
		return nil, true
	}
	current := out.before
	if current > key.version {
		f.mu.Lock()
		if f.resolved != nil && f.resolved.Contract == key.contract && f.resolved.Version == key.version {
			f.fillStale, f.fillStaleKey = true, key
		}
		f.mu.Unlock()
		f.logFillMiss(key, "RA-TLS: the contract has moved past the adopted configuration (version %d) to version %d, which has not been adopted; the adopted configuration's entries are not read from it", key.version, current)
		return nil, true
	}
	if current != key.version {
		f.logFillMiss(key, "RA-TLS: the contract is at version %d, behind the adopted configuration (version %d); the adopted configuration's entries cannot be read from it yet", current, key.version)
		return nil, true
	}
	it := out.items
	if out.after != key.version {
		f.logFillMiss(key, "RA-TLS: the contract version moved from %d to %d while the adopted configuration's entries were read; the read was discarded and the fill is retried on a later call", key.version, out.after)
		return nil, true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.resolved == nil || f.resolved.Contract != key.contract || f.resolved.Version != key.version {
		return nil, true
	}
	if it.readFailed() {
		return it, true
	}
	f.items, f.itemsKey, f.itemsDone = it, key, true
	if it.clean() {
		prev := f.resolved
		cp := *f.resolved
		it.applyTo(&cp)
		cp.ItemsRead = true
		f.resolved = &cp
		logConfigAdoption(prev, &cp, "the contract's configuration entries")
		if h := f.sink.Load(); h != nil {
			if err := h.sink.Save(ctx, cp); err == nil {
				f.savedOK = true
			} else {
				log.Printf("RA-TLS: saving the adopted configuration (version %d) with its entries failed: %v; the save is retried on the next resolution", cp.Version, err)
				f.savedOK = false // retried on the next resolution
			}
		} else {
			f.savedOK = true // no sink: nothing to persist
		}
	}
	return it, true
}

// logFillMiss records why the adopted state's entries could
// not be filled from the live contract, at most once per
// adopted state: the getters that fall back for that state can
// be called on hot paths, and one line per state carries the
// fact without repeating it per call. Callers must not hold
// f.mu.
func (f *FollowingRegistry) logFillMiss(key itemsKey, format string, args ...any) {
	f.mu.Lock()
	if f.fillLogged && f.fillLogKey == key {
		f.mu.Unlock()
		return
	}
	f.fillLogged, f.fillLogKey = true, key
	f.mu.Unlock()
	log.Printf(format, args...)
}

// DetectedCycle returns the successor cycle that terminated a
// walk during the most recent resolution: the addresses of the
// loop in the order the walk visited them, with the first
// address repeated at the end to close the loop (for example
// [A, B, A] when A's successor is B and B's successor is A). A
// cyclic chain is a misconfiguration an operator must fix; the
// walk itself settles on the last adopted level and the
// resolution otherwise proceeds normally, so this record is how
// the cycle is surfaced. It returns nil when the most recent
// completed resolution met no cycle. A failed or stalled
// resolution does not clear the record: only a resolution whose
// walk followed its chain to the end replaces it.
func (f *FollowingRegistry) DetectedCycle() []common.Address {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cycle) == 0 {
		return nil
	}
	out := make([]common.Address, len(f.cycle))
	copy(out, f.cycle)
	return out
}

// DetectedRollback reports the most recent rollback a walk
// detected: a level presenting a configuration version (seen)
// below the highest version this follower has already adopted
// (floor). The level was not adopted — the version only ever
// moves from low to high — and the detection is recorded so the
// refresh path can surface it: a chain serving an older
// configuration than the accepted one is not indistinguishable
// from a clean resolution. ok is false when no rollback has
// been detected.
func (f *FollowingRegistry) DetectedRollback() (seen, floor uint64, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rollbackSeen, f.rollbackFloor, f.rollbackOK
}

// DetectedTruncation reports whether the most recent completed
// walk was cut short by the hop budget after having adopted a
// level: the walk settled on the adopted level, but the chain
// continues past what was examined, so a newer configuration
// may exist beyond the budget.
func (f *FollowingRegistry) DetectedTruncation() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.truncated
}

// ConfigID returns the identity of the currently resolved
// configuration.
func (f *FollowingRegistry) ConfigID() ([32]byte, bool) {
	cfg, ok := f.Resolved()
	if !ok {
		return [32]byte{}, false
	}
	return cfg.ID(), true
}

const resolveInterval = 10 * time.Second
const maxMigrationHops = 8

// maxLevelReads bounds how many times one level may be re-read
// through the endpoints it declares before the walk settles on
// the form already adopted. It is not a hop: hops count distinct
// levels. It exists so a level whose declared endpoint keeps
// changing cannot spin the walk inside one level forever.
const maxLevelReads = 8

// ensure makes sure the active contract binding is current,
// following migration and contract-held configuration.
func (f *FollowingRegistry) ensure(ctx context.Context) (*EthRegistry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.active != nil && time.Since(f.resolvedAt) < resolveInterval {
		return f.active, nil
	}
	if err := f.resolveLocked(ctx); err != nil {
		if f.active != nil {
			// Keep serving from the last contract state rather than
			// falling back to bootstrap configuration. This is the
			// mid-run outage rule: an adopted state stays in force
			// while resolution keeps retrying.
			return f.active, nil
		}
		// No state has been adopted and the contract cannot be
		// read: there is no fallback adoption. The persisted cache
		// never substitutes for a live contract connection, so the
		// failure is returned and startup (the only caller in this
		// state) exits on it after its retries.
		return nil, err
	}
	return f.active, nil
}

// loadSavedLocked loads the persisted configuration record
// through the sink, when a sink is installed. The sink is a local
// cache file, so a read or parse failure is a distinct, named
// failure: it is returned as an error, never silently treated as
// "no saved configuration". A resolution that reads the contract
// successfully proceeds without the record (and overwrites the
// cache with the winner); a resolution that cannot read the
// contract surfaces the load error.
func (f *FollowingRegistry) loadSavedLocked(ctx context.Context) (*ResolvedConfig, error) {
	h := f.sink.Load()
	if h == nil {
		return nil, nil
	}
	saved, err := h.sink.Load(ctx)
	if err != nil {
		return nil, fmt.Errorf("load persisted configuration: %w", err)
	}
	return saved, nil
}

// adoptSavedStateLocked installs a persisted configuration record
// as the resolved configuration, raising the anti-rollback floor
// to its version. The sink already holds exactly this state, so
// nothing is saved. It is only ever called after a live contract
// read in the same resolution (the record takes part as the
// version comparison party); it is never a substitute for reading
// the contract. A record whose persisted measurement lists do not
// parse is a loud failure, not a partial adoption: the error is
// returned and nothing is installed.
func (f *FollowingRegistry) adoptSavedStateLocked(saved *ResolvedConfig) (bool, error) {
	c, err := listCacheFrom(saved)
	if err != nil {
		return false, fmt.Errorf("persisted configuration has malformed measurement lists: %w", err)
	}
	if saved.Version > f.maxVersion {
		f.maxVersion = saved.Version
	}
	savedEndpoints, perr := parseEndpoints(saved.RPC)
	if perr != nil || len(savedEndpoints) == 0 {
		return false, nil
	}
	client, err := ethclient.Dial(savedEndpoints[0])
	if err != nil {
		return false, nil
	}
	reg, err := NewEthRegistryWithClient(client, saved.Contract)
	if err != nil {
		return false, nil
	}
	prev := f.resolved
	f.active = reg
	cp := *saved
	f.resolved = &cp
	logConfigAdoption(prev, &cp, "the persisted record")
	f.resolvedAt = time.Now()
	f.savedOK = true // the sink already holds exactly this state
	if c != nil {
		f.cached = c
	}
	return true, nil
}

// levelState is one contract level whose complete state has been
// read during a resolution walk: the chain id and RPC entries it
// carries, its configuration version, its measurement lists and
// upgrade pairs, and its successor. The location recorded here
// is the endpoint set the level was read through, in the
// encoded value form (see encodeEndpoints).
type levelState struct {
	reg       *EthRegistry
	rpc       string
	endpoints []string
	chainID   uint64
	contract  common.Address
	version   uint64
	lists     *listCache
	successor common.Address
	// declaredRPC is the RPC entry the level's configuration
	// carries, or empty when it carries none. When it names a
	// different endpoint than the one the level was read through,
	// the walk re-reads the level through the declared endpoint
	// before moving on.
	declaredRPC string
	// items holds the level's configuration entries, read and
	// validated when the level was evaluated as an adoption
	// candidate (see validateCandidate). It is nil for levels
	// that were not candidates: their entries are completed by
	// the first getter that needs them (see adoptedItems).
	items *configItems
}

// readLevelOnce reads one contract level completely through the
// given client. Any read failure is an error: a level that could
// not be read completely is never adopted, and no part of its
// state (in particular its lists) is used.
func (f *FollowingRegistry) readLevelOnce(ctx context.Context, client *ethclient.Client, rpcURL string, chainID uint64, contract common.Address) (*levelState, error) {
	reg, err := NewEthRegistryWithClient(client, contract)
	if err != nil {
		return nil, err
	}
	// Contract-held configuration, when present, replaces the
	// current values. The entry is a uint256: a value exceeding
	// 64 bits is malformed configuration, rejected by name —
	// never silently truncated into a plausible chain id.
	if b, err := reg.GetConfig(ctx, KeyChainID); err != nil {
		return nil, err
	} else if len(b) > 0 {
		if len(b) != 32 {
			return nil, fmt.Errorf("contract chainId config has %d bytes", len(b))
		}
		v := new(big.Int).SetBytes(b)
		if !v.IsUint64() {
			return nil, fmt.Errorf("contract chainId config value exceeds 64 bits: malformed configuration")
		}
		chainID = v.Uint64()
	}
	// In contract mode there is always a chain configuration: a
	// chain id of 0 is a defect, never a "no chain check" mode.
	// The check against the RPC endpoint is unconditional, and
	// compares full values: a served chain id beyond 64 bits
	// cannot truncate into a match either.
	if chainID == 0 {
		return nil, fmt.Errorf("chain id is 0: the chain configuration is missing or malformed")
	}
	actual, err := client.ChainID(ctx)
	if err != nil {
		return nil, err
	}
	if actual.Cmp(new(big.Int).SetUint64(chainID)) != 0 {
		return nil, fmt.Errorf("chain id mismatch: configuration says %d, RPC serves %s", chainID, actual)
	}
	declaredRPC := ""
	if b, err := reg.GetConfig(ctx, KeyRPC); err != nil {
		return nil, err
	} else if len(b) > 0 {
		declaredRPC = string(b)
	}
	version, err := reg.ConfigVersion(ctx)
	if err != nil {
		return nil, err
	}
	nodeList, err := reg.NodeMeasurements(ctx)
	if err != nil {
		return nil, err
	}
	pairs, err := reg.UpgradePairs(ctx)
	if err != nil {
		return nil, err
	}
	successor, err := reg.Successor(ctx)
	if err != nil {
		return nil, err
	}
	return &levelState{
		reg:         reg,
		rpc:         rpcURL,
		chainID:     chainID,
		contract:    contract,
		version:     version,
		lists:       &listCache{nodes: nodeList, pairs: pairs},
		successor:   successor,
		declaredRPC: declaredRPC,
	}, nil
}

// levelStatesEqual reports whether two complete reads of one
// contract level agree on every field the level carries: the
// chain id, the configuration version, the measurement lists
// and upgrade pairs, the successor, and the RPC entry the
// level declares. The endpoint a read came through is not part
// of the comparison: it is a property of the read, not of the
// contract state.
func levelStatesEqual(a, b *levelState) bool {
	return a.chainID == b.chainID &&
		a.version == b.version &&
		a.contract == b.contract &&
		a.successor == b.successor &&
		a.declaredRPC == b.declaredRPC &&
		slices.Equal(a.lists.nodes, b.lists.nodes) &&
		maps.Equal(a.lists.pairs, b.lists.pairs)
}

// readLevelDual reads one contract level completely under the
// dual-endpoint selection (see dualRead): the level counts as
// read only when the selection stands, and the level returned
// is one endpoint's complete read of it, with the endpoint set
// it was read through recorded on it for the resolved
// configuration it may become.
func (f *FollowingRegistry) readLevelDual(ctx context.Context, endpoints []string, chainID uint64, contract common.Address) (*levelState, error) {
	lvl, err := dualRead(ctx, "contract level", endpoints, contract,
		func(ctx context.Context, reg *EthRegistry, endpoint string) (*levelState, error) {
			return f.readLevelOnce(ctx, reg.Client(), endpoint, chainID, contract)
		},
		dualOptions[*levelState]{equal: levelStatesEqual})
	if err != nil {
		return nil, err
	}
	lvl.endpoints = slices.Clone(endpoints)
	lvl.rpc = encodeEndpoints(endpoints)
	return lvl, nil
}

// adoptLevel installs a completely read level as the resolved
// configuration: the active contract binding, the resolved record
// and the cached lists move to the level, and the record is
// persisted through the sink when it differs from the record the
// sink already holds, or when an earlier save is still
// outstanding. A level older than the persisted record (saved,
// loaded at the start of this resolution) is never persisted over
// it: the version only ever moves from low to high, in memory and
// in the database alike. Callers must hold f.mu and must have
// checked the level's version against f.maxVersion.
func (f *FollowingRegistry) adoptLevel(ctx context.Context, lvl *levelState, saved *ResolvedConfig) {
	resolved := ResolvedConfig{RPC: lvl.rpc, ChainID: lvl.chainID, Contract: lvl.contract, Version: lvl.version}
	// The node list adopted with the configuration is carried
	// over: the walk does not read the nodes entry with the
	// level (it is read with the configuration entries, by
	// candidate validation or by the first getter that needs
	// them), and re-adopting a level must not drop the list
	// the record already holds.
	if f.resolved != nil {
		resolved.Nodes = f.resolved.Nodes
	}
	if len(resolved.Nodes) == 0 && saved != nil {
		resolved.Nodes = saved.Nodes
	}
	// The configuration entries are a function of the contract
	// state the record names (its contract at its version): a
	// record for the same state that already holds them read
	// keeps them across this re-adoption. A level adopted as a
	// validated candidate replaces them with the entries it
	// was validated with, and they are latched for the getters.
	for _, src := range []*ResolvedConfig{f.resolved, saved} {
		if src != nil && src.ItemsRead && src.Contract == resolved.Contract && src.Version == resolved.Version {
			resolved.NTPServers, resolved.HasNTPServers = src.NTPServers, src.HasNTPServers
			resolved.TCBPolicy, resolved.HasTCBPolicy = src.TCBPolicy, src.HasTCBPolicy
			resolved.CollateralURL, resolved.HasCollateralURL = src.CollateralURL, src.HasCollateralURL
			resolved.PCCSURL, resolved.HasPCCSURL = src.PCCSURL, src.HasPCCSURL
			resolved.OIDCSigningAlg, resolved.HasOIDCSigningAlg = src.OIDCSigningAlg, src.HasOIDCSigningAlg
			resolved.CABundleURL, resolved.CABundleHash, resolved.HasCABundle = src.CABundleURL, src.CABundleHash, src.HasCABundle
			resolved.ItemsRead = true
			break
		}
	}
	if lvl.items != nil {
		lvl.items.applyTo(&resolved)
		resolved.ItemsRead = true
		f.items, f.itemsKey, f.itemsDone = lvl.items, itemsKey{contract: lvl.contract, version: lvl.version}, true
	}
	listsChanged := !lvl.lists.equal(f.cached)
	f.cached = lvl.lists
	f.cached.applyTo(&resolved)
	changed := f.resolved == nil || !f.resolved.sameCoreAs(resolved) || listsChanged
	prev := f.resolved
	f.active = lvl.reg
	f.resolved = &resolved
	logConfigAdoption(prev, &resolved, "a contract read")
	f.resolvedAt = time.Now()
	f.liveResolved.Store(true)
	if lvl.version > f.maxVersion {
		f.maxVersion = lvl.version
	}
	needSave := false
	switch {
	case saved != nil && resolved.Version < saved.Version:
		// The persisted record is newer than this level: never
		// write the older state over it. Once the walk settles,
		// resolveLocked compares the walk's result with the
		// persisted record and adopts the persisted state.
		needSave = false
	case saved != nil:
		needSave = !resolved.sameRecordAs(*saved)
	default:
		needSave = changed || !f.savedOK
	}
	if needSave {
		if h := f.sink.Load(); h != nil {
			if err := h.sink.Save(ctx, resolved); err == nil {
				f.savedOK = true
			} else {
				f.savedOK = false // retried on the next resolution
			}
		} else {
			f.savedOK = true // no sink: nothing to persist
		}
	} else if saved != nil && resolved.sameRecordAs(*saved) {
		f.savedOK = true // the sink already holds exactly this state
	}
}

// samePointerAs reports whether two resolved configurations point
// at the same contract on the same chain. The RPC string is not
// part of the comparison: one contract can be read through more
// than one endpoint, and only a different contract (or chain) is a
// different resolution target.
func (c ResolvedConfig) samePointerAs(o ResolvedConfig) bool {
	return c.ChainID == o.ChainID && c.Contract == o.Contract
}

// resolveLocked resolves the configuration once. When a sink is
// installed, the persisted record is loaded first and takes part
// in the resolution: the walk reads the contract chain, and once
// it settles, its resulting configuration is compared with the
// persisted record by version. The higher version wins. A walk
// result higher than the persisted record has already been
// written back over it during the walk (see adoptLevel); a walk
// result lower than the persisted record is replaced by the
// persisted state, and the database keeps the higher record
// untouched.
//
// When the higher persisted record points at a different contract
// than the one just read, adopting it is not the end: resolution
// immediately continues from the persisted record's pointer,
// because the contract it names may hold an even newer
// configuration. The comparison repeats until the two sides agree
// or a full pass adopts nothing higher. This fixpoint cannot
// oscillate: a pass continues the loop only when the persisted
// record is strictly newer than the walk's result, and adopting
// it raises the resolved version to the record's, so a further
// pass needs a still newer record; and regardless of how the
// record changes between passes, the pass counter forces the
// adopt-and-return branch once pass reaches maxMigrationHops, so
// a resolution runs at most maxMigrationHops+1 passes. The final
// adopted state is the version maximum across both sources.
//
// When the contract cannot be read at all, resolution fails: the
// persisted record is never adopted as a substitute for a live
// contract read.
func (f *FollowingRegistry) resolveLocked(ctx context.Context) error {
	obs := &walkObservations{}
	defer obs.commit(f)
	// The candidate adoption gate (see walkLocked) guards a
	// configuration that has already been adopted from a live
	// read being overwritten by a newer version. Whether this
	// resolution is gated is decided here, once: a resolution
	// that begins before any live adoption — the startup
	// resolution, however many levels its walk adopts — is the
	// first adoption and is not gated; the dual startup gates
	// and the clock's own retry govern it.
	gate := f.liveResolved.Load()
	for pass := 0; ; pass++ {
		saved, loadErr := f.loadSavedLocked(ctx)
		if loadErr != nil {
			// The cache could not be read or parsed. A live
			// contract read rescues the situation: the walk
			// proceeds without the record and the winner is
			// written back over the unreadable cache. Only when
			// the walk also fails is the load error surfaced.
			saved = nil
		}
		if saved != nil {
			if _, err := listCacheFrom(saved); err != nil {
				// A record whose measurement lists do not parse
				// is a loud failure when it would take part in
				// the resolution. As with a load error, a live
				// contract read rescues it by overwriting the
				// cache with the winner.
				loadErr = fmt.Errorf("persisted configuration has malformed measurement lists: %w", err)
				saved = nil
			}
		}
		if err := f.resolveWalkLocked(ctx, saved, obs, gate); err != nil {
			if loadErr != nil {
				return loadErr
			}
			return err
		}
		if loadErr != nil {
			// The walk succeeded: the malformed or unreadable
			// cache played no part, and the winner has been
			// written back over it.
			return nil
		}
		if saved == nil || f.resolved == nil || saved.Version <= f.resolved.Version {
			return nil
		}
		// The persisted record is newer than the configuration
		// the walk settled on. Adopting it ends the resolution
		// when it names the contract just read, or when the
		// re-resolution budget is spent: it is the highest state
		// seen. If installing it fails, the walk's result stays
		// in force for this round and the comparison runs again
		// on the next resolution; the persisted record was never
		// overwritten with the older state.
		if saved.samePointerAs(*f.resolved) || pass >= maxMigrationHops {
			_, err := f.adoptSavedStateLocked(saved)
			return err
		}
		// The persisted record names a different contract:
		// adopt it and immediately resolve again from its
		// pointer.
		ok, err := f.adoptSavedStateLocked(saved)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
	}
}

// walkObservations collects what the walks of one resolution
// observed — a successor cycle, a rollback, a hop-budget
// truncation — for the follower to record. A resolution may run
// several walks (the persisted-record fixpoint re-walks from an
// adopted record's pointer), and the records describe the
// resolution as a whole. commit applies them as documented
// there: a failed or merely stalled resolution must not erase
// the record of a misconfiguration an operator still has to
// fix.
type walkObservations struct {
	// cycle is set by any walk of the resolution that met a
	// successor cycle.
	cycle []common.Address
	// cleanSettle is set when a walk reached the end of the
	// chain it followed (a level with no successor, or a
	// self-successor): the followed chain, as examined, has no
	// cycle and was not truncated.
	cleanSettle bool
	trunc       bool
	rbSeen      uint64
	rbFloor     uint64
	rbOK        bool
}

func (o *walkObservations) commit(f *FollowingRegistry) {
	// A rollback detection is recorded whenever it was made,
	// even on a resolution that then failed: it never erases
	// anything.
	if o.rbOK {
		f.rollbackSeen, f.rollbackFloor, f.rollbackOK = o.rbSeen, o.rbFloor, true
	}
	if o.cleanSettle {
		// A walk followed its chain to the end: any earlier
		// cycle or truncation record no longer describes the
		// chain as it now stands.
		f.cycle = nil
		f.truncated = false
		return
	}
	if o.cycle != nil {
		f.cycle = o.cycle
	}
	if o.trunc {
		f.truncated = true
	}
}

// resolveWalkLocked performs one contract walk: it reads the
// contract chain starting from the last resolved location, or
// from the bootstrap location on first use, adopting each level
// that passes the adoption checks. saved is the persisted record
// loaded by resolveLocked, or nil. Observations are accumulated
// into obs, which resolveLocked commits when the resolution
// ends.
func (f *FollowingRegistry) resolveWalkLocked(ctx context.Context, saved *ResolvedConfig, obs *walkObservations, gate bool) error {
	return f.walkLocked(ctx, saved, obs, gate)
}

func (f *FollowingRegistry) walkLocked(ctx context.Context, saved *ResolvedConfig, obs *walkObservations, gate bool) error {
	// Boot order: a persisted cache record, when one exists, is
	// the first dial — its chain pointer (RPC, chain id, contract)
	// is where resolution starts. The manifest bootstrap pointer
	// is used only when there is no cache record, and is never a
	// bypass around an existing cache. Once a configuration has
	// been resolved in this process, the walk continues from it.
	pointer := f.bootstrapRPC
	chainID := f.bootstrapChainID
	contract := f.bootstrapContract
	if saved != nil {
		pointer, chainID, contract = saved.RPC, saved.ChainID, saved.Contract
	}
	if f.resolved != nil {
		pointer, chainID, contract = f.resolved.RPC, f.resolved.ChainID, f.resolved.Contract
	}
	endpoints, err := parseEndpoints(pointer)
	if err != nil {
		return err
	}
	if len(endpoints) == 0 {
		return fmt.Errorf("no RPC endpoint is configured")
	}

	// The walk reads one contract level at a time and adopts each
	// level that passes the adoption checks: its version is not
	// below the highest version already adopted, its measurement
	// lists and upgrade pairs were read with it, and the adopted
	// record is the one persisted through the sink. A level that
	// is only reached or read without being adopted advances
	// nothing. When the walk stalls partway (the next level or
	// the next endpoint cannot be read), it settles on the last
	// level adopted in this walk, which is already in force; the
	// record from before the walk is never revived over an
	// adopted level. When no level in the walk is adopted, the
	// previously adopted state simply remains in force.
	//
	// In a gated resolution (gate set: a configuration has
	// already been adopted from a live read, see resolveLocked),
	// a level whose version would raise the adopted
	// configuration is not adopted as read: it is held as the
	// walk's adoption candidate, the walk reads on, and when
	// the walk ends the last candidate held is validated once
	// (see validateCandidate) and adopted only if it proves
	// usable. A rejected candidate is never adopted and never
	// partially adopted: the adopted configuration stays in
	// force untouched, the rejection is logged, and a later
	// resolution that reaches the same candidate validates it
	// again under the same rule. The gate's whole duty is that
	// one check at the moment of covering: a configuration that
	// was validated and adopted is never re-validated, watched,
	// or rolled back by this gate if it goes bad afterwards —
	// that is the runtime's own failure handling, unchanged.
	//
	// The walk cannot spin forever on a cyclic successor chain:
	// it tracks the (chain id, contract address) pairs it has
	// visited — the same address on a different chain is a
	// different level — and a successor pointing back at a
	// visited level ends the walk at that point, with the same
	// stall semantics as any other stall: the last adopted level
	// stands, the resolution is not failed, and the loop is
	// recorded (see DetectedCycle) so an operator can see the
	// chain is cyclic and which contracts form the loop. A
	// contract naming itself as its successor is not a cycle: it
	// is the normal end of a chain. The hop counter remains as a
	// backstop for pathological chains that never repeat a level;
	// it counts distinct levels, so re-reading one level through
	// the RPC endpoint it declares is not a second hop.
	adopted := false
	// candidate is the last level this walk read whose version
	// would raise the adopted configuration, held back from
	// adoption while the walk reads on. It is only ever set in
	// a gated resolution; in an ungated one every level is
	// adopted as read, exactly as before, and finish is a
	// no-op.
	var candidate *levelState
	// finish validates the held candidate once and adopts it
	// if it proves usable. A rejected candidate is not adopted:
	// the rejection is logged naming the entry and the check
	// that failed, and the adopted configuration stays in
	// force. Nothing here ever re-checks a configuration that
	// is already in force.
	finish := func() error {
		if candidate == nil {
			return nil
		}
		cand := candidate
		candidate = nil
		final, rej, verr := f.validateCandidate(ctx, cand)
		if verr != nil {
			// The validation read itself failed under the
			// multi-endpoint selection: not a verdict on the
			// candidate. A walk that already adopted a level
			// settles on it; otherwise the resolution fails
			// with the error.
			if adopted {
				version := uint64(0)
				if f.resolved != nil {
					version = f.resolved.Version
				}
				log.Printf("RA-TLS: configuration candidate validation failed: contract %s version %d: %v; the adopted configuration (version %d) stays in force",
					cand.contract, cand.version, verr, version)
				f.resolvedAt = time.Now()
				return nil
			}
			return verr
		}
		if rej != nil {
			version := uint64(0)
			if f.resolved != nil {
				version = f.resolved.Version
			}
			log.Printf("RA-TLS: configuration candidate rejected: contract %s version %d: %v; the adopted configuration (version %d) stays in force",
				cand.contract, cand.version, rej, version)
			f.resolvedAt = time.Now()
			return nil
		}
		prev := uint64(0)
		if f.resolved != nil {
			prev = f.resolved.Version
		}
		f.adoptLevel(ctx, final, saved)
		adopted = true
		log.Printf("RA-TLS: configuration candidate adopted: contract %s version %d; it replaces the adopted configuration (version %d)",
			final.contract, final.version, prev)
		return nil
	}
	hops := 0
	type levelKey struct {
		chainID uint64
		addr    common.Address
	}
	visited := make(map[levelKey]bool)
	var visitOrder []levelKey
	for {
		key := levelKey{chainID, contract}
		if !visited[key] {
			visited[key] = true
			visitOrder = append(visitOrder, key)
		}
		if hops >= maxMigrationHops {
			if adopted || candidate != nil {
				// The budget ended a walk that had adopted (or
				// holds a candidate): it settles on the adopted
				// level, and the truncation is recorded — the
				// chain continues past what was examined.
				if err := finish(); err != nil {
					return err
				}
				obs.trunc = true
				return nil
			}
			return fmt.Errorf("contract migration did not settle within %d hops", maxMigrationHops)
		}
		hops++
		// Read and adopt the level at contract. When the level
		// declares a different RPC endpoint for its chain, the
		// level is adopted as read through the serving endpoint
		// first, then re-read through the declared endpoint and
		// adopted again in that form; a failure during the
		// re-read leaves the serving form adopted. A level held
		// as the walk's candidate follows the same read path;
		// only its adoption is deferred to finish.
		var lvl *levelState
		reads := 0
		for {
			reads++
			if reads > maxLevelReads {
				// The level keeps declaring further endpoints
				// without settling: settle on the form already
				// adopted, as for a failed re-read. (Reaching
				// the cap means earlier reads succeeded and
				// were adopted or are held as the candidate, so
				// lvl is set.)
				if err := finish(); err != nil {
					return err
				}
				return nil
			}
			l, err := f.readLevelDual(ctx, endpoints, chainID, contract)
			if err != nil {
				if adopted || candidate != nil {
					if ferr := finish(); ferr != nil {
						return ferr
					}
					return nil
				}
				return err
			}
			// The anti-rollback floor for this walk: the
			// highest version adopted before it, raised to the
			// held candidate's version while one is held (the
			// candidate has not moved the adopted floor yet,
			// but nothing older than it may be adopted over
			// it either).
			floor := f.maxVersion
			if candidate != nil && candidate.version > floor {
				floor = candidate.version
			}
			if l.version < floor {
				// Configuration rollback: this level's state is
				// older than a configuration already adopted (or
				// held as this walk's candidate). It is not
				// adopted and the walk makes no further
				// progress. The detection is recorded (see
				// DetectedRollback): a chain serving an older
				// configuration than the accepted one must not
				// look like a clean resolution.
				obs.rbSeen, obs.rbFloor, obs.rbOK = l.version, floor, true
				if adopted || candidate != nil {
					if err := finish(); err != nil {
						return err
					}
					return nil
				}
				if f.active != nil {
					f.resolvedAt = time.Now()
					return nil
				}
				return fmt.Errorf("configuration rollback: contract version %d is below already-seen version %d", l.version, floor)
			}
			if gate && f.resolved != nil && l.version > f.resolved.Version {
				// An adoption candidate: hold the level back
				// and let the walk read on. finish validates
				// the last candidate held, once, when the walk
				// ends, and adopts it only if it proves usable.
				candidate = l
				lvl = l
			} else {
				f.adoptLevel(ctx, l, saved)
				adopted = true
				lvl = l
			}
			declared, derr := parseEndpoints(l.declaredRPC)
			if derr != nil {
				// The declared endpoint value does not
				// parse: settle on the level as read, as
				// for an endpoint that cannot be dialled.
				if err := finish(); err != nil {
					return err
				}
				return nil
			}
			if len(declared) == 0 || encodeEndpoints(declared) == encodeEndpoints(endpoints) {
				break
			}
			log.Printf("RA-TLS: the configuration at contract %s declares RPC endpoints %s, different from the endpoints in use (%s); reconnecting to read on from the declared endpoints", l.contract, endpointsText(declared), endpointsText(endpoints))
			endpoints, chainID = declared, l.chainID
		}
		if lvl.successor == (common.Address{}) || lvl.successor == contract {
			// Settled: this is the active contract. A zero
			// successor and a self-successor are the normal end
			// of a chain, not a cycle.
			if err := finish(); err != nil {
				return err
			}
			obs.cleanSettle = true
			return nil
		}
		if visited[levelKey{lvl.chainID, lvl.successor}] {
			// The chain loops back to a level this walk has
			// already read: following it would repeat the same
			// levels forever. The walk cannot proceed past this
			// point, so it settles on the last adopted level,
			// exactly as for any other stall, and records the
			// loop for the operator. Reaching this point means
			// the level just read was adopted or is held as the
			// walk's candidate (a level that is neither returns
			// from inside the read loop above and its successor
			// is never followed), so there is always a level to
			// settle on.
			start := 0
			for i, k := range visitOrder {
				if k.addr == lvl.successor && k.chainID == lvl.chainID {
					start = i
					break
				}
			}
			cycle := make([]common.Address, 0, len(visitOrder)-start+1)
			for _, k := range visitOrder[start:] {
				cycle = append(cycle, k.addr)
			}
			cycle = append(cycle, lvl.successor)
			obs.cycle = cycle
			if err := finish(); err != nil {
				return err
			}
			return nil
		}
		contract = lvl.successor
	}
}

// candidateRejection is one failed usability check on an
// adoption candidate: the configuration entry whose check
// failed, the check, and the failure itself.
type candidateRejection struct {
	item  string
	check string
	err   error
}

func (e *candidateRejection) Error() string {
	return fmt.Sprintf("%s check failed (%s): %v", e.item, e.check, e.err)
}

// validateCandidate proves an adoption candidate usable, once,
// at the moment it would be adopted. Every configuration entry
// the candidate carries is checked for the one thing the entry
// itself must be — usable — before the candidate may overwrite
// the adopted configuration:
//
//   - a newly declared RPC endpoint must answer, serve the
//     candidate's chain, and serve the candidate contract with
//     its registry interface — proven by reading the whole
//     level through it; without a new endpoint, the candidate
//     contract must have code at its address on the serving
//     endpoint (its interface has just answered the level read
//     through it);
//   - the node list's entries must carry well-formed raft
//     addresses (host:port) — nothing about node IDs, which are
//     not this check's to judge, and nothing about whether the
//     named peers are online, which is not the list's to prove;
//   - the NTP server list must parse, and a non-empty list
//     must have at least one server that really answers;
//   - the TCB policy must parse (the verifier consumes it in
//     parsed form; there is no external thing to probe);
//   - the collateral URL must parse, and the endpoint it names
//     must answer an HTTP request;
//   - the PCCS URL must parse, and the endpoint it names must
//     answer an HTTP request.
//
// A check that fails rejects the whole candidate: nothing is
// adopted and nothing is partially adopted. A failure of a
// validation read itself under the multi-endpoint selection
// (the endpoints disagreed, or too few of them answered) is
// not a check on the candidate: it is returned as an error
// and fails the resolution that ran the validation. On success the
// candidate is returned in its final form (re-read through its
// declared endpoint when it declared one) with its entries
// attached, so the adoption installs exactly the state that
// was validated. The check is the gate's whole duty: it runs
// only here, on a candidate that has not been adopted, and
// never again on a configuration in force.
// sameCandidateVerdict reports whether two state verdicts are
// the same candidate rejection: the same entry failing the
// same check. The failures' own texts may differ (each
// endpoint's read words its own), the verdict is the entry and
// the check.
func sameCandidateVerdict(a, b error) bool {
	ra, oka := a.(*candidateRejection)
	rb, okb := b.(*candidateRejection)
	return oka && okb && ra.item == rb.item && ra.check == rb.check
}

func (f *FollowingRegistry) validateCandidate(ctx context.Context, lvl *levelState) (*levelState, *candidateRejection, error) {
	cand := lvl
	// codeCheck names the code check in the entries read
	// below: through the declared endpoints when the candidate
	// is re-read through them, through the serving endpoints
	// otherwise.
	codeCheck := "code at the candidate address"
	if lvl.declaredRPC != "" && lvl.declaredRPC != lvl.rpc {
		declared, perr := parseEndpoints(lvl.declaredRPC)
		if perr != nil {
			return nil, &candidateRejection{"RPC endpoint", "dial the declared endpoint", perr}, nil
		}
		if encodeEndpoints(declared) != encodeEndpoints(lvl.endpoints) {
			l2, err := dualRead(ctx, "contract level through the declared endpoints", declared, lvl.contract,
				func(ctx context.Context, reg *EthRegistry, endpoint string) (*levelState, error) {
					code, err := reg.Client().CodeAt(ctx, lvl.contract, nil)
					if err != nil {
						return nil, err
					}
					if len(code) == 0 {
						return nil, stateVerdict(&candidateRejection{"contract", "code at the candidate address through the declared RPC endpoint", fmt.Errorf("no contract code at %s", lvl.contract)})
					}
					return f.readLevelOnce(ctx, reg.Client(), endpoint, lvl.chainID, lvl.contract)
				},
				dualOptions[*levelState]{equal: levelStatesEqual, sameVerdict: sameCandidateVerdict})
			if err != nil {
				var rej *candidateRejection
				if errors.As(err, &rej) {
					return nil, rej, nil
				}
				if isDualSelectionError(err) {
					return nil, nil, err
				}
				return nil, &candidateRejection{"contract", "the registry interface answers through the declared RPC endpoint", err}, nil
			}
			l2.endpoints = slices.Clone(declared)
			l2.rpc = encodeEndpoints(declared)
			cand = l2
			codeCheck = "code at the candidate address through the declared RPC endpoint"
		}
	}
	// The candidate's entries are read bracketed by two reads
	// of its configuration version, so the adoption installs
	// exactly the state that was validated: if the version
	// moved while the entries were read, they are not the
	// candidate's own, and the candidate is rejected for this
	// round — the next resolution reads the moved state fresh.
	// The bracketed read is one complete read unit under the
	// dual-endpoint selection, over the candidate's endpoint
	// set: the code check, both version reads and the entries
	// all come from the one selection.
	items, err := dualRead(ctx, "candidate configuration entries", cand.endpoints, cand.contract,
		func(ctx context.Context, reg *EthRegistry, endpoint string) (*configItems, error) {
			code, err := reg.Client().CodeAt(ctx, cand.contract, nil)
			if err != nil {
				return nil, err
			}
			if len(code) == 0 {
				return nil, stateVerdict(&candidateRejection{"contract", codeCheck, fmt.Errorf("no contract code at %s", cand.contract)})
			}
			before, err := reg.ConfigVersion(ctx)
			if err != nil {
				return nil, err
			}
			if before != cand.version {
				return nil, stateVerdict(&candidateRejection{"configuration entries", "the entries read are the candidate version's own", fmt.Errorf("the contract version moved from %d to %d while the candidate was being validated", cand.version, before)})
			}
			it := readItems(ctx, reg)
			after, err := reg.ConfigVersion(ctx)
			if err != nil || after != cand.version {
				return nil, stateVerdict(&candidateRejection{"configuration entries", "the entries read are the candidate version's own", fmt.Errorf("the contract version moved from %d while the candidate's entries were read", cand.version)})
			}
			return it, nil
		},
		dualOptions[*configItems]{equal: itemsEqual, sameVerdict: sameCandidateVerdict})
	if err != nil {
		var rej *candidateRejection
		if errors.As(err, &rej) {
			return nil, rej, nil
		}
		if isDualSelectionError(err) {
			return nil, nil, err
		}
		return nil, &candidateRejection{"configuration entries", "the entries read are the candidate version's own", err}, nil
	}
	if items.readFailed() {
		name, rerr := items.firstReadFailure()
		return nil, &candidateRejection{name, "read the candidate's entry", rerr}, nil
	}
	if len(items.nodesRaw) > 0 {
		if err := checkNodeListAddresses(items.nodesRaw); err != nil {
			return nil, &candidateRejection{"node list", "entry addresses well-formed", err}, nil
		}
	}
	if items.ntpErr != nil {
		return nil, &candidateRejection{"NTP server list", "shape", items.ntpErr}, nil
	}
	if items.tcbErr != nil {
		return nil, &candidateRejection{"TCB policy", "shape", items.tcbErr}, nil
	}
	if items.collErr != nil {
		return nil, &candidateRejection{"collateral URL", "shape", items.collErr}, nil
	}
	if items.pccsErr != nil {
		return nil, &candidateRejection{"PCCS URL", "shape", items.pccsErr}, nil
	}
	if items.oidcAlgErr != nil {
		return nil, &candidateRejection{"OIDC signing algorithm", "shape", items.oidcAlgErr}, nil
	}
	if items.caURLErr != nil {
		return nil, &candidateRejection{"CA bundle URL", "shape", items.caURLErr}, nil
	}
	if items.caHashErr != nil {
		return nil, &candidateRejection{"CA bundle hash", "shape", items.caHashErr}, nil
	}
	if items.caURLSet != items.caHashSet {
		return nil, &candidateRejection{"CA bundle", "the pair adopted whole", fmt.Errorf("the candidate carries only one of the CA bundle entries (URL present: %v, hash present: %v)", items.caURLSet, items.caHashSet)}, nil
	}
	if items.ntpSet && len(items.ntp) > 0 {
		if err := f.probeNTP(items.ntp); err != nil {
			return nil, &candidateRejection{"NTP server list", "at least one server answers", err}, nil
		}
	}
	if items.collSet {
		if err := f.probeCollateral(ctx, items.coll); err != nil {
			return nil, &candidateRejection{"collateral URL", "the endpoint answers", err}, nil
		}
	}
	if items.pccsSet {
		if err := f.probePCCS(ctx, items.pccs); err != nil {
			return nil, &candidateRejection{"PCCS URL", "the endpoint answers", err}, nil
		}
	}
	cand.items = items
	return cand, nil, nil
}

// checkNodeListAddresses verifies the one property of a
// candidate node list the gate checks: the value is a
// well-formed node list — an array of host:port address
// strings, exactly ParseNodeList's rules. Whether the named
// peers are online is not judged here.
func checkNodeListAddresses(raw []byte) error {
	_, err := ParseNodeList(raw)
	return err
}

// cachedLists returns the last known lists, if any. Callers must
// hold f.mu, or accept the small race of reading a pointer that is
// only ever replaced, never mutated.
func (f *FollowingRegistry) cachedLists() *listCache {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cached
}

func (f *FollowingRegistry) storeCachedLists(c *listCache) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cached = c
}

// resolvedEndpoints returns the endpoint set and contract of
// the currently resolved configuration, for a serving read
// under the dual-endpoint selection. ok is false when no
// configuration is resolved or its endpoint value does not
// parse to a non-empty set, in which case the caller reads
// through the active binding exactly as it always has.
func (f *FollowingRegistry) resolvedEndpoints() ([]string, common.Address, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.resolved == nil {
		return nil, common.Address{}, false
	}
	endpoints, err := parseEndpoints(f.resolved.RPC)
	if err != nil || len(endpoints) == 0 {
		return nil, common.Address{}, false
	}
	return endpoints, f.resolved.Contract, true
}

// pairResult is one complete paired read of the measurement
// lists: the node list and the upgrade pairs from one read.
type pairResult struct {
	nodes [][32]byte
	pairs map[[32]byte][32]byte
}

func pairResultsEqual(a, b *pairResult) bool {
	return slices.Equal(a.nodes, b.nodes) && maps.Equal(a.pairs, b.pairs)
}

// readPair reads the node list and the upgrade pairs from one
// contract binding as one pair. The two values are only ever
// used together, and they are only ever cached together: a pair
// assembled from two reads at different times could name a
// combination that never coexisted on-chain.
func readPair(ctx context.Context, reg *EthRegistry) ([][32]byte, map[[32]byte][32]byte, error) {
	nodes, err := reg.NodeMeasurements(ctx)
	if err != nil {
		return nil, nil, err
	}
	pairs, err := reg.UpgradePairs(ctx)
	if err != nil {
		return nil, nil, err
	}
	return nodes, pairs, nil
}

// ReadSnapshot reads the node list and the upgrade pairs from
// ONE resolution: a single ensure (one locked follow of the
// contract chain) and one paired read of the resolved contract,
// so the pair a caller assembles a Snapshot from always
// coexisted. It is the combined read Holder.Refresh prefers.
// When the contract cannot be read, the last complete adopted
// pair (from a successful paired read, an adopted level, or the
// persisted record) is served instead — never a pair assembled
// field by field from different reads.
func (f *FollowingRegistry) ReadSnapshot(ctx context.Context) ([][32]byte, map[[32]byte][32]byte, error) {
	reg, err := f.ensure(ctx)
	if err == nil {
		var nodes [][32]byte
		var pairs map[[32]byte][32]byte
		if endpoints, contract, ok := f.resolvedEndpoints(); ok && len(endpoints) > 1 {
			var pr *pairResult
			pr, err = dualRead(ctx, "measurement lists", endpoints, contract,
				func(ctx context.Context, reg *EthRegistry, endpoint string) (*pairResult, error) {
					n, p, err := readPair(ctx, reg)
					if err != nil {
						return nil, err
					}
					return &pairResult{nodes: n, pairs: p}, nil
				},
				dualOptions[*pairResult]{equal: pairResultsEqual})
			if err != nil && isDualDisagreement(err) {
				// The endpoints disagree about the lists: a
				// data anomaly between them, reported as an
				// error rather than answered from the last
				// adopted pair.
				return nil, nil, err
			}
			if err == nil {
				nodes, pairs = pr.nodes, pr.pairs
			}
		} else {
			nodes, pairs, err = readPair(ctx, reg)
		}
		if err == nil {
			f.storeCachedLists(&listCache{nodes: nodes, pairs: pairs})
			return nodes, pairs, nil
		}
	}
	if c := f.cachedLists(); c != nil {
		return c.nodes, clonePairs(c.pairs), nil
	}
	return nil, nil, err
}

// NodeMeasurements implements Registry. When the contract cannot be
// read, the last known list (from a successful read, or from the
// persisted record) is served instead.
func (f *FollowingRegistry) NodeMeasurements(ctx context.Context) ([][32]byte, error) {
	nodes, _, err := f.ReadSnapshot(ctx)
	return nodes, err
}

// UpgradePairs implements Registry, with the same fallback
// behaviour as NodeMeasurements.
func (f *FollowingRegistry) UpgradePairs(ctx context.Context) (map[[32]byte][32]byte, error) {
	_, pairs, err := f.ReadSnapshot(ctx)
	return pairs, err
}

// LoginKey returns the public-key login registration recorded
// under pubKeyHash in the contract this follower currently
// follows, read live through the same channel as every other
// contract fact: the active contract binding ensure maintains,
// following migration exactly as the measurement reads do.
// Unlike the measurement lists there is no cached fallback: a
// login registration is an authentication fact, judged at login
// time, and a read that cannot reach the contract fails the
// lookup rather than answering from a stale record — a removed
// key must stop authenticating when its removal is read, and
// must never authenticate on the strength of a copy the contract
// can no longer confirm.
// loginKeyResult is one complete login key read: the
// registration's key type, its key-negotiation types, and
// whether a registration stands under the hash at all.
type loginKeyResult struct {
	keyType  string
	kemTypes []string
	found    bool
}

func loginKeyResultsEqual(a, b *loginKeyResult) bool {
	return a.keyType == b.keyType && a.found == b.found && slices.Equal(a.kemTypes, b.kemTypes)
}

func (f *FollowingRegistry) LoginKey(ctx context.Context, pubKeyHash [32]byte) (keyType string, kemTypes []string, found bool, err error) {
	reg, err := f.ensure(ctx)
	if err != nil {
		return "", nil, false, err
	}
	if endpoints, contract, ok := f.resolvedEndpoints(); ok && len(endpoints) > 1 {
		r, err := dualRead(ctx, "login key", endpoints, contract,
			func(ctx context.Context, reg *EthRegistry, endpoint string) (*loginKeyResult, error) {
				keyType, kemTypes, found, err := reg.LoginKey(ctx, pubKeyHash)
				if err != nil {
					return nil, err
				}
				return &loginKeyResult{keyType: keyType, kemTypes: kemTypes, found: found}, nil
			},
			dualOptions[*loginKeyResult]{equal: loginKeyResultsEqual})
		if err != nil {
			return "", nil, false, err
		}
		return r.keyType, r.kemTypes, r.found, nil
	}
	return reg.LoginKey(ctx, pubKeyHash)
}

// MarshalResolved serialises a ResolvedConfig for storage.
func MarshalResolved(c ResolvedConfig) (string, error) {
	b, err := json.Marshal(c)
	return string(b), err
}

// UnmarshalResolved parses a stored ResolvedConfig.
func UnmarshalResolved(s string) (*ResolvedConfig, error) {
	var c ResolvedConfig
	if err := json.Unmarshal([]byte(s), &c); err != nil {
		return nil, err
	}
	return &c, nil
}

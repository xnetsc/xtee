// Package cabundle maintains the node's TLS root bundle: the
// merge of the deployment's pristine local bundle and the
// bundle the registry contract publishes, written as one file
// at the system CA location inside the enclave.
//
// The layout inside the enclave is fixed by the node manifests:
//
//   - the pristine local bundle ships in the manifest's
//     trusted files at a renamed path no TLS library searches
//     (Manager.LocalPath). It is a merge source, never a root
//     store anything reads directly: measured, and reachable
//     only under its renamed name.
//   - the system CA directory (/etc/ssl/certs in the delivered
//     manifests) is a dedicated directory on the node's
//     encrypted data volume, mounted over the image's own CA
//     directory. What a program reading the standard CA path
//     sees is this directory's content, never the image's real
//     CA directory. The volume is encrypted and authenticated,
//     so only code inside the enclave can write it and a host
//     modification is detected, never silently served.
//
// The manager writes exactly two files into that directory:
// the merged bundle at the bundle file name the system stacks
// read (ca-certificates.crt), and a small record naming the
// SHA-256 of the contract bundle the merged file was built
// from. The contract bundle is adopted only after its SHA-256
// is verified against the hash the contract carries (the
// caller reads the pair from the adopted configuration and
// hands it to Sync): a failed fetch or verification changes
// nothing on disk and keeps the previously adopted set. A
// later contract bundle whose hash differs from the record
// re-runs the merge from the two pristine sources — the local
// bundle as shipped and the contract bundle in its standalone
// form — so the merged file is always a function of exactly
// those two inputs, deduplicated by certificate.
//
// The contract half never enters any manifest or trusted
// file: changing it changes no measurement. The local half
// stays measured, as the floor that never changes.
package cabundle

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// BundleFileName is the file name of the merged bundle inside
// the CA directory: the name the system TLS stacks read at the
// standard CA location.
const BundleFileName = "ca-certificates.crt"

// RecordFileName is the file name of the merge record inside
// the CA directory, beside the merged bundle.
const RecordFileName = ".ratls-ca-merged.json"

// DefaultDir is the CA directory of the delivered node
// manifests: the system CA location itself.
const DefaultDir = "/etc/ssl/certs"

// record is the merge record persisted beside the merged
// bundle: which contract bundle (by SHA-256) the merged file
// was built from, and how many distinct roots it carries. An
// empty ContractHash means the merged file was built from the
// local bundle alone.
type record struct {
	ContractHash string `json:"contractHash"`
	MergedRoots  int    `json:"mergedRoots"`
}

// Manager owns one CA directory: it holds the pristine local
// bundle's parsed roots, the currently adopted contract
// bundle, the merged pool the framework's own TLS clients use,
// and the merge state on disk. The zero value is not usable;
// construct with New.
type Manager struct {
	// Dir is the CA directory the merged bundle and the record
	// are written into (the encrypted directory mounted at the
	// system CA location).
	Dir string
	// LocalPath is the renamed path of the pristine local
	// bundle, the measured merge source.
	LocalPath string
	// Fetch retrieves a contract bundle by URL. Nil uses
	// DefaultFetch, which verifies TLS against the local
	// bundle alone: the fetch's integrity gate is the contract
	// hash check that follows it, and its transport trust is
	// never widened past the local roots.
	Fetch func(ctx context.Context, url string) ([]byte, error)

	localPEM   []byte
	localRoots []rootCert

	mu       sync.Mutex
	pool     atomic.Pointer[x509.CertPool]
	target   string // the contract hash the disk state is synced to ("" = local only)
	targetOK bool   // whether any Sync has completed
	gen      uint64 // successful merges so far; dynamicTransport keys rebuilds on it
}

// rootCert is one parsed certificate of a bundle, with the
// fingerprint the merge deduplicates by.
type rootCert struct {
	cert        *x509.Certificate
	der         []byte
	fingerprint [32]byte
	pem         []byte
}

// ParseBundle parses a PEM bundle into its certificates, in
// file order. Non-certificate blocks are skipped; a bundle
// with no certificates is an error.
func ParseBundle(pemBytes []byte) ([]rootCert, error) {
	var out []rootCert
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse CA bundle: a certificate block does not parse: %w", err)
		}
		out = append(out, rootCert{
			cert:        cert,
			der:         block.Bytes,
			fingerprint: sha256.Sum256(block.Bytes),
			pem:         pem.EncodeToMemory(block),
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("parse CA bundle: no certificates found")
	}
	return out, nil
}

// MergeRoots merges two parsed bundles into one root list,
// deduplicated by certificate fingerprint: a root present in
// both inputs, or repeated inside one, appears exactly once.
// Order is the first input's order, then the second input's
// new roots in their order.
func MergeRoots(a, b []rootCert) []rootCert {
	seen := make(map[[32]byte]bool, len(a)+len(b))
	out := make([]rootCert, 0, len(a)+len(b))
	for _, list := range [][]rootCert{a, b} {
		for _, r := range list {
			if seen[r.fingerprint] {
				continue
			}
			seen[r.fingerprint] = true
			out = append(out, r)
		}
	}
	return out
}

// RootsPEM renders a root list as one PEM bundle.
func RootsPEM(roots []rootCert) []byte {
	var out []byte
	for _, r := range roots {
		out = append(out, r.pem...)
	}
	return out
}

// PoolOf builds a certificate pool from a root list.
func PoolOf(roots []rootCert) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, r := range roots {
		pool.AddCert(r.cert)
	}
	return pool
}

// New reads the pristine local bundle and prepares a manager
// for one CA directory. It writes nothing: the first Sync
// performs the startup merge the design specifies (and finds
// the directory already merged when a previous run left it
// so).
func New(dir, localPath string) (*Manager, error) {
	localPEM, err := os.ReadFile(localPath)
	if err != nil {
		return nil, fmt.Errorf("read the protected local CA bundle %s: %w", localPath, err)
	}
	roots, err := ParseBundle(localPEM)
	if err != nil {
		return nil, fmt.Errorf("the protected local CA bundle %s: %w", localPath, err)
	}
	m := &Manager{Dir: dir, LocalPath: localPath, localPEM: localPEM, localRoots: roots}
	m.pool.Store(PoolOf(roots))
	return m, nil
}

// DefaultFetch retrieves a bundle over HTTPS, verifying the
// server against the given pool only.
func fetchWithPool(pool *x509.CertPool) func(ctx context.Context, url string) ([]byte, error) {
	return func(ctx context.Context, url string) ([]byte, error) {
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
		client := &http.Client{Timeout: 30 * time.Second, Transport: tr}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("fetch CA bundle %s: status %s", url, resp.Status)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	}
}

func (m *Manager) fetch(ctx context.Context, url string) ([]byte, error) {
	if m.Fetch != nil {
		return m.Fetch(ctx, url)
	}
	return fetchWithPool(PoolOf(m.localRoots))(ctx, url)
}

// writeMerged writes a merged root list and its record into
// the CA directory, each through a same-directory rename.
func (m *Manager) writeMerged(merged []rootCert, contractHash string) error {
	if err := os.MkdirAll(m.Dir, 0o755); err != nil {
		return fmt.Errorf("create the CA directory: %w", err)
	}
	if err := writeFileAtomic(m.MergedPath(), RootsPEM(merged), 0o644); err != nil {
		return fmt.Errorf("write the merged CA bundle: %w", err)
	}
	rec := record{ContractHash: contractHash, MergedRoots: len(merged)}
	recBytes, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(m.RecordPath(), recBytes, 0o644); err != nil {
		return fmt.Errorf("write the CA merge record: %w", err)
	}
	return nil
}

// MergedPath returns the path of the merged bundle file.
func (m *Manager) MergedPath() string { return filepath.Join(m.Dir, BundleFileName) }

// RecordPath returns the path of the merge record file.
func (m *Manager) RecordPath() string { return filepath.Join(m.Dir, RecordFileName) }

// Pool returns the certificate pool of the merged set in
// force: the local bundle alone until a contract bundle has
// been merged in, the union afterwards. It is rebuilt on every
// successful merge, so a caller that takes the pool per use
// always verifies against the current set.
func (m *Manager) Pool() *x509.CertPool { return m.pool.Load() }

// HTTPClient returns an HTTP client whose TLS verification
// follows the merged set in force, including across
// re-merges: its transport rebuilds whenever the pool changes,
// so a long-lived client never pins the set it started with.
func (m *Manager) HTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &dynamicTransport{m: m}}
}

// dynamicTransport is an http.RoundTripper that delegates to a
// transport built from the manager's current pool, rebuilt
// when the pool's generation changes.
type dynamicTransport struct {
	m   *Manager
	mu  sync.Mutex
	gen uint64
	tr  *http.Transport
}

func (t *dynamicTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	m := t.m
	m.mu.Lock()
	gen := m.gen
	m.mu.Unlock()
	t.mu.Lock()
	if t.tr == nil || t.gen != gen {
		if t.tr != nil {
			t.tr.CloseIdleConnections()
		}
		base := http.DefaultTransport.(*http.Transport).Clone()
		base.TLSClientConfig = &tls.Config{RootCAs: m.Pool()}
		t.tr, t.gen = base, gen
	}
	tr := t.tr
	t.mu.Unlock()
	return tr.RoundTrip(req)
}

// writeFileAtomic writes data to path through a temporary file
// in the same directory and a rename, so a reader never sees a
// partial file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// readRecord reads the merge record, reporting whether a
// usable record exists.
func (m *Manager) readRecord() (record, bool) {
	b, err := os.ReadFile(m.RecordPath())
	if err != nil {
		return record{}, false
	}
	var rec record
	if err := json.Unmarshal(b, &rec); err != nil {
		return record{}, false
	}
	return rec, true
}

// Sync brings the CA directory to the state the given
// contract configuration names, and reports whether the merged
// set changed.
//
// url and hash are the adopted configuration's contract bundle
// location and the SHA-256 of its standalone bytes; present is
// false when the adopted configuration carries no contract
// bundle, in which case the target state is the local bundle
// alone.
//
// The state machine follows the design exactly:
//   - when the merged file is absent, or the record does not
//     name the target hash, the merge runs from the two
//     pristine sources and file and record are rewritten;
//   - when the record already names the target hash and the
//     merged file is present, nothing is fetched and nothing
//     is written;
//   - a fetch failure, a hash mismatch, or an unparseable
//     bundle is an error: a previously adopted set stays in
//     force, on disk and in the pool, and nothing changes.
//     With no merged file yet (the first startup) the local
//     bundle alone is merged and written instead, so the
//     standard CA path serves the local floor while the
//     contract half is unreachable; the error stands and the
//     next sync retries the adoption.
func (m *Manager) Sync(ctx context.Context, url string, hash [32]byte, present bool) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	target := ""
	if present {
		target = hex.EncodeToString(hash[:])
	}
	if m.targetOK && m.target == target {
		if _, err := os.Stat(m.MergedPath()); err == nil {
			return false, nil
		}
	}
	if rec, ok := m.readRecord(); ok && rec.ContractHash == target {
		if _, err := os.Stat(m.MergedPath()); err == nil {
			// The disk already holds exactly the target state
			// (a previous run merged it): adopt it as the pool
			// without fetching or rewriting.
			merged, err := os.ReadFile(m.MergedPath())
			if err != nil {
				return false, fmt.Errorf("read the merged CA bundle: %w", err)
			}
			roots, err := ParseBundle(merged)
			if err != nil {
				return false, fmt.Errorf("the merged CA bundle on disk: %w", err)
			}
			m.pool.Store(PoolOf(roots))
			m.target, m.targetOK = target, true
			m.gen++
			return false, nil
		}
	}

	var contractRoots []rootCert
	if present {
		raw, err := m.fetch(ctx, url)
		if err == nil && sha256.Sum256(raw) != hash {
			err = fmt.Errorf("the bundle served at %s hashes to %x, the contract carries %x", url, sha256.Sum256(raw), hash)
		}
		if err == nil {
			contractRoots, err = ParseBundle(raw)
		}
		if err != nil {
			// The adoption failed. A merged file already on
			// disk is a previously adopted set in force: it
			// stays, untouched, and so does the pool. With no
			// merged file yet (the first startup), the local
			// floor is written instead, so the standard CA
			// path serves the local set while the contract
			// half is unreachable; the adoption itself is
			// still reported as failed and retried by the
			// caller's next sync.
			if _, serr := os.Stat(m.MergedPath()); serr == nil {
				return false, fmt.Errorf("adopt contract CA bundle: %w; keeping the previously adopted set", err)
			}
			if werr := m.writeMerged(m.localRoots, ""); werr != nil {
				return false, fmt.Errorf("adopt contract CA bundle: %w (and writing the local-only merged bundle failed: %v)", err, werr)
			}
			m.pool.Store(PoolOf(m.localRoots))
			m.gen++
			return false, fmt.Errorf("adopt contract CA bundle: %w; the local bundle alone is in force until a sync adopts the contract bundle", err)
		}
	}

	merged := MergeRoots(m.localRoots, contractRoots)
	if err := m.writeMerged(merged, target); err != nil {
		return false, err
	}
	changed := !(m.targetOK && m.target == target)
	m.pool.Store(PoolOf(merged))
	m.target, m.targetOK = target, true
	m.gen++
	if present {
		log.Printf("CA bundle: merged set updated: %d local roots and %d contract roots make %d distinct roots; contract bundle sha256 %s", len(m.localRoots), len(contractRoots), len(merged), target)
	} else {
		log.Printf("CA bundle: merged set updated: %d local roots, no contract bundle in force", len(merged))
	}
	return changed, nil
}

package ratls

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// PeerPolicy decides, from a verified peer measurement, whether the
// peer is accepted. It is consulted only after the peer's quote has
// been fully verified and bound to the peer's handshake key.
type PeerPolicy func(measurement [32]byte) error

// Verifier verifies RA-TLS peer certificates.
type Verifier struct {
	// AnchorHook is the anchor-acceptance seam of chain
	// verification. Every certificate chain verification in this
	// package (a quote's PCK chain, a collateral document's
	// issuer chain) anchors at the embedded Intel SGX Root CA:
	// the chain's root must be that root, judged at one place
	// (verifyAnchored). When AnchorHook is set, it returns one
	// additional root certificate that the anchor judgement
	// treats as the Intel anchor. It exists for the software
	// quote authority used when no SGX hardware is present
	// (ratlsboot installs it from the software node configuration,
	// and only then), and it is the only substitution in
	// verification: parsing, signature verification, report-data
	// binding, attribute checks and collateral evaluation do not
	// depend on it.
	AnchorHook func() *x509.Certificate
	// ExpectedConfigID, when set and returning true, requires the
	// peer's certificate to carry the same configuration identity:
	// both sides must have resolved the same configuration from the
	// contract (the highest trust anchor) before they may connect.
	// A peer carrying no configuration identity, or a different
	// one, is rejected: there is no relaxation for a peer that has
	// not adopted a configuration yet, on any listener.
	ExpectedConfigID func() ([32]byte, bool)
	// CertExpectation, when set and returning true, supplies the
	// certificate expectation the peer's identity certificate is
	// verified against in addition to the quote: the cluster's
	// signing key, and the certificate information the contract
	// records for it (see CertExpectation). While it is in force
	// the certificate checks follow the expectation's state; the
	// quote checks are unchanged in every state — a certificate
	// that satisfies the expectation with a bad quote is refused,
	// and a certificate with a good quote that fails the
	// expectation is refused. When the hook is unset, or returns
	// false, the legacy certificate rules apply entire (an
	// ML-DSA-65 self-signed identity, nothing else).
	CertExpectation func() (CertExpectation, bool)
	// Collateral supplies DCAP collateral (TCB info and QE
	// identity) from the configured PCS endpoint. It is required:
	// collateral is fetched and evaluated on every verification,
	// and a verifier without a provider fails every quote. See
	// checkCollateral.
	Collateral CollateralProvider
	// Policy, when set and returning true, supplies the TCB policy
	// for collateral evaluation. When it is unset, or returns
	// false, DefaultTCBPolicy applies.
	Policy func() (TCBPolicy, bool)
	// Now, when set, supplies the time at which certificate
	// validity is judged (the PCK chain inside the quote and the
	// collateral issuer chains). The services set it to the
	// coordinated clock, so validity judgements follow coordinated
	// time, not the system wall clock. When unset, time.Now is
	// used.
	Now func() time.Time
}

// effectivePolicy returns the TCB policy a verification is
// judged against: the Policy hook's policy when it supplies
// one, DefaultTCBPolicy otherwise.
func (v *Verifier) effectivePolicy() TCBPolicy {
	if v.Policy != nil {
		if p, ok := v.Policy(); ok {
			return p
		}
	}
	return DefaultTCBPolicy()
}

// now returns the time for validity judgements: Now when set, the
// system wall clock otherwise.
func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// errChainNotAnchored reports a certificate chain whose root is
// not the Intel SGX Root CA (nor the anchor hook's root, when a
// hook is installed).
var errChainNotAnchored = errors.New("ratls: certificate chain does not anchor at the Intel SGX Root CA")

// chainRoots returns the root pool chain building runs against:
// the embedded Intel SGX Root CA, plus the anchor hook's root
// when a hook is installed. Membership in this pool only lets a
// chain be built; acceptance is decided by judgeAnchor.
func (v *Verifier) chainRoots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(intelRootCert())
	if v.AnchorHook != nil {
		if extra := v.AnchorHook(); extra != nil {
			pool.AddCert(extra)
		}
	}
	return pool
}

// judgeAnchor applies the anchor judgement to one verified chain:
// the chain's root must be the embedded Intel SGX Root CA, or the
// anchor hook's root when a hook is installed. This is the single
// place where chain anchoring is decided.
func (v *Verifier) judgeAnchor(chain []*x509.Certificate) error {
	root := chain[len(chain)-1]
	if root.Equal(intelRootCert()) {
		return nil
	}
	if v.AnchorHook != nil {
		if extra := v.AnchorHook(); extra != nil && root.Equal(extra) {
			return nil
		}
	}
	return errChainNotAnchored
}

// verifyAnchored verifies leaf against intermediates and applies
// the anchor judgement to the verified chain. Every certificate
// chain verification in this package goes through it.
func (v *Verifier) verifyAnchored(leaf *x509.Certificate, intermediates *x509.CertPool, at time.Time) ([]*x509.Certificate, error) {
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         v.chainRoots(),
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime:   at,
	})
	if err != nil {
		var uaErr x509.UnknownAuthorityError
		if errors.As(err, &uaErr) {
			return nil, fmt.Errorf("%w (chain building failed: %v)", errChainNotAnchored, err)
		}
		return nil, err
	}
	if err := v.judgeAnchor(chains[0]); err != nil {
		return nil, err
	}
	return chains[0], nil
}

// CertExpectation is the certificate expectation a peer's
// identity certificate is verified against when the
// Verifier's CertExpectation hook supplies one: the
// cluster's signing key, and the certificate information
// the contract records for that key.
//
// The expectation is in one of the generation side's two
// key states (see KeyBasis). In the un-certified state
// (Recorded nil) the expected certificate is the leaf
// alone, self-signed under the key. In the certified state
// the expected presentation is the leaf followed by the
// recorded bundle byte-for-byte: ChainDER holds the
// recorded certificate first and the chain toward its root
// after it, the root last when the record carries one
// (the root is optional in the record; when one is
// recorded, the presented chain's top must be that root —
// the root comparison — and when none is recorded there
// is no root condition). The judgement is a trace to this
// record, not path validation: no verifier-side root is
// consulted, because the contract's record is the trust
// anchor (user rulings, 2027-01-02: the app pre-trusts no
// CA root; the contract's certificate information is the
// sole anchor; an app-side copy of the record is a cache,
// never the authority).
type CertExpectation struct {
	// PublicKey is the expected identity key: the cluster's
	// signing key. A presented leaf keyed with anything else
	// is refused.
	PublicKey crypto.PublicKey
	// Recorded is the certificate the contract records for
	// the key, or nil in the un-certified state.
	Recorded *x509.Certificate
	// ChainDER is the recorded bundle in DER, in presented
	// order: the recorded certificate first, then the
	// chain toward the root, the root last when present.
	// Empty in the un-certified state.
	ChainDER [][]byte
}

// certExpectation returns the expectation in force, if
// any: the hook's value, with the recorded certificate
// dropped when it is not in force for the expectation's
// key at the verifier's clock (expired, or issued for a
// different key — see RecordedCertInForce), so an out-of-
// force record judges exactly as the un-certified state
// does, the state the generation side is in under the same
// record: a peer presenting the certified chain under an
// expired record then fails the chain trace, and a peer
// presenting the un-certified leaf is judged as one.
func (v *Verifier) certExpectation() (CertExpectation, bool) {
	if v.CertExpectation == nil {
		return CertExpectation{}, false
	}
	exp, ok := v.CertExpectation()
	if !ok || exp.PublicKey == nil {
		return CertExpectation{}, false
	}
	if exp.Recorded != nil && !RecordedCertInForce(exp.Recorded, exp.PublicKey, v.now()) {
		exp.Recorded = nil
		exp.ChainDER = nil
	}
	return exp, true
}

// verifyRole names which side of a connection a
// verification serves. The roles share the quote checks and
// the measurement policy; they differ only in the
// certificate-expectation checks, because the two sides
// stand in different relations to the cluster key (see
// Item 6 of the design filing in the round record): the
// dialing side holds the adopted expectation and judges
// strictly by it, while the accepting side must also admit
// the pre-key form, since the cluster key is replicated
// state a node reads only after it has joined — a hard
// key equality on the accepting side would make every
// later formation join impossible.
type verifyRole int

const (
	roleClient verifyRole = iota
	roleServer
)

// VerifyPeerCertificate is a tls.Config verification callback for
// the dialing (client) role. It replaces CA-chain verification:
// trust comes from the quote inside the certificate, not from the
// certificate's issuer. It verifies, in order:
//
//  1. the certificate satisfies the certificate expectation in
//     force (see CertExpectation) — or, with none in force, the
//     legacy rule: an ML-DSA-65 key — and the certificate is
//     inside its validity window at the verifier's clock;
//  2. the certificate is signed with the key it is judged
//     under (its own key, which in the certified state is also
//     the recorded certificate's key);
//  3. the certificate carries a quote;
//  4. the quote's signature chain verifies and anchors at the
//     Intel SGX Root CA;
//  5. the enclave attributes in the quote's report body are
//     acceptable (initialized, 64-bit, not a debug enclave);
//  6. the quote's report data binds the certificate's public key;
//  7. the DCAP collateral evaluation passes (the documents are
//     fetched from the configured PCS endpoint and evaluated in
//     full);
//  8. the policy accepts the quote's measurement.
func (v *Verifier) VerifyPeerCertificate(policy PeerPolicy) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		_, err := v.verifyRawCerts(rawCerts, policy, roleClient)
		return err
	}
}

// verifyPeerCertificateServer is the accepting (server)
// role's callback: the same verification as
// VerifyPeerCertificate under the server role's
// certificate-expectation rules.
func (v *Verifier) verifyPeerCertificateServer(policy PeerPolicy) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		_, err := v.verifyRawCerts(rawCerts, policy, roleServer)
		return err
	}
}

// VerifyRawCerts verifies a peer's raw certificate chain under
// the client role and returns the peer's verified measurement.
func (v *Verifier) VerifyRawCerts(rawCerts [][]byte, policy PeerPolicy) ([32]byte, error) {
	return v.verifyRawCerts(rawCerts, policy, roleClient)
}

func (v *Verifier) verifyRawCerts(rawCerts [][]byte, policy PeerPolicy, role verifyRole) ([32]byte, error) {
	var zero [32]byte
	if len(rawCerts) == 0 {
		return zero, errors.New("ratls: peer presented no certificate")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return zero, fmt.Errorf("ratls: parse peer certificate: %w", err)
	}
	m, err := v.verifyLeaf(leaf, role)
	if err != nil {
		return zero, err
	}
	if err := v.verifyChain(rawCerts, role); err != nil {
		return zero, err
	}
	if policy != nil {
		if err := policy(m); err != nil {
			return zero, err
		}
	}
	return m, nil
}

// verifyChain applies the client role's chain trace: the
// presented certificates after the leaf must be the
// expectation's recorded bundle byte-for-byte, in order.
// In the un-certified state the presentation is the leaf
// alone. In the certified state the trace is what makes
// the recorded CA root the presented chain's root: the
// last recorded certificate is the root when the bundle
// carries one (a self-signed top), and a presented chain
// topping out at any other root does not byte-match the
// record and is refused. The server role applies no chain
// condition (see verifyRole), and with no expectation in
// force there is no chain condition in either role.
func (v *Verifier) verifyChain(rawCerts [][]byte, role verifyRole) error {
	if role != roleClient {
		return nil
	}
	exp, inForce := v.certExpectation()
	if !inForce {
		return nil
	}
	presented := rawCerts[1:]
	if len(presented) != len(exp.ChainDER) {
		return fmt.Errorf("ratls: peer presented %d certificates behind its identity certificate, the contract record expects %d", len(presented), len(exp.ChainDER))
	}
	for i, want := range exp.ChainDER {
		if !bytes.Equal(presented[i], want) {
			return fmt.Errorf("ratls: presented certificate %d does not match the contract's recorded certificate information", i+1)
		}
	}
	return nil
}

// VerifyLeaf verifies one parsed RA-TLS certificate and returns its
// measurement. It judges the leaf under the accepting side's
// rules (see verifyRole): it is the path the paths that hold a
// terminated connection's leaf take (MeasurementFromCert), where
// no presented chain survives to trace.
func (v *Verifier) VerifyLeaf(leaf *x509.Certificate) ([32]byte, error) {
	return v.verifyLeaf(leaf, roleServer)
}

func (v *Verifier) verifyLeaf(leaf *x509.Certificate, role verifyRole) ([32]byte, error) {
	var zero [32]byte
	exp, expectationInForce := v.certExpectation()
	now := v.now()
	if expectationInForce {
		// The certificate is judged against the cluster key
		// the contract-side expectation names: a leaf keyed
		// with anything else is not the cluster's node,
		// whatever its quote says.
		leafDER, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
		if err != nil {
			return zero, fmt.Errorf("ratls: marshal peer public key: %w", err)
		}
		expDER, err := x509.MarshalPKIXPublicKey(exp.PublicKey)
		if err != nil {
			return zero, fmt.Errorf("ratls: marshal expected public key: %w", err)
		}
		if !bytes.Equal(leafDER, expDER) {
			// The accepting side admits one further form:
			// the pre-key form, an ephemeral ML-DSA-65
			// identity, under the quote checks and the
			// measurement policy below — the form a node
			// that has not yet adopted the cluster key
			// presents, without which no node could ever
			// join once a key stands. The dialing side
			// admits nothing but the expected key.
			admitted := role == roleServer &&
				isMLDSA65IdentityKey(leaf) &&
				leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
			if !admitted {
				return zero, errors.New("ratls: identity certificate key does not match the cluster key the contract-side expectation names")
			}
			if err := v.verifyLeafWindowAndQuote(leaf, now); err != nil {
				return zero, err
			}
			return v.finishLeafChecks(leaf)
		}
	} else {
		// The identity key is post-quantum by the system's own choice:
		// an identity bound by a valid quote but keyed with a classical
		// algorithm is not an identity of this system, however valid
		// its quote is.
		if !isMLDSA65IdentityKey(leaf) {
			return zero, fmt.Errorf("ratls: identity key is %T with signature algorithm %v, not ML-DSA-65", leaf.PublicKey, leaf.SignatureAlgorithm)
		}
	}
	// The certificate's validity window is judged against the
	// verifier's clock, like every other validity judgement: a
	// certificate outside its window proves nothing, so a leaked
	// identity key does not impersonate its measurement forever.
	if now.Before(leaf.NotBefore) {
		return zero, fmt.Errorf("ratls: identity certificate is not valid before %s", leaf.NotBefore)
	}
	if now.After(leaf.NotAfter) {
		return zero, fmt.Errorf("ratls: identity certificate expired at %s", leaf.NotAfter)
	}
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		return zero, fmt.Errorf("ratls: certificate is not signed with its own key: %w", err)
	}
	return v.finishLeafChecks(leaf)
}

// isMLDSA65IdentityKey reports whether a certificate's key
// and signature algorithm are the pre-key form's: an
// ML-DSA-65 key signing with ML-DSA-65.
func isMLDSA65IdentityKey(leaf *x509.Certificate) bool {
	_, ok := leaf.PublicKey.(*mldsa.PublicKey)
	return ok && leaf.SignatureAlgorithm == x509.MLDSA65
}

// verifyLeafWindowAndQuote runs the validity-window check
// for the server role's admitted pre-key form; the quote
// checks themselves are finishLeafChecks, shared by every
// admitted form.
func (v *Verifier) verifyLeafWindowAndQuote(leaf *x509.Certificate, now time.Time) error {
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("ratls: identity certificate is not valid before %s", leaf.NotBefore)
	}
	if now.After(leaf.NotAfter) {
		return fmt.Errorf("ratls: identity certificate expired at %s", leaf.NotAfter)
	}
	return nil
}

// finishLeafChecks runs the checks every admitted identity
// form shares once its certificate-side checks have passed:
// the quote's chain and anchor, the enclave attributes, the
// report-data binding, the collateral evaluation and the
// configuration identity. Attestation is required in every
// state and both roles: nothing here is skippable by a
// certificate that satisfies an expectation.
func (v *Verifier) finishLeafChecks(leaf *x509.Certificate) ([32]byte, error) {
	var zero [32]byte
	quoteRaw, ok := ExtractQuote(leaf)
	if !ok {
		return zero, errors.New("ratls: certificate carries no quote")
	}
	pckLeaf, pckChain, err := v.verifyQuoteChainFull(quoteRaw)
	if err != nil {
		return zero, fmt.Errorf("ratls: quote verification failed: %w", err)
	}
	q, err := ParseQuote(quoteRaw)
	if err != nil {
		return zero, err
	}
	if err := checkEnclaveAttributes(q.Attributes, v.effectivePolicy().AllowDebug); err != nil {
		return zero, err
	}
	rd, err := ReportDataForKey(leaf.PublicKey)
	if err != nil {
		return zero, err
	}
	if q.ReportData != rd {
		return zero, errors.New("ratls: quote report data does not bind certificate key")
	}
	if err := v.checkCollateral(q, pckLeaf, pckChain); err != nil {
		return zero, err
	}
	if v.ExpectedConfigID != nil {
		if want, ok := v.ExpectedConfigID(); ok {
			got, present := ExtractConfigID(leaf)
			if !present {
				return zero, errors.New("ratls: peer certificate carries no configuration identity")
			} else if got != want {
				return zero, errors.New("ratls: peer configuration identity does not match this node's")
			}
		}
	}
	return q.MRENCLAVE, nil
}

// VerifyQuote verifies one bare DCAP quote end to end, with no
// certificate carrier, and returns it parsed: the quote's
// signature chain verifies and anchors at the Intel SGX Root CA,
// the enclave attributes are acceptable, and the DCAP collateral
// evaluation passes. These are the same checks VerifyLeaf runs
// on the quote a certificate carries, minus the certificate's
// own checks and the report-data binding to a certificate key:
// a bare quote's report data binds whatever its issuer put
// there, and judging it (and the measurement) against the
// caller's expectations is the caller's step.
func (v *Verifier) VerifyQuote(raw []byte) (*Quote, error) {
	pckLeaf, pckChain, err := v.verifyQuoteChainFull(raw)
	if err != nil {
		return nil, fmt.Errorf("ratls: quote verification failed: %w", err)
	}
	q, err := ParseQuote(raw)
	if err != nil {
		return nil, err
	}
	if err := checkEnclaveAttributes(q.Attributes, v.effectivePolicy().AllowDebug); err != nil {
		return nil, err
	}
	if err := v.checkCollateral(q, pckLeaf, pckChain); err != nil {
		return nil, err
	}
	return q, nil
}

// MeasurementFromCert extracts and verifies the measurement of an
// RA-TLS certificate. Used where the TLS stack has already terminated
// (for example, an HTTP handler reading the request's TLS state).
func (v *Verifier) MeasurementFromCert(leaf *x509.Certificate) ([32]byte, error) {
	return v.VerifyLeaf(leaf)
}

// pqGroups is the TLS key-agreement configuration: only the
// hybrid post-quantum group. Key agreement itself is performed by
// the TLS library; this configuration states that no classical
// group is acceptable, so a peer that cannot do the hybrid group
// cannot complete a handshake at all.
var pqGroups = []tls.CurveID{
	tls.X25519MLKEM768,
}

// ServerConfig returns the server side TLS configuration for an
// identity: the identity certificate is served, and every connecting
// peer must present an RA-TLS certificate accepted by policy.
func (v *Verifier) ServerConfig(id *Identity, policy PeerPolicy) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{id.Certificate},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return &id.Certificate, nil
		},
		ClientAuth:            tls.RequireAnyClientCert,
		InsecureSkipVerify:    false, // unused on the server side
		VerifyPeerCertificate: v.verifyPeerCertificateServer(policy),
		CurvePreferences:      pqGroups,
		MinVersion:            tls.VersionTLS13,
	}
}

// ServerConfigDynamic is ServerConfig with the identity taken from
// get on every handshake, so the identity can be rotated (for
// example when the resolved configuration changes) without
// rebuilding listeners.
func (v *Verifier) ServerConfigDynamic(get func() *Identity, policy PeerPolicy) *tls.Config {
	cfg := v.ServerConfig(&Identity{}, policy)
	cfg.Certificates = nil
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		id := get()
		if id == nil {
			return nil, errors.New("ratls: no identity")
		}
		return &id.Certificate, nil
	}
	return cfg
}

// ClientConfigDynamic is ClientConfig with the identity taken from
// get on every handshake.
func (v *Verifier) ClientConfigDynamic(get func() *Identity, policy PeerPolicy) *tls.Config {
	cfg := v.ClientConfig(&Identity{}, policy)
	cfg.Certificates = nil
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		id := get()
		if id == nil {
			return nil, errors.New("ratls: no identity")
		}
		return &id.Certificate, nil
	}
	return cfg
}

// ClientConfig returns the client side TLS configuration for an
// identity: the identity certificate is presented, and the server's
// RA-TLS certificate must be accepted by policy.
func (v *Verifier) ClientConfig(id *Identity, policy PeerPolicy) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{id.Certificate},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &id.Certificate, nil
		},
		InsecureSkipVerify:    true, // verification is done by VerifyPeerCertificate, quote-based
		VerifyPeerCertificate: v.VerifyPeerCertificate(policy),
		CurvePreferences:      pqGroups,
		MinVersion:            tls.VersionTLS13,
	}
}

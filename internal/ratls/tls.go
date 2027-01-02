package ratls

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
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
	// AdmitPreKeyPeer, when true, extends the pre-key
	// admission (see verifyLeaf) to the dialing side:
	// this verifier serves the cluster transport, whose
	// leader must be able to dial a member that has not
	// yet received the cluster key, because replication
	// is what carries the key to it and the dial is how
	// replication flows; a dialing side that admitted
	// nothing but the expected key would leave the
	// joined member unserved forever. Verifiers serving
	// clients leave it false, and their dialing side
	// admits nothing but the expected key. The admission
	// never relaxes the quote checks or the measurement
	// policy, in either role.
	AdmitPreKeyPeer bool
	// OnServed, when set, is called with the fingerprint of
	// the recorded certificate this process's identity chain
	// was anchored at (zero when the identity carried no
	// recorded certificate) each time a TLS handshake
	// presenting that identity completes its verification
	// phase without error, on either side of the connection:
	// on a dialed connection the peer accepted this node's
	// presentation, and on an accepted connection the client
	// completed against it. A handshake that errors anywhere
	// in its process never reaches the call (user ruling,
	// 2027-01-02: a service that errors in its process does
	// not count). It is the certificate alternation's
	// served-event observation (see internal/ratlsboot); the
	// callback is observational and cannot affect the
	// handshake.
	OnServed func(anchorFP [32]byte)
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
// the contract records for it.
//
// The record is a set of pairs keyed by certificate
// fingerprint (see IssuerCertPair): the information of a
// CA-issued certificate for the key, together with its
// root's information, several pairs coexisting. The
// expectation is in the certified state while the set
// carries a pair in force for the key: the expected
// presentation is then the leaf followed by a certificate
// whose fingerprint keys an in-force pair, the presented
// certificates above it linking by signature up to the
// top, and the top being that pair's root when the pair
// carries root information — the root comparison (the
// root is optional in a pair; a pair without root
// information sets no root condition). While no pair is
// in force for the key the expectation is in the
// un-certified state and the expected certificate is the
// leaf alone, self-signed under the key. The judgement is
// a trace to this record, not path validation: no
// verifier-side root is consulted, because the contract's
// record is the trust anchor (user rulings, 2027-01-02:
// the app pre-trusts no CA root; the contract's
// certificate information is the sole anchor; an app-side
// copy of the record is a cache, never the authority).
type CertExpectation struct {
	// PublicKey is the expected identity key: the cluster's
	// signing key. A presented leaf keyed with anything else
	// is refused.
	PublicKey crypto.PublicKey
	// Pairs is the contract's issuer certificate record
	// set, keyed by certificate fingerprint. Empty in the
	// un-certified state.
	Pairs map[[32]byte]IssuerCertPair
}

// certExpectation returns the expectation in force, if
// any: the hook's value, with the record set reduced to
// the pairs in force for the expectation's key at the
// verifier's clock (a pair out of force — its window
// closed, or its certificate issued for a different key —
// see IssuerCertInfoInForce), so an out-of-force pair
// judges exactly as no pair does: a peer presenting a
// chain tracing to an expired pair fails the trace, and a
// peer presenting the un-certified leaf is judged as one
// when no pair stands in force.
func (v *Verifier) certExpectation() (CertExpectation, bool) {
	if v.CertExpectation == nil {
		return CertExpectation{}, false
	}
	exp, ok := v.CertExpectation()
	if !ok || exp.PublicKey == nil {
		return CertExpectation{}, false
	}
	if len(exp.Pairs) > 0 {
		kept := make(map[[32]byte]IssuerCertPair, len(exp.Pairs))
		for fp, pair := range exp.Pairs {
			if IssuerCertInfoInForce(pair.Cert, exp.PublicKey, v.now()) {
				kept[fp] = pair
			}
		}
		exp.Pairs = kept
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

// verifyChain applies the client role's chain trace
// against the expectation's record set. In the
// un-certified state (no pair in force for the key) the
// presentation is the leaf alone. In the certified state
// the presented certificate behind the leaf is checked
// against the pair stored under its fingerprint: that
// fingerprint must key an in-force pair, the presented
// certificates above it must link by signature up to the
// top (each signed by the next), and when the pair
// carries root information the top must be that root —
// the root comparison — a chain topping at a different
// root, or stopping before the recorded root, is
// refused; a pair without root information sets no root
// condition. The server role applies no chain condition
// (see verifyRole), and with no expectation in force
// there is no chain condition in either role. On the
// cluster transport's verifier (AdmitPreKeyPeer) a
// leaf-alone presentation carries no chain condition in
// the client role either: it is judged by the leaf
// rules alone, because a member that has not yet
// received the key, or whose certificate has not yet
// reached it, presents the leaf alone, and the leader's
// dials are how what it waits for arrives.
func (v *Verifier) verifyChain(rawCerts [][]byte, role verifyRole) error {
	if role != roleClient {
		return nil
	}
	exp, inForce := v.certExpectation()
	if !inForce {
		return nil
	}
	presented := rawCerts[1:]
	if v.AdmitPreKeyPeer && len(presented) == 0 {
		return nil
	}
	if len(exp.Pairs) == 0 {
		if len(presented) != 0 {
			return fmt.Errorf("ratls: peer presented %d certificates behind its identity certificate, the contract's record set carries no pair in force for the cluster key and expects the leaf alone", len(presented))
		}
		return nil
	}
	if len(presented) == 0 {
		return errors.New("ratls: the contract's record set carries a pair in force for the cluster key, but the peer presented no certificate behind its identity certificate")
	}
	certs := make([]*x509.Certificate, len(presented))
	for i, raw := range presented {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return fmt.Errorf("ratls: parse presented certificate %d: %w", i+1, err)
		}
		certs[i] = cert
	}
	pair, ok := exp.Pairs[CertificateFingerprint(certs[0])]
	if !ok {
		return errors.New("ratls: the presented certificate matches no certificate information the contract records for the cluster key")
	}
	for i := 0; i+1 < len(certs); i++ {
		next := certs[i+1]
		if err := next.CheckSignature(certs[i].SignatureAlgorithm, certs[i].RawTBSCertificate, certs[i].Signature); err != nil {
			return fmt.Errorf("ratls: presented certificate %d is not signed by the certificate presented above it: %w", i+1, err)
		}
	}
	if pair.Root != nil {
		top := certs[len(certs)-1]
		if len(certs) < 2 || CertificateFingerprint(top) != pair.Root.Fingerprint {
			return errors.New("ratls: the presented chain does not top out at the root the contract's record carries for its certificate")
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
			// One further form is admitted: the pre-key
			// form, an ephemeral ML-DSA-65 identity, under
			// the quote checks and the measurement policy
			// below — the form a node that has not yet
			// adopted the cluster key presents, without
			// which no node could ever join once a key
			// stands. The accepting side admits it; the
			// dialing side admits it only on the cluster
			// transport's verifier (AdmitPreKeyPeer),
			// whose dials are how replication reaches the
			// joining member. A client's dialing side
			// admits nothing but the expected key.
			admitted := (role == roleServer || v.AdmitPreKeyPeer) &&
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

// servedAnchorFP is the fingerprint a served-event report
// names for an identity: the recorded certificate's, when
// the identity's chain carries one (the certified state),
// and zero otherwise.
func servedAnchorFP(id *Identity) [32]byte {
	if id == nil || len(id.Certificate.Certificate) < 2 {
		return [32]byte{}
	}
	return sha256.Sum256(id.Certificate.Certificate[1])
}

// verifyConnectionServed returns the VerifyConnection
// callback that reports a completed, error-free verified
// handshake to the verifier's OnServed hook (see the
// field): it runs only when the handshake's verification
// phase has completed without error, and it never fails
// the handshake itself.
func (v *Verifier) verifyConnectionServed(get func() *Identity) func(tls.ConnectionState) error {
	if v.OnServed == nil {
		return nil
	}
	return func(tls.ConnectionState) error {
		v.OnServed(servedAnchorFP(get()))
		return nil
	}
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
		VerifyConnection:      v.verifyConnectionServed(func() *Identity { return id }),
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
	cfg.VerifyConnection = v.verifyConnectionServed(get)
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
	cfg.VerifyConnection = v.verifyConnectionServed(get)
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
		VerifyConnection:      v.verifyConnectionServed(func() *Identity { return id }),
		CurvePreferences:      pqGroups,
		MinVersion:            tls.VersionTLS13,
	}
}

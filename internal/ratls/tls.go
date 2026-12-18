package ratls

import (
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

// VerifyPeerCertificate is a tls.Config verification callback. It
// replaces CA-chain verification: trust comes from the quote inside
// the certificate, not from the certificate's issuer. It verifies, in
// order:
//
//  1. the certificate's key is ML-DSA-65 and the certificate is
//     inside its validity window at the verifier's clock;
//  2. the certificate is self-signed with its own key;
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
		_, err := v.VerifyRawCerts(rawCerts, policy)
		return err
	}
}

// VerifyRawCerts verifies a peer's raw certificate chain and returns
// the peer's verified measurement.
func (v *Verifier) VerifyRawCerts(rawCerts [][]byte, policy PeerPolicy) ([32]byte, error) {
	var zero [32]byte
	if len(rawCerts) == 0 {
		return zero, errors.New("ratls: peer presented no certificate")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return zero, fmt.Errorf("ratls: parse peer certificate: %w", err)
	}
	m, err := v.VerifyLeaf(leaf)
	if err != nil {
		return zero, err
	}
	if policy != nil {
		if err := policy(m); err != nil {
			return zero, err
		}
	}
	return m, nil
}

// VerifyLeaf verifies one parsed RA-TLS certificate and returns its
// measurement.
func (v *Verifier) VerifyLeaf(leaf *x509.Certificate) ([32]byte, error) {
	var zero [32]byte
	// The identity key is post-quantum by the system's own choice:
	// an identity bound by a valid quote but keyed with a classical
	// algorithm is not an identity of this system, however valid
	// its quote is.
	if _, ok := leaf.PublicKey.(*mldsa.PublicKey); !ok || leaf.SignatureAlgorithm != x509.MLDSA65 {
		return zero, fmt.Errorf("ratls: identity key is %T with signature algorithm %v, not ML-DSA-65", leaf.PublicKey, leaf.SignatureAlgorithm)
	}
	// The certificate's validity window is judged against the
	// verifier's clock, like every other validity judgement: a
	// certificate outside its window proves nothing, so a leaked
	// identity key does not impersonate its measurement forever.
	now := v.now()
	if now.Before(leaf.NotBefore) {
		return zero, fmt.Errorf("ratls: identity certificate is not valid before %s", leaf.NotBefore)
	}
	if now.After(leaf.NotAfter) {
		return zero, fmt.Errorf("ratls: identity certificate expired at %s", leaf.NotAfter)
	}
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		return zero, fmt.Errorf("ratls: certificate is not self-signed with its own key: %w", err)
	}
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
		VerifyPeerCertificate: v.VerifyPeerCertificate(policy),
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

package ratls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// This file implements DCAP collateral verification: the TCB Info
// and QE Identity documents and the revocation lists published by
// Intel PCS, checked against the platform data carried in the
// quote itself (the report body's CPU SVN and QE report body, the
// header's PCESVN, and the SGX extensions of the PCK certificate).
// It complements VerifyQuoteSignatureChain, which verifies
// signatures only.

// TCBPolicy states which TCB statuses are acceptable for a platform
// and for its quoting enclave. It is configuration: in deployment it
// comes from the registry contract (see the registry package), with
// a bootstrap value from the manifest or environment, and the strict
// default below when nothing is configured anywhere.
type TCBPolicy struct {
	AllowedStatuses   []string `json:"allowedStatuses"`
	QEAllowedStatuses []string `json:"qeAllowedStatuses"`
	// AllowDebug opts in to accepting enclaves running in
	// debug mode. It is false unless a deployment's policy
	// explicitly sets it: the default is that a debug
	// enclave's quote is rejected. Only a test deployment
	// whose nodes are all debug builds should ever set it.
	AllowDebug bool `json:"allowDebug"`
}

// DefaultTCBPolicy is the policy applied when no policy is
// configured. It reaches down to the cloud platforms' baseline:
// a platform (and its QE) at ConfigurationAndSWHardeningNeeded
// is accepted, because that is the lowest state the cloud
// platforms this runs on actually present, and a default that
// rejected it would leave an unconfigured deployment unable to
// form at all. Anything worse (OutOfDate, Revoked, and the
// remaining statuses) is still rejected unless a configured
// policy accepts it.
func DefaultTCBPolicy() TCBPolicy {
	return TCBPolicy{
		AllowedStatuses:   []string{"UpToDate", "ConfigurationAndSWHardeningNeeded"},
		QEAllowedStatuses: []string{"UpToDate", "ConfigurationAndSWHardeningNeeded"},
	}
}

// Allows reports whether a platform TCB status is acceptable.
func (p TCBPolicy) Allows(status string) bool {
	for _, s := range p.AllowedStatuses {
		if s == status {
			return true
		}
	}
	return false
}

// AllowsQE reports whether a QE TCB status is acceptable.
func (p TCBPolicy) AllowsQE(status string) bool {
	for _, s := range p.QEAllowedStatuses {
		if s == status {
			return true
		}
	}
	return false
}

// SGX extension OIDs inside a PCK certificate. The certificate
// carries one extension, OID 1.2.840.113741.1.13.1, whose value is a
// sequence of (OID, value) entries.
var (
	oidSGXExtensions = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1}
	oidSGXTCB        = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2}
	oidSGXPCEID      = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 3}
	oidSGXFMSPC      = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 4}
	oidSGXType       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 5}
)

// PCKExtensions is the platform TCB data a PCK certificate carries
// in its SGX extensions: the platform family (FMSPC), the sixteen
// SGX TCB component SVNs, and the PCE SVN.
type PCKExtensions struct {
	FMSPC         [6]byte
	TCBComponents [16]int
	PCESVN        int
}

// ParsePCKExtensions extracts the SGX TCB extensions from a PCK
// certificate. The second result is false when the certificate
// carries no SGX extensions.
func ParsePCKExtensions(cert *x509.Certificate) (*PCKExtensions, bool) {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidSGXExtensions) {
			continue
		}
		var entries []struct {
			OID   asn1.ObjectIdentifier
			Value asn1.RawValue
		}
		if _, err := asn1.Unmarshal(ext.Value, &entries); err != nil {
			return nil, false
		}
		out := &PCKExtensions{}
		haveTCB, haveFMSPC := false, false
		for _, e := range entries {
			switch {
			case e.OID.Equal(oidSGXFMSPC):
				if len(e.Value.Bytes) == 6 {
					copy(out.FMSPC[:], e.Value.Bytes)
					haveFMSPC = true
				}
			case e.OID.Equal(oidSGXTCB):
				comps, pcesvn, ok := parseTCBComponents(e.Value)
				if !ok {
					continue
				}
				out.TCBComponents = comps
				out.PCESVN = pcesvn
				haveTCB = true
			}
		}
		if haveTCB && haveFMSPC {
			return out, true
		}
		return nil, false
	}
	return nil, false
}

// parseTCBComponents parses the TCB extension value as Intel
// encodes it in a PCK certificate: a sequence of (OID, integer)
// component entries below the TCB OID, where the entry OID's final
// arc is the component number. Arcs 1 to 16 are the SGX TCB
// component SVNs and arc 17 is the PCESVN. Any other arc (a real
// certificate also carries the combined TCB SVN string at arc 18)
// is ignored. The parse fails unless all sixteen components and
// the PCESVN are present.
func parseTCBComponents(v asn1.RawValue) (components [16]int, pcesvn int, ok bool) {
	var entries []struct {
		OID   asn1.ObjectIdentifier
		Value asn1.RawValue
	}
	if _, err := asn1.Unmarshal(v.FullBytes, &entries); err != nil {
		return components, 0, false
	}
	var have [18]bool
	for _, e := range entries {
		if len(e.OID) != len(oidSGXTCB)+1 || !e.OID[:len(oidSGXTCB)].Equal(oidSGXTCB) {
			continue
		}
		n := e.OID[len(oidSGXTCB)]
		if n < 1 || n > 17 {
			continue
		}
		var val int
		if _, err := asn1.Unmarshal(e.Value.FullBytes, &val); err != nil {
			return components, 0, false
		}
		if n == 17 {
			pcesvn = val
		} else {
			components[n-1] = val
		}
		have[n] = true
	}
	for n := 1; n <= 17; n++ {
		if !have[n] {
			return components, 0, false
		}
	}
	return components, pcesvn, true
}

// CollateralProvider supplies the DCAP collateral documents (TCB
// Info and QE Identity) together with the PEM issuer chain that
// signed each of them, and the certificate revocation lists (the
// root CA CRL and the per-CA PCK CRLs). A CRL method returns an
// error when the list cannot be fetched; revocation checking then
// FAILS the verification: a revocation state that could not be
// obtained proves nothing about the chain, so it is never skipped.
type CollateralProvider interface {
	TCBInfo(ctx context.Context, fmspc [6]byte) (infoJSON, issuerChainPEM []byte, err error)
	QEIdentity(ctx context.Context) (identityJSON, issuerChainPEM []byte, err error)
	RootCACRL(ctx context.Context) (crl []byte, err error)
	PCKCRL(ctx context.Context, ca string) (crl []byte, err error)
}

// DefaultCollateralBaseURL is the Intel Provisioning Certification
// Service endpoint.
const DefaultCollateralBaseURL = "https://api.trustedservices.intel.com"

// HTTPCollateralProvider fetches collateral from Intel PCS (API v4)
// and caches it in memory. A cached document is served only within
// the lifetime the document itself declares (its nextUpdate): once
// that passes, the document is refetched, and a failed refetch
// fails the verification rather than serving the stale document —
// a revocation or a TCB status change published after the cached
// copy was fetched must take effect.
type HTTPCollateralProvider struct {
	BaseURL string
	Client  *http.Client
	// BaseURLSource, when set, is consulted on every verification
	// (each provider method call), so a configuration change that
	// re-points the PCS endpoint takes effect immediately, without
	// rebuilding the provider and without waiting for a cache
	// miss. An empty result means the default Intel PCS endpoint.
	// When the effective URL differs from the one the cached
	// documents were fetched under, the caches are dropped:
	// documents from a superseded endpoint are never served.
	BaseURLSource func() string
	// Now, when set, supplies the time document lifetimes are
	// judged against (the coordinated clock in the services).
	// When unset, time.Now is used.
	Now func() time.Time

	mu      sync.Mutex
	tcbInfo map[[6]byte]*collateralDoc
	qeID    *collateralDoc
	rootCRL *cachedCRL
	pckCRLs map[string]*cachedCRL
}

// collateralDoc is one cached collateral document (TCB info or QE
// identity) with the lifetime the document itself declares.
type collateralDoc struct {
	json  []byte
	chain []byte
	// nextUpdate is the document's own nextUpdate; hasNextUpdate
	// is false when the document carries none, in which case the
	// document has no declared lifetime and is served from cache.
	nextUpdate    time.Time
	hasNextUpdate bool
}

// cachedCRL is one cached revocation list with the lifetime the
// list itself declares.
type cachedCRL struct {
	raw           []byte
	nextUpdate    time.Time
	hasNextUpdate bool
}

// now returns the time document lifetimes are judged against.
func (p *HTTPCollateralProvider) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// freshDoc reports whether a cached document is still within the
// lifetime it declares.
func (p *HTTPCollateralProvider) freshDoc(d *collateralDoc) bool {
	return d != nil && (!d.hasNextUpdate || !p.now().After(d.nextUpdate))
}

// freshCRL reports whether a cached revocation list is still
// within the lifetime it declares.
func (p *HTTPCollateralProvider) freshCRL(c *cachedCRL) bool {
	return c != nil && (!c.hasNextUpdate || !p.now().After(c.nextUpdate))
}

// NewHTTPCollateralProvider creates a provider against baseURL, or
// against the Intel PCS default when baseURL is empty.
func NewHTTPCollateralProvider(baseURL string) *HTTPCollateralProvider {
	if baseURL == "" {
		baseURL = DefaultCollateralBaseURL
	}
	return &HTTPCollateralProvider{
		BaseURL: strings.TrimSuffix(baseURL, "/"),
		Client:  &http.Client{Timeout: 30 * time.Second},
		tcbInfo: make(map[[6]byte]*collateralDoc),
		pckCRLs: make(map[string]*cachedCRL),
	}
}

// fetch retrieves one collateral document: the response body and
// the issuer chain carried in one of the given response headers
// (the first that is present). More than one header name is
// accepted per document because the PCS generations name the QE
// identity and TCB info issuer chain headers differently.
func (p *HTTPCollateralProvider) fetch(ctx context.Context, path string, chainHeaders []string) (*collateralDoc, error) {
	body, header, err := p.fetchBody(ctx, path)
	if err != nil {
		return nil, err
	}
	var chainHeader string
	for _, name := range chainHeaders {
		if header.Get(name) != "" {
			chainHeader = name
			break
		}
	}
	if chainHeader == "" {
		return nil, fmt.Errorf("fetch collateral %s: no issuer chain header in response", path)
	}
	chain, err := unescapeChainHeader(header.Get(chainHeader))
	if err != nil {
		return nil, fmt.Errorf("collateral issuer chain header %s: %w", chainHeader, err)
	}
	doc := &collateralDoc{json: body, chain: chain}
	switch next, ok, err := collateralDocNextUpdate(body); {
	case err != nil:
		// The document declares a lifetime that cannot be read:
		// treat it as already expired, so it is refetched on
		// every verification instead of being served stale.
		doc.hasNextUpdate = true
	case ok:
		doc.nextUpdate, doc.hasNextUpdate = next, true
	}
	return doc, nil
}

// collateralDocNextUpdate extracts the nextUpdate a collateral
// document declares for itself, from whichever signed member the
// document carries (tcbInfo or enclaveIdentity).
func collateralDocNextUpdate(body []byte) (time.Time, bool, error) {
	var probe struct {
		TCBInfo *struct {
			NextUpdate string `json:"nextUpdate"`
		} `json:"tcbInfo"`
		QEIdentity *struct {
			NextUpdate string `json:"nextUpdate"`
		} `json:"enclaveIdentity"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return time.Time{}, false, err
	}
	var s string
	switch {
	case probe.TCBInfo != nil:
		s = probe.TCBInfo.NextUpdate
	case probe.QEIdentity != nil:
		s = probe.QEIdentity.NextUpdate
	}
	if s == "" {
		return time.Time{}, false, nil
	}
	next, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("parse collateral nextUpdate %q: %w", s, err)
	}
	return next, true, nil
}

// effectiveBaseURL returns the base URL currently in force: the
// BaseURLSource result when a source is installed, the static
// BaseURL otherwise. When the source's answer changes the URL,
// the document caches are dropped under the new URL.
func (p *HTTPCollateralProvider) effectiveBaseURL() string {
	if p.BaseURLSource == nil {
		return p.BaseURL
	}
	u := strings.TrimSuffix(p.BaseURLSource(), "/")
	if u == "" {
		u = DefaultCollateralBaseURL
	}
	p.mu.Lock()
	if u != p.BaseURL {
		p.BaseURL = u
		p.tcbInfo = make(map[[6]byte]*collateralDoc)
		p.qeID = nil
		p.rootCRL = nil
		p.pckCRLs = make(map[string]*cachedCRL)
	}
	p.mu.Unlock()
	return u
}

// fetchBody retrieves a collateral response body from a path
// relative to the effective base URL.
func (p *HTTPCollateralProvider) fetchBody(ctx context.Context, path string) ([]byte, http.Header, error) {
	return p.fetchBodyURL(ctx, p.effectiveBaseURL()+path)
}

// fetchBodyURL retrieves a collateral response body from a fully
// qualified URL.
func (p *HTTPCollateralProvider) fetchBodyURL(ctx context.Context, rawurl string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawurl, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := p.Client.Do(req)
	if err != nil {
		log.Printf("RA-TLS collateral: fetching %s failed: %v", rawurl, err)
		return nil, nil, fmt.Errorf("fetch collateral %s: %w", rawurl, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("RA-TLS collateral: fetching %s answered %s", rawurl, resp.Status)
		return nil, nil, fmt.Errorf("fetch collateral %s: status %s", rawurl, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, nil, err
	}
	return body, resp.Header, nil
}

// unescapeChainHeader decodes an issuer chain response header: a
// URL-escaped PEM chain.
func unescapeChainHeader(v string) ([]byte, error) {
	if v == "" {
		return nil, errors.New("header is empty")
	}
	if un, err := url.QueryUnescape(v); err == nil && strings.Contains(un, "BEGIN CERTIFICATE") {
		return []byte(un), nil
	}
	if strings.Contains(v, "BEGIN CERTIFICATE") {
		return []byte(v), nil
	}
	return nil, errors.New("header does not contain a PEM chain")
}

// TCBInfo implements CollateralProvider.
func (p *HTTPCollateralProvider) TCBInfo(ctx context.Context, fmspc [6]byte) ([]byte, []byte, error) {
	p.effectiveBaseURL() // consult the source on every verification; drops caches on a URL change
	p.mu.Lock()
	d, ok := p.tcbInfo[fmspc]
	p.mu.Unlock()
	if ok && p.freshDoc(d) {
		return d.json, d.chain, nil
	}
	d, err := p.fetch(ctx, fmt.Sprintf("/sgx/certification/v4/tcb?fmspc=%X", fmspc),
		[]string{"SGX-TCB-Info-Issuer-Chain", "TCB-Info-Issuer-Chain"})
	if err != nil {
		return nil, nil, err
	}
	p.mu.Lock()
	p.tcbInfo[fmspc] = d
	p.mu.Unlock()
	return d.json, d.chain, nil
}

// QEIdentity implements CollateralProvider.
func (p *HTTPCollateralProvider) QEIdentity(ctx context.Context) ([]byte, []byte, error) {
	p.effectiveBaseURL() // consult the source on every verification; drops caches on a URL change
	p.mu.Lock()
	d := p.qeID
	p.mu.Unlock()
	if p.freshDoc(d) {
		return d.json, d.chain, nil
	}
	d, err := p.fetch(ctx, "/sgx/certification/v4/qe/identity",
		[]string{"SGX-QE-Identity-Issuer-Chain", "SGX-Enclave-Identity-Issuer-Chain"})
	if err != nil {
		return nil, nil, err
	}
	p.mu.Lock()
	p.qeID = d
	p.mu.Unlock()
	return d.json, d.chain, nil
}

// intelRootCACRLURL is the CRL distribution point Intel's SGX CA
// certificates name for the root CA's revocation list. Intel's
// public PCS does not serve the root CA CRL (the /rootcacrl path
// exists only on a PCCS), so when the endpoint in force is the
// Intel PCS default, the list is fetched from the distribution
// point instead. The verifier checks the list's signature against
// the chain's root certificate, so the fetch source is not part
// of the trust decision.
const intelRootCACRLURL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"

// RootCACRL implements CollateralProvider.
func (p *HTTPCollateralProvider) RootCACRL(ctx context.Context) ([]byte, error) {
	if p.effectiveBaseURL() == DefaultCollateralBaseURL {
		return p.fetchCRL(ctx, intelRootCACRLURL, func() *cachedCRL {
			return p.rootCRL
		}, func(c *cachedCRL) {
			p.rootCRL = c
		})
	}
	return p.fetchCRL(ctx, p.effectiveBaseURL()+"/sgx/certification/v4/rootcacrl", func() *cachedCRL {
		return p.rootCRL
	}, func(c *cachedCRL) {
		p.rootCRL = c
	})
}

// PCKCRL implements CollateralProvider. The ca argument is the
// PCK CA selector Intel PCS uses: "processor" or "platform".
func (p *HTTPCollateralProvider) PCKCRL(ctx context.Context, ca string) ([]byte, error) {
	return p.fetchCRL(ctx, p.effectiveBaseURL()+"/sgx/certification/v4/pckcrl?ca="+url.QueryEscape(ca), func() *cachedCRL {
		return p.pckCRLs[ca]
	}, func(c *cachedCRL) {
		p.pckCRLs[ca] = c
	})
}

// fetchCRL serves one revocation list from a fully qualified
// URL: the cached list while it is within the lifetime it
// declares, a fresh fetch otherwise. A failed fetch is an error:
// the caller fails the verification rather than enforcing a
// stale list or skipping the check.
func (p *HTTPCollateralProvider) fetchCRL(ctx context.Context, url string, get func() *cachedCRL, put func(*cachedCRL)) ([]byte, error) {
	p.effectiveBaseURL() // consult the source on every verification; drops caches on a URL change
	p.mu.Lock()
	c := get()
	p.mu.Unlock()
	if p.freshCRL(c) {
		return c.raw, nil
	}
	body, _, err := p.fetchBodyURL(ctx, url)
	if err != nil {
		return nil, err
	}
	entry := &cachedCRL{raw: body}
	if crl, err := parseCollateralCRL(body); err == nil {
		// Cache only a list whose lifetime can be read; an
		// unparseable list is returned uncached, and the
		// revocation check itself reports the parse failure.
		entry.nextUpdate, entry.hasNextUpdate = crl.NextUpdate, true
		p.mu.Lock()
		put(entry)
		p.mu.Unlock()
	}
	return body, nil
}

// tcbInfoDoc is the parsed form of an Intel TCB Info response:
// the signed tcbInfo member next to its signature member.
type tcbInfoDoc struct {
	Info      tcbInfo `json:"tcbInfo"`
	Signature string  `json:"signature"`
}

// tcbInfo is the signed content of a TCB Info document.
type tcbInfo struct {
	IssueDate  string         `json:"issueDate"`
	NextUpdate string         `json:"nextUpdate"`
	FMSPC      string         `json:"fmspc"`
	TCBLevels  []tcbInfoLevel `json:"tcbLevels"`
}

type tcbInfoLevel struct {
	TCB struct {
		Components []struct {
			SVN int `json:"svn"`
		} `json:"sgxtcbcomponents"`
		// ComponentsAlt carries the same component list under
		// the shorter member name some PCS generations emit.
		ComponentsAlt []struct {
			SVN int `json:"svn"`
		} `json:"sgxtcbcomp"`
		PCESVN int `json:"pcesvn"`
	} `json:"tcb"`
	TCBStatus string `json:"tcbStatus"`
}

// tcbStatusFor derives the platform's TCB status from a TCB Info
// document and the quote itself: the platform TCB is the ISV
// report body's CPU SVN together with the quote header's PCESVN,
// and the status is that of the first TCB level (the document
// lists levels from highest to lowest) whose component SVNs and
// PCESVN are all less than or equal to the platform's. A platform
// below every published level matches none, which is a
// verification failure, not a status.
func tcbStatusFor(info *tcbInfo, q *Quote) (string, error) {
	for _, lvl := range info.TCBLevels {
		components := lvl.TCB.Components
		if len(components) == 0 {
			components = lvl.TCB.ComponentsAlt
		}
		if len(components) < len(q.CPUSVN) {
			continue
		}
		match := lvl.TCB.PCESVN <= int(q.PCESVN)
		for i := range q.CPUSVN {
			if components[i].SVN > int(q.CPUSVN[i]) {
				match = false
				break
			}
		}
		if match {
			return lvl.TCBStatus, nil
		}
	}
	return "", errors.New("ratls: no TCB level in the TCB info matches the platform TCB")
}

// qeIdentityDoc is the parsed form of an Intel QE Identity
// response: the signed enclaveIdentity member next to its
// signature member.
type qeIdentityDoc struct {
	Identity  qeIdentity `json:"enclaveIdentity"`
	Signature string     `json:"signature"`
}

// qeIdentity is the signed content of a QE Identity document.
type qeIdentity struct {
	IssueDate      string `json:"issueDate"`
	NextUpdate     string `json:"nextUpdate"`
	MiscSelect     string `json:"miscselect"`
	MiscSelectMask string `json:"miscselectMask"`
	Attributes     string `json:"attributes"`
	AttributesMask string `json:"attributesMask"`
	MRSigner       string `json:"mrsigner"`
	ISVProdID      int    `json:"isvprodid"`
	TCBLevels      []struct {
		TCB struct {
			ISVSVN int `json:"isvsvn"`
		} `json:"tcb"`
		TCBStatus string `json:"tcbStatus"`
	} `json:"tcbLevels"`
}

// qeStatusFor checks a QE report body against the QE identity and
// returns the QE TCB status: the report's MRSIGNER and ISVPRODID
// must equal the identity's, the masked attributes and miscselect
// must equal the identity's masked values, and the status is that
// of the highest TCB level whose ISVSVN is less than or equal to
// the report's ISVSVN (OutOfDate when no level matches).
func qeStatusFor(id *qeIdentity, qe QEReportBody) (string, error) {
	mrSigner, err := hex.DecodeString(id.MRSigner)
	if err != nil || len(mrSigner) != 32 {
		return "", fmt.Errorf("QE identity has an invalid mrsigner")
	}
	if !bytes.Equal(mrSigner, qe.MRSigner[:]) {
		return "", fmt.Errorf("QE report MRSIGNER does not match the QE identity")
	}
	if id.ISVProdID != int(qe.ISVProdID) {
		return "", fmt.Errorf("QE report ISVPRODID %d does not match the QE identity (%d)", qe.ISVProdID, id.ISVProdID)
	}
	attrs, err := hex.DecodeString(id.Attributes)
	if err != nil || len(attrs) != 16 {
		return "", fmt.Errorf("QE identity has invalid attributes")
	}
	attrsMask, err := hex.DecodeString(id.AttributesMask)
	if err != nil || len(attrsMask) != 16 {
		return "", fmt.Errorf("QE identity has an invalid attributes mask")
	}
	for i := range attrs {
		if qe.Attributes[i]&attrsMask[i] != attrs[i]&attrsMask[i] {
			return "", fmt.Errorf("QE report attributes do not match the QE identity under its mask")
		}
	}
	misc, err := hex.DecodeString(id.MiscSelect)
	if err != nil || len(misc) != 4 {
		return "", fmt.Errorf("QE identity has an invalid miscselect")
	}
	miscMask, err := hex.DecodeString(id.MiscSelectMask)
	if err != nil || len(miscMask) != 4 {
		return "", fmt.Errorf("QE identity has an invalid miscselect mask")
	}
	qeMisc := make([]byte, 4)
	for i := range qeMisc {
		qeMisc[i] = byte(qe.MiscSelect >> (8 * i))
	}
	for i := range misc {
		if qeMisc[i]&miscMask[i] != misc[i]&miscMask[i] {
			return "", fmt.Errorf("QE report miscselect does not match the QE identity under its mask")
		}
	}
	for _, lvl := range id.TCBLevels {
		if lvl.TCB.ISVSVN <= int(qe.ISVSVN) {
			return lvl.TCBStatus, nil
		}
	}
	return "OutOfDate", nil
}

// collateralSignedContent returns the bytes a collateral
// document's signature covers: the raw JSON encoding of the named
// member's value (the tcbInfo member of a TCB Info document, the
// enclaveIdentity member of a QE Identity document), exactly as
// it appears in the served document.
func collateralSignedContent(raw []byte, member string) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse collateral document: %w", err)
	}
	content, ok := doc[member]
	if !ok {
		return nil, fmt.Errorf("collateral document has no %s member", member)
	}
	return content, nil
}

// checkCollateralFreshness applies the validity rule a collateral
// document's own dates carry: a document whose issue date is
// still in the future at time at is not yet valid and fails. The
// next update date is not enforced: an overdue document is stale
// collateral, not invalid collateral.
func checkCollateralFreshness(kind, issueDate string, at time.Time) error {
	if issueDate == "" {
		return nil
	}
	issued, err := time.Parse(time.RFC3339, issueDate)
	if err != nil {
		return fmt.Errorf("ratls: %s has an unparseable issue date %q", kind, issueDate)
	}
	if at.Before(issued) {
		return fmt.Errorf("ratls: %s is not yet valid (issued %s)", kind, issueDate)
	}
	return nil
}

// verifyCollateralSignature verifies one collateral document: the
// issuer chain (leaf first, PEM) must verify and anchor at the
// Intel SGX Root CA, and the document's hex signature (ECDSA
// P-256, r||s) must verify against the chain leaf's key over the
// document's signed content (the named member's raw value).
func (v *Verifier) verifyCollateralSignature(raw []byte, member, sigHex string, chainPEM []byte) error {
	leaf, intermediates, err := parsePCKChain(chainPEM)
	if err != nil {
		return fmt.Errorf("parse collateral issuer chain: %w", err)
	}
	if _, err := v.verifyAnchored(leaf, intermediates, v.now()); err != nil {
		return fmt.Errorf("collateral issuer chain verification failed: %w", err)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("collateral issuer leaf public key is not ECDSA")
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return fmt.Errorf("collateral signature is not hex: %w", err)
	}
	content, err := collateralSignedContent(raw, member)
	if err != nil {
		return err
	}
	h := sha256.Sum256(content)
	if !rawECDSAVerify(pub, h[:], sig) {
		return errors.New("collateral signature verification failed")
	}
	return nil
}

// parseCollateralCRL parses a revocation list in any of the
// encodings PCS serves it in: raw DER, PEM, or hex-encoded DER.
// Raw DER is tried on the exact served bytes first. The text
// encodings tolerate surrounding whitespace, but whitespace
// handling must stay confined to them: a DER value can itself
// end in a byte that whitespace trimming would remove (the last
// byte of the signature), and trimming it corrupts the encoding,
// so trimming a DER input is not a safe normalisation.
func parseCollateralCRL(raw []byte) (*x509.RevocationList, error) {
	crl, err := x509.ParseRevocationList(raw)
	if err == nil {
		return crl, nil
	}
	text := bytes.TrimSpace(raw)
	if block, _ := pem.Decode(text); block != nil {
		if crl, perr := x509.ParseRevocationList(block.Bytes); perr == nil {
			return crl, nil
		}
	}
	if decoded, derr := hex.DecodeString(string(text)); derr == nil && len(decoded) > 0 {
		if crl, herr := x509.ParseRevocationList(decoded); herr == nil {
			return crl, nil
		}
	}
	return nil, fmt.Errorf("parse CRL: %w", err)
}

// checkCRLFreshness applies the validity window a revocation
// list declares for itself: a list whose thisUpdate is still in
// the future is not yet valid, and a list whose nextUpdate has
// passed is stale; either fails the verification.
func (v *Verifier) checkCRLFreshness(kind string, crl *x509.RevocationList) error {
	now := v.now()
	if now.Before(crl.ThisUpdate) {
		return fmt.Errorf("ratls: %s CRL is not yet valid (this update %s)", kind, crl.ThisUpdate)
	}
	if !crl.NextUpdate.IsZero() && now.After(crl.NextUpdate) {
		return fmt.Errorf("ratls: %s CRL is stale (next update %s has passed)", kind, crl.NextUpdate)
	}
	return nil
}

// checkRevocation runs the revocation checks over the VERIFIED
// PCK certificate chain (leaf first, as chain building produced
// it — never the order the quote presenter chose). Every list the
// checks need must be obtained: a list that cannot be fetched
// fails the verification, because an unexamined revocation state
// proves nothing. A fetched list is verified and enforced:
//
//   - the root CA CRL must be fetched, must carry a valid
//     signature from the chain certificate that issued it (the
//     root), must be within its own validity window, and no
//     certificate in the chain may appear in it;
//   - the PCK CRL applied to the leaf is the one issued by the
//     CA that issued the leaf in the verified chain (the second
//     certificate), whose signature verifies with that CA's key;
//     it must be within its own validity window, and the leaf
//     may not appear in it. If neither fetched PCK CRL is that
//     CA's list, the relevant list could not be obtained and the
//     verification fails.
func (v *Verifier) checkRevocation(ctx context.Context, chain []*x509.Certificate) error {
	raw, err := v.Collateral.RootCACRL(ctx)
	if err != nil {
		return fmt.Errorf("ratls: fetch root CA CRL: %w", err)
	}
	if len(raw) == 0 {
		return errors.New("ratls: root CA CRL is empty")
	}
	crl, err := parseCollateralCRL(raw)
	if err != nil {
		return fmt.Errorf("ratls: root CA CRL: %w", err)
	}
	verified := false
	for _, cert := range chain {
		if bytes.Equal(cert.RawSubject, crl.RawIssuer) && crl.CheckSignatureFrom(cert) == nil {
			verified = true
			break
		}
	}
	if !verified {
		return errors.New("ratls: root CA CRL signature verification failed")
	}
	if err := v.checkCRLFreshness("root CA", crl); err != nil {
		return err
	}
	for _, cert := range chain {
		for _, entry := range crl.RevokedCertificateEntries {
			if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				return fmt.Errorf("ratls: certificate with serial %s is revoked by the root CA CRL", cert.SerialNumber)
			}
		}
	}

	if len(chain) < 2 {
		return errors.New("ratls: verified PCK chain has no issuing CA, so PCK revocation cannot be checked")
	}
	leaf, ca := chain[0], chain[1]
	matched := false
	var missed []string
	for _, name := range []string{"processor", "platform"} {
		raw, err := v.Collateral.PCKCRL(ctx, name)
		if err != nil || len(raw) == 0 {
			// This list could not be fetched. That is
			// tolerated only while the relevant list (the one
			// the leaf's CA issued) is still obtained and
			// enforced below; if it is not, the check fails.
			missed = append(missed, name)
			continue
		}
		crl, err := parseCollateralCRL(raw)
		if err != nil {
			return fmt.Errorf("ratls: %s PCK CRL: %w", name, err)
		}
		if !bytes.Equal(crl.RawIssuer, ca.RawSubject) {
			continue // this CRL belongs to the other PCK CA
		}
		matched = true
		if err := crl.CheckSignatureFrom(ca); err != nil {
			return fmt.Errorf("ratls: %s PCK CRL signature verification failed: %w", name, err)
		}
		if err := v.checkCRLFreshness(name+" PCK", crl); err != nil {
			return err
		}
		for _, entry := range crl.RevokedCertificateEntries {
			if entry.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
				return fmt.Errorf("ratls: PCK certificate with serial %s is revoked by the %s PCK CRL", leaf.SerialNumber, name)
			}
		}
	}
	if !matched {
		return fmt.Errorf("ratls: the PCK CRL issued by the CA that issued the PCK leaf could not be obtained (unfetchable lists: %s), so PCK revocation cannot be checked", strings.Join(missed, ", "))
	}
	return nil
}

// checkCollateral evaluates DCAP collateral for a verified quote.
// It runs on every verification, without exception: the documents
// are fetched from the configured PCS endpoint and evaluated in
// full (issuer chain anchoring, document signatures, revocation,
// platform TCB status, QE identity and status). A verifier
// without a collateral provider fails every quote: that state is
// a construction error, not a mode, because there is no
// configuration in which collateral is not evaluated. A PCK
// certificate without SGX TCB extensions cannot be evaluated and
// fails verification. The platform TCB status and the QE TCB
// status must both be allowed by the effective policy (the
// configured policy, or DefaultTCBPolicy when none is configured).
func (v *Verifier) checkCollateral(q *Quote, pckLeaf *x509.Certificate, pckChain []*x509.Certificate) error {
	if v.Collateral == nil {
		return errors.New("ratls: no collateral provider is configured, so collateral cannot be evaluated")
	}
	ext, ok := ParsePCKExtensions(pckLeaf)
	if !ok {
		return errors.New("ratls: PCK certificate carries no SGX extensions, so collateral cannot be evaluated")
	}
	policy := v.effectivePolicy()
	ctx := context.Background()

	if err := v.checkRevocation(ctx, pckChain); err != nil {
		return err
	}

	tcbRaw, tcbChain, err := v.Collateral.TCBInfo(ctx, ext.FMSPC)
	if err != nil {
		return fmt.Errorf("ratls: fetch TCB info: %w", err)
	}
	var tcbDoc tcbInfoDoc
	if err := json.Unmarshal(tcbRaw, &tcbDoc); err != nil {
		return fmt.Errorf("ratls: parse TCB info: %w", err)
	}
	info := &tcbDoc.Info
	if fmspc, err := hex.DecodeString(info.FMSPC); err != nil || len(fmspc) != 6 || !bytes.Equal(fmspc, ext.FMSPC[:]) {
		return fmt.Errorf("ratls: TCB info FMSPC %q does not match the PCK certificate", info.FMSPC)
	}
	if err := v.verifyCollateralSignature(tcbRaw, "tcbInfo", tcbDoc.Signature, tcbChain); err != nil {
		return fmt.Errorf("ratls: TCB info: %w", err)
	}
	if err := checkCollateralFreshness("TCB info", info.IssueDate, v.now()); err != nil {
		return err
	}
	status, err := tcbStatusFor(info, q)
	if err != nil {
		return err
	}
	if !policy.Allows(status) {
		return fmt.Errorf("ratls: platform TCB status %s is not allowed by the TCB policy", status)
	}

	qeRaw, qeChain, err := v.Collateral.QEIdentity(ctx)
	if err != nil {
		return fmt.Errorf("ratls: fetch QE identity: %w", err)
	}
	var qeDoc qeIdentityDoc
	if err := json.Unmarshal(qeRaw, &qeDoc); err != nil {
		return fmt.Errorf("ratls: parse QE identity: %w", err)
	}
	id := &qeDoc.Identity
	if err := v.verifyCollateralSignature(qeRaw, "enclaveIdentity", qeDoc.Signature, qeChain); err != nil {
		return fmt.Errorf("ratls: QE identity: %w", err)
	}
	if err := checkCollateralFreshness("QE identity", id.IssueDate, v.now()); err != nil {
		return err
	}
	qeStatus, err := qeStatusFor(id, q.QEReport)
	if err != nil {
		return fmt.Errorf("ratls: QE identity check: %w", err)
	}
	if !policy.AllowsQE(qeStatus) {
		return fmt.Errorf("ratls: QE TCB status %s is not allowed by the TCB policy", qeStatus)
	}
	return nil
}

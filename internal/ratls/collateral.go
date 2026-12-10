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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// This file implements DCAP collateral verification: the TCB Info
// and QE Identity documents published by Intel PCS, checked against
// the platform data carried in the quote itself (the SGX extensions
// of the PCK certificate, and the QE report body). It complements
// VerifyQuoteSignatureChain, which verifies signatures only.

// TCBPolicy states which TCB statuses are acceptable for a platform
// and for its quoting enclave. It is configuration: in deployment it
// comes from the registry contract (see the registry package), with
// a bootstrap value from the manifest or environment, and the strict
// default below when nothing is configured anywhere.
type TCBPolicy struct {
	AllowedStatuses   []string `json:"allowedStatuses"`
	QEAllowedStatuses []string `json:"qeAllowedStatuses"`
}

// DefaultTCBPolicy is the policy applied when no policy is
// configured: only a fully up to date platform and QE are accepted.
func DefaultTCBPolicy() TCBPolicy {
	return TCBPolicy{
		AllowedStatuses:   []string{"UpToDate"},
		QEAllowedStatuses: []string{"UpToDate"},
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
	oidSGXFMSPC      = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 4}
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
// carries no SGX extensions, which is the case for software quotes:
// collateral does not apply to them.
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
				vals, err := parseTCBSequence(e.Value)
				if err != nil || len(vals) != 17 {
					continue
				}
				copy(out.TCBComponents[:], vals[:16])
				out.PCESVN = vals[16]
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

// parseTCBSequence parses the TCB extension value: an octet string
// wrapping a sequence of seventeen integers (sixteen component SVNs
// followed by the PCESVN). A bare sequence is also accepted.
func parseTCBSequence(v asn1.RawValue) ([]int, error) {
	der := v.Bytes
	if v.Tag != 4 { // not an octet string: use the full encoding
		der = v.FullBytes
	}
	var vals []int
	if _, err := asn1.Unmarshal(der, &vals); err != nil {
		return nil, err
	}
	return vals, nil
}

// CollateralProvider supplies the DCAP collateral documents (TCB
// Info and QE Identity) together with the PEM issuer chain that
// signed each of them.
type CollateralProvider interface {
	TCBInfo(ctx context.Context, fmspc [6]byte) (infoJSON, issuerChainPEM []byte, err error)
	QEIdentity(ctx context.Context) (identityJSON, issuerChainPEM []byte, err error)
}

// DefaultCollateralBaseURL is the Intel Provisioning Certification
// Service endpoint.
const DefaultCollateralBaseURL = "https://api.trustedservices.intel.com"

// HTTPCollateralProvider fetches collateral from Intel PCS (API v4)
// and caches it in memory.
type HTTPCollateralProvider struct {
	BaseURL string
	Client  *http.Client

	mu      sync.Mutex
	tcbInfo map[[6]byte]*collateralDoc
	qeID    *collateralDoc
}

type collateralDoc struct {
	json  []byte
	chain []byte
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
	}
}

func (p *HTTPCollateralProvider) fetch(ctx context.Context, path, chainHeader string) (*collateralDoc, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.BaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch collateral %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch collateral %s: status %s", path, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	chain, err := unescapeChainHeader(resp.Header.Get(chainHeader))
	if err != nil {
		return nil, fmt.Errorf("collateral issuer chain header %s: %w", chainHeader, err)
	}
	return &collateralDoc{json: body, chain: chain}, nil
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
	p.mu.Lock()
	if d, ok := p.tcbInfo[fmspc]; ok {
		p.mu.Unlock()
		return d.json, d.chain, nil
	}
	p.mu.Unlock()
	d, err := p.fetch(ctx, fmt.Sprintf("/sgx/certification/v4/tcb?fmspc=%X", fmspc), "SGX-TCB-Info-Issuer-Chain")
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
	p.mu.Lock()
	if p.qeID != nil {
		d := p.qeID
		p.mu.Unlock()
		return d.json, d.chain, nil
	}
	p.mu.Unlock()
	d, err := p.fetch(ctx, "/sgx/certification/v4/qe/identity", "SGX-QE-Identity-Issuer-Chain")
	if err != nil {
		return nil, nil, err
	}
	p.mu.Lock()
	p.qeID = d
	p.mu.Unlock()
	return d.json, d.chain, nil
}

// tcbInfo is the parsed form of an Intel TCB Info document.
type tcbInfo struct {
	FMSPC     string         `json:"fmspc"`
	TCBLevels []tcbInfoLevel `json:"tcbLevels"`
	Signature string         `json:"signature"`
}

type tcbInfoLevel struct {
	TCB struct {
		Components []struct {
			SVN int `json:"svn"`
		} `json:"sgxtcbcomponents"`
		PCESVN int `json:"pcesvn"`
	} `json:"tcb"`
	TCBStatus string `json:"tcbStatus"`
}

// tcbStatusFor returns the platform's TCB status: the status of the
// highest TCB level whose component SVNs and PCESVN are all less
// than or equal to the platform's own (from the PCK certificate).
// When no level matches, the platform is below every published
// level and its status is OutOfDate.
func tcbStatusFor(info *tcbInfo, ext *PCKExtensions) string {
	for _, lvl := range info.TCBLevels {
		match := lvl.TCB.PCESVN <= ext.PCESVN
		for i, c := range lvl.TCB.Components {
			if i >= len(ext.TCBComponents) || c.SVN > ext.TCBComponents[i] {
				match = false
				break
			}
		}
		if match {
			return lvl.TCBStatus
		}
	}
	return "OutOfDate"
}

// qeIdentity is the parsed form of an Intel QE Identity document.
type qeIdentity struct {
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
	Signature string `json:"signature"`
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

// collateralSignedContent returns the bytes a collateral document's
// signature covers: the JSON object with the signature member
// removed. Intel PCS emits the signature member last, so the signed
// content is everything before it, with the closing brace restored.
func collateralSignedContent(raw []byte) ([]byte, error) {
	idx := bytes.LastIndex(raw, []byte(`,"signature"`))
	if idx < 0 {
		return nil, errors.New("collateral document has no signature member")
	}
	out := make([]byte, 0, idx+1)
	out = append(out, raw[:idx]...)
	out = append(out, '}')
	return out, nil
}

// verifyCollateralSignature verifies one collateral document: the
// issuer chain (leaf first, PEM) must chain to roots, and the
// document's hex signature (ECDSA P-256, r||s) must verify against
// the chain leaf's key over the document's signed content.
func verifyCollateralSignature(raw []byte, sigHex string, chainPEM []byte, roots *x509.CertPool) error {
	leaf, intermediates, err := parsePCKChain(chainPEM)
	if err != nil {
		return fmt.Errorf("parse collateral issuer chain: %w", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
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
	content, err := collateralSignedContent(raw)
	if err != nil {
		return err
	}
	h := sha256.Sum256(content)
	if !rawECDSAVerify(pub, h[:], sig) {
		return errors.New("collateral signature verification failed")
	}
	return nil
}

// checkCollateral evaluates DCAP collateral for a verified quote.
// It applies only when the peer's PCK certificate carries SGX TCB
// extensions (a hardware quote); software quotes carry none and are
// skipped. When it applies and a collateral provider is configured,
// evaluation is mandatory: the platform TCB status and the QE TCB
// status must both be allowed by the effective policy (the
// configured policy, or DefaultTCBPolicy when none is configured).
func (v *Verifier) checkCollateral(q *Quote, pckLeaf *x509.Certificate) error {
	ext, ok := ParsePCKExtensions(pckLeaf)
	if !ok {
		return nil
	}
	if v.Collateral == nil {
		return nil
	}
	policy := DefaultTCBPolicy()
	if v.Policy != nil {
		if p, ok := v.Policy(); ok {
			policy = p
		}
	}
	ctx := context.Background()

	tcbRaw, tcbChain, err := v.Collateral.TCBInfo(ctx, ext.FMSPC)
	if err != nil {
		return fmt.Errorf("ratls: fetch TCB info: %w", err)
	}
	var info tcbInfo
	if err := json.Unmarshal(tcbRaw, &info); err != nil {
		return fmt.Errorf("ratls: parse TCB info: %w", err)
	}
	if fmspc, err := hex.DecodeString(info.FMSPC); err != nil || len(fmspc) != 6 || !bytes.Equal(fmspc, ext.FMSPC[:]) {
		return fmt.Errorf("ratls: TCB info FMSPC %q does not match the PCK certificate", info.FMSPC)
	}
	if err := verifyCollateralSignature(tcbRaw, info.Signature, tcbChain, v.Roots); err != nil {
		return fmt.Errorf("ratls: TCB info: %w", err)
	}
	status := tcbStatusFor(&info, ext)
	if !policy.Allows(status) {
		return fmt.Errorf("ratls: platform TCB status %s is not allowed by the TCB policy", status)
	}

	qeRaw, qeChain, err := v.Collateral.QEIdentity(ctx)
	if err != nil {
		return fmt.Errorf("ratls: fetch QE identity: %w", err)
	}
	var id qeIdentity
	if err := json.Unmarshal(qeRaw, &id); err != nil {
		return fmt.Errorf("ratls: parse QE identity: %w", err)
	}
	if err := verifyCollateralSignature(qeRaw, id.Signature, qeChain, v.Roots); err != nil {
		return fmt.Errorf("ratls: QE identity: %w", err)
	}
	qeStatus, err := qeStatusFor(&id, q.QEReport)
	if err != nil {
		return fmt.Errorf("ratls: QE identity check: %w", err)
	}
	if !policy.AllowsQE(qeStatus) {
		return fmt.Errorf("ratls: QE TCB status %s is not allowed by the TCB policy", qeStatus)
	}
	return nil
}

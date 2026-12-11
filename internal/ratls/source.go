package ratls

import (
	"fmt"
	"log"
	"os"
	"sync"
)

// QuoteSource obtains a platform quote binding the given report data.
// This is the one step that requires hardware (an SGX enclave). All
// other RA-TLS logic in this package is platform independent.
type QuoteSource interface {
	GetQuote(reportData [sgxReportDataSize]byte) ([]byte, error)
}

// GramineQuoteSource obtains a quote through Gramine's attestation
// pseudo-filesystem: write the report data, read the quote.
type GramineQuoteSource struct{}

const (
	gramineReportDataPath = "/dev/attestation/user_report_data"
	gramineQuotePath      = "/dev/attestation/quote"
)

// GetQuote writes reportData to /dev/attestation/user_report_data and
// reads the resulting quote from /dev/attestation/quote.
func (GramineQuoteSource) GetQuote(reportData [sgxReportDataSize]byte) ([]byte, error) {
	if err := os.WriteFile(gramineReportDataPath, reportData[:], 0o600); err != nil {
		return nil, fmt.Errorf("write %s: %w", gramineReportDataPath, err)
	}
	quote, err := os.ReadFile(gramineQuotePath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", gramineQuotePath, err)
	}
	if _, err := ParseQuote(quote); err != nil {
		return nil, fmt.Errorf("hardware returned unparsable quote: %w", err)
	}
	return quote, nil
}

// HardwareFirstSource always attempts the real hardware quote
// first. A hardware failure does NOT latch: a transient failure
// (the attestation service not ready yet, a Gramine restart) must
// not pin the node to the software source for its lifetime, so
// every issuance retries hardware until a hardware quote succeeds;
// only success latches, and hardware is used from then on. When
// an attempt fails and a software source is configured, that one
// issuance falls back to the software source, the fallback is
// logged, and the source records which path produced the most
// recent quote.
type HardwareFirstSource struct {
	Hardware QuoteSource
	Software QuoteSource

	mu       sync.Mutex
	hwOK     bool // a hardware quote has succeeded; hardware is used from then on
	lastSoft bool
	hardware error
	firstRD  [sgxReportDataSize]byte
	firstQ   []byte
}

// GetQuote tries hardware first, then the software fallback for
// this issuance only.
func (s *HardwareFirstSource) GetQuote(reportData [sgxReportDataSize]byte) ([]byte, error) {
	s.mu.Lock()
	if s.hwOK {
		if reportData == s.firstRD && s.firstQ != nil {
			q := s.firstQ
			s.mu.Unlock()
			return q, nil
		}
		s.mu.Unlock()
		return s.Hardware.GetQuote(reportData)
	}
	s.mu.Unlock()

	q, err := s.Hardware.GetQuote(reportData)
	if err == nil {
		s.mu.Lock()
		s.hwOK = true
		s.lastSoft = false
		s.firstRD = reportData
		s.firstQ = q
		s.mu.Unlock()
		return q, nil
	}
	s.mu.Lock()
	s.hardware = err
	s.mu.Unlock()
	if s.Software == nil {
		return nil, fmt.Errorf("hardware quote failed (%v) and no software source configured", err)
	}
	log.Printf("ratls: hardware quote failed (%v); this issuance uses the software quote source", err)
	q, serr := s.Software.GetQuote(reportData)
	if serr != nil {
		return nil, serr
	}
	s.mu.Lock()
	s.lastSoft = true
	s.mu.Unlock()
	return q, nil
}

// UsedSoftware reports whether the most recent quote came from
// the fallback software source, and the last hardware error seen.
func (s *HardwareFirstSource) UsedSoftware() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSoft, s.hardware
}

// LastWasSoftware reports whether the most recent quote this
// source produced came from the software source. The anchor hook
// is armed from this state: the software root is trusted only
// while the node's own quotes are actually software quotes, so a
// node whose quotes come from hardware never trusts it, however
// it is configured.
func (s *HardwareFirstSource) LastWasSoftware() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSoft
}

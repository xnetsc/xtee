package ratls

import (
	"fmt"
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

// HardwareFirstSource always attempts the real hardware quote first.
// Only when that attempt fails (no SGX hardware, not running under
// Gramine) does it fall back to the software source, and it records
// which path produced the quote.
type HardwareFirstSource struct {
	Hardware QuoteSource
	Software QuoteSource

	once     sync.Once
	useSoft  bool
	hardware error
	firstRD  [sgxReportDataSize]byte
	firstQ   []byte
}

// GetQuote tries hardware first, then the software fallback.
func (s *HardwareFirstSource) GetQuote(reportData [sgxReportDataSize]byte) ([]byte, error) {
	s.once.Do(func() {
		s.firstRD = reportData
		q, err := s.Hardware.GetQuote(reportData)
		if err != nil {
			s.useSoft = true
			s.hardware = err
		} else {
			s.firstQ = q
		}
	})
	if s.useSoft {
		if s.Software == nil {
			return nil, fmt.Errorf("hardware quote failed (%v) and no software source configured", s.hardware)
		}
		return s.Software.GetQuote(reportData)
	}
	if reportData == s.firstRD && s.firstQ != nil {
		return s.firstQ, nil
	}
	return s.Hardware.GetQuote(reportData)
}

// UsedSoftware reports whether the fallback software source is in use,
// and the hardware error that caused the fallback.
func (s *HardwareFirstSource) UsedSoftware() (bool, error) {
	return s.useSoft, s.hardware
}

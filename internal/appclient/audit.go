package appclient

import (
	"context"
	"fmt"

	"github.com/ethereum/go-ethereum/common"

	"github.com/rqlite/rqlite/v10/internal/registry"
)

// AuditSource is the registry contract read surface the audit
// lookup needs: the audit reports filed against a measurement,
// read by pages, and one auditor address's record. The
// contract reader (registry.EthRegistry) provides both.
type AuditSource interface {
	// AuditReports returns one page of the reports filed
	// against the measurement and the total count of reports
	// on it.
	AuditReports(ctx context.Context, measurement [32]byte, offset, limit uint64) ([]registry.AuditReport, uint64, error)
	// AuditorInfo returns one address's auditor record: its
	// registration and active status and its profile.
	AuditorInfo(ctx context.Context, auditor common.Address) (registry.AuditorInfo, error)
}

// AuditedReport is one audit report together with the current
// record of the auditor that filed it: its profile and whether
// it is still active, so a report filed by an auditor that has
// since been deprecated reads with that status.
type AuditedReport struct {
	registry.AuditReport
	// AuditorProfile is the filing auditor's current record.
	AuditorProfile registry.AuditorInfo
}

// auditPageSize is the page size the lookup reads the
// by-measurement report list in. It is a read batching detail
// only: the lookup returns the whole list however many pages
// it takes.
const auditPageSize = 50

// LookupAuditReports returns every audit report filed against
// measurement — the measurement the verification flow
// established for the node the client is talking to — each
// with its filing auditor's address and current profile. One
// measurement carries many reports: reports from different
// auditors, and repeated reports from one auditor, all come
// back; a measurement with no reports returns an empty list.
func LookupAuditReports(ctx context.Context, src AuditSource, measurement [32]byte) ([]AuditedReport, error) {
	var reports []registry.AuditReport
	for offset := uint64(0); ; offset += auditPageSize {
		page, total, err := src.AuditReports(ctx, measurement, offset, auditPageSize)
		if err != nil {
			return nil, fmt.Errorf("read audit reports for measurement %s: %w", registry.FormatMeasurement(measurement), err)
		}
		reports = append(reports, page...)
		if uint64(len(reports)) >= total || len(page) == 0 {
			break
		}
	}
	out := make([]AuditedReport, len(reports))
	profiles := make(map[common.Address]registry.AuditorInfo)
	for i, rep := range reports {
		profile, ok := profiles[rep.Auditor]
		if !ok {
			p, err := src.AuditorInfo(ctx, rep.Auditor)
			if err != nil {
				return nil, fmt.Errorf("read auditor record for %s: %w", rep.Auditor.Hex(), err)
			}
			profile = p
			profiles[rep.Auditor] = p
		}
		out[i] = AuditedReport{AuditReport: rep, AuditorProfile: profile}
	}
	return out, nil
}

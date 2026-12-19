package appclient_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

// fakeAuditSource serves canned contract state for the audit
// lookup tests: a fixed report list per measurement, honouring
// the paging contract (a page is the requested window of the
// list, the total is the list's length), and a fixed auditor
// record per address. It counts the record reads, so a test
// can see each distinct auditor's profile is read once.
type fakeAuditSource struct {
	reports  map[[32]byte][]registry.AuditReport
	profiles map[common.Address]registry.AuditorInfo
	infoErr  error
	pageErr  error

	infoCalls int
	pageCalls int
}

func (f *fakeAuditSource) AuditReports(_ context.Context, measurement [32]byte, offset, limit uint64) ([]registry.AuditReport, uint64, error) {
	f.pageCalls++
	if f.pageErr != nil {
		return nil, 0, f.pageErr
	}
	all := f.reports[measurement]
	total := uint64(len(all))
	if offset >= total {
		return nil, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return all[offset:end], total, nil
}

func (f *fakeAuditSource) AuditorInfo(_ context.Context, auditor common.Address) (registry.AuditorInfo, error) {
	f.infoCalls++
	if f.infoErr != nil {
		return registry.AuditorInfo{}, f.infoErr
	}
	return f.profiles[auditor], nil
}

var (
	auditAuditorA = common.HexToAddress("0x00000000000000000000000000000000000000a1")
	auditAuditorB = common.HexToAddress("0x00000000000000000000000000000000000000b2")
)

func auditMeasurement(b byte) [32]byte {
	var m [32]byte
	m[31] = b
	return m
}

func auditReport(auditor common.Address, m [32]byte, url string, block uint64) registry.AuditReport {
	var hash [32]byte
	copy(hash[:], url)
	return registry.AuditReport{
		Auditor:     auditor,
		Measurement: m,
		ReportURL:   url,
		ReportHash:  hash,
		BlockNumber: block,
		BlockTime:   1700000000 + block,
	}
}

func TestLookupAuditReportsReturnsWholeListWithProfiles(t *testing.T) {
	m := auditMeasurement(7)
	src := &fakeAuditSource{
		reports: map[[32]byte][]registry.AuditReport{
			m: {
				auditReport(auditAuditorA, m, "https://a.example/first.pdf", 10),
				auditReport(auditAuditorB, m, "https://b.example/only.pdf", 11),
				auditReport(auditAuditorA, m, "https://a.example/second.pdf", 12),
			},
		},
		profiles: map[common.Address]registry.AuditorInfo{
			auditAuditorA: {Registered: true, Active: true, Name: "Firm A", Website: "https://a.example"},
			auditAuditorB: {Registered: true, Active: false, Name: "Firm B", Website: "https://b.example"},
		},
	}
	got, err := appclient.LookupAuditReports(context.Background(), src, m)
	if err != nil {
		t.Fatalf("LookupAuditReports: %v", err)
	}
	// The whole list comes back: both auditors' reports and
	// the repeat by auditor A, in filing order.
	if len(got) != 3 {
		t.Fatalf("got %d reports, want 3", len(got))
	}
	wantURLs := []string{"https://a.example/first.pdf", "https://b.example/only.pdf", "https://a.example/second.pdf"}
	for i, want := range wantURLs {
		if got[i].ReportURL != want {
			t.Errorf("report %d URL = %q, want %q", i, got[i].ReportURL, want)
		}
	}
	// Each report carries its filing auditor's address and
	// current profile: A reads active, B reads deprecated.
	if got[0].Auditor != auditAuditorA || got[0].AuditorProfile.Name != "Firm A" || !got[0].AuditorProfile.Active {
		t.Errorf("report 0 auditor = %s profile %+v", got[0].Auditor.Hex(), got[0].AuditorProfile)
	}
	if got[1].Auditor != auditAuditorB || got[1].AuditorProfile.Name != "Firm B" || got[1].AuditorProfile.Active {
		t.Errorf("report 1 auditor = %s profile %+v (want Firm B, deprecated)", got[1].Auditor.Hex(), got[1].AuditorProfile)
	}
	if got[2].AuditorProfile.Name != "Firm A" {
		t.Errorf("report 2 profile name = %q, want Firm A", got[2].AuditorProfile.Name)
	}
	// Two distinct auditors: exactly two profile reads.
	if src.infoCalls != 2 {
		t.Errorf("profile reads = %d, want 2", src.infoCalls)
	}
}

func TestLookupAuditReportsPagesThroughLongLists(t *testing.T) {
	m := auditMeasurement(9)
	const total = 120 // more than the lookup's page size
	reports := make([]registry.AuditReport, total)
	for i := range reports {
		reports[i] = auditReport(auditAuditorA, m, fmt.Sprintf("https://a.example/r%03d.pdf", i), uint64(100+i))
	}
	src := &fakeAuditSource{
		reports:  map[[32]byte][]registry.AuditReport{m: reports},
		profiles: map[common.Address]registry.AuditorInfo{auditAuditorA: {Registered: true, Active: true, Name: "Firm A"}},
	}
	got, err := appclient.LookupAuditReports(context.Background(), src, m)
	if err != nil {
		t.Fatalf("LookupAuditReports: %v", err)
	}
	if len(got) != total {
		t.Fatalf("got %d reports, want %d", len(got), total)
	}
	if src.pageCalls < 3 {
		t.Errorf("page reads = %d, want at least 3 for %d reports", src.pageCalls, total)
	}
	if got[total-1].ReportURL != "https://a.example/r119.pdf" {
		t.Errorf("last report URL = %q", got[total-1].ReportURL)
	}
}

func TestLookupAuditReportsEmptyAndErrors(t *testing.T) {
	m := auditMeasurement(3)
	src := &fakeAuditSource{
		reports:  map[[32]byte][]registry.AuditReport{},
		profiles: map[common.Address]registry.AuditorInfo{},
	}
	got, err := appclient.LookupAuditReports(context.Background(), src, m)
	if err != nil {
		t.Fatalf("LookupAuditReports: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("got %d reports for an unreported measurement, want 0", len(got))
	}

	boom := errors.New("chain unreachable")
	src.pageErr = boom
	if _, err := appclient.LookupAuditReports(context.Background(), src, m); !errors.Is(err, boom) {
		t.Errorf("page error = %v, want it to wrap %v", err, boom)
	}
	src.pageErr = nil
	src.reports[m] = []registry.AuditReport{auditReport(auditAuditorA, m, "https://a.example/x.pdf", 5)}
	src.infoErr = boom
	if _, err := appclient.LookupAuditReports(context.Background(), src, m); !errors.Is(err, boom) {
		t.Errorf("profile error = %v, want it to wrap %v", err, boom)
	}
}

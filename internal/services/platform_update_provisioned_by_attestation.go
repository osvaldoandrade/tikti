package services

import (
	"context"
	"log"
	"time"

	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// PlatformUpdateProvisionedByAttestation is the stored proof of a verified
// ProvisionedBy backfill (repository.PlatformUpdateProvisionedByRecords).
type PlatformUpdateProvisionedByAttestation interface {
	ReadProvisionedByRecord(ctx context.Context) (*domain.PlatformUpdateProvisionedByRecord, error)
	InvalidateProvisionedByRecord(ctx context.Context, userID string, at time.Time) (bool, error)
}

// NewPlatformUpdateAttestedWorkloadAccountReader binds the grant service's
// workload-account check to the backfill record. Every check, at grant,
// bootstrap, delegation, revocation by a holder and lookup:
//   - fails closed with domain.ErrPlatformUpdateProvisionedByUnverified
//     unless the stored record attests a verified backfill;
//   - when inner classifies an unmarked user as a workload account, which a
//     verified backfill rules out, invalidates the record and fails closed,
//     on every replica, until the backfill is re-run.
//
// The backfill itself uses the plain classifier, never this reader.
func NewPlatformUpdateAttestedWorkloadAccountReader(inner PlatformUpdateWorkloadAccountReader, records PlatformUpdateProvisionedByAttestation) PlatformUpdateWorkloadAccountReader {
	return &platformUpdateAttestedWorkloadAccounts{inner: inner, records: records, now: time.Now, logf: log.Printf}
}

type platformUpdateAttestedWorkloadAccounts struct {
	inner   PlatformUpdateWorkloadAccountReader
	records PlatformUpdateProvisionedByAttestation
	now     func() time.Time
	logf    func(format string, args ...any)
}

func (a *platformUpdateAttestedWorkloadAccounts) WorkloadAccount(ctx context.Context, user *domain.User) (bool, error) {
	if a == nil || a.inner == nil || a.records == nil {
		return false, domain.ErrPlatformUpdateGrantUnavailable
	}
	if user == nil {
		return false, domain.ErrInvalidArgument
	}
	record, err := a.records.ReadProvisionedByRecord(ctx)
	if err != nil {
		return false, domain.ErrPlatformUpdateGrantUnavailable
	}
	if !record.Attests() {
		return false, domain.ErrPlatformUpdateProvisionedByUnverified
	}
	workload, err := a.inner.WorkloadAccount(ctx, user)
	if err != nil || !workload || user.ProvisionedBy != "" {
		return workload, err
	}
	wrote, invalidateErr := a.records.InvalidateProvisionedByRecord(ctx, user.Id, a.now())
	switch {
	case invalidateErr != nil:
		a.logf("platform update grants: failing closed: unmarked workload account user=%s found after the provisionedBy backfill; "+
			"invalidating the record %s failed (%v); run `tikti -f <config> -backfill-platform-update-provisioned-by`",
			user.Id, repository.PlatformUpdateProvisionedByRecordKey, invalidateErr)
	case wrote:
		a.logf("platform update grants: failing closed: unmarked workload account user=%s found after the provisionedBy backfill; "+
			"the backfill record is invalidated; run `tikti -f <config> -backfill-platform-update-provisioned-by` to mark it and re-verify", user.Id)
	}
	return false, domain.ErrPlatformUpdateProvisionedByUnverified
}

package domain

import (
	"errors"
	"time"
)

// PlatformUpdateProvisionedBySchemaVersion is the only schema of the
// ProvisionedBy backfill record this binary reads or writes. Any other
// version is malformed: the grants fail closed until the backfill is re-run.
const PlatformUpdateProvisionedBySchemaVersion = 1

var (
	// ErrPlatformUpdateProvisionedByBackfillRequired refuses to start the
	// enabled grant service while no backfill record exists in the store
	// (docs/18 "ProvisionedBy backfill").
	ErrPlatformUpdateProvisionedByBackfillRequired = errors.New("platformUpdateGrants.enabled requires a verified provisionedBy backfill record")
	// ErrPlatformUpdateProvisionedByUnverified fails a grantee check closed
	// while the backfill record is absent, malformed or invalidated, and
	// when an unmarked workload account is found.
	ErrPlatformUpdateProvisionedByUnverified = errors.New("platform update provisionedBy backfill is not verified")
)

// PlatformUpdateProvisionedByRecord is the proof that the CFP-121
// ProvisionedBy backfill ran and verified that no workload account lacked
// the marker. It holds counts, times and at most one user ID; never a
// credential or an e-mail address.
type PlatformUpdateProvisionedByRecord struct {
	SchemaVersion int `json:"schemaVersion"`
	// Generation increases on every write, so a backfill run that started
	// before an invalidation cannot overwrite it.
	Generation int64     `json:"generation"`
	VerifiedAt time.Time `json:"verifiedAt"`
	// Marked is the number of accounts the run marked; Verified the number
	// of users the verification pass found carrying a marker; Scanned the
	// users the verification pass read.
	Marked   int `json:"marked"`
	Verified int `json:"verified"`
	Scanned  int `json:"scanned"`
	// InvalidatedAt and InvalidatedFor are set together when an unmarked
	// workload account was found after the verification: the user ID of the
	// first such account.
	InvalidatedAt  *time.Time `json:"invalidatedAt,omitempty"`
	InvalidatedFor string     `json:"invalidatedFor,omitempty"`
}

// WellFormed reports whether the record is one this binary wrote under the
// current schema, valid or invalidated.
func (r *PlatformUpdateProvisionedByRecord) WellFormed() bool {
	if r == nil || r.SchemaVersion != PlatformUpdateProvisionedBySchemaVersion || r.Generation < 1 || r.VerifiedAt.IsZero() ||
		r.Marked < 0 || r.Verified < 0 || r.Scanned < 0 || r.Verified > r.Scanned {
		return false
	}
	if r.InvalidatedAt == nil {
		return r.InvalidatedFor == ""
	}
	return !r.InvalidatedAt.IsZero() && ValidPlatformUpdatePrincipal(r.InvalidatedFor)
}

// Attests reports whether the record proves a verified backfill that no
// unmarked workload account has since contradicted.
func (r *PlatformUpdateProvisionedByRecord) Attests() bool {
	return r.WellFormed() && r.InvalidatedAt == nil
}

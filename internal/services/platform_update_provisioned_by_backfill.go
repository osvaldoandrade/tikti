package services

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// platformUpdateProvisionedByScanPage is one HSCAN page of the backfill.
const platformUpdateProvisionedByScanPage = 200

// ErrPlatformUpdateProvisionedByIncomplete means the verification pass still
// found a workload account without the marker.
var ErrPlatformUpdateProvisionedByIncomplete = errors.New("a workload account still lacks the provisioning marker")

// PlatformUpdateProvisionedByBackfill reports one backfill run. It carries
// user IDs and counts only, never a credential or an e-mail address.
type PlatformUpdateProvisionedByBackfill struct {
	Scanned       int
	AlreadyMarked int
	Marked        []string
}

// BackfillPlatformUpdateProvisionedBy is the CFP-121 admin task that makes
// sure no existing workload account lacks the ProvisionedBy marker before
// platformUpdateGrants is enabled. It is idempotent:
//   - it scans every password user of the identity directory;
//   - an unmarked user that classifier calls a workload account (today, a
//     holder of a configured broker's registration role in the broker's
//     tenant) receives UserProvisionedByWorkloadAccountBFFBackfill;
//   - a verification pass then scans again and fails if any unmarked user is
//     still classified as a workload account.
//
// Any read or classification error stops the run with an error: it never
// guesses. A second run marks nothing.
func BackfillPlatformUpdateProvisionedBy(ctx context.Context, store repository.PlatformUpdateProvisionedByStore, classifier PlatformUpdateWorkloadAccountReader) (PlatformUpdateProvisionedByBackfill, error) {
	var result PlatformUpdateProvisionedByBackfill
	if ctx == nil || store == nil || classifier == nil {
		return result, domain.ErrInvalidArgument
	}
	err := scanPlatformUpdateUnmarked(ctx, store, &result, func(user *domain.User) error {
		wrote, err := store.MarkProvisionedBy(ctx, user.Id, domain.UserProvisionedByWorkloadAccountBFFBackfill)
		if err != nil {
			return fmt.Errorf("mark user %s: %w", user.Id, err)
		}
		if wrote {
			result.Marked = append(result.Marked, user.Id)
		}
		return nil
	}, classifier)
	if err != nil {
		return result, err
	}
	slices.Sort(result.Marked)
	// Verification: nothing classified as a workload account is unmarked.
	var check PlatformUpdateProvisionedByBackfill
	return result, scanPlatformUpdateUnmarked(ctx, store, &check, func(user *domain.User) error {
		return fmt.Errorf("%w: user %s", ErrPlatformUpdateProvisionedByIncomplete, user.Id)
	}, classifier)
}

// scanPlatformUpdateUnmarked calls found for every unmarked user that
// classifier calls a workload account.
func scanPlatformUpdateUnmarked(ctx context.Context, store repository.PlatformUpdateProvisionedByStore, result *PlatformUpdateProvisionedByBackfill,
	found func(*domain.User) error, classifier PlatformUpdateWorkloadAccountReader) error {
	seen := map[string]struct{}{}
	var cursor uint64
	for {
		ids, next, err := store.ScanUserIDs(ctx, cursor, platformUpdateProvisionedByScanPage)
		if err != nil {
			return fmt.Errorf("scan users: %w", err)
		}
		for _, id := range ids {
			// HSCAN may return an ID twice; count and handle it once.
			if _, duplicate := seen[id]; duplicate {
				continue
			}
			seen[id] = struct{}{}
			user, err := store.FindByID(ctx, id)
			if err != nil {
				return fmt.Errorf("read user %s: %w", id, err)
			}
			if user == nil {
				continue // deleted during the scan
			}
			result.Scanned++
			if user.ProvisionedBy != "" {
				result.AlreadyMarked++
				continue
			}
			workload, err := classifier.WorkloadAccount(ctx, user)
			if err != nil {
				return fmt.Errorf("classify user %s: %w", id, err)
			}
			if workload {
				if err := found(user); err != nil {
					return err
				}
			}
		}
		if next == 0 {
			return nil
		}
		cursor = next
	}
}

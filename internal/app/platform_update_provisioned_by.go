package app

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/osvaldoandrade/tikti/internal/nativepolicy"
	"github.com/osvaldoandrade/tikti/internal/providers"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
)

// RunPlatformUpdateProvisionedByBackfill is the explicit admin task of
// CFP-121 Phase 2a (`tikti -f <config> -backfill-platform-update-provisioned-by`).
// Run it once, before platformUpdateGrants.enabled is first set: it marks
// every existing workload account that predates the ProvisionedBy marker,
// then verifies that none is left unmarked. It is idempotent and serves no
// traffic. It writes counts and user IDs to out, never a credential or an
// e-mail address, and returns an error on any failure.
func RunPlatformUpdateProvisionedByBackfill(ctx context.Context, cfg *config.Config, out io.Writer) error {
	if cfg == nil || out == nil {
		return fmt.Errorf("configuration and output are required")
	}
	var nativeClients *nativepolicy.Registry
	if cfg.NativeSAML.Enabled {
		var err error
		if nativeClients, err = nativepolicy.NewRegistry(cfg.NativeSAML.Clients); err != nil {
			return err
		}
	}
	client, err := providers.NewRedisProvider(cfg)
	if err != nil {
		return fmt.Errorf("init redis provider: %w", err)
	}
	defer func() { _ = client.Close() }()
	directory := repository.NewIdentityDirectoryRepository(client, repository.WithNativeFederationPolicy(nativeClients))
	// The same classification the grant service applies at every grant and
	// lookup: a marker, else a configured broker's registration role.
	classifier := services.NewPlatformUpdateWorkloadAccountReader(cfg.WorkloadAccountBFF.Clients, directory)
	result, err := services.BackfillPlatformUpdateProvisionedBy(ctx, repository.NewPlatformUpdateProvisionedByStore(client), classifier)
	_, _ = fmt.Fprintf(out, "platform update provisionedBy backfill: brokers=%d scanned=%d alreadyMarked=%d marked=%d\n",
		len(cfg.WorkloadAccountBFF.Clients), result.Scanned, result.AlreadyMarked, len(result.Marked))
	for _, id := range result.Marked {
		_, _ = fmt.Fprintf(out, "marked user %s\n", id)
	}
	if err != nil {
		return fmt.Errorf("platform update provisionedBy backfill: %w", err)
	}
	_, _ = fmt.Fprintln(out, "platform update provisionedBy backfill: verified, no workload account lacks the marker")
	if record := result.Record; record != nil {
		_, _ = fmt.Fprintf(out, "platform update provisionedBy backfill: recorded schemaVersion=%d generation=%d verifiedAt=%s marked=%d verified=%d scanned=%d\n",
			record.SchemaVersion, record.Generation, record.VerifiedAt.Format(time.RFC3339), record.Marked, record.Verified, record.Scanned)
	}
	return nil
}

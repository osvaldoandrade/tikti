package app

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/osvaldoandrade/tikti/internal/communications"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const masterCommunicationsScopesTimeout = 5 * time.Second

// ensureMasterCommunicationsScopes adds the two tenant Communications scopes to
// MASTER's stored Console client. In an installation whose bootstrap Job does
// not run, that client is the legacy PUBLIC one: the managed ensure refuses it
// (409), so no administrative route can add a scope that is newer than it.
//
// It only adds, by compare-and-swap, and writes nothing when both are present.
// The client's type, its other scopes and every other tenant stay as they are.
// A scope of the client is a ceiling, not a grant: the platform scopes
// (code-admin:ai:platform, code-admin:communications:platform) are never added
// here, because the client's list is what a MASTER COMPANY_ADMIN receives.
//
// It never stops startup: without it only MASTER's Email row is missing, and
// the next start tries again.
func ensureMasterCommunicationsScopes(ctx context.Context, cfg *config.Config, clients repository.ClientRepository) {
	raiser, ok := clients.(repository.CodeAdminAudienceScopeRaiser)
	if !ok || !cfg.WorkloadIdentity.Communications.Workload.Enabled {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, masterCommunicationsScopesTimeout)
	defer cancel()
	scopes := []string{communications.ScopeRead, communications.ScopeWrite}
	_, changed, err := raiser.RaiseManagedCodeAdminAudienceScopes(ctx, domain.MasterTenantID, scopes)
	result := "present"
	switch {
	case errors.Is(err, domain.ErrManagedClientConflict):
		result = "conflict"
	case err != nil:
		result = "failure"
	case changed:
		result = "raised"
	}
	log.Printf("audit event=communications_master_console_client actor=tikti-startup tenant=%q client=%q scopes=%q result=%s",
		domain.MasterTenantID, domain.CodeAdminAudienceClientID, strings.Join(scopes, " "), result)
}

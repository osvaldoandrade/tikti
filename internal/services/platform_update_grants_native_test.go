package services

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/osvaldoandrade/tikti/internal/nativeauth"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// CFP-121 ADR-0031 revision 11 condition 10, revision 12 condition 15:
// Tikti's own recent-authentication actions accept a native bearer only when
// the allow table lists its client for the action.

// pugNative is a presented authentication from a bearer of client. A native
// bearer (a non-empty client) is well formed: its approved target is its
// session tenant, as for a CLI login approved for the home tenant.
func pugNative(client *string) *domain.PlatformUpdateAuthentication {
	authentication := pugAuthentication()
	authentication.NativeClientID = client
	if client != nil && *client != "" {
		authentication.NativeTargetTenantID = ptrString(authentication.SessionTenantID)
	}
	return authentication
}

// pugBindNativeClient states client on a grant or revocation session; a
// native client's approved target is the session tenant, so only the allow
// table decides.
func pugBindNativeClient(session *domain.PlatformUpdateGrantSession, client *string) {
	session.Authentication.NativeClientID = client
	if client != nil && *client != "" {
		session.Authentication.NativeTargetTenantID = ptrString(session.SessionTenantID)
	}
}

func pugAdmission(authentication *domain.PlatformUpdateAuthentication, purpose domain.PlatformUpdateGrantLookupPurpose) domain.PlatformUpdateGrantLookupRequest {
	return domain.PlatformUpdateGrantLookupRequest{Version: domain.PlatformUpdateGrantLookupVersion, Purpose: purpose, Principal: "operator",
		Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation, Authentication: authentication}
}

// The table itself: deny by default, the CLI only on the lookup.
func TestPlatformUpdateNativeClientAllowTable(t *testing.T) {
	if got := slices.Sorted(maps.Keys(platformUpdateNativeClientAllowTable)); !slices.Equal(got, []platformUpdateNativeAction{platformUpdateNativeActionLookup}) {
		t.Fatalf("allow table actions = %v", got)
	}
	if got := platformUpdateNativeClientAllowTable[platformUpdateNativeActionLookup]; !slices.Equal(got, []string{nativeauth.CLIClientID}) {
		t.Fatalf("lookup accepts %v", got)
	}
	s := &platformUpdateGrantService{nativeClientBinding: true}
	for _, action := range []platformUpdateNativeAction{platformUpdateNativeActionGrant, platformUpdateNativeActionRevoke, platformUpdateNativeActionLookup, "unlisted"} {
		if err := s.nativeClientAllowed(action, pugNative(ptrString("")), pugOperatorHome); err != nil {
			t.Fatalf("%s refused a Console bearer: %v", action, err)
		}
		if err := s.nativeClientAllowed(action, pugNative(ptrString("other-native-app")), pugOperatorHome); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
			t.Fatalf("%s accepted an unlisted native client: %v", action, err)
		}
		if err := s.nativeClientAllowed(action, pugNative(nil), pugOperatorHome); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("%s accepted an unstated client: %v", action, err)
		}
		cli := s.nativeClientAllowed(action, pugNative(ptrString(nativeauth.CLIClientID)), pugOperatorHome)
		if (action == platformUpdateNativeActionLookup) != (cli == nil) {
			t.Fatalf("%s: CLI bearer = %v", action, cli)
		}
		if err := s.nativeClientAllowed(action, nil, pugOperatorHome); err != nil {
			t.Fatalf("%s: no authentication = %v", action, err)
		}
	}
}

func TestPlatformUpdateGrantWritesRefuseNativeBearers(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name    string
		binding bool
		client  *string
		want    error
	}{
		{"binding on, Console bearer", true, ptrString(""), nil},
		{"binding on, CLI bearer", true, ptrString(nativeauth.CLIClientID), domain.ErrPlatformUpdateGrantDenied},
		{"binding on, other native bearer", true, ptrString("other-native-app"), domain.ErrPlatformUpdateGrantDenied},
		{"binding on, client not stated", true, nil, domain.ErrInvalidArgument},
		{"binding off, client not stated", false, nil, nil},
		{"binding off, client stated", false, ptrString(""), domain.ErrInvalidArgument},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newPUGFixture(t)
			f.service.nativeClientBinding = test.binding
			f.mustBootstrap(t, pugBootstrap())
			second, _ := f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "operator-3", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation,
				Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "operator", Session: func() *domain.PlatformUpdateGrantSession {
					session := pugSession(pugOperatorHome)
					if test.binding {
						session.Authentication.NativeClientID = ptrString("")
					}
					return session
				}()})
			f.audit.events = nil

			req := pugDelegated("operator-2")
			pugBindNativeClient(req.Session, test.client)
			_, _, err := f.service.Grant(ctx, req)
			if !errors.Is(err, test.want) {
				t.Fatalf("grant error = %v, want %v", err, test.want)
			}
			if got := f.lookup("operator-2", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); got.Granted != (test.want == nil) {
				t.Fatalf("grant written = %v, want %v", got.Granted, test.want == nil)
			}
			if test.want != nil && (len(f.audit.events) != 1 || f.audit.events[0].Action != PlatformUpdateGrantAuditCreate || f.audit.events[0].Outcome == "success") {
				t.Fatalf("refusal trail = %+v", f.audit.events)
			}

			revocation := pugRevocation(second.ID, "operator", pugOperatorHome, nil)
			pugBindNativeClient(revocation.Session, test.client)
			_, err = f.service.Revoke(ctx, revocation)
			if !errors.Is(err, test.want) {
				t.Fatalf("revoke error = %v, want %v", err, test.want)
			}
			if got := f.lookup("operator-3", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); got.Granted != (test.want != nil) {
				t.Fatalf("grant kept = %v, want %v", got.Granted, test.want != nil)
			}
		})
	}
}

func TestPlatformUpdateGrantLookupAcceptsOnlyListedNativeBearers(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name    string
		binding bool
		client  *string
		granted bool
	}{
		{"binding on, Console bearer", true, ptrString(""), true},
		{"binding on, CLI bearer", true, ptrString(nativeauth.CLIClientID), true},
		{"binding on, other native bearer", true, ptrString("other-native-app"), false},
		{"binding on, client not stated", true, nil, false},
		{"binding off, client not stated", false, nil, true},
		{"binding off, client stated", false, ptrString(nativeauth.CLIClientID), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newPUGFixture(t)
			f.service.nativeClientBinding = test.binding
			f.mustBootstrap(t, pugBootstrap())
			for _, purpose := range []domain.PlatformUpdateGrantLookupPurpose{domain.PlatformUpdateGrantLookupPurposeAdmission, domain.PlatformUpdateGrantLookupPurposeRecheck} {
				got := f.service.Lookup(ctx, pugAdmission(pugNative(test.client), purpose))
				if got.Granted != test.granted || got.StepUpRequired {
					t.Fatalf("%s lookup = %+v, want granted %v", purpose, got, test.granted)
				}
			}
			// A listed client still goes through the recent-authentication
			// proof; a refused one is never offered step-up.
			f.auth.authenticatedAt = pugNow.Add(-time.Hour)
			got := f.service.Lookup(ctx, pugAdmission(pugNative(test.client), domain.PlatformUpdateGrantLookupPurposeAdmission))
			if got.Granted || got.StepUpRequired != test.granted {
				t.Fatalf("stale lookup = %+v, want stepUpRequired %v", got, test.granted)
			}
		})
	}
}

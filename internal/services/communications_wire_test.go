package services

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/osvaldoandrade/tikti/internal/communications"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// TestCommunicationsServiceWireFixtures decodes the exact request bodies the
// Communications service sends (code-admin-communications
// testdata/wire/tikti-communications-exchange-*.json, copied byte for byte;
// CFP-122 contracts section 8) strictly, and runs them through the service
// branch. A renamed or missing field on either side fails here.
func TestCommunicationsServiceWireFixtures(t *testing.T) {
	for _, grant := range []string{communications.GrantPublish, communications.GrantSubscribe} {
		name := "tikti-communications-exchange-publish.json"
		if grant == communications.GrantSubscribe {
			name = "tikti-communications-exchange-subscribe.json"
		}
		raw, err := os.ReadFile(filepath.Join("testdata", "wire", name))
		if err != nil {
			t.Fatal(err)
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		var req domain.WorkloadTokenExchangeReq
		if err := decoder.Decode(&req); err != nil {
			t.Fatalf("%s: strict decode: %v", name, err)
		}
		want := cmGrantRequest(grant)
		requested, expected := slices.Clone(req.Scopes), slices.Clone(want.Scopes)
		slices.Sort(requested)
		slices.Sort(expected)
		if req.CommunicationsGrant != grant || req.LogsGrantKind != communications.GrantKind ||
			req.SubjectTokenType != domain.WorkloadSubjectTokenType || req.Audience != want.Audience ||
			!slices.Equal(requested, expected) || req.TenantID != "acme" || req.SettingsUID != "settings-1" ||
			req.SettingsGeneration != 3 || req.CommunicationsAccess || req.LogsConfigUID != "" || req.LogsConfigGeneration != 0 {
			t.Fatalf("%s decoded = %+v", name, req)
		}
		// The fixture's subject and identifiers are placeholders; the
		// harness's verified subject, tenant and settings replace them.
		req.SubjectToken, req.TenantID, req.SettingsUID, req.SettingsGeneration = cbSubjectJWT, cbTenant, cmSettingsUID, 4
		fixture := newCMFixture(t, nil, nil)
		fixture.useServiceSubject()
		if _, err := fixture.service.Exchange(context.Background(), req); err != nil {
			t.Fatalf("%s: exchange: %v", name, err)
		}
	}
}

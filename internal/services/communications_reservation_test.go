package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/osvaldoandrade/tikti/internal/communications"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

var reservedCommunicationsAudiences = []string{
	communications.Audience, " code-admin-communications ", "Code-Admin-Communications", "CODE-ADMIN-COMMUNICATIONS",
}

func TestClientCreateRefusesTheCommunicationsAudience(t *testing.T) {
	created := 0
	svc := NewClientService(&fakeClientRepo{createFn: func(context.Context, string, *domain.Client) error {
		created++
		return nil
	}})
	for _, audience := range reservedCommunicationsAudiences {
		if _, err := svc.Create(context.Background(), "conveste", domain.ClientCreateReq{ClientId: audience}); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("client %q = %v", audience, err)
		}
	}
	if created != 0 {
		t.Fatalf("reserved audience reached the store %d times", created)
	}
	if _, err := svc.Create(context.Background(), "conveste", domain.ClientCreateReq{ClientId: "code-admin-communications-app"}); err != nil {
		t.Fatalf("a look-alike prefix is an ordinary client: %v", err)
	}
}

func TestUserTokenExchangeRefusesTheCommunicationsAudience(t *testing.T) {
	repo := &mockUserRepo{}
	svc := NewUserService(repo, &mockMembershipRepo{}, &mockRoleService{}, &mockClientService{}, "secret", "https://issuer", "tikti", makePEMKey(t), "kid-1").(*userService)
	looked := false
	repo.findByEmailFn = func(context.Context, string) (*domain.User, error) {
		looked = true
		return &domain.User{Id: "u1", Status: domain.UserStatusActive}, nil
	}
	idToken := signIDToken(t, "secret", "u@x.com")
	for _, audience := range reservedCommunicationsAudiences {
		if _, err := svc.TokenExchange(context.Background(), domain.TokenExchangeReq{IdToken: idToken, Audience: audience, TenantID: "t1"}); !errors.Is(err, domain.ErrInvalidAudience) {
			t.Fatalf("user exchange for %q = %v", audience, err)
		}
	}
	if looked {
		t.Fatal("the reserved audience was refused only after the user lookup")
	}
}

func TestCodeQBindingTopicNameRefusesReservedPlatformCommands(t *testing.T) {
	for _, topicID := range []string{"conveste.cf-communications", "conveste.cf-logs", "conveste.cf-x"} {
		if _, ok := codeqBindingTopicName("conveste", topicID); ok {
			t.Fatalf("reserved topic %q accepted", topicID)
		}
	}
	if name, ok := codeqBindingTopicName("conveste", "conveste.cflow-executar"); !ok || name != "cflow-executar" {
		t.Fatalf("ordinary topic refused: %q %v", name, ok)
	}
}

func TestCodeQBindingExchangeRefusesAReservedTopicBeforeTheAuthority(t *testing.T) {
	fixture := newCBFixture(t, nil)
	req := subscribeRequest()
	req.CodeQTopicID = cbTenant + ".cf-communications"
	_, err := fixture.service.Exchange(context.Background(), req)
	expectRefusal(t, "reserved topic", err, 400, CodeQBindingCodeInvalidRequest)
	if fixture.authority.calls() != 0 {
		t.Fatal("reserved topic reached the authority")
	}
}

func TestUpsertBindingRefusesReservedEventTypes(t *testing.T) {
	repo := &memoryWorkloadBindingRepo{}
	svc := NewWorkloadIdentityService(repo, &fakeWorkloadVerifier{}, "https://tikti", "", "kid", time.Minute)
	for _, eventTypes := range [][]string{{"cf-communications"}, {"orders", "cf-logs"}, {"CF-Communications"}, {" cf-x"}} {
		_, err := svc.UpsertBinding(context.Background(), domain.WorkloadBindingUpsertReq{
			Subject: testWorkloadSubject, Namespace: "code-admin", ServiceAccount: "code-admin-controller-queue",
			Grants: []domain.WorkloadGrant{{TenantID: "conveste", Audience: domain.WorkloadWorkerAudience,
				Scopes: []string{domain.WorkloadClaimScope, domain.WorkloadNackScope, domain.WorkloadResultScope}, EventTypes: eventTypes}},
		})
		if !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("event types %q = %v", eventTypes, err)
		}
	}
	if repo.upsertCalls != 0 {
		t.Fatal("a reserved event type reached the store")
	}
}

func TestLegacyExchangeNeverGrantsAStoredReservedEventType(t *testing.T) {
	subject, _ := domain.ParseWorkloadSubject(testWorkloadSubject)
	binding := &domain.WorkloadBinding{
		Subject: subject.Subject, Namespace: subject.Namespace, ServiceAccount: subject.ServiceAccount,
		Grants: []domain.WorkloadGrant{{TenantID: "conveste", Audience: domain.WorkloadWorkerAudience,
			Scopes:     []string{domain.WorkloadClaimScope, domain.WorkloadNackScope, domain.WorkloadResultScope},
			EventTypes: []string{"cf-communications"}}},
	}
	if _, allowed := workloadBindingGrant(binding, subject, "conveste", domain.WorkloadWorkerAudience,
		[]string{domain.WorkloadClaimScope, domain.WorkloadNackScope, domain.WorkloadResultScope}); allowed {
		t.Fatal("a stored cf-* event type was granted")
	}
}

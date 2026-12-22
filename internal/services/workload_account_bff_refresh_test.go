package services

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/iam/refresh"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const testRefreshBinding = "workload-account-bff:v1:bereia:workload-bereia:bereia-api:bereia-api"

// workloadAccountFamilies is a scripted WorkloadAccountRefreshFamilies.
type workloadAccountFamilies struct {
	identity   *domain.SignInResp
	err        error
	revokeErr  error
	mintErr    error
	refreshed  []string
	revoked    []string
	bindings   []string
	mintCalled bool
}

func (f *workloadAccountFamilies) RefreshBound(ctx context.Context, binding, token string, mint refresh.Mint) (*domain.SignInResp, error) {
	f.bindings = append(f.bindings, binding)
	f.refreshed = append(f.refreshed, token)
	if f.err != nil {
		return nil, f.err
	}
	minted := *f.identity
	minted.RefreshToken, minted.RefreshExpiresIn = "", 0
	f.mintCalled = true
	if err := mint(ctx, &minted); err != nil {
		f.mintErr = err
		return nil, err
	}
	rotated := *f.identity
	return &rotated, nil
}

func (f *workloadAccountFamilies) RevokeBound(_ context.Context, binding, token string) error {
	f.bindings = append(f.bindings, binding)
	f.revoked = append(f.revoked, token)
	return f.revokeErr
}

func refreshClient() config.WorkloadAccountBFFClientConfig {
	client := testWorkloadAccountClient()
	client.RefreshTokens = true
	return client
}

func readerUser(t *testing.T) *workloadAccountUsers {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("correct horse battery staple"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return &workloadAccountUsers{user: &domain.User{
		Id: "user-1", Email: "reader@example.com", Password: string(hash), Status: domain.UserStatusActive,
	}}
}

func newRefreshBroker(t *testing.T, client config.WorkloadAccountBFFClientConfig, roles []string, tokens *workloadAccountTokens, families WorkloadAccountRefreshFamilies) WorkloadAccountBFFService {
	t.Helper()
	service := NewWorkloadAccountBFFService(
		workloadAccountVerifier{subject: testWorkloadAccountSubject()}, readerUser(t), nil, nil, tokens,
		&workloadAccountDeletion{}, []config.WorkloadAccountBFFClientConfig{client}, &workloadAccountDirectory{roles: roles},
	)
	if families != nil {
		service.(WorkloadAccountRefreshBinder).BindRefreshFamilies(families)
	}
	return service
}

var readerCredentials = domain.WorkloadAccountCredentials{Email: "reader@example.com", Password: "correct horse battery staple"}

func TestWorkloadAccountSessionKeepsTheExactShapeWithoutOptIn(t *testing.T) {
	tokens := &workloadAccountTokens{}
	families := &workloadAccountFamilies{}
	service := newRefreshBroker(t, testWorkloadAccountClient(), []string{"bereia-user"}, tokens, families)
	result, err := service.Session(context.Background(), "projected-token", readerCredentials)
	if err != nil {
		t.Fatal(err)
	}
	if tokens.signIn.RefreshBinding != "" || !tokens.signIn.WithoutRefreshToken {
		t.Fatalf("a client without refreshTokens must start no family: %#v", tokens.signIn)
	}
	raw, _ := json.Marshal(result)
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	if want := []string{"accessToken", "email", "expiresIn", "localId", "tokenType"}; !slices.Equal(keys, want) {
		t.Fatalf("session fields=%v want=%v", keys, want)
	}
	if _, err := service.Refresh(context.Background(), "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: "rt_x.y"}); !errors.Is(err, domain.ErrWorkloadRefreshDisabled) {
		t.Fatalf("a client without refreshTokens refreshed: %v", err)
	}
	if len(families.refreshed) != 0 {
		t.Fatalf("refresh reached the families: %v", families.refreshed)
	}
}

func TestWorkloadAccountSessionReturnsABoundRefreshToken(t *testing.T) {
	tokens := &workloadAccountTokens{}
	service := newRefreshBroker(t, refreshClient(), []string{"bereia-user"}, tokens, &workloadAccountFamilies{})
	result, err := service.Session(context.Background(), "projected-token", readerCredentials)
	if err != nil {
		t.Fatal(err)
	}
	if tokens.signIn.RefreshBinding != testRefreshBinding || tokens.signIn.WithoutRefreshToken {
		t.Fatalf("sign-in must request a family bound to the client: %#v", tokens.signIn)
	}
	if result.AccessToken != "access-token" || result.RefreshToken != "rt_issued.secret" || result.RefreshExpiresIn != 604800 || result.ExpiresIn != 900 {
		t.Fatalf("session=%#v", result)
	}

	unbound := newRefreshBroker(t, refreshClient(), []string{"bereia-user"}, &workloadAccountTokens{}, nil)
	if _, err := unbound.Session(context.Background(), "projected-token", readerCredentials); !errors.Is(err, domain.ErrWorkloadAccountUnavailable) {
		t.Fatalf("an opted-in client without a refresh authority must fail closed: %v", err)
	}
}

func TestWorkloadAccountSessionDiscardsTheFamilyWhenExchangeFails(t *testing.T) {
	tokens := &workloadAccountTokens{exchangeErr: domain.ErrUnauthorizedScope}
	families := &workloadAccountFamilies{}
	service := newRefreshBroker(t, refreshClient(), []string{"bereia-user"}, tokens, families)
	if _, err := service.Session(context.Background(), "projected-token", readerCredentials); !errors.Is(err, domain.ErrWorkloadBindingDenied) {
		t.Fatalf("exchange denial: %v", err)
	}
	if !slices.Equal(families.revoked, []string{"rt_issued.secret"}) || families.bindings[0] != testRefreshBinding {
		t.Fatalf("the unused family must be revoked: revoked=%v bindings=%v", families.revoked, families.bindings)
	}
}

func TestWorkloadAccountRefreshRotatesAndExchanges(t *testing.T) {
	client := refreshClient()
	client.MemberScopes = []string{"bereia:application:self"}
	tokens := &workloadAccountTokens{}
	families := &workloadAccountFamilies{identity: &domain.SignInResp{
		IdToken: "identity-token-2", LocalId: "user-1", Email: "reader@example.com", ExpiresIn: 3600,
		RefreshToken: "rt_next.secret", RefreshExpiresIn: 604800,
	}}
	service := newRefreshBroker(t, client, []string{"bereia-user"}, tokens, families)
	result, err := service.Refresh(context.Background(), "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: "rt_current.secret"})
	if err != nil {
		t.Fatal(err)
	}
	want := &domain.WorkloadAccountSessionResp{
		AccessToken: "access-token", TokenType: "Bearer", LocalId: "user-1", Email: "reader@example.com",
		ExpiresIn: 900, RefreshToken: "rt_next.secret", RefreshExpiresIn: 604800,
	}
	if !reflect.DeepEqual(result, want) {
		t.Fatalf("refresh=%#v want=%#v", result, want)
	}
	exchange := domain.TokenExchangeReq{
		IdToken: "identity-token-2", Audience: "bereia-api", TenantID: "bereia", TTLSeconds: 900,
		Scopes: []string{"bereia-api:read", "bereia-api:write", "bereia:application:self"},
	}
	if !reflect.DeepEqual(tokens.exchange, exchange) || !slices.Equal(families.bindings, []string{testRefreshBinding}) ||
		!slices.Equal(families.refreshed, []string{"rt_current.secret"}) {
		t.Fatalf("exchange=%#v bindings=%v refreshed=%v", tokens.exchange, families.bindings, families.refreshed)
	}
}

func TestWorkloadAccountRefreshMapsFamilyOutcomes(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want error
	}{
		{name: "invalid grant", err: refresh.ErrInvalidGrant, want: domain.ErrWorkloadRefreshInvalid},
		{name: "concurrent", err: refresh.ErrConcurrentRefresh, want: domain.ErrWorkloadRefreshConflict},
		{name: "unavailable", err: refresh.ErrUnavailable, want: domain.ErrWorkloadAccountUnavailable},
		{name: "unexpected", err: errors.New("kvrocks timeout"), want: domain.ErrWorkloadAccountUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			families := &workloadAccountFamilies{err: test.err}
			service := newRefreshBroker(t, refreshClient(), []string{"bereia-user"}, &workloadAccountTokens{}, families)
			if _, err := service.Refresh(context.Background(), "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: "rt_current.secret"}); !errors.Is(err, test.want) {
				t.Fatalf("error=%v want=%v", err, test.want)
			}
			if len(families.revoked) != 0 {
				t.Fatalf("only a lost tenant role revokes the family: %v", families.revoked)
			}
		})
	}
}

func TestWorkloadAccountRefreshEndsTheFamilyWhenTheRoleIsGone(t *testing.T) {
	tokens := &workloadAccountTokens{}
	families := &workloadAccountFamilies{identity: &domain.SignInResp{
		IdToken: "identity-token-2", LocalId: "user-1", Email: "reader@example.com", RefreshToken: "rt_next.secret", RefreshExpiresIn: 604800,
	}}
	service := newRefreshBroker(t, refreshClient(), []string{"other-role"}, tokens, families)
	if _, err := service.Refresh(context.Background(), "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: "rt_current.secret"}); !errors.Is(err, domain.ErrWorkloadRefreshDenied) {
		t.Fatalf("lost role: %v", err)
	}
	if tokens.exchange.Audience != "" {
		t.Fatalf("a user without the tenant role received a token: %#v", tokens.exchange)
	}
	if !slices.Equal(families.revoked, []string{"rt_current.secret"}) {
		t.Fatalf("the family must end with the role: %v", families.revoked)
	}
}

func TestWorkloadAccountRefreshKeepsTheFamilyWhenTheExchangeFails(t *testing.T) {
	// The exchange reports store failures as authorization errors: none of
	// them may end the family once the directory confirmed the role.
	for _, failure := range []error{domain.ErrInvalidTenant, domain.ErrUnauthorizedScope, domain.ErrInvalidCreds, errors.New("kvrocks timeout")} {
		tokens := &workloadAccountTokens{exchangeErr: failure}
		families := &workloadAccountFamilies{identity: &domain.SignInResp{
			IdToken: "identity-token-2", LocalId: "user-1", Email: "reader@example.com", RefreshToken: "rt_next.secret", RefreshExpiresIn: 604800,
		}}
		service := newRefreshBroker(t, refreshClient(), []string{"bereia-user"}, tokens, families)
		if _, err := service.Refresh(context.Background(), "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: "rt_current.secret"}); !errors.Is(err, domain.ErrWorkloadAccountUnavailable) {
			t.Fatalf("exchange %v: %v", failure, err)
		}
		if len(families.revoked) != 0 {
			t.Fatalf("exchange %v revoked the family: %v", failure, families.revoked)
		}
	}
}

func TestWorkloadAccountRefreshRejectsUnsafeTokensBeforeTheFamilies(t *testing.T) {
	families := &workloadAccountFamilies{}
	service := newRefreshBroker(t, refreshClient(), []string{"bereia-user"}, &workloadAccountTokens{}, families)
	for _, token := range []string{"", "rt_a b", "rt_a;b", "rt_\"x", string(make([]byte, 513))} {
		if _, err := service.Refresh(context.Background(), "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: token}); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("token %q: %v", token, err)
		}
	}
	if len(families.refreshed) != 0 {
		t.Fatalf("unsafe tokens reached the families: %v", families.refreshed)
	}
	denied := NewWorkloadAccountBFFService(
		workloadAccountVerifier{err: domain.ErrWorkloadTokenInvalid}, readerUser(t), nil, nil, &workloadAccountTokens{},
		&workloadAccountDeletion{}, []config.WorkloadAccountBFFClientConfig{refreshClient()}, &workloadAccountDirectory{},
	)
	if _, err := denied.Refresh(context.Background(), "bad", domain.WorkloadAccountRefreshReq{RefreshToken: "rt_current.secret"}); !errors.Is(err, domain.ErrWorkloadTokenInvalid) {
		t.Fatalf("workload authentication must come first: %v", err)
	}
	if err := denied.Revoke(context.Background(), "bad", domain.WorkloadAccountRefreshReq{RefreshToken: "rt_current.secret"}); !errors.Is(err, domain.ErrWorkloadTokenInvalid) {
		t.Fatalf("revoke must authenticate the workload: %v", err)
	}
}

func TestWorkloadAccountRevoke(t *testing.T) {
	families := &workloadAccountFamilies{}
	service := newRefreshBroker(t, refreshClient(), []string{"bereia-user"}, &workloadAccountTokens{}, families)
	if err := service.Revoke(context.Background(), "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: "rt_current.secret"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(families.revoked, []string{"rt_current.secret"}) || !slices.Equal(families.bindings, []string{testRefreshBinding}) {
		t.Fatalf("revoked=%v bindings=%v", families.revoked, families.bindings)
	}
	if err := service.Revoke(context.Background(), "projected-token", domain.WorkloadAccountRefreshReq{}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("an empty token is a bad request: %v", err)
	}
	families.revokeErr = refresh.ErrUnavailable
	if err := service.Revoke(context.Background(), "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: "rt_current.secret"}); !errors.Is(err, domain.ErrWorkloadAccountUnavailable) {
		t.Fatalf("storage failure: %v", err)
	}
	none := newRefreshBroker(t, testWorkloadAccountClient(), []string{"bereia-user"}, &workloadAccountTokens{}, nil)
	if err := none.Revoke(context.Background(), "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: "rt_current.secret"}); err != nil {
		t.Fatalf("without a refresh authority there is nothing to revoke: %v", err)
	}
}

// refreshIssuer stands in for UserService.IssueRefreshedSession.
type refreshIssuer struct{}

func (refreshIssuer) IssueRefreshedSession(_ context.Context, userID string, _ int, _ []string, _ string, _ time.Time) (*domain.SignInResp, error) {
	return &domain.SignInResp{IdToken: "identity-" + userID, LocalId: userID, Email: "reader@example.com", ExpiresIn: 3600}, nil
}

func TestWorkloadAccountRefreshWithTheRealFamilies(t *testing.T) {
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	families, err := refresh.NewService(refresh.NewRedisStore(client), nil, nil, refresh.Policy{AbsoluteLifetime: 30 * 24 * time.Hour, IdleTimeout: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	families.BindSessionIssuer(refreshIssuer{})
	ctx := context.Background()
	token, _, err := families.IssueBoundFamily(ctx, testRefreshBinding, "user-1", 0, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	tokens := &workloadAccountTokens{exchangeErr: errors.New("exchange down")}
	service := newRefreshBroker(t, refreshClient(), []string{"bereia-user"}, tokens, families)
	if _, err := service.Refresh(ctx, "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: token}); !errors.Is(err, domain.ErrWorkloadAccountUnavailable) {
		t.Fatalf("exchange failure: %v", err)
	}
	tokens.exchangeErr = nil
	first, err := service.Refresh(ctx, "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: token})
	if err != nil || first.RefreshToken == "" || first.RefreshToken == token || tokens.exchange.IdToken != "identity-user-1" {
		t.Fatalf("a failed exchange consumed the token or refresh failed: %#v %v", first, err)
	}
	if _, err := service.Refresh(ctx, "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: token}); !errors.Is(err, domain.ErrWorkloadRefreshConflict) {
		t.Fatalf("an immediate replay is a concurrent refresh: %v", err)
	}
	second, err := service.Refresh(ctx, "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: first.RefreshToken})
	if err != nil || second.RefreshToken == first.RefreshToken {
		t.Fatalf("second rotation: %#v %v", second, err)
	}
	if err := service.Revoke(ctx, "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: second.RefreshToken}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Refresh(ctx, "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: second.RefreshToken}); !errors.Is(err, domain.ErrWorkloadRefreshInvalid) {
		t.Fatalf("a revoked family refreshed: %v", err)
	}
	if _, err := families.Refresh(ctx, first.RefreshToken); !errors.Is(err, refresh.ErrInvalidGrant) {
		t.Fatalf("the public endpoint must refuse a broker family: %v", err)
	}
}

func TestWorkloadAccountRefreshRecoversALostResponse(t *testing.T) {
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	families, err := refresh.NewService(refresh.NewRedisStore(client), nil, nil,
		refresh.Policy{AbsoluteLifetime: 30 * 24 * time.Hour, IdleTimeout: 7 * 24 * time.Hour},
		refresh.WithSuccessorKey([]byte("successor-key-for-tests-32-bytes!")))
	if err != nil {
		t.Fatal(err)
	}
	families.BindSessionIssuer(refreshIssuer{})
	ctx := context.Background()
	token, _, _ := families.IssueBoundFamily(ctx, testRefreshBinding, "user-1", 0, nil, "")
	service := newRefreshBroker(t, refreshClient(), []string{"bereia-user"}, &workloadAccountTokens{}, families)

	delivered, err := service.Refresh(ctx, "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: token})
	if err != nil {
		t.Fatal(err)
	}
	// The BFF never received that answer and presents the old token again.
	again, err := service.Refresh(ctx, "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: token})
	if err != nil || again.RefreshToken != delivered.RefreshToken || again.AccessToken == "" {
		t.Fatalf("a lost response must be recoverable: %#v %v", again, err)
	}
	if _, err := service.Refresh(ctx, "projected-token", domain.WorkloadAccountRefreshReq{RefreshToken: again.RefreshToken}); err != nil {
		t.Fatalf("the recovered successor must be current: %v", err)
	}
}

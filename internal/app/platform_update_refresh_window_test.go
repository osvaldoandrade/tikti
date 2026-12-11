package app

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/refresh"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// CFP-121 (ADR-0031 §1 "Fresh sessions"): a refresh never renews the
// recent-authentication window, whether the family is bound to a session
// (Extend) or not (a new session is started on every refresh).
func TestRefreshNeverRenewsThePlatformUpdateAuthenticationWindow(t *testing.T) {
	keyPEM, _ := testRSAKeyPEM(t)
	cfg := &config.Config{JwtSecret: strings.Repeat("s", 32), IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti", JwksPrivateKey: keyPEM, JwksKeyID: "k1", ApiKey: "server-key"}
	cfg.IAM.Sessions.Enabled = true
	cfg.IAM.RefreshTokens = config.RefreshTokensConfig{Enabled: true, IDTokenTTLSeconds: 900}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	users := repository.NewRedisRepo(client)
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse battery"), bcrypt.MinCost)
	if err := users.CreateUser(t.Context(), &domain.User{Id: "u-alice", Email: "alice@example.com", Password: string(hash), Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword}); err != nil {
		t.Fatal(err)
	}
	sessions, err := newSessionService(cfg, client, audit.Discard)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now().UTC()
	refreshSvc, err := refresh.NewService(refresh.NewRedisStore(client), sessions, audit.Discard,
		refresh.Policy{AbsoluteLifetime: 30 * 24 * time.Hour, IdleTimeout: 7 * 24 * time.Hour}, refresh.WithClock(func() time.Time { return clock }))
	if err != nil {
		t.Fatal(err)
	}
	options := append([]services.UserServiceOption{sessionRegistryOption(cfg, sessions)}, refreshOptions(cfg, refreshSvc)...)
	userService := services.NewUserService(users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, cfg.JwksPrivateKey, cfg.JwksKeyID, options...)
	issuer, ok := userService.(refresh.SessionIssuer)
	if !ok {
		t.Fatal("user service cannot issue refreshed sessions")
	}
	refreshSvc.BindSessionIssuer(issuer)
	policy := domain.PlatformUpdateFreshAuthenticationPolicy{MaxAge: 15 * time.Minute, RequireMFA: true}

	// proof answers the CFP-121 recent-authentication proof for an idToken.
	proof := func(idToken string, now time.Time) (*services.SessionAuthentication, error) {
		t.Helper()
		claims, err := utils.ParseToken(idToken, cfg.JwtSecret)
		if err != nil {
			t.Fatal(err)
		}
		sid, _ := claims["sid"].(string)
		session, err := sessions.SessionAuthentication(t.Context(), "u-alice", sid)
		if err != nil || session == nil {
			t.Fatalf("SessionAuthentication(%q) = %+v, %v", sid, session, err)
		}
		version := 0
		return session, domain.VerifyPlatformUpdateFreshAuthentication(policy, now, "u-alice",
			&domain.PlatformUpdateAuthentication{SessionID: sid, TokenVersion: &version},
			&domain.PlatformUpdateSessionEvidence{UserID: session.UserID, SessionID: session.SessionID, AuthenticatedAt: session.AuthenticatedAt,
				ExpiresAt: session.ExpiresAt, AMR: session.AMR, UserActive: true})
	}

	// A family without a session, signed in with MFA twenty minutes ago (a
	// family issued before the registry was enabled). Each refresh starts a
	// new session; none of them may read as a fresh MFA sign-in.
	signedIn := clock.Add(-20 * time.Minute)
	clock = signedIn
	token, _, err := refreshSvc.IssueFamily(t.Context(), "u-alice", 0, []string{"mfa", "otp", "pwd"}, "")
	if err != nil {
		t.Fatal(err)
	}
	clock = time.Now().UTC()
	seen := []string{}
	for i := 0; i < 2; i++ {
		resp, err := refreshSvc.Refresh(t.Context(), token)
		if err != nil {
			t.Fatalf("refresh %d: %v", i, err)
		}
		token = resp.RefreshToken
		session, err := proof(resp.IdToken, time.Now())
		if !errors.Is(err, domain.ErrPlatformUpdateStepUpRequired) {
			t.Fatalf("refresh %d of a sessionless family proved recent authentication: %v", i, err)
		}
		if !session.AuthenticatedAt.Equal(signedIn) || !slices.Contains(session.AMR, "mfa") || slices.Contains(seen, session.SessionID) {
			t.Fatalf("refresh %d session = %+v (signed in %v)", i, session, signedIn)
		}
		seen = append(seen, session.SessionID)
	}

	// A family bound to a session: the refresh extends it and keeps the
	// sign-in instant, so the window still closes fifteen minutes after it.
	signed, err := userService.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "correct horse battery"})
	if err != nil || signed.RefreshToken == "" {
		t.Fatalf("sign-in: %+v %v", signed, err)
	}
	before, err := proof(signed.IdToken, time.Now())
	if !errors.Is(err, domain.ErrPlatformUpdateStepUpRequired) { // password only: no mfa
		t.Fatalf("password sign-in proof = %v", err)
	}
	if _, err := proof(signed.IdToken, before.AuthenticatedAt.Add(time.Minute)); !errors.Is(err, domain.ErrPlatformUpdateStepUpRequired) {
		t.Fatalf("single-factor proof = %v", err)
	}
	clock = time.Now().UTC().Add(14 * time.Minute)
	resp, err := refreshSvc.Refresh(t.Context(), signed.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := proof(resp.IdToken, time.Now())
	if after.SessionID != before.SessionID || !after.AuthenticatedAt.Equal(before.AuthenticatedAt) {
		t.Fatalf("refresh moved the authentication instant: before %+v, after %+v", before, after)
	}
	single := policy
	single.RequireMFA = false
	version := 0
	evidence := &domain.PlatformUpdateSessionEvidence{UserID: "u-alice", SessionID: after.SessionID, AuthenticatedAt: after.AuthenticatedAt,
		ExpiresAt: after.ExpiresAt, AMR: after.AMR, UserActive: true}
	presented := &domain.PlatformUpdateAuthentication{SessionID: after.SessionID, TokenVersion: &version}
	if err := domain.VerifyPlatformUpdateFreshAuthentication(single, after.AuthenticatedAt.Add(14*time.Minute), "u-alice", presented, evidence); err != nil {
		t.Fatalf("inside the window: %v", err)
	}
	if err := domain.VerifyPlatformUpdateFreshAuthentication(single, after.AuthenticatedAt.Add(16*time.Minute), "u-alice", presented, evidence); !errors.Is(err, domain.ErrPlatformUpdateStepUpRequired) {
		t.Fatalf("the refresh renewed the window: %v", err)
	}
}

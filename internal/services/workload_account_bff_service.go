package services

import (
	"context"
	"errors"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/iam/refresh"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

type workloadAccountProjectedTokenVerifier interface {
	VerifyProjectedToken(context.Context, string) (domain.WorkloadSubject, error)
}

type workloadAccountUserStore interface {
	FindByEmail(context.Context, string) (*domain.User, error)
	CreateUser(context.Context, *domain.User) error
	DeleteByEmail(context.Context, string) error
}

type workloadAccountMembershipReader interface {
	Get(context.Context, string, string) (*domain.Membership, error)
}

type workloadAccountTokenService interface {
	SignIn(context.Context, domain.SignInReq) (*domain.SignInResp, error)
	TokenExchange(context.Context, domain.TokenExchangeReq) (*domain.TokenExchangeResp, error)
}

type workloadAccountDeletionStore interface {
	Delete(context.Context, string, string, string) error
}

// WorkloadAccountBFFService is the secretless, workload-authenticated account
// boundary used by tenant BFFs such as bereia-api.
type WorkloadAccountBFFService interface {
	Register(context.Context, string, domain.WorkloadAccountCredentials) (*domain.WorkloadAccountRegistrationResp, bool, error)
	Session(context.Context, string, domain.WorkloadAccountCredentials) (*domain.WorkloadAccountSessionResp, error)
	Refresh(context.Context, string, domain.WorkloadAccountRefreshReq) (*domain.WorkloadAccountSessionResp, error)
	Revoke(context.Context, string, domain.WorkloadAccountRefreshReq) error
	Delete(context.Context, string, domain.WorkloadAccountCredentials) error
}

// WorkloadAccountRefreshFamilies rotates and revokes refresh-token families
// bound to one broker client (docs/iam/05). *refresh.Service implements it.
type WorkloadAccountRefreshFamilies interface {
	RefreshBound(ctx context.Context, binding, token string, mint refresh.Mint) (*domain.SignInResp, error)
	RevokeBound(ctx context.Context, binding, token string) error
}

// WorkloadAccountRefreshBinder attaches the refresh authority once it exists.
// Without it, clients that opted into refresh tokens fail as unavailable.
type WorkloadAccountRefreshBinder interface {
	BindRefreshFamilies(WorkloadAccountRefreshFamilies)
}

// maxWorkloadAccountRefreshTokenBytes bounds the opaque token; Tikti issues
// rt_<22>.<43>, far below it.
const maxWorkloadAccountRefreshTokenBytes = 512

type workloadAccountBFFService struct {
	verifier    workloadAccountProjectedTokenVerifier
	users       workloadAccountUserStore
	memberships workloadAccountMembershipReader
	writer      MembershipV2WriteService
	access      repository.IdentityDirectoryRepository
	tokens      workloadAccountTokenService
	deletion    workloadAccountDeletionStore
	clients     map[string]config.WorkloadAccountBFFClientConfig
	refresh     WorkloadAccountRefreshFamilies
	now         func() time.Time
}

// BindRefreshFamilies implements WorkloadAccountRefreshBinder.
func (s *workloadAccountBFFService) BindRefreshFamilies(families WorkloadAccountRefreshFamilies) {
	s.refresh = families
}

func NewWorkloadAccountBFFService(
	verifier workloadAccountProjectedTokenVerifier,
	users workloadAccountUserStore,
	memberships workloadAccountMembershipReader,
	writer MembershipV2WriteService,
	tokens workloadAccountTokenService,
	deletion workloadAccountDeletionStore,
	clients []config.WorkloadAccountBFFClientConfig,
	access ...repository.IdentityDirectoryRepository,
) WorkloadAccountBFFService {
	bySubject := make(map[string]config.WorkloadAccountBFFClientConfig, len(clients))
	for _, client := range clients {
		subject := "system:serviceaccount:" + client.Namespace + ":" + client.ServiceAccount
		client.Scopes = append([]string(nil), client.Scopes...)
		client.MemberScopes = append([]string(nil), client.MemberScopes...)
		client.AdditionalRoles = append([]config.WorkloadAccountBFFRoleConfig(nil), client.AdditionalRoles...)
		for index := range client.AdditionalRoles {
			client.AdditionalRoles[index].Scopes = append([]string(nil), client.AdditionalRoles[index].Scopes...)
		}
		bySubject[subject] = client
	}
	service := &workloadAccountBFFService{
		verifier: verifier, users: users, memberships: memberships, writer: writer,
		tokens: tokens, deletion: deletion, clients: bySubject, now: time.Now,
	}
	if len(access) == 1 {
		service.access = access[0]
	}
	return service
}

func (s *workloadAccountBFFService) Delete(
	ctx context.Context,
	projectedToken string,
	credentials domain.WorkloadAccountCredentials,
) error {
	client, err := s.authorize(ctx, projectedToken)
	if err != nil {
		return err
	}
	credentials, err = validWorkloadAccountCredentials(credentials)
	if err != nil {
		return err
	}
	if s.users == nil || s.memberships == nil || s.deletion == nil {
		return domain.ErrWorkloadAccountUnavailable
	}
	user, err := s.users.FindByEmail(ctx, credentials.Email)
	if err != nil {
		return domain.ErrWorkloadAccountUnavailable
	}
	if user == nil || user.Status != domain.UserStatusActive || user.AuthSource != domain.AuthSourcePassword ||
		!utils.VerifyPassword(user.Password, credentials.Password) {
		return domain.ErrInvalidCreds
	}
	membership, err := s.memberships.Get(ctx, client.TenantID, user.Id)
	if err != nil {
		return domain.ErrWorkloadAccountUnavailable
	}
	if !validWorkloadAccountMembership(membership, client, user.Id) {
		return domain.ErrWorkloadBindingDenied
	}
	if err := s.deletion.Delete(ctx, client.TenantID, user.Id, user.Email); err != nil {
		if errors.Is(err, domain.ErrInvalidArgument) || errors.Is(err, domain.ErrNotFound) ||
			errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return domain.ErrWorkloadAccountUnavailable
	}
	return nil
}

func (s *workloadAccountBFFService) Register(
	ctx context.Context,
	projectedToken string,
	credentials domain.WorkloadAccountCredentials,
) (*domain.WorkloadAccountRegistrationResp, bool, error) {
	client, err := s.authorize(ctx, projectedToken)
	if err != nil {
		return nil, false, err
	}
	credentials, err = validWorkloadAccountCredentials(credentials)
	if err != nil {
		return nil, false, err
	}
	user, created, err := s.ensurePasswordUser(ctx, client, credentials)
	if err != nil {
		return nil, false, err
	}
	validAssignment := false
	if s.access != nil {
		assignment, _, assignmentErr := s.access.PutAccessAssignment(ctx, client.TenantID, domain.AccessPrincipalUser, user.Id, []string{client.Role}, "")
		err = assignmentErr
		validAssignment = assignment != nil && assignment.TenantID == client.TenantID && assignment.PrincipalID == user.Id && assignment.PrincipalType == domain.AccessPrincipalUser && slices.Equal(assignment.Roles, []string{client.Role})
		if errors.Is(assignmentErr, domain.ErrVersionConflict) && !created {
			// A registration replay must never replace roles granted outside the
			// workload broker. Accept an existing assignment only if it already
			// contains the broker's exact base role.
			current, readErr := s.access.GetAccessAssignment(ctx, client.TenantID, domain.AccessPrincipalUser, user.Id)
			switch {
			case readErr != nil:
				err = domain.ErrWorkloadAccountUnavailable
			case current != nil && current.TenantID == client.TenantID && current.PrincipalType == domain.AccessPrincipalUser &&
				current.PrincipalID == user.Id && slices.Contains(current.Roles, client.Role):
				err = nil
				validAssignment = true
			default:
				err = domain.ErrWorkloadAccountConflict
			}
		}
	} else {
		membership, _, membershipErr := s.writer.Ensure(ctx, client.TenantID, user.Id, []string{client.Role})
		err = membershipErr
		validAssignment = validWorkloadAccountMembership(membership, client, user.Id)
	}
	if err != nil || !validAssignment {
		if created {
			_ = s.users.DeleteByEmail(ctx, user.Email)
		}
		if errors.Is(err, domain.ErrMembershipConflict) || errors.Is(err, domain.ErrVersionConflict) ||
			errors.Is(err, domain.ErrWorkloadAccountConflict) {
			return nil, false, domain.ErrWorkloadAccountConflict
		}
		return nil, false, domain.ErrWorkloadAccountUnavailable
	}
	return &domain.WorkloadAccountRegistrationResp{
		LocalId: user.Id, Email: user.Email, TenantID: client.TenantID,
		Role: client.Role, CreatedAt: user.CreatedAt,
	}, created, nil
}

func (s *workloadAccountBFFService) Session(
	ctx context.Context,
	projectedToken string,
	credentials domain.WorkloadAccountCredentials,
) (*domain.WorkloadAccountSessionResp, error) {
	client, err := s.authorize(ctx, projectedToken)
	if err != nil {
		return nil, err
	}
	credentials, err = validWorkloadAccountCredentials(credentials)
	if err != nil {
		return nil, err
	}
	if s.users == nil || s.tokens == nil || s.access == nil && s.memberships == nil ||
		client.RefreshTokens && s.refresh == nil {
		return nil, domain.ErrWorkloadAccountUnavailable
	}
	user, err := s.users.FindByEmail(ctx, credentials.Email)
	if err != nil {
		return nil, domain.ErrWorkloadAccountUnavailable
	}
	if user == nil || user.Status != domain.UserStatusActive ||
		!utils.VerifyPassword(user.Password, credentials.Password) {
		return nil, domain.ErrInvalidCreds
	}
	sessionScopes, err := s.sessionScopes(ctx, client, user.Id)
	if err != nil {
		return nil, err
	}
	signIn := domain.SignInReq{
		Email: credentials.Email, Password: credentials.Password, ReturnSecureToken: true,
		WithoutRefreshToken: !client.RefreshTokens,
	}
	if client.RefreshTokens {
		signIn.RefreshBinding = workloadAccountRefreshBinding(client)
	}
	identity, err := s.tokens.SignIn(ctx, signIn)
	if err != nil {
		if errors.Is(err, domain.ErrInvalidCreds) {
			return nil, domain.ErrInvalidCreds
		}
		return nil, domain.ErrWorkloadAccountUnavailable
	}
	if identity == nil || identity.IdToken == "" || identity.LocalId != user.Id || identity.Email != user.Email {
		s.discardRefreshToken(ctx, client, identity)
		return nil, domain.ErrWorkloadAccountUnavailable
	}
	if client.RefreshTokens && (!validWorkloadAccountRefreshToken(identity.RefreshToken) || identity.RefreshExpiresIn < 1) {
		s.discardRefreshToken(ctx, client, identity)
		return nil, domain.ErrWorkloadAccountUnavailable
	}
	exchanged, err := s.exchange(ctx, client, identity.IdToken, sessionScopes)
	if err != nil {
		s.discardRefreshToken(ctx, client, identity)
		return nil, err
	}
	result := &domain.WorkloadAccountSessionResp{
		AccessToken: exchanged.AccessToken, TokenType: exchanged.TokenType,
		LocalId: user.Id, Email: user.Email, ExpiresIn: exchanged.ExpiresIn,
	}
	if client.RefreshTokens {
		result.RefreshToken, result.RefreshExpiresIn = identity.RefreshToken, identity.RefreshExpiresIn
	}
	return result, nil
}

// Refresh rotates the client's bound refresh token and exchanges the new
// idToken for a fresh access token, re-checking the user's tenant roles. The
// rotation is stored only after the access token exists, so a failed exchange
// never consumes the token the BFF still holds.
func (s *workloadAccountBFFService) Refresh(
	ctx context.Context,
	projectedToken string,
	request domain.WorkloadAccountRefreshReq,
) (*domain.WorkloadAccountSessionResp, error) {
	client, err := s.authorize(ctx, projectedToken)
	if err != nil {
		return nil, err
	}
	if !client.RefreshTokens {
		return nil, domain.ErrWorkloadRefreshDisabled
	}
	if !validWorkloadAccountRefreshToken(request.RefreshToken) {
		return nil, domain.ErrInvalidArgument
	}
	if s.refresh == nil || s.tokens == nil || s.access == nil && s.memberships == nil {
		return nil, domain.ErrWorkloadAccountUnavailable
	}
	binding := workloadAccountRefreshBinding(client)
	var exchanged *domain.TokenExchangeResp
	identity, err := s.refresh.RefreshBound(ctx, binding, request.RefreshToken, func(ctx context.Context, identity *domain.SignInResp) error {
		if identity == nil || identity.IdToken == "" || !validWorkloadAccountIdentity(identity.LocalId, identity.Email) {
			return domain.ErrWorkloadAccountUnavailable
		}
		scopes, scopeErr := s.sessionScopes(ctx, client, identity.LocalId)
		if errors.Is(scopeErr, domain.ErrWorkloadBindingDenied) {
			return domain.ErrWorkloadRefreshDenied
		}
		if scopeErr != nil {
			return scopeErr
		}
		result, exchangeErr := s.exchange(ctx, client, identity.IdToken, scopes)
		if exchangeErr != nil {
			// The exchange reports store failures as authorization errors,
			// and the roles were just confirmed above: never end the family
			// on it. The rotation is not stored, so the BFF can retry.
			return domain.ErrWorkloadAccountUnavailable
		}
		exchanged = result
		return nil
	})
	switch {
	case err == nil:
	case errors.Is(err, refresh.ErrInvalidGrant):
		return nil, domain.ErrWorkloadRefreshInvalid
	case errors.Is(err, refresh.ErrConcurrentRefresh):
		return nil, domain.ErrWorkloadRefreshConflict
	case errors.Is(err, domain.ErrWorkloadRefreshDenied):
		// The directory says the user lost the tenant role: end the family
		// instead of letting the BFF retry a session that cannot be authorized.
		_ = s.refresh.RevokeBound(ctx, binding, request.RefreshToken)
		return nil, domain.ErrWorkloadRefreshDenied
	default:
		return nil, domain.ErrWorkloadAccountUnavailable
	}
	if identity == nil || exchanged == nil || !validWorkloadAccountRefreshToken(identity.RefreshToken) ||
		identity.RefreshExpiresIn < 1 || !validWorkloadAccountIdentity(identity.LocalId, identity.Email) {
		return nil, domain.ErrWorkloadAccountUnavailable
	}
	return &domain.WorkloadAccountSessionResp{
		AccessToken: exchanged.AccessToken, TokenType: exchanged.TokenType,
		LocalId: identity.LocalId, Email: identity.Email, ExpiresIn: exchanged.ExpiresIn,
		RefreshToken: identity.RefreshToken, RefreshExpiresIn: identity.RefreshExpiresIn,
	}, nil
}

// Revoke ends the client's bound family (logout). Like RFC 7009, a token that
// is unknown, expired or bound to another client is silently accepted.
func (s *workloadAccountBFFService) Revoke(
	ctx context.Context,
	projectedToken string,
	request domain.WorkloadAccountRefreshReq,
) error {
	client, err := s.authorize(ctx, projectedToken)
	if err != nil {
		return err
	}
	if request.RefreshToken == "" || len(request.RefreshToken) > maxWorkloadAccountRefreshTokenBytes {
		return domain.ErrInvalidArgument
	}
	if s.refresh == nil {
		// No refresh authority means no family can exist for this broker.
		return nil
	}
	if err := s.refresh.RevokeBound(ctx, workloadAccountRefreshBinding(client), request.RefreshToken); err != nil {
		return domain.ErrWorkloadAccountUnavailable
	}
	return nil
}

// sessionScopes resolves the scopes the user's effective tenant roles allow
// for this client; no matching role is a denial.
func (s *workloadAccountBFFService) sessionScopes(
	ctx context.Context,
	client config.WorkloadAccountBFFClientConfig,
	userID string,
) ([]string, error) {
	if s.access != nil {
		roles, _, err := s.access.GetEffectiveTenantRoles(ctx, userID, client.TenantID)
		if err != nil {
			return nil, domain.ErrWorkloadAccountUnavailable
		}
		scopes := workloadAccountSessionScopes(client, roles)
		if len(scopes) == 0 {
			return nil, domain.ErrWorkloadBindingDenied
		}
		return scopes, nil
	}
	if s.memberships == nil {
		return nil, domain.ErrWorkloadAccountUnavailable
	}
	membership, err := s.memberships.Get(ctx, client.TenantID, userID)
	if err != nil {
		return nil, domain.ErrWorkloadAccountUnavailable
	}
	if !validWorkloadAccountMembership(membership, client, userID) {
		return nil, domain.ErrWorkloadBindingDenied
	}
	scopes := append(append([]string(nil), client.Scopes...), client.MemberScopes...)
	slices.Sort(scopes)
	return scopes, nil
}

// exchange turns an idToken into the client's tenant-scoped access token.
func (s *workloadAccountBFFService) exchange(
	ctx context.Context,
	client config.WorkloadAccountBFFClientConfig,
	idToken string,
	scopes []string,
) (*domain.TokenExchangeResp, error) {
	exchanged, err := s.tokens.TokenExchange(ctx, domain.TokenExchangeReq{
		IdToken: idToken, Audience: client.Audience, Scopes: scopes,
		TenantID: client.TenantID, TTLSeconds: client.TTLSeconds,
	})
	if err != nil {
		if errors.Is(err, domain.ErrInvalidCreds) || errors.Is(err, domain.ErrInvalidTenant) ||
			errors.Is(err, domain.ErrUnauthorizedScope) {
			return nil, domain.ErrWorkloadBindingDenied
		}
		return nil, domain.ErrWorkloadAccountUnavailable
	}
	if exchanged == nil || !validWorkloadAccountToken(exchanged.AccessToken) || exchanged.TokenType != "Bearer" ||
		exchanged.ExpiresIn < 1 || exchanged.ExpiresIn > client.TTLSeconds {
		return nil, domain.ErrWorkloadAccountUnavailable
	}
	return exchanged, nil
}

// discardRefreshToken revokes a family started for a session that failed
// afterwards, so no unused family outlives the failed request.
func (s *workloadAccountBFFService) discardRefreshToken(
	ctx context.Context,
	client config.WorkloadAccountBFFClientConfig,
	identity *domain.SignInResp,
) {
	if !client.RefreshTokens || s.refresh == nil || identity == nil || identity.RefreshToken == "" {
		return
	}
	_ = s.refresh.RevokeBound(ctx, workloadAccountRefreshBinding(client), identity.RefreshToken)
}

// workloadAccountRefreshBinding names the one broker client that may rotate a
// family. Changing any of these fields ends every family the client issued.
func workloadAccountRefreshBinding(client config.WorkloadAccountBFFClientConfig) string {
	return "workload-account-bff:v1:" + client.TenantID + ":" + client.Namespace + ":" +
		client.ServiceAccount + ":" + client.Audience
}

func workloadAccountSessionScopes(client config.WorkloadAccountBFFClientConfig, roles []string) []string {
	var scopes []string
	if slices.Contains(roles, client.Role) {
		scopes = append(scopes, client.Scopes...)
		scopes = append(scopes, client.MemberScopes...)
	}
	for _, extra := range client.AdditionalRoles {
		if slices.Contains(roles, extra.Role) {
			scopes = append(scopes, extra.Scopes...)
		}
	}
	if len(scopes) == 0 {
		return nil
	}
	slices.Sort(scopes)
	return slices.Compact(scopes)
}

func (s *workloadAccountBFFService) authorize(
	ctx context.Context,
	projectedToken string,
) (config.WorkloadAccountBFFClientConfig, error) {
	if s == nil || s.verifier == nil || strings.TrimSpace(projectedToken) == "" {
		return config.WorkloadAccountBFFClientConfig{}, domain.ErrWorkloadTokenInvalid
	}
	subject, err := s.verifier.VerifyProjectedToken(ctx, projectedToken)
	if err != nil {
		return config.WorkloadAccountBFFClientConfig{}, err
	}
	client, allowed := s.clients[subject.Subject]
	if !allowed || subject.Namespace != client.Namespace || subject.ServiceAccount != client.ServiceAccount {
		return config.WorkloadAccountBFFClientConfig{}, domain.ErrWorkloadBindingDenied
	}
	return client, nil
}

func (s *workloadAccountBFFService) ensurePasswordUser(
	ctx context.Context,
	client config.WorkloadAccountBFFClientConfig,
	credentials domain.WorkloadAccountCredentials,
) (*domain.User, bool, error) {
	if s.users == nil || s.writer == nil && s.access == nil {
		return nil, false, domain.ErrWorkloadAccountUnavailable
	}
	existing, err := s.users.FindByEmail(ctx, credentials.Email)
	if err != nil {
		return nil, false, domain.ErrWorkloadAccountUnavailable
	}
	if existing != nil {
		if existing.Status != domain.UserStatusActive || !utils.VerifyPassword(existing.Password, credentials.Password) {
			return nil, false, domain.ErrWorkloadAccountConflict
		}
		return existing, false, nil
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(credentials.Password), bcrypt.DefaultCost)
	if err != nil {
		return nil, false, domain.ErrWorkloadAccountUnavailable
	}
	now := s.now().UTC()
	user := &domain.User{
		Id: uuid.NewString(), Email: credentials.Email, Password: string(hash),
		Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive,
		CompanyId: &client.TenantID, CreatedAt: now, AuthSource: domain.AuthSourcePassword,
		ProvisionedBy: domain.UserProvisionedByWorkloadAccountBFF,
	}
	if err := s.users.CreateUser(ctx, user); err != nil {
		if !errors.Is(err, domain.ErrEmailExists) {
			return nil, false, domain.ErrWorkloadAccountUnavailable
		}
		winner, findErr := s.users.FindByEmail(ctx, credentials.Email)
		if findErr != nil || winner == nil || winner.Status != domain.UserStatusActive ||
			!utils.VerifyPassword(winner.Password, credentials.Password) {
			return nil, false, domain.ErrWorkloadAccountConflict
		}
		return winner, false, nil
	}
	return user, true, nil
}

func validWorkloadAccountCredentials(
	credentials domain.WorkloadAccountCredentials,
) (domain.WorkloadAccountCredentials, error) {
	credentials.Email = strings.ToLower(strings.TrimSpace(credentials.Email))
	address, err := mail.ParseAddress(credentials.Email)
	if err != nil || address.Address != credentials.Email || len(credentials.Email) > 254 ||
		len(credentials.Password) < 12 || len(credentials.Password) > 72 || strings.ContainsRune(credentials.Password, '\x00') {
		return domain.WorkloadAccountCredentials{}, domain.ErrInvalidArgument
	}
	return credentials, nil
}

func validWorkloadAccountMembership(
	membership *domain.Membership,
	client config.WorkloadAccountBFFClientConfig,
	userID string,
) bool {
	return membership != nil && membership.TenantId == client.TenantID && membership.UserId == userID &&
		!membership.CreatedAt.IsZero() && slices.Equal(membership.Roles, []string{client.Role})
}

func validWorkloadAccountToken(value string) bool {
	return value != "" && len(value) <= 16<<10 && !strings.ContainsAny(value, " \r\n\t;,")
}

// validWorkloadAccountRefreshToken accepts only a bounded, cookie-safe value;
// the refresh service parses the exact rt_<family>.<secret> form.
func validWorkloadAccountRefreshToken(value string) bool {
	if value == "" || len(value) > maxWorkloadAccountRefreshTokenBytes {
		return false
	}
	for _, character := range []byte(value) {
		if character <= ' ' || character >= 0x7f || strings.IndexByte("\";,\\", character) >= 0 {
			return false
		}
	}
	return true
}

func validWorkloadAccountIdentity(userID, email string) bool {
	return userID != "" && len(userID) <= 256 && !strings.ContainsAny(userID, "\r\n\t") &&
		email != "" && len(email) <= 254
}

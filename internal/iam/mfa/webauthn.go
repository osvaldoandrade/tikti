package mfa

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const (
	maxAuthenticators = 10
	handleBytes       = 64
	ceremonyTTL       = 5 * time.Minute
)

// ErrWebAuthnDisabled is returned when WebAuthn is not configured.
var ErrWebAuthnDisabled = errors.New("webauthn is not enabled")

// WebAuthnConfig is the RP-ID/origin contract with the Console.
type WebAuthnConfig struct {
	RPID          string
	RPDisplayName string
	Origins       []string
}

type webauthnFactor struct {
	relyingParty *webauthn.WebAuthn
	ceremonies   CeremonyStore
}

// WithWebAuthn enables WebAuthn as a second factor.
func WithWebAuthn(config WebAuthnConfig, ceremonies CeremonyStore) (Option, error) {
	if ceremonies == nil {
		return nil, errors.New("mfa: webauthn requires a ceremony store")
	}
	relyingParty, err := webauthn.New(&webauthn.Config{
		RPID: config.RPID, RPDisplayName: config.RPDisplayName, RPOrigins: config.Origins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		},
	})
	if err != nil {
		return nil, err
	}
	factor := &webauthnFactor{relyingParty: relyingParty, ceremonies: ceremonies}
	return func(s *Service) { s.webauthn = factor }, nil
}

// webauthnUser adapts an enrollment to the library's User interface.
type webauthnUser struct {
	user       *domain.User
	enrollment *Enrollment
}

func (u webauthnUser) WebAuthnID() []byte          { return u.enrollment.WebAuthnHandle }
func (u webauthnUser) WebAuthnName() string        { return u.user.Email }
func (u webauthnUser) WebAuthnDisplayName() string { return u.user.Email }
func (u webauthnUser) WebAuthnCredentials() []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(u.enrollment.WebAuthn))
	for _, registered := range u.enrollment.WebAuthn {
		out = append(out, registered.Credential)
	}
	return out
}

func credentialID(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

func authenticatorViews(enrollment *Enrollment) []AuthenticatorView {
	views := make([]AuthenticatorView, 0, len(enrollment.WebAuthn))
	for _, registered := range enrollment.WebAuthn {
		view := AuthenticatorView{ID: credentialID(registered.Credential.ID), Name: registered.Name, CreatedAt: registered.CreatedAt}
		if !registered.LastUsedAt.IsZero() {
			at := registered.LastUsedAt
			view.LastUsedAt = &at
		}
		views = append(views, view)
	}
	return views
}

func (s *Service) randomID() (string, error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(s.random, raw); err != nil {
		return "", ErrUnavailable
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// BeginWebAuthnRegistration starts registering an authenticator.
func (s *Service) BeginWebAuthnRegistration(ctx context.Context, user *domain.User) (string, *protocol.CredentialCreation, error) {
	if s.webauthn == nil {
		return "", nil, ErrWebAuthnDisabled
	}
	enrollment, err := s.store.Get(ctx, user.Id)
	if err != nil {
		return "", nil, ErrUnavailable
	}
	if enrollment == nil {
		enrollment = &Enrollment{UserID: user.Id}
	}
	if len(enrollment.WebAuthn) >= maxAuthenticators {
		return "", nil, ErrConflict
	}
	if len(enrollment.WebAuthnHandle) == 0 {
		handle := make([]byte, handleBytes)
		if _, err := io.ReadFull(s.random, handle); err != nil {
			return "", nil, ErrUnavailable
		}
		enrollment.WebAuthnHandle, enrollment.UpdatedAt = handle, s.now().UTC()
		if err := s.store.Save(ctx, enrollment); err != nil {
			return "", nil, err
		}
	}
	exclusions := webauthn.Credentials(webauthnUser{user: user, enrollment: enrollment}.WebAuthnCredentials()).CredentialDescriptors()
	options, session, err := s.webauthn.relyingParty.BeginRegistration(webauthnUser{user: user, enrollment: enrollment}, webauthn.WithExclusions(exclusions))
	if err != nil {
		return "", nil, ErrUnavailable
	}
	id, err := s.randomID()
	if err != nil {
		return "", nil, err
	}
	if err := s.webauthn.ceremonies.Put(ctx, id, Ceremony{Purpose: ceremonyRegister, UserID: user.Id, Session: *session}, ceremonyTTL); err != nil {
		return "", nil, ErrUnavailable
	}
	return id, options, nil
}

// FinishWebAuthnRegistration verifies the attestation response and stores
// the authenticator. Recovery codes are returned when this is the first
// factor of the account.
func (s *Service) FinishWebAuthnRegistration(ctx context.Context, user *domain.User, registrationID, name string, response []byte) ([]string, error) {
	if s.webauthn == nil {
		return nil, ErrWebAuthnDisabled
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Security key"
	}
	if len(name) > 64 || strings.IndexFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return nil, ErrInvalidCode
	}
	ceremony, err := s.webauthn.ceremonies.Take(ctx, registrationID)
	if err != nil {
		return nil, ErrInvalidChallenge
	}
	if ceremony.Purpose != ceremonyRegister || ceremony.UserID != user.Id {
		return nil, ErrInvalidChallenge
	}
	enrollment, err := s.store.Get(ctx, user.Id)
	if err != nil || enrollment == nil {
		return nil, ErrUnavailable
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return nil, ErrInvalidCode
	}
	credential, err := s.webauthn.relyingParty.CreateCredential(webauthnUser{user: user, enrollment: enrollment}, ceremony.Session, parsed)
	if err != nil {
		s.record(ctx, "mfa.webauthn.register", audit.OutcomeDenied, user.Id, "attestation_invalid")
		return nil, ErrInvalidCode
	}
	if slices.ContainsFunc(enrollment.WebAuthn, func(existing WebAuthnCredential) bool { return bytes.Equal(existing.Credential.ID, credential.ID) }) {
		return nil, ErrConflict
	}
	if len(enrollment.WebAuthn) >= maxAuthenticators {
		return nil, ErrConflict
	}
	now := s.now().UTC()
	enrollment.WebAuthn = append(enrollment.WebAuthn, WebAuthnCredential{Name: name, CreatedAt: now, Credential: *credential})
	var codes []string
	if len(enrollment.RecoveryCodes) == 0 {
		var hashes [][]byte
		if codes, hashes, err = s.newRecoveryCodes(user.Id); err != nil {
			return nil, err
		}
		enrollment.RecoveryCodes = hashes
	}
	enrollment.UpdatedAt = now
	if err := s.store.Save(ctx, enrollment); err != nil {
		return nil, err
	}
	s.record(ctx, "mfa.enroll", audit.OutcomeSuccess, user.Id, MethodWebAuthn)
	return codes, nil
}

// FinishWebAuthnRegistrationWithTicket completes a forced enrolment with an
// authenticator and signs the user in.
func (s *Service) FinishWebAuthnRegistrationWithTicket(ctx context.Context, ticket, registrationID, name string, response []byte) ([]string, *domain.SignInResp, error) {
	user, challenge, err := s.EnrollmentTicketUser(ctx, ticket)
	if err != nil {
		return nil, nil, err
	}
	codes, err := s.FinishWebAuthnRegistration(ctx, user, registrationID, name, response)
	if err != nil {
		return nil, nil, err
	}
	if consumed, consumeErr := s.challenges.Consume(ctx, ticket); consumeErr != nil || !consumed {
		return nil, nil, ErrInvalidChallenge
	}
	session, err := s.sessions.IssueMFASession(ctx, user.Id, challenge.TokenVersion, withFirstFactor(amrWebAuthn, challenge.FirstFactor))
	if err != nil {
		return nil, nil, err
	}
	return codes, session, nil
}

// BeginWebAuthnAssertion returns assertion options for a sign-in challenge.
func (s *Service) BeginWebAuthnAssertion(ctx context.Context, challengeID string) (*protocol.CredentialAssertion, error) {
	if s.webauthn == nil {
		return nil, ErrWebAuthnDisabled
	}
	challenge, err := s.loadChallenge(ctx, challengeID, PurposeSignIn)
	if err != nil {
		return nil, err
	}
	user, enrollment, err := s.webauthnSubject(ctx, challenge.UserID)
	if err != nil {
		return nil, err
	}
	options, session, err := s.webauthn.relyingParty.BeginLogin(webauthnUser{user: user, enrollment: enrollment})
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := s.webauthn.ceremonies.Put(ctx, "assert:"+challengeID, Ceremony{Purpose: ceremonyAssert, UserID: user.Id, Session: *session}, ceremonyTTL); err != nil {
		return nil, ErrUnavailable
	}
	return options, nil
}

func (s *Service) webauthnSubject(ctx context.Context, userID string) (*domain.User, *Enrollment, error) {
	enrollment, err := s.store.Get(ctx, userID)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	if enrollment == nil || len(enrollment.WebAuthn) == 0 {
		return nil, nil, ErrNotEnrolled
	}
	user, err := s.users.FindByID(ctx, userID)
	if err != nil || user == nil {
		return nil, nil, ErrUnavailable
	}
	return user, enrollment, nil
}

// verifyWebAuthn validates an assertion for the sign-in challenge and
// persists the new signature counter.
func (s *Service) verifyWebAuthn(ctx context.Context, challengeID, userID, response string) ([]string, error) {
	if s.webauthn == nil {
		return nil, ErrWebAuthnDisabled
	}
	ceremony, err := s.webauthn.ceremonies.Take(ctx, "assert:"+challengeID)
	if err != nil || ceremony.Purpose != ceremonyAssert || ceremony.UserID != userID {
		return nil, ErrInvalidCode
	}
	user, enrollment, err := s.webauthnSubject(ctx, userID)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes([]byte(response))
	if err != nil {
		return nil, ErrInvalidCode
	}
	credential, err := s.webauthn.relyingParty.ValidateLogin(webauthnUser{user: user, enrollment: enrollment}, ceremony.Session, parsed)
	if err != nil {
		return nil, ErrInvalidCode
	}
	if credential.Authenticator.CloneWarning {
		s.record(ctx, "mfa.webauthn.clone_warning", audit.OutcomeDenied, userID, "sign_count_regressed")
		return nil, ErrInvalidCode
	}
	index := slices.IndexFunc(enrollment.WebAuthn, func(existing WebAuthnCredential) bool { return bytes.Equal(existing.Credential.ID, credential.ID) })
	if index < 0 {
		return nil, ErrInvalidCode
	}
	enrollment.WebAuthn[index].Credential = *credential
	enrollment.WebAuthn[index].LastUsedAt = s.now().UTC()
	enrollment.UpdatedAt = s.now().UTC()
	if err := s.store.Save(ctx, enrollment); err != nil {
		// A concurrent assertion advanced the counter first.
		return nil, ErrInvalidCode
	}
	return slices.Clone(amrWebAuthn), nil
}

// RemoveWebAuthn deletes an authenticator after a TOTP or recovery check.
func (s *Service) RemoveWebAuthn(ctx context.Context, user *domain.User, id, method, code string) error {
	if err := s.throttle(ctx, user.Id); err != nil {
		return err
	}
	if method == MethodWebAuthn {
		return ErrInvalidCode
	}
	if _, err := s.verifyFactor(ctx, user.Id, method, code); err != nil {
		return err
	}
	enrollment, err := s.store.Get(ctx, user.Id)
	if err != nil || enrollment == nil {
		return ErrUnavailable
	}
	index := slices.IndexFunc(enrollment.WebAuthn, func(existing WebAuthnCredential) bool { return credentialID(existing.Credential.ID) == id })
	if index < 0 {
		return domain.ErrNotFound
	}
	enrollment.WebAuthn = slices.Delete(enrollment.WebAuthn, index, index+1)
	if !enrollment.Enrolled() {
		if s.requiredFor(user) {
			return ErrPolicy
		}
		if err := s.store.Delete(ctx, user.Id); err != nil {
			return ErrUnavailable
		}
	} else {
		enrollment.UpdatedAt = s.now().UTC()
		if err := s.store.Save(ctx, enrollment); err != nil {
			return err
		}
	}
	s.record(ctx, "mfa.webauthn.remove", audit.OutcomeSuccess, user.Id, MethodWebAuthn)
	return nil
}

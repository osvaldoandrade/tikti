package mfa

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"encoding/json"

	"github.com/gin-gonic/gin"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// UserResolver authenticates a self-service idToken and returns its user.
type UserResolver func(ctx context.Context, idToken string) (*domain.User, error)

// ActorResolver returns the administrator subject of the current request.
type ActorResolver func(*gin.Context) (string, bool)

// Handler is the Gin delivery adapter.
type Handler struct {
	svc   *Service
	users UserResolver
	actor ActorResolver
}

// NewHandler builds the delivery adapter.
func NewHandler(svc *Service, users UserResolver, actor ActorResolver) *Handler {
	return &Handler{svc: svc, users: users, actor: actor}
}

type request struct {
	IDToken           string `json:"idToken"`
	EnrollmentTicket  string `json:"mfaEnrollmentTicket"`
	PendingCredential string `json:"mfaPendingCredential"`
	Method            string `json:"method"`
	Code              string `json:"code"`
	// WebAuthn (IAM-02b)
	RegistrationID string          `json:"registrationId"`
	Name           string          `json:"name"`
	CredentialID   string          `json:"credentialId"`
	Credential     json.RawMessage `json:"credential"`
}

// Register mounts the self-service routes on group (typically /v1/accounts).
func (h *Handler) Register(group gin.IRoutes) {
	group.POST("/mfa/finalize", h.Finalize)
	group.POST("/mfa/status", h.Status)
	group.POST("/mfa/totp/enroll", h.Enroll)
	group.POST("/mfa/totp/activate", h.Activate)
	group.POST("/mfa/recovery-codes/regenerate", h.Regenerate)
	group.POST("/mfa/disable", h.Disable)
	group.POST("/mfa/webauthn/register/begin", h.WebAuthnRegisterBegin)
	group.POST("/mfa/webauthn/register/finish", h.WebAuthnRegisterFinish)
	group.POST("/mfa/webauthn/assert/begin", h.WebAuthnAssertBegin)
	group.POST("/mfa/webauthn/remove", h.WebAuthnRemove)
}

func (h *Handler) bind(c *gin.Context) (*request, bool) {
	c.Header("Cache-Control", "no-store")
	var req request
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return nil, false
	}
	return &req, true
}

func (h *Handler) user(c *gin.Context, req *request) (*domain.User, bool) {
	if strings.TrimSpace(req.IDToken) == "" || h.users == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": domain.ErrInvalidToken.Error()})
		return nil, false
	}
	user, err := h.users(c.Request.Context(), req.IDToken)
	if err != nil || user == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": domain.ErrInvalidToken.Error()})
		return nil, false
	}
	return user, true
}

// Finalize handles POST /v1/accounts/mfa/finalize.
func (h *Handler) Finalize(c *gin.Context) {
	req, ok := h.bind(c)
	if !ok {
		return
	}
	code := req.Code
	if req.Method == MethodWebAuthn {
		code = string(req.Credential)
	}
	session, err := h.svc.Finalize(c.Request.Context(), req.PendingCredential, req.Method, code)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, session)
}

// Status handles POST /v1/accounts/mfa/status.
func (h *Handler) Status(c *gin.Context) {
	req, ok := h.bind(c)
	if !ok {
		return
	}
	user, ok := h.user(c, req)
	if !ok {
		return
	}
	status, err := h.svc.Status(c.Request.Context(), user)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, status)
}

// Enroll handles POST /v1/accounts/mfa/totp/enroll (idToken or ticket).
func (h *Handler) Enroll(c *gin.Context) {
	req, ok := h.bind(c)
	if !ok {
		return
	}
	var user *domain.User
	if req.EnrollmentTicket != "" {
		resolved, _, err := h.svc.EnrollmentTicketUser(c.Request.Context(), req.EnrollmentTicket)
		if err != nil {
			writeError(c, err)
			return
		}
		user = resolved
	} else if user, ok = h.user(c, req); !ok {
		return
	}
	start, err := h.svc.StartEnrollment(c.Request.Context(), user)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, start)
}

// Activate handles POST /v1/accounts/mfa/totp/activate (idToken or ticket).
func (h *Handler) Activate(c *gin.Context) {
	req, ok := h.bind(c)
	if !ok {
		return
	}
	if req.EnrollmentTicket != "" {
		codes, session, err := h.svc.ActivateWithTicket(c.Request.Context(), req.EnrollmentTicket, req.Code)
		if err != nil {
			writeError(c, err)
			return
		}
		c.JSON(http.StatusOK, gin.H{"recoveryCodes": codes, "session": session})
		return
	}
	user, ok := h.user(c, req)
	if !ok {
		return
	}
	codes, err := h.svc.Activate(c.Request.Context(), user, req.Code)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"recoveryCodes": codes})
}

// Regenerate handles POST /v1/accounts/mfa/recovery-codes/regenerate.
func (h *Handler) Regenerate(c *gin.Context) {
	req, ok := h.bind(c)
	if !ok {
		return
	}
	user, ok := h.user(c, req)
	if !ok {
		return
	}
	codes, err := h.svc.RegenerateRecoveryCodes(c.Request.Context(), user, req.Code)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"recoveryCodes": codes})
}

// Disable handles POST /v1/accounts/mfa/disable.
func (h *Handler) Disable(c *gin.Context) {
	req, ok := h.bind(c)
	if !ok {
		return
	}
	user, ok := h.user(c, req)
	if !ok {
		return
	}
	if err := h.svc.Disable(c.Request.Context(), user, req.Method, req.Code); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// Reset handles POST /v1/admin/identity/users/:userId/mfa/reset.
func (h *Handler) Reset(c *gin.Context) {
	actor, ok := "", false
	if h.actor != nil {
		actor, ok = h.actor(c)
	}
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing administrator identity"})
		return
	}
	if err := h.svc.Reset(c.Request.Context(), c.Param("userId"), actor); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// WriteChallenge renders a sign-in MFA challenge. It is used by the password
// sign-in controller so the response shape lives with the feature.
func WriteChallenge(c *gin.Context, challenge *domain.MFAChallengeError) {
	c.Header("Cache-Control", "no-store")
	if challenge.Kind == domain.MFAChallengeEnrollmentRequired {
		c.JSON(http.StatusForbidden, gin.H{"error": challenge.Error(), "code": challenge.Kind, "mfaEnrollmentTicket": challenge.Credential, "methods": challenge.Methods})
		return
	}
	c.JSON(http.StatusUnauthorized, gin.H{"error": challenge.Error(), "code": challenge.Kind, "mfaPendingCredential": challenge.Credential, "methods": challenge.Methods})
}

func writeError(c *gin.Context, err error) {
	status, message := http.StatusServiceUnavailable, "mfa authority unavailable"
	switch {
	case errors.Is(err, ErrInvalidCode), errors.Is(err, ErrInvalidChallenge), errors.Is(err, domain.ErrInvalidCreds):
		status, message = http.StatusUnauthorized, err.Error()
	case errors.Is(err, ErrWebAuthnDisabled):
		status, message = http.StatusNotFound, err.Error()
	case errors.Is(err, ErrNotEnrolled):
		status, message = http.StatusPreconditionFailed, err.Error()
	case errors.Is(err, ErrAlreadyEnrolled), errors.Is(err, ErrConflict):
		status, message = http.StatusConflict, err.Error()
	case errors.Is(err, ErrPolicy):
		status, message = http.StatusForbidden, err.Error()
	case errors.Is(err, ErrRateLimited):
		status, message = http.StatusTooManyRequests, err.Error()
	case errors.Is(err, domain.ErrNotFound):
		status, message = http.StatusNotFound, err.Error()
	case errors.Is(err, domain.ErrPasswordChangeRequired):
		status, message = http.StatusPreconditionRequired, err.Error()
	}
	c.JSON(status, gin.H{"error": message})
}

// subject resolves the user from an idToken or a forced-enrolment ticket.
func (h *Handler) subject(c *gin.Context, req *request) (*domain.User, bool) {
	if req.EnrollmentTicket != "" {
		user, _, err := h.svc.EnrollmentTicketUser(c.Request.Context(), req.EnrollmentTicket)
		if err != nil {
			writeError(c, err)
			return nil, false
		}
		return user, true
	}
	return h.user(c, req)
}

// WebAuthnRegisterBegin handles POST /v1/accounts/mfa/webauthn/register/begin.
func (h *Handler) WebAuthnRegisterBegin(c *gin.Context) {
	req, ok := h.bind(c)
	if !ok {
		return
	}
	user, ok := h.subject(c, req)
	if !ok {
		return
	}
	id, options, err := h.svc.BeginWebAuthnRegistration(c.Request.Context(), user)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"registrationId": id, "options": options})
}

// WebAuthnRegisterFinish handles POST /v1/accounts/mfa/webauthn/register/finish.
func (h *Handler) WebAuthnRegisterFinish(c *gin.Context) {
	req, ok := h.bind(c)
	if !ok {
		return
	}
	if req.EnrollmentTicket != "" {
		codes, session, err := h.svc.FinishWebAuthnRegistrationWithTicket(c.Request.Context(), req.EnrollmentTicket, req.RegistrationID, req.Name, req.Credential)
		if err != nil {
			writeError(c, err)
			return
		}
		c.JSON(http.StatusOK, gin.H{"recoveryCodes": codes, "session": session})
		return
	}
	user, ok := h.user(c, req)
	if !ok {
		return
	}
	codes, err := h.svc.FinishWebAuthnRegistration(c.Request.Context(), user, req.RegistrationID, req.Name, req.Credential)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"recoveryCodes": codes})
}

// WebAuthnAssertBegin handles POST /v1/accounts/mfa/webauthn/assert/begin.
func (h *Handler) WebAuthnAssertBegin(c *gin.Context) {
	req, ok := h.bind(c)
	if !ok {
		return
	}
	options, err := h.svc.BeginWebAuthnAssertion(c.Request.Context(), req.PendingCredential)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"options": options})
}

// WebAuthnRemove handles POST /v1/accounts/mfa/webauthn/remove.
func (h *Handler) WebAuthnRemove(c *gin.Context) {
	req, ok := h.bind(c)
	if !ok {
		return
	}
	user, ok := h.user(c, req)
	if !ok {
		return
	}
	if err := h.svc.RemoveWebAuthn(c.Request.Context(), user, req.CredentialID, req.Method, req.Code); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

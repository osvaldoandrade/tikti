package domain

import (
	"errors"
	"time"
)

var (
	// ErrWorkloadAccountConflict keeps registration replay failures opaque.
	ErrWorkloadAccountConflict = errors.New("workload account registration conflict")
	// ErrWorkloadAccountUnavailable hides storage and token-issuance details.
	ErrWorkloadAccountUnavailable = errors.New("workload account service unavailable")
	// ErrWorkloadRefreshInvalid ends a broker session: the refresh token is
	// unknown, expired, revoked, reused or bound to another client.
	ErrWorkloadRefreshInvalid = errors.New("workload account session refresh is invalid")
	// ErrWorkloadRefreshConflict reports a parallel rotation of one token;
	// the family survives and the caller retries with its newest token.
	ErrWorkloadRefreshConflict = errors.New("workload account session refresh conflict")
	// ErrWorkloadRefreshDisabled means the broker client did not opt into
	// refresh tokens, so no refresh token of it can ever renew a session.
	ErrWorkloadRefreshDisabled = errors.New("workload account session refresh is not enabled")
	// ErrWorkloadRefreshDenied means the user no longer holds a tenant role
	// for the client; the family was revoked.
	ErrWorkloadRefreshDenied = errors.New("workload account session refresh is denied")
)

// WorkloadAccountCredentials are transient and must never be persisted or logged.
type WorkloadAccountCredentials struct {
	Email    string `json:"email"`
	Password string `json:"password"` // #nosec G117 -- transient account credential.
}

// WorkloadAccountRegistrationResp is the exact public registration projection.
type WorkloadAccountRegistrationResp struct {
	LocalId   string    `json:"localId"`
	Email     string    `json:"email"`
	TenantID  string    `json:"tenantId"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"createdAt"`
}

// WorkloadAccountSessionResp returns a tenant-scoped access token only to the
// authenticated workload BFF. Browsers receive it later as an HttpOnly cookie.
// RefreshToken and RefreshExpiresIn are present only for a client configured
// with refreshTokens; every other client keeps the exact five-field shape.
type WorkloadAccountSessionResp struct {
	AccessToken      string `json:"accessToken"`
	TokenType        string `json:"tokenType"`
	LocalId          string `json:"localId"`
	Email            string `json:"email"`
	ExpiresIn        int    `json:"expiresIn"`
	RefreshToken     string `json:"refreshToken,omitempty"`     // #nosec G117 -- returned only to the authenticated workload.
	RefreshExpiresIn int    `json:"refreshExpiresIn,omitempty"` // seconds until the idle expiry
}

// WorkloadAccountRefreshReq carries the opaque refresh token the BFF holds in
// its HttpOnly cookie. It must never be persisted or logged.
type WorkloadAccountRefreshReq struct {
	RefreshToken string `json:"refreshToken"` // #nosec G117 -- transient session credential.
}

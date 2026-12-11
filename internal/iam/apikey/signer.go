package apikey

import (
	"context"
	"crypto/rsa"
	"errors"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// SubjectPrefix marks partner principals in the sub claim.
const SubjectPrefix = "apikey:"

// TokenUsePartner is the token_use claim value of partner access tokens.
const TokenUsePartner = "partner"

// RS256Signer signs partner tokens with the installation JWKS key.
type RS256Signer struct {
	Issuer string
	KeyID  string
	Key    *rsa.PrivateKey
	Now    func() time.Time
}

// Sign implements TokenSigner.
func (s RS256Signer) Sign(_ context.Context, c Claims) (string, error) {
	if s.Key == nil || s.Issuer == "" || c.TTL <= 0 {
		return "", errors.New("apikey: signer is not configured")
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	issued := now().UTC()
	claims := jwt.MapClaims{
		"iss":       s.Issuer,
		"aud":       c.Audience,
		"sub":       SubjectPrefix + c.KeyID,
		"tid":       c.TenantID,
		"client_id": c.KeyID,
		"token_use": TokenUsePartner,
		"scope":     strings.Join(c.Scopes, " "),
		"iat":       issued.Unix(),
		"nbf":       issued.Unix(),
		"exp":       issued.Add(c.TTL).Unix(),
		"jti":       uuid.NewString(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	if s.KeyID != "" {
		token.Header["kid"] = s.KeyID
	}
	return token.SignedString(s.Key)
}

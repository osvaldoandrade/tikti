package utils

import (
	"errors"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ParseToken validates an HS256 JWT with an explicitly configured secret.
func ParseToken(tokenString, secret string) (jwt.MapClaims, error) {
	if secret == "" {
		return nil, errors.New("invalid token")
	}
	return ParseHS256WithSecret(tokenString, func(string) ([]byte, bool) { return []byte(secret), true })
}

// HMACSecretSelector resolves the HS256 secret for a token header kid. An
// empty kid denotes a token without the header.
type HMACSecretSelector func(kid string) ([]byte, bool)

// ParseHS256WithSecret validates an HS256 JWT whose secret is selected by the
// header kid, applying the same expiry rule as ParseToken.
func ParseHS256WithSecret(tokenString string, selectSecret HMACSecretSelector) (jwt.MapClaims, error) {
	tokenString = strings.TrimSpace(tokenString)
	if tokenString == "" || selectSecret == nil {
		return nil, errors.New("invalid token")
	}
	parsed, err := jwt.Parse(tokenString, func(t *jwt.Token) (interface{}, error) {
		if t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
			return nil, errors.New("invalid alg")
		}
		kid, _ := t.Header["kid"].(string)
		secret, ok := selectSecret(kid)
		if !ok || len(secret) == 0 {
			return nil, errors.New("unknown key")
		}
		return secret, nil
	})
	if err != nil || !parsed.Valid {
		return nil, errors.New("invalid token")
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("invalid claims")
	}
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil || exp.Time.Before(time.Now()) {
		return nil, errors.New("invalid token")
	}
	return claims, nil
}

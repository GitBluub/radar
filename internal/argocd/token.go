package argocd

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ErrTokenExpired means the configured bearer token is a JWT whose exp is in
// the past — definitively dead without asking the server, which is what lets
// callers say "sign in again" instead of a generic rejection. Wraps
// ErrTokenInvalid so every existing mapper still treats it as an auth failure.
var ErrTokenExpired = fmt.Errorf("argocd: token expired — sign in again: %w", ErrTokenInvalid)

// tokenExpiry extracts the exp claim from a JWT-shaped token WITHOUT verifying
// it. That is safe here and only here: the value comes from Radar's own stored
// config and is used to fail fast and label the error — never to grant
// anything; the server still verifies the token on every real call. ok is
// false for non-JWT tokens and JWTs without exp (argocd account API tokens
// are typically non-expiring).
func tokenExpiry(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp *int64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp == nil {
		return time.Time{}, false
	}
	return time.Unix(*claims.Exp, 0), true
}

// tokenExpirySkew treats a token this close to exp as already dead: a request
// issued now would land after expiry (or within clock skew of it), so
// reconnect/refresh proactively instead of collecting one last 401.
const tokenExpirySkew = 30 * time.Second

func tokenExpiringSoon(token string) bool {
	exp, ok := tokenExpiry(token)
	return ok && time.Now().After(exp.Add(-tokenExpirySkew))
}

// TokenExpiresAt reports the configured token's exp claim. ok is false when no
// token is set or it carries no readable expiry.
func TokenExpiresAt() (time.Time, bool) { return defaultManager.TokenExpiresAt() }

func (m *Manager) TokenExpiresAt() (time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureSeededLocked()
	if m.token == "" {
		return time.Time{}, false
	}
	return tokenExpiry(m.token)
}

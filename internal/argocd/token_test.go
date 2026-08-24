package argocd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/skyhook-io/radar/internal/config"
)

func jwtWithClaims(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc(payload) + "." + enc([]byte("sig"))
}

func TestTokenExpiry(t *testing.T) {
	exp := time.Now().Add(time.Hour).Unix()
	got, ok := tokenExpiry(jwtWithClaims(t, map[string]any{"exp": exp}))
	if !ok || got.Unix() != exp {
		t.Errorf("tokenExpiry = (%v, %v), want (%d, true)", got.Unix(), ok, exp)
	}

	for name, token := range map[string]string{
		"opaque token": "not-a-jwt",
		"two segments": "a.b",
		"no exp claim": jwtWithClaims(t, map[string]any{"sub": "user"}),
		"bad base64":   "a.$$$$.c",
		"empty":        "",
	} {
		if _, ok := tokenExpiry(token); ok {
			t.Errorf("%s: tokenExpiry ok = true, want false", name)
		}
	}
}

func TestProbeFailsFastOnExpiredToken(t *testing.T) {
	m := newTestManager(config.Config{})
	// The URL points nowhere routable — proving the expiry verdict lands
	// without any network probe.
	m.SetConfig("http://192.0.2.1:1", jwtWithClaims(t, map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}), false, true)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := m.Probe(ctx)
	if !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("Probe = %v, want ErrTokenExpired", err)
	}
	if !errors.Is(err, ErrTokenInvalid) {
		t.Fatal("ErrTokenExpired must wrap ErrTokenInvalid so existing mappers keep working")
	}
}

func TestTokenExpiresAtReadsConfiguredToken(t *testing.T) {
	exp := time.Now().Add(30 * time.Minute).Unix()
	m := newTestManager(config.Config{})
	m.SetConfig("https://argocd.example.com", jwtWithClaims(t, map[string]any{"exp": exp}), false, true)
	got, ok := m.TokenExpiresAt()
	if !ok || got.Unix() != exp {
		t.Errorf("TokenExpiresAt = (%v, %v), want (%d, true)", got.Unix(), ok, exp)
	}

	m2 := newTestManager(config.Config{})
	if _, ok := m2.TokenExpiresAt(); ok {
		t.Error("TokenExpiresAt ok = true with no token configured, want false")
	}
}

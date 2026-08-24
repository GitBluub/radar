package argocd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/oauth2"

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

func TestProbeRefreshesExpiredTokenTransparently(t *testing.T) {
	fa := &fakeArgo{token: "fresh-token", loggedIn: true}
	srv := httptest.NewServer(fa.handler())
	defer srv.Close()

	expired := jwtWithClaims(t, map[string]any{"exp": time.Now().Add(-time.Minute).Unix()})
	m := newTestManager(config.Config{
		ArgoCDURL:          srv.URL,
		ArgoCDToken:        expired,
		ArgoCDRefreshToken: "rt-1",
		ArgoCDTokenSSO:     true,
	})
	var persistedID, persistedRT string
	m.refreshSSO = func(_ context.Context, argoURL string, _ bool, rt string) (string, string, error) {
		if argoURL != srv.URL || rt != "rt-1" {
			t.Errorf("refreshSSO called with (%q, %q), want (%q, rt-1)", argoURL, rt, srv.URL)
		}
		return "fresh-token", "rt-2", nil
	}
	m.persistRefreshed = func(id, rt string) error {
		persistedID, persistedRT = id, rt
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.Probe(ctx); err != nil {
		t.Fatalf("Probe = %v, want transparent refresh + success", err)
	}
	if _, ok := m.Get(); !ok {
		t.Fatal("Get not connected after refresh")
	}
	if persistedID != "fresh-token" || persistedRT != "rt-2" {
		t.Errorf("persisted (%q, %q), want the rotated pair (fresh-token, rt-2)", persistedID, persistedRT)
	}
}

func TestProbeClearsDoomedRefreshToken(t *testing.T) {
	expired := jwtWithClaims(t, map[string]any{"exp": time.Now().Add(-time.Minute).Unix()})
	m := newTestManager(config.Config{
		ArgoCDURL:          "http://192.0.2.1:1",
		ArgoCDToken:        expired,
		ArgoCDRefreshToken: "rt-dead",
		ArgoCDTokenSSO:     true,
	})
	m.refreshSSO = func(context.Context, string, bool, string) (string, string, error) {
		return "", "", &oauth2.RetrieveError{ErrorCode: "invalid_grant"}
	}
	var persistedID, persistedRT string
	cleared := false
	m.persistRefreshed = func(id, rt string) error {
		persistedID, persistedRT = id, rt
		cleared = true
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := m.Probe(ctx)
	if !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("Probe = %v, want the original ErrTokenExpired verdict", err)
	}
	if !cleared || persistedRT != "" || persistedID != expired {
		t.Errorf("persisted (%q, %q) cleared=%v, want the dead refresh token dropped and the token kept", persistedID, persistedRT, cleared)
	}
}

func TestGetDropsClientWhoseTokenExpired(t *testing.T) {
	fa := &fakeArgo{loggedIn: true}
	srv := httptest.NewServer(fa.handler())
	defer srv.Close()

	valid := jwtWithClaims(t, map[string]any{"exp": time.Now().Add(time.Hour).Unix()})
	m := newTestManager(config.Config{})
	m.SetConfig(srv.URL, valid, false, true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.Probe(ctx); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if _, ok := m.Get(); !ok {
		t.Fatal("not connected after successful probe")
	}

	// Simulate the token aging past exp while the client stays live.
	m.mu.Lock()
	m.token = jwtWithClaims(t, map[string]any{"exp": time.Now().Add(-time.Minute).Unix()})
	m.mu.Unlock()

	if _, ok := m.Get(); ok {
		t.Fatal("Get handed out a client whose token is expired — calls on it can only 401")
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

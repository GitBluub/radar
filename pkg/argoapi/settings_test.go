package argoapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func settingsServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/settings" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSSOConfigPrefersCLIClientID(t *testing.T) {
	srv := settingsServer(t, `{
		"url": "https://argocd.example.com",
		"oidcConfig": {"name": "Okta", "issuer": "https://okta.example.com/", "clientID": "argo-web", "cliClientID": "argo-cli", "scopes": ["openid", "email"]}
	}`)
	got, err := New(Options{BaseURL: srv.URL}).SSOConfig(context.Background())
	if err != nil {
		t.Fatalf("SSOConfig: %v", err)
	}
	if got.Issuer != "https://okta.example.com" {
		t.Errorf("issuer = %q, want trailing slash trimmed", got.Issuer)
	}
	if got.ClientID != "argo-cli" {
		t.Errorf("clientID = %q, want the CLI client", got.ClientID)
	}
	if len(got.Scopes) != 2 || got.Scopes[0] != "openid" {
		t.Errorf("scopes = %v, want the server's declared scopes", got.Scopes)
	}
}

func TestSSOConfigFallsBackToWebClientIDAndDefaultScopes(t *testing.T) {
	srv := settingsServer(t, `{
		"url": "https://argocd.example.com",
		"oidcConfig": {"issuer": "https://sso.example.com", "clientID": "argo-web"}
	}`)
	got, err := New(Options{BaseURL: srv.URL}).SSOConfig(context.Background())
	if err != nil {
		t.Fatalf("SSOConfig: %v", err)
	}
	if got.ClientID != "argo-web" {
		t.Errorf("clientID = %q, want the web client as fallback", got.ClientID)
	}
	if len(got.Scopes) != len(defaultSSOScopes) {
		t.Errorf("scopes = %v, want defaults", got.Scopes)
	}
}

func TestSSOConfigDexDerivesIssuerFromServerURL(t *testing.T) {
	srv := settingsServer(t, `{
		"url": "https://argocd.example.com/",
		"dexConfig": {"connectors": [{"name": "GitHub", "type": "github"}]}
	}`)
	got, err := New(Options{BaseURL: srv.URL}).SSOConfig(context.Background())
	if err != nil {
		t.Fatalf("SSOConfig: %v", err)
	}
	if got.Issuer != "https://argocd.example.com/api/dex" {
		t.Errorf("issuer = %q, want <url>/api/dex", got.Issuer)
	}
	if got.ClientID != cliClientID {
		t.Errorf("clientID = %q, want %q", got.ClientID, cliClientID)
	}
	if got.URL != "https://argocd.example.com" {
		t.Errorf("URL = %q, want the declared URL with the trailing slash trimmed", got.URL)
	}
}

func TestSSOConfigDexWithoutPublicURLErrors(t *testing.T) {
	srv := settingsServer(t, `{"dexConfig": {"connectors": [{"name": "GitHub", "type": "github"}]}}`)
	if _, err := New(Options{BaseURL: srv.URL}).SSOConfig(context.Background()); err == nil {
		t.Fatal("want error when Dex is configured but the server declares no URL")
	}
}

func TestSSOConfigNotConfigured(t *testing.T) {
	srv := settingsServer(t, `{"url": "https://argocd.example.com", "dexConfig": {"connectors": []}}`)
	_, err := New(Options{BaseURL: srv.URL}).SSOConfig(context.Background())
	if !errors.Is(err, ErrSSONotConfigured) {
		t.Fatalf("err = %v, want ErrSSONotConfigured", err)
	}
}

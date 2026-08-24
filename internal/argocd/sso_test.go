package argocd

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"github.com/skyhook-io/radar/internal/config"
)

// fakeIdP is a minimal OIDC provider: discovery, a JWKS with one RS256 key,
// and a token endpoint that signs an id_token with whatever nonce/audience the
// test primes it with. The authorize endpoint is never visited — the test acts
// as the browser and jumps straight to the flow's loopback callback.
type fakeIdP struct {
	srv *httptest.Server
	key *rsa.PrivateKey

	nonce       string
	audience    string
	sawPKCE     bool
	lastGrant   string
	refreshSeen string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	idp := &fakeIdP{key: key}
	mux := http.NewServeMux()
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                idp.srv.URL,
			"authorization_endpoint":                idp.srv.URL + "/auth",
			"token_endpoint":                        idp.srv.URL + "/token",
			"jwks_uri":                              idp.srv.URL + "/keys",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"scopes_supported":                      []string{"openid", "profile", "email", "groups", "offline_access"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		pub := key.Public().(*rsa.PublicKey)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "test",
				"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		idp.sawPKCE = r.Form.Get("code_verifier") != ""
		idp.lastGrant = r.Form.Get("grant_type")
		if idp.lastGrant == "refresh_token" {
			idp.refreshSeen = r.Form.Get("refresh_token")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "at-test",
			"token_type":    "bearer",
			"id_token":      idp.signIDToken(t),
			"refresh_token": "rt-" + idp.lastGrant,
		})
	})
	return idp
}

func (idp *fakeIdP) signIDToken(t *testing.T) string {
	t.Helper()
	now := time.Now()
	claims, err := json.Marshal(map[string]any{
		"iss":   idp.srv.URL,
		"aud":   idp.audience,
		"sub":   "sso-user",
		"exp":   now.Add(time.Hour).Unix(),
		"iat":   now.Unix(),
		"nonce": idp.nonce,
	})
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"test"}`))
	input := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, idp.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign id_token: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("pick port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startTestSSO(t *testing.T, idp *fakeIdP, onToken func(context.Context, string, string) error) (authValues url.Values, callback string, flowID string) {
	t.Helper()
	argo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/settings" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"oidcConfig": {"issuer": %q, "cliClientID": "argo-cd-cli"}}`, idp.srv.URL)
	}))
	t.Cleanup(argo.Close)

	authURL, flowID, err := StartSSO(context.Background(), SSOOptions{
		ArgoURL: argo.URL,
		Port:    freePort(t),
		OnToken: onToken,
	})
	if err != nil {
		t.Fatalf("StartSSO: %v", err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse authURL: %v", err)
	}
	q := u.Query()
	idp.nonce = q.Get("nonce")
	idp.audience = q.Get("client_id")
	return q, q.Get("redirect_uri"), flowID
}

func waitForTerminalStatus(t *testing.T, flowID string) (SSOStatus, string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		status, msg, ok := SSOFlowStatus(flowID)
		if !ok {
			t.Fatal("flow disappeared")
		}
		if status != SSOStatusPending {
			return status, msg
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("flow never reached a terminal status")
	return "", ""
}

func TestSSOFlowEndToEnd(t *testing.T) {
	idp := newFakeIdP(t)
	var gotToken, gotRefresh string
	q, callback, flowID := startTestSSO(t, idp, func(_ context.Context, idToken, refreshToken string) error {
		gotToken = idToken
		gotRefresh = refreshToken
		return nil
	})

	if q.Get("client_id") != "argo-cd-cli" {
		t.Errorf("client_id = %q, want argo-cd-cli", q.Get("client_id"))
	}
	if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		t.Error("authorize URL is missing the S256 PKCE challenge")
	}
	if !strings.Contains(q.Get("scope"), "offline_access") {
		t.Errorf("scope = %q, want offline_access requested when the provider advertises it", q.Get("scope"))
	}
	if !strings.HasSuffix(callback, ssoCallbackPath) || !strings.HasPrefix(callback, "http://localhost:") {
		t.Errorf("redirect_uri = %q, want http://localhost:<port>%s", callback, ssoCallbackPath)
	}

	resp, err := http.Get(callback + "?code=test-code&state=" + url.QueryEscape(q.Get("state")))
	if err != nil {
		t.Fatalf("callback GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("callback status = %d, want 200", resp.StatusCode)
	}

	status, msg := waitForTerminalStatus(t, flowID)
	if status != SSOStatusSuccess {
		t.Fatalf("status = %q (%s), want success", status, msg)
	}
	if gotToken == "" {
		t.Fatal("OnToken never received the id_token")
	}
	if gotRefresh == "" {
		t.Fatal("OnToken never received the refresh token")
	}
	if !idp.sawPKCE {
		t.Error("token exchange did not carry the PKCE code_verifier")
	}
}

func TestDiscoverSSOURLReadsArgoCDConfigMap(t *testing.T) {
	k8sc := k8sfake.NewSimpleClientset(
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name: "argocd-server", Namespace: "argocd",
				Labels: map[string]string{"app.kubernetes.io/name": "argocd-server"},
			},
			Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "https", Port: 443}}},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "argocd-cm", Namespace: "argocd"},
			Data:       map[string]string{"url": "https://argocd.corp.example.com/"},
		},
	)
	m := newTestManager(config.Config{})
	m.k8sClient = func() kubernetes.Interface { return k8sc }

	got, err := m.DiscoverSSOURL(context.Background(), false)
	if err != nil {
		t.Fatalf("DiscoverSSOURL: %v", err)
	}
	// No HTTP endpoint exists anywhere in this test: the URL must come from the
	// ConfigMap alone, without tunneling to argocd-server.
	if got != "https://argocd.corp.example.com" {
		t.Errorf("DiscoverSSOURL = %q, want the argocd-cm url", got)
	}
}

func TestDiscoverSSOURLUsesDeclaredURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/version":
			_, _ = w.Write([]byte(`{"Version": "v2.13.0"}`))
		case "/api/v1/settings":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"url": "https://argocd.corp.example.com", "dexConfig": {"connectors": [{"name": "GitHub", "type": "github"}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// A connected manager reuses its live base URL in resolve(), standing in
	// for the in-cluster Service / port-forward address — which is exactly the
	// point: the dialed address and the declared URL differ.
	m := newTestManager(config.Config{})
	m.mu.Lock()
	m.seeded = true
	m.baseURL = srv.URL
	m.mu.Unlock()

	got, err := m.DiscoverSSOURL(context.Background(), false)
	if err != nil {
		t.Fatalf("DiscoverSSOURL: %v", err)
	}
	if got != "https://argocd.corp.example.com" {
		t.Errorf("DiscoverSSOURL = %q, want the declared URL, not the dialed address", got)
	}
}

func TestDiscoverSSOURLErrorsWithoutDeclaredURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/version":
			_, _ = w.Write([]byte(`{"Version": "v2.13.0"}`))
		case "/api/v1/settings":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"oidcConfig": {"issuer": "https://sso.example.com", "clientID": "argo"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	m := newTestManager(config.Config{})
	m.mu.Lock()
	m.seeded = true
	m.baseURL = srv.URL
	m.mu.Unlock()

	if _, err := m.DiscoverSSOURL(context.Background(), false); err == nil {
		t.Fatal("want an error when the server declares no public URL — a dialed port-forward address must never become the SSO origin")
	}
}

func TestRefreshSSOToken(t *testing.T) {
	idp := newFakeIdP(t)
	argo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/settings" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"oidcConfig": {"issuer": %q, "cliClientID": "argo-cd-cli"}}`, idp.srv.URL)
	}))
	t.Cleanup(argo.Close)
	idp.audience = "argo-cd-cli"

	id, newRT, err := refreshSSOToken(context.Background(), argo.URL, false, "rt-old")
	if err != nil {
		t.Fatalf("refreshSSOToken: %v", err)
	}
	if id == "" {
		t.Fatal("no id_token returned")
	}
	if idp.lastGrant != "refresh_token" || idp.refreshSeen != "rt-old" {
		t.Errorf("grant = %q with refresh %q, want refresh_token grant redeeming rt-old", idp.lastGrant, idp.refreshSeen)
	}
	if newRT != "rt-refresh_token" {
		t.Errorf("newRT = %q, want the rotated refresh token", newRT)
	}
}

func TestSSOFlowRejectsStateMismatch(t *testing.T) {
	idp := newFakeIdP(t)
	_, callback, flowID := startTestSSO(t, idp, func(context.Context, string, string) error { return nil })

	resp, err := http.Get(callback + "?code=test-code&state=wrong")
	if err != nil {
		t.Fatalf("callback GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback status = %d, want 400", resp.StatusCode)
	}
	status, _, ok := SSOFlowStatus(flowID)
	if !ok || status != SSOStatusPending {
		t.Fatalf("status = %q ok=%v, want still pending — a forged state must not finish the flow", status, ok)
	}
}

func TestSSOFlowSurfacesCommitError(t *testing.T) {
	idp := newFakeIdP(t)
	q, callback, flowID := startTestSSO(t, idp, func(context.Context, string, string) error {
		return errors.New("probe failed downstream")
	})

	resp, err := http.Get(callback + "?code=test-code&state=" + url.QueryEscape(q.Get("state")))
	if err != nil {
		t.Fatalf("callback GET: %v", err)
	}
	_ = resp.Body.Close()

	status, msg := waitForTerminalStatus(t, flowID)
	if status != SSOStatusError {
		t.Fatalf("status = %q, want error", status)
	}
	if !strings.Contains(msg, "probe failed downstream") {
		t.Errorf("error message = %q, want the OnToken error surfaced", msg)
	}
}

func TestSSOFlowSurfacesProviderDenial(t *testing.T) {
	idp := newFakeIdP(t)
	q, callback, flowID := startTestSSO(t, idp, func(context.Context, string, string) error { return nil })

	resp, err := http.Get(callback + "?error=access_denied&error_description=nope&state=" + url.QueryEscape(q.Get("state")))
	if err != nil {
		t.Fatalf("callback GET: %v", err)
	}
	_ = resp.Body.Close()

	status, msg := waitForTerminalStatus(t, flowID)
	if status != SSOStatusError {
		t.Fatalf("status = %q, want error", status)
	}
	if !strings.Contains(msg, "access_denied") {
		t.Errorf("error message = %q, want the provider error surfaced", msg)
	}
}

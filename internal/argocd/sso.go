package argocd

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/skyhook-io/radar/pkg/argoapi"
)

// This file runs the browser half of an Argo CD SSO login — the same
// authorization-code + PKCE flow `argocd login --sso` performs: resolve the
// issuer and client from the server's public settings, open the provider's
// authorize URL in the user's browser, and receive the redirect on a loopback
// listener at http://localhost:<port>/auth/callback. Reusing the CLI's exact
// redirect contract (port 8085, /auth/callback, the public argo-cd-cli client)
// means any provider already set up for `argocd login --sso` works for Radar
// with no provider-side changes.

const (
	ssoCallbackPath = "/auth/callback"
	// ssoDefaultPort is the argocd CLI's --sso-port default; external OIDC
	// providers whitelisted for the CLI allow exactly this redirect.
	ssoDefaultPort = 8085
	ssoFlowTTL     = 5 * time.Minute
)

// SSOStatus is a login flow's state as reported to the polling UI.
type SSOStatus string

const (
	SSOStatusPending SSOStatus = "pending"
	SSOStatusSuccess SSOStatus = "success"
	SSOStatusError   SSOStatus = "error"
)

// SSOOptions configures StartSSO. OnToken commits the verified id_token and
// the refresh token that renews it (empty when the provider granted none);
// returning an error marks the flow failed with that message shown to the
// user, so it must not contain either token.
type SSOOptions struct {
	ArgoURL     string
	InsecureTLS bool
	Port        int
	OnToken     func(ctx context.Context, idToken, refreshToken string) error
}

type ssoFlow struct {
	id     string
	server *http.Server
	cancel context.CancelFunc

	mu     sync.Mutex
	status SSOStatus
	errMsg string
	done   bool
}

// finish records the terminal state; only the first call wins, so a late
// timeout can't overwrite a landed result (or vice versa).
func (f *ssoFlow) finish(status SSOStatus, errMsg string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.done {
		return false
	}
	f.done = true
	f.status = status
	f.errMsg = errMsg
	return true
}

func (f *ssoFlow) state() (SSOStatus, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, f.errMsg
}

var (
	ssoMu     sync.Mutex
	ssoActive *ssoFlow
)

// StartSSO resolves the server's SSO configuration, starts the loopback
// callback listener, and returns the provider authorize URL for the browser
// plus an opaque flow ID for status polling. Only one flow runs at a time; a
// new start supersedes (and tears down) the previous one. The flow times out
// after ssoFlowTTL.
func StartSSO(ctx context.Context, opts SSOOptions) (authURL, flowID string, err error) {
	if opts.OnToken == nil {
		return "", "", errors.New("argocd: StartSSO requires an OnToken callback")
	}
	port := opts.Port
	if port == 0 {
		port = ssoDefaultPort
	}

	// Supersede any previous flow BEFORE binding the callback port — the old
	// flow's listener holds that same port, and tearing it down afterwards would
	// make an immediate retry fail "port busy" until the old flow's TTL expired.
	ssoMu.Lock()
	prev := ssoActive
	ssoActive = nil
	ssoMu.Unlock()
	if prev != nil {
		prev.finish(SSOStatusError, "superseded by a newer sign-in")
		prev.teardown()
	}

	hc := ssoHTTPClient(opts.InsecureTLS)
	sso, err := argoapi.New(argoapi.Options{
		BaseURL:               strings.TrimRight(opts.ArgoURL, "/"),
		InsecureSkipTLSVerify: opts.InsecureTLS,
	}).SSOConfig(ctx)
	if err != nil {
		if errors.Is(err, argoapi.ErrSSONotConfigured) {
			return "", "", errors.New("argocd: this Argo CD server has no SSO configured — use an API token instead")
		}
		return "", "", fmt.Errorf("argocd: could not read the server's SSO settings: %w", err)
	}

	// The flow outlives the HTTP request that starts it (the exchange happens on
	// the browser's callback), so everything from discovery on runs under a
	// background context bounded by the flow TTL — including the provider's key
	// set, which go-oidc fetches lazily at verification time with this context.
	flowCtx, cancel := context.WithTimeout(oidc.ClientContext(context.Background(), hc), ssoFlowTTL)

	provider, err := oidc.NewProvider(flowCtx, sso.Issuer)
	if err != nil {
		cancel()
		return "", "", fmt.Errorf("argocd: OIDC discovery against %s failed: %w", sso.Issuer, err)
	}

	// Bind "localhost" (not 127.0.0.1) to mirror the argocd CLI: the redirect URI
	// registered with providers uses the name, and the listener should answer on
	// whichever family the browser resolves it to.
	ln, err := net.Listen("tcp", fmt.Sprintf("localhost:%d", port))
	if err != nil {
		cancel()
		return "", "", fmt.Errorf("argocd: cannot listen on localhost:%d for the SSO callback (another login in progress?): %w", port, err)
	}

	state, err := randomToken()
	if err == nil {
		flowID, err = randomToken()
	}
	var nonce string
	if err == nil {
		nonce, err = randomToken()
	}
	if err != nil {
		cancel()
		_ = ln.Close()
		return "", "", fmt.Errorf("argocd: generate flow secrets: %w", err)
	}
	verifier := oauth2.GenerateVerifier()

	// Ask for a refresh token so the connection outlives the id_token. Only
	// when the provider advertises offline_access (strict providers reject an
	// authorize request carrying unsupported scopes); an absent scopes_supported
	// list can't disprove support, so ask then too — mirroring the argocd CLI.
	scopes := sso.Scopes
	var disc struct {
		ScopesSupported []string `json:"scopes_supported"`
	}
	if provider.Claims(&disc) == nil &&
		(len(disc.ScopesSupported) == 0 || slices.Contains(disc.ScopesSupported, oidc.ScopeOfflineAccess)) &&
		!slices.Contains(scopes, oidc.ScopeOfflineAccess) {
		scopes = append(scopes, oidc.ScopeOfflineAccess)
	}

	conf := &oauth2.Config{
		ClientID:    sso.ClientID,
		Endpoint:    provider.Endpoint(),
		RedirectURL: fmt.Sprintf("http://localhost:%d%s", port, ssoCallbackPath),
		Scopes:      scopes,
	}
	authURL = conf.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce))

	flow := &ssoFlow{id: flowID, status: SSOStatusPending, cancel: cancel}

	mux := http.NewServeMux()
	mux.HandleFunc(ssoCallbackPath, func(w http.ResponseWriter, r *http.Request) {
		// Never echo query values back into the page — the response is static
		// HTML; details reach the UI through the authenticated status poll.
		q := r.URL.Query()
		if q.Get("state") != state {
			http.Error(w, "state mismatch", http.StatusBadRequest)
			return
		}
		if e := q.Get("error"); e != "" {
			flow.finish(SSOStatusError, "the identity provider refused the sign-in: "+capSSOError(e+" "+q.Get("error_description")))
			writeSSOPage(w, false)
			flow.shutdownSoon()
			return
		}
		code := q.Get("code")
		if code == "" {
			http.Error(w, "missing code", http.StatusBadRequest)
			return
		}

		idToken, refreshToken, err := exchangeAndVerify(flowCtx, conf, provider, hc, code, verifier, nonce, sso.ClientID)
		if err != nil {
			flow.finish(SSOStatusError, capSSOError(err.Error()))
			writeSSOPage(w, false)
			flow.shutdownSoon()
			return
		}
		if err := opts.OnToken(flowCtx, idToken, refreshToken); err != nil {
			flow.finish(SSOStatusError, capSSOError(err.Error()))
			writeSSOPage(w, false)
			flow.shutdownSoon()
			return
		}
		flow.finish(SSOStatusSuccess, "")
		writeSSOPage(w, true)
		flow.shutdownSoon()
	})

	flow.server = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	ssoMu.Lock()
	ssoActive = flow
	ssoMu.Unlock()

	go func() { _ = flow.server.Serve(ln) }()
	go func() {
		<-flowCtx.Done()
		if flow.finish(SSOStatusError, "sign-in timed out") {
			flow.teardown()
		}
	}()

	return authURL, flowID, nil
}

// SSOFlowStatus reports the state of the flow with the given ID. ok is false
// when no such flow exists (expired and replaced, or never started).
func SSOFlowStatus(id string) (status SSOStatus, errMsg string, ok bool) {
	ssoMu.Lock()
	flow := ssoActive
	ssoMu.Unlock()
	if flow == nil || id == "" || flow.id != id {
		return "", "", false
	}
	status, errMsg = flow.state()
	return status, errMsg, true
}

func exchangeAndVerify(ctx context.Context, conf *oauth2.Config, provider *oidc.Provider, hc *http.Client, code, verifier, nonce, clientID string) (idToken, refreshToken string, err error) {
	tok, err := conf.Exchange(context.WithValue(ctx, oauth2.HTTPClient, hc), code, oauth2.VerifierOption(verifier))
	if err != nil {
		return "", "", fmt.Errorf("token exchange with the identity provider failed: %w", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return "", "", errors.New("the identity provider returned no id_token")
	}
	idt, err := provider.Verifier(&oidc.Config{ClientID: clientID}).Verify(ctx, raw)
	if err != nil {
		return "", "", fmt.Errorf("id_token verification failed: %w", err)
	}
	if idt.Nonce != nonce {
		return "", "", errors.New("id_token nonce mismatch")
	}
	return raw, tok.RefreshToken, nil
}

// shutdownSoon closes the callback listener after the response has had time to
// flush — Shutdown inside the handler would deadlock on its own connection.
func (f *ssoFlow) shutdownSoon() {
	go func() {
		time.Sleep(500 * time.Millisecond)
		f.teardown()
	}()
}

func (f *ssoFlow) teardown() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = f.server.Shutdown(ctx)
	f.cancel()
}

func ssoHTTPClient(insecureTLS bool) *http.Client {
	hc := &http.Client{Timeout: 15 * time.Second}
	if insecureTLS {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = &tls.Config{}
		}
		transport.TLSClientConfig.InsecureSkipVerify = true
		hc.Transport = transport
	}
	return hc
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// capSSOError bounds a provider- or probe-supplied message before it reaches
// the status poll; upstream bodies can be arbitrarily long.
func capSSOError(s string) string {
	s = strings.TrimSpace(s)
	const max = 300
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

func writeSSOPage(w http.ResponseWriter, success bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if success {
		_, _ = w.Write([]byte(`<!doctype html><html><body style="font-family:sans-serif;margin:4rem auto;max-width:28rem;text-align:center">
<h2>Signed in to Argo CD</h2><p>Radar is now connected. You can close this tab and return to Radar.</p>
</body></html>`))
		return
	}
	_, _ = w.Write([]byte(`<!doctype html><html><body style="font-family:sans-serif;margin:4rem auto;max-width:28rem;text-align:center">
<h2>Sign-in failed</h2><p>Return to Radar for details, then try again.</p>
</body></html>`))
}

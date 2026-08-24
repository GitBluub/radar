package argocd

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/skyhook-io/radar/pkg/argoapi"
)

// refreshSSOToken redeems an OIDC refresh token for a new id_token. The issuer
// and client are re-resolved from the Argo CD server's public settings — the
// same resolution the login flow used — so a provider change on the server
// side is picked up instead of replayed from stale state. Returns the rotated
// refresh token when the provider issues one (Dex rotates on every use), else
// the one passed in.
func refreshSSOToken(ctx context.Context, argoURL string, insecureTLS bool, refreshToken string) (idToken, newRefreshToken string, err error) {
	hc := ssoHTTPClient(insecureTLS)
	sso, err := argoapi.New(argoapi.Options{
		BaseURL:               strings.TrimRight(argoURL, "/"),
		InsecureSkipTLSVerify: insecureTLS,
	}).SSOConfig(ctx)
	if err != nil {
		return "", "", fmt.Errorf("argocd: could not read the server's SSO settings: %w", err)
	}
	octx := oidc.ClientContext(ctx, hc)
	provider, err := oidc.NewProvider(octx, sso.Issuer)
	if err != nil {
		return "", "", fmt.Errorf("argocd: OIDC discovery against %s failed: %w", sso.Issuer, err)
	}

	conf := &oauth2.Config{ClientID: sso.ClientID, Endpoint: provider.Endpoint()}
	tok, err := conf.TokenSource(octx, &oauth2.Token{RefreshToken: refreshToken}).Token()
	if err != nil {
		// Deliberately unwrapped: callers inspect for *oauth2.RetrieveError to
		// distinguish a dead refresh token (invalid_grant) from transient failure.
		return "", "", err
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return "", "", errors.New("argocd: the identity provider returned no id_token on refresh")
	}
	// No nonce on the refresh grant — issuer/audience/signature/expiry are the
	// verifiable claims here.
	if _, err := provider.Verifier(&oidc.Config{ClientID: sso.ClientID}).Verify(octx, raw); err != nil {
		return "", "", fmt.Errorf("argocd: refreshed id_token failed verification: %w", err)
	}
	if tok.RefreshToken != "" {
		return raw, tok.RefreshToken, nil
	}
	return raw, refreshToken, nil
}

// refreshTokenDoomed reports whether a refresh failure is terminal — the
// provider rejected the grant itself (revoked, expired, or rotated away), so
// retrying is pointless and the stored refresh token should be dropped.
func refreshTokenDoomed(err error) bool {
	var re *oauth2.RetrieveError
	return errors.As(err, &re) && re.ErrorCode == "invalid_grant"
}

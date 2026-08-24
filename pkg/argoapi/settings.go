package argoapi

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// ErrSSONotConfigured means the Argo CD server has neither an OIDC provider nor
// Dex configured, so there is no SSO login to run — the user needs a token.
var ErrSSONotConfigured = errors.New("argoapi: SSO is not configured on this Argo CD server")

// SSOConfig is what a client needs to run the same authorization-code login
// `argocd login --sso` performs: the OIDC issuer to discover, the client to
// authenticate as, and the scopes to request. URL is the server's own declared
// external address (settings `url`) — the browser-reachable origin, which may
// differ from the address this client dialed (in-cluster DNS, a port-forward).
type SSOConfig struct {
	URL      string
	Issuer   string
	ClientID string
	Scopes   []string
}

// cliClientID is Argo CD's built-in public OAuth client for CLI-style logins.
// Dex installs register it with loopback redirect URIs, which is what lets a
// localhost callback work without any provider-side configuration.
const cliClientID = "argo-cd-cli"

// defaultSSOScopes mirrors the argocd CLI's defaults when the server's
// oidcConfig declares none.
var defaultSSOScopes = []string{"openid", "profile", "email", "groups"}

type serverSettings struct {
	URL        string `json:"url"`
	OIDCConfig *struct {
		Issuer      string   `json:"issuer"`
		ClientID    string   `json:"clientID"`
		CLIClientID string   `json:"cliClientID"`
		Scopes      []string `json:"scopes"`
	} `json:"oidcConfig"`
	DexConfig *struct {
		Connectors []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"connectors"`
	} `json:"dexConfig"`
}

// SSOConfig resolves the server's SSO login parameters from the public
// GET /api/v1/settings endpoint. An explicit oidcConfig wins, preferring the
// CLI client over the web UI's (the CLI client is the one registered for
// loopback redirects); a Dex install without one implies issuer <url>/api/dex
// and the public argo-cd-cli client. Returns ErrSSONotConfigured when the
// server has neither.
func (c *Client) SSOConfig(ctx context.Context) (*SSOConfig, error) {
	var s serverSettings
	if err := c.get(ctx, "/api/v1/settings", nil, &s); err != nil {
		return nil, err
	}

	declaredURL := strings.TrimRight(strings.TrimSpace(s.URL), "/")

	if o := s.OIDCConfig; o != nil && strings.TrimSpace(o.Issuer) != "" {
		clientID := strings.TrimSpace(o.CLIClientID)
		if clientID == "" {
			clientID = strings.TrimSpace(o.ClientID)
		}
		if clientID == "" {
			return nil, fmt.Errorf("argoapi: the server's oidcConfig declares no client ID")
		}
		scopes := o.Scopes
		if len(scopes) == 0 {
			scopes = defaultSSOScopes
		}
		return &SSOConfig{
			URL:      declaredURL,
			Issuer:   strings.TrimRight(strings.TrimSpace(o.Issuer), "/"),
			ClientID: clientID,
			Scopes:   scopes,
		}, nil
	}

	if d := s.DexConfig; d != nil && len(d.Connectors) > 0 {
		base := declaredURL
		if base == "" {
			// Dex's issuer is Argo CD's externally-reachable URL — the browser must
			// resolve it, so the API base the caller dialed is not a safe substitute.
			return nil, errors.New("argoapi: the server runs Dex but declares no public URL to derive its issuer from")
		}
		return &SSOConfig{
			URL:      declaredURL,
			Issuer:   base + "/api/dex",
			ClientID: cliClientID,
			Scopes:   defaultSSOScopes,
		}, nil
	}

	return nil, ErrSSONotConfigured
}

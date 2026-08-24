package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/skyhook-io/radar/internal/argocd"
	"github.com/skyhook-io/radar/internal/auth"
	"github.com/skyhook-io/radar/internal/config"
	"github.com/skyhook-io/radar/internal/k8s"
)

// handleArgoCDSSOStart begins a browser SSO login against the given Argo CD
// server (the `argocd login --sso` flow) and returns the provider authorize URL
// for the frontend to open, plus a flow ID to poll. The exchanged id_token goes
// through the same probe-before-persist path as a pasted token, on the flow's
// callback rather than in this request.
func (s *Server) handleArgoCDSSOStart(w http.ResponseWriter, r *http.Request) {
	if !s.requireCloudRole(w, r, auth.RoleOwner, "modify Radar configuration") {
		return
	}
	if argocd.IsEnvManaged() {
		s.writeError(w, http.StatusConflict,
			"Argo CD is configured from the environment (RADAR_ARGOCD_TOKEN) — edit the deployment to change it.")
		return
	}
	// The callback listener binds a loopback port next to the Radar binary; the
	// browser can only reach it when both run on the same machine. In-cluster
	// deployments provision a token declaratively instead.
	if k8s.IsInCluster() {
		s.writeError(w, http.StatusBadRequest,
			"SSO sign-in only works when Radar runs on your machine — for in-cluster Radar, provide a token via RADAR_ARGOCD_TOKEN.")
		return
	}

	var body struct {
		ArgoCDURL         string `json:"argoCdUrl"`
		ArgoCDInsecureTLS bool   `json:"argoCdInsecureTls"`
		Port              int    `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if body.Port < 0 || body.Port > 65535 {
		s.writeError(w, http.StatusBadRequest, "invalid callback port")
		return
	}
	insecure := body.ArgoCDInsecureTLS

	rawURL := strings.TrimSpace(body.ArgoCDURL)
	if rawURL == "" {
		// Empty URL = discover the in-cluster argocd-server and use ITS declared
		// external URL as the SSO origin. The flow then proceeds (and persists)
		// in explicit-URL mode: the settings fetch, the issuer, and the token
		// all belong to that one origin — a port-forwarded localhost address
		// could never be one (the Dex issuer wouldn't match it).
		resolved, err := argocd.DiscoverSSOURL(r.Context(), insecure)
		if err != nil {
			log.Printf("[argocd] SSO URL discovery failed: %s", sanitizeForLog(err.Error()))
			s.writeError(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "argocd: "))
			return
		}
		rawURL = resolved
	}
	if err := argocd.ValidateServerURL(rawURL); err != nil {
		s.writeError(w, http.StatusBadRequest, "Argo CD URL is invalid — it "+err.Error()+" (e.g. https://argocd.example.com)")
		return
	}
	rawURL = strings.TrimRight(rawURL, "/")

	authURL, flowID, err := argocd.StartSSO(r.Context(), argocd.SSOOptions{
		ArgoURL:     rawURL,
		InsecureTLS: insecure,
		Port:        body.Port,
		OnToken: func(ctx context.Context, idToken, refreshToken string) error {
			return s.connectAndPersistArgoToken(ctx, rawURL, idToken, refreshToken, insecure)
		},
	})
	if err != nil {
		log.Printf("[argocd] SSO start failed: %s", sanitizeForLog(err.Error()))
		s.writeError(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "argocd: "))
		return
	}

	s.writeJSON(w, struct {
		AuthURL string `json:"authUrl"`
		Flow    string `json:"flow"`
		// URL is the SSO origin actually used — the discovered declared URL when
		// the request left it empty — so the UI can show and adopt it.
		URL string `json:"url"`
	}{AuthURL: authURL, Flow: flowID, URL: rawURL})
}

// handleArgoCDSSOStatus reports a login flow's state for the Settings UI poll.
func (s *Server) handleArgoCDSSOStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireCloudRole(w, r, auth.RoleOwner, "modify Radar configuration") {
		return
	}
	status, errMsg, ok := argocd.SSOFlowStatus(r.URL.Query().Get("flow"))
	if !ok {
		s.writeError(w, http.StatusNotFound, "no such sign-in flow — it may have expired; start again")
		return
	}
	s.writeJSON(w, struct {
		Status string `json:"status"`
		Error  string `json:"error,omitempty"`
	}{Status: string(status), Error: errMsg})
}

// connectAndPersistArgoToken applies a freshly-obtained SSO token with the same
// guarantees as handleApplyArgoCDConfig: probe against the candidate settings
// before anything is persisted, roll the live client (and the token's context
// binding) back on failure. The returned error is user-facing — it must stay
// token-free.
func (s *Server) connectAndPersistArgoToken(ctx context.Context, url, token, refreshToken string, insecureTLS bool) error {
	prev := config.Load()
	prevTokenContext := argocd.TokenContext()
	argocd.SetConfig(url, token, insecureTLS, true)

	probeCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if err := argocd.Probe(probeCtx); err != nil {
		argocd.RestoreConfig(prev.ArgoCDURL, prev.ArgoCDToken, prev.ArgoCDInsecureTLS, prevTokenContext)
		log.Printf("[argocd] Probe with the SSO session token failed: %s", sanitizeForLog(argocd.RedactToken(err.Error())))
		if errors.Is(err, argocd.ErrTokenInvalid) {
			return errors.New("Argo CD rejected the SSO session token — check that your account has API access")
		}
		return errors.New("Argo CD server unreachable after sign-in — check the URL and network path")
	}

	if _, err := config.Update(func(c *config.Config) {
		c.ArgoCDURL = url
		c.ArgoCDToken = token
		c.ArgoCDInsecureTLS = insecureTLS
		c.ArgoCDTokenContext = argocd.TokenContext()
		c.ArgoCDTokenSSO = true
		c.ArgoCDRefreshToken = refreshToken
	}); err != nil {
		argocd.RestoreConfig(prev.ArgoCDURL, prev.ArgoCDToken, prev.ArgoCDInsecureTLS, prevTokenContext)
		log.Printf("[argocd] Failed to persist SSO Argo CD config: %v", err)
		return errors.New("could not save the Argo CD settings")
	}
	return nil
}

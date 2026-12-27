package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func TestProxyLogin(t *testing.T) {
	const base = "https://grafana-mcp.example"
	const redirect = "http://127.0.0.1:49876/callback/test"
	const resource = base + "/mcp"
	var challenge string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok || id != "grafana" || secret != "fixture" {
			t.Error("missing upstream credentials")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.FormValue("grant_type") {
		case "authorization_code":
			if r.FormValue("code") != "provider-code" || r.FormValue("redirect_uri") != base+"/oauth/callback" || challenge == "" || oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != challenge {
				t.Error("incorrect provider exchange")
			}
		case "refresh_token":
			if r.FormValue("refresh_token") != "provider-refresh" {
				t.Error("wrong refresh token")
			}
		default:
			t.Error("unexpected grant")
		}
		respond(w, 200, map[string]any{"access_token": "provider-token", "refresh_token": "provider-refresh", "expires_in": 300, "token_type": "Bearer"})
	}))
	defer upstream.Close()
	proxy := newOAuthProxy(t.Context(), &oauthConfig{clientID: "grafana", clientSecret: "fixture", issuerURL: upstream.URL}, &oidcDiscovery{AuthorizationEndpoint: upstream.URL + "/auth", TokenEndpoint: upstream.URL + "/token"}, base, "/mcp", func(context.Context, string) int { return http.StatusOK })
	mux := http.NewServeMux()
	proxy.registerRoutes(mux)
	mux.Handle("/mcp", proxy.authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer provider-token", r.Header.Get("Authorization"))
		w.WriteHeader(204)
	})))
	send := func(r *http.Request, status int) *httptest.ResponseRecorder {
		t.Helper()
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, r)
		require.Equal(t, status, response.Code, response.Body.String())
		require.NotContains(t, response.Body.String(), "fixture")
		require.NotContains(t, response.Body.String(), "provider-")
		return response
	}
	post := func(path string, form url.Values) *http.Request {
		r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return r
	}
	register := func(uri string, status int) string {
		body, _ := json.Marshal(map[string]any{"redirect_uris": []string{uri}, "token_endpoint_auth_method": "none"})
		response := send(httptest.NewRequest("POST", "/oauth/register", strings.NewReader(string(body))), status)
		var result map[string]any
		require.NoError(t, json.Unmarshal(response.Body.Bytes(), &result))
		require.NotContains(t, result, "client_secret")
		id, _ := result["client_id"].(string)
		return id
	}
	register("https://example.org/callback", 400)
	register("https://antigravity.google/oauth-callback/extra", 400)
	register("https://antigravity.google/oauth-callback", 201)
	register("http://localhost:9000/callback", 201)
	client := register(redirect, 201)
	verifier := oauth2.GenerateVerifier()
	q := url.Values{"client_id": {client}, "redirect_uri": {redirect}, "state": {"cli-state"}, "response_type": {"code"}, "resource": {resource}, "code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}}
	authorize := func(status int) *httptest.ResponseRecorder {
		return send(httptest.NewRequest("GET", "/oauth/authorize?"+q.Encode(), nil), status)
	}
	q.Set("redirect_uri", "http://localhost:9000/callback")
	authorize(400)
	q.Set("redirect_uri", redirect)
	q.Set("code_challenge_method", "plain")
	authorize(400)
	q.Set("code_challenge_method", "S256")
	for _, approve := range []string{"no", "yes"} {
		consentPage := authorize(200)
		require.Equal(t, "strict-origin", consentPage.Header().Get("Referrer-Policy"))
		cookie := consentPage.Result().Cookies()[0]
		require.True(t, cookie.Secure && cookie.HttpOnly)
		match := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(consentPage.Body.String())
		require.Len(t, match, 2)
		request := post("/oauth/consent", url.Values{"ticket": {match[1]}, "approve": {approve}})
		request.AddCookie(cookie)
		request.Header.Set("Origin", base)
		if approve == "no" {
			send(request, 400)
			continue
		}
		location, err := url.Parse(send(request, 303).Header().Get("Location"))
		require.NoError(t, err)
		require.Equal(t, base+"/oauth/callback", location.Query().Get("redirect_uri"))
		require.Equal(t, "openid email profile roles", location.Query().Get("scope"))
		require.Equal(t, "S256", location.Query().Get("code_challenge_method"))
		challenge = location.Query().Get("code_challenge")
		require.NotEqual(t, q.Get("code_challenge"), challenge)
		callback := url.Values{"state": {location.Query().Get("state")}, "code": {"provider-code"}, "iss": {upstream.URL}}
		finish := func(status int) *httptest.ResponseRecorder {
			req := httptest.NewRequest("GET", "/oauth/callback?"+callback.Encode(), nil)
			req.AddCookie(cookie)
			return send(req, status)
		}
		result, err := url.Parse(finish(302).Header().Get("Location"))
		require.NoError(t, err)
		finish(400)
		require.Equal(t, base, result.Query().Get("iss"))
		require.Equal(t, "cli-state", result.Query().Get("state"))
		require.NotEqual(t, "provider-code", result.Query().Get("code"))
		form := url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "code": {result.Query().Get("code")}, "code_verifier": {verifier}, "redirect_uri": {redirect}}
		var tokens map[string]any
		require.NoError(t, json.Unmarshal(send(post("/oauth/token", form), 200).Body.Bytes(), &tokens))
		send(post("/oauth/token", form), 400)
		for token, status := range map[string]int{tokens["access_token"].(string): 204, "provider-token": 401} {
			req := httptest.NewRequest("GET", "/mcp", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			send(req, status)
		}
		refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {tokens["refresh_token"].(string)}}
		send(post("/oauth/token", refresh), 200)
		send(post("/oauth/token", refresh), 400)
	}
}

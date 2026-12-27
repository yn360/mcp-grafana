package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

// Each single-replica instance issues opaque handles. A restart invalidates
// outstanding sessions. No upstream tokens are returned to MCP clients.
type entry[T any] struct {
	value   T
	expires time.Time
}

type handles[T any] struct {
	mu    sync.Mutex
	items map[string]entry[T]
}

func (h *handles[T]) put(value T, lifetime time.Duration) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.items == nil {
		h.items = make(map[string]entry[T])
	}
	if len(h.items) >= 4096 {
		return ""
	}
	id := rand.Text()
	h.items[id] = entry[T]{value: value, expires: time.Now().Add(lifetime)}
	return id
}

func (h *handles[T]) lookup(id string, consume bool) (T, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.items[id]
	if consume {
		delete(h.items, id)
	}
	return e.value, ok && time.Now().Before(e.expires)
}

func (h *handles[T]) cleanup(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for key, e := range h.items {
		if !now.Before(e.expires) {
			delete(h.items, key)
		}
	}
}

type authorization struct {
	client, redirect, state, challenge string
	browser, verifier, upstreamCode    string
}

type refreshGrant struct{ client, token string }

type oauthProxy struct {
	checkAccess             func(context.Context, string) int
	base, resource, issuer  string
	upstream                oauth2.Config
	clients                 handles[string]
	consents, logins, codes handles[authorization]
	access                  handles[string]
	refresh                 handles[refreshGrant]
}

func proxyScopes() []string { return []string{"openid", "email", "profile", "roles"} }

func newOAuthProxy(ctx context.Context, oc *oauthConfig, doc *oidcDiscovery, base, path string, checkAccess func(context.Context, string) int) *oauthProxy {
	p := &oauthProxy{checkAccess: checkAccess, base: base, resource: base + path, issuer: oc.issuerURL, upstream: oauth2.Config{
		ClientID: oc.clientID, ClientSecret: oc.clientSecret, RedirectURL: base + "/oauth/callback", Scopes: proxyScopes(),
		Endpoint: oauth2.Endpoint{AuthURL: doc.AuthorizationEndpoint, TokenURL: doc.TokenEndpoint, AuthStyle: oauth2.AuthStyleInHeader},
	}}
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				p.clients.cleanup(now)
				p.consents.cleanup(now)
				p.logins.cleanup(now)
				p.codes.cleanup(now)
				p.access.cleanup(now)
				p.refresh.cleanup(now)
			}
		}
	}()
	return p
}

func respond(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func reject(w http.ResponseWriter, code string) {
	respond(w, http.StatusBadRequest, map[string]string{"error": code})
}

func (p *oauthProxy) registerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusOK, map[string]any{
			"issuer": p.base, "registration_endpoint": p.base + "/oauth/register",
			"authorization_endpoint": p.base + "/oauth/authorize", "token_endpoint": p.base + "/oauth/token",
			"token_endpoint_auth_methods_supported": []string{"none"}, "response_types_supported": []string{"code"},
			"grant_types_supported":            []string{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported": []string{"S256"}, "scopes_supported": proxyScopes(),
			"authorization_response_iss_parameter_supported": true,
		})
	})
	mux.HandleFunc("POST /oauth/register", p.register)
	mux.HandleFunc("GET /oauth/authorize", p.authorize)
	mux.HandleFunc("POST /oauth/consent", p.consent)
	mux.HandleFunc("GET /oauth/callback", p.callback)
	mux.HandleFunc("POST /oauth/token", p.token)
}

// Loopback CLI callbacks and the Antigravity CLI OAuth callback are supported.
const antigravityCallbackURI = "https://antigravity.google/oauth-callback"

var callbackPattern = regexp.MustCompile(`^http://(localhost|127\.0\.0\.1|\[::1\]):[1-9][0-9]{0,4}/callback(/[A-Za-z0-9_-]+)?$`)
var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

func isAllowedRedirectURI(uri string) bool {
	return uri == antigravityCallbackURI || callbackPattern.MatchString(uri)
}

func (p *oauthProxy) register(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Redirects  []string `json:"redirect_uris"`
		AuthMethod string   `json:"token_endpoint_auth_method"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&request) != nil || (request.AuthMethod != "" && request.AuthMethod != "none") {
		reject(w, "invalid_client_metadata")
		return
	}
	if len(request.Redirects) != 1 || !isAllowedRedirectURI(request.Redirects[0]) {
		reject(w, "invalid_redirect_uri")
		return
	}
	id := p.clients.put(request.Redirects[0], 30*24*time.Hour)
	if id == "" {
		http.Error(w, "Registration limit reached", http.StatusServiceUnavailable)
		return
	}
	respond(w, http.StatusCreated, map[string]any{
		"client_id": id, "redirect_uris": request.Redirects, "token_endpoint_auth_method": "none",
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
		"scope": strings.Join(proxyScopes(), " "),
	})
}

var approval = template.Must(template.New("approval").Parse(`<!doctype html>
<title>Grafana MCP access</title><h1>Allow Grafana MCP access?</h1>
<p>A local application is requesting access to Grafana with your permissions.
Only continue if you started this login in your own CLI.</p>
<p>Client {{.Client}} &mdash; callback {{.Redirect}}</p>
<form method="post" action="/oauth/consent">
<input type="hidden" name="ticket" value="{{.Ticket}}">
<button type="submit" name="approve" value="yes">Allow</button>
<button type="submit" name="approve" value="no">Deny</button></form>`))

func (p *oauthProxy) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	client := q.Get("client_id")
	redirect, ok := p.clients.lookup(client, false)
	challenge := q.Get("code_challenge")
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	if !ok || q.Get("redirect_uri") != redirect || q.Get("response_type") != "code" || q.Get("state") == "" ||
		q.Get("code_challenge_method") != "S256" || err != nil || len(decoded) != 32 || len(challenge) != 43 ||
		(q.Has("resource") && q.Get("resource") != p.resource) || len(r.URL.RawQuery) > 8192 {
		reject(w, "invalid_request")
		return
	}
	a := authorization{client: client, redirect: redirect, state: q.Get("state"), challenge: challenge, browser: rand.Text()}
	ticket := p.consents.put(a, 5*time.Minute)
	if ticket == "" {
		http.Error(w, "Busy", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	// Preserve Origin on the consent POST without sending the authorization query as a referrer.
	w.Header().Set("Referrer-Policy", "strict-origin")
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, &http.Cookie{Name: "__Host-grafana-mcp", Value: a.browser, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 900})
	_ = approval.Execute(w, struct{ Client, Redirect, Ticket string }{client, redirect, ticket})
}

func sameBrowser(r *http.Request, a authorization) bool {
	cookie, err := r.Cookie("__Host-grafana-mcp")
	return err == nil && a.browser != "" && cookie.Value == a.browser
}

func (p *oauthProxy) consent(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if r.ParseForm() != nil || r.Header.Get("Origin") != p.base {
		reject(w, "invalid_request")
		return
	}
	a, ok := p.consents.lookup(r.PostForm.Get("ticket"), true)
	if !ok || !sameBrowser(r, a) || r.PostForm.Get("approve") != "yes" {
		reject(w, "access_denied")
		return
	}
	a.verifier = oauth2.GenerateVerifier()
	state := p.logins.put(a, 10*time.Minute)
	if state == "" {
		http.Error(w, "Busy", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, p.upstream.AuthCodeURL(state, oauth2.S256ChallengeOption(a.verifier)), http.StatusSeeOther)
}

func (p *oauthProxy) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	a, ok := p.logins.lookup(q.Get("state"), true)
	if !ok || !sameBrowser(r, a) || q.Has("error") || q.Get("code") == "" || (q.Has("iss") && q.Get("iss") != p.issuer) {
		reject(w, "invalid_request")
		return
	}
	a.upstreamCode = q.Get("code")
	code := p.codes.put(a, time.Minute)
	if code == "" {
		http.Error(w, "Busy", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	params := url.Values{"state": {a.state}, "code": {code}, "iss": {p.base}}
	http.Redirect(w, r, a.redirect+"?"+params.Encode(), http.StatusFound)
}

func (p *oauthProxy) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	if r.ParseForm() != nil {
		reject(w, "invalid_request")
		return
	}
	form := r.PostForm
	client := form.Get("client_id")
	if client == "" || (form.Has("resource") && form.Get("resource") != p.resource) {
		reject(w, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, oauth2.HTTPClient, &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }})
	var token *oauth2.Token
	var err error
	switch form.Get("grant_type") {
	case "authorization_code":
		a, ok := p.codes.lookup(form.Get("code"), true)
		verifier := form.Get("code_verifier")
		if !ok || a.client != client || form.Get("redirect_uri") != a.redirect ||
			!verifierPattern.MatchString(verifier) || oauth2.S256ChallengeFromVerifier(verifier) != a.challenge {
			reject(w, "invalid_grant")
			return
		}
		token, err = p.upstream.Exchange(ctx, a.upstreamCode, oauth2.VerifierOption(a.verifier))
	case "refresh_token":
		grant, ok := p.refresh.lookup(form.Get("refresh_token"), true)
		if !ok || grant.client != client {
			reject(w, "invalid_grant")
			return
		}
		token, err = p.upstream.TokenSource(ctx, &oauth2.Token{RefreshToken: grant.token}).Token()
	default:
		reject(w, "unsupported_grant_type")
		return
	}
	if err != nil {
		var upstream *oauth2.RetrieveError
		if errors.As(err, &upstream) && upstream.ErrorCode == "invalid_grant" {
			reject(w, "invalid_grant")
			return
		}
		respond(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable"})
		return
	}
	if p.checkAccess(ctx, token.AccessToken) != http.StatusOK {
		reject(w, "access_denied")
		return
	}
	lifetime := time.Until(token.Expiry)
	if lifetime <= 0 || token.AccessToken == "" {
		reject(w, "invalid_grant")
		return
	}
	access := p.access.put(token.AccessToken, lifetime)
	if access == "" {
		http.Error(w, "Busy", http.StatusServiceUnavailable)
		return
	}
	result := map[string]any{"token_type": "Bearer", "access_token": access, "expires_in": int(lifetime.Seconds())}
	if token.RefreshToken != "" {
		refresh := p.refresh.put(refreshGrant{client: client, token: token.RefreshToken}, 24*time.Hour)
		if refresh == "" {
			http.Error(w, "Busy", http.StatusServiceUnavailable)
			return
		}
		result["refresh_token"] = refresh
	}
	respond(w, http.StatusOK, result)
}

// Reject credentials issued outside this proxy. Only the authenticated user's
// Keycloak token passes through the JWT checks to Grafana.
func (p *oauthProxy) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handle, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		token, ok := p.access.lookup(handle, false)
		if !bearer || !ok {
			writeUnauthorized(w, p.base+"/.well-known/oauth-protected-resource", "invalid_token", "Grafana MCP login required")
			return
		}
		if p.checkAccess(r.Context(), token) != http.StatusOK {
			writeUnauthorized(w, p.base+"/.well-known/oauth-protected-resource", "invalid_token", "Token validation failed")
			return
		}
		clone := r.Clone(r.Context())
		clone.Header.Set("Authorization", "Bearer "+token)
		next.ServeHTTP(w, clone)
	})
}

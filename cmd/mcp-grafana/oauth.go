package main

// MCP OAuth 2.1 support for the streamable-http transport.
//
// The proxy handles CLI registration and delegates login to Keycloak. It
// validates bearer tokens from Keycloak before forwarding
// them to Grafana for per-user authorization.

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// oauthConfig holds OIDC settings for MCP Bearer token protection.
type oauthConfig struct {
	clientID     string
	clientSecret string
	// issuerURL is the Keycloak realm URL, e.g.
	// https://heimdall.yektanet.tech/realms/Tech
	issuerURL string
	// baseURL is the externally visible MCP server origin.
	baseURL string
}

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	JWKSURI               string `json:"jwks_uri"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
}

// discoverOIDC fetches the OIDC provider configuration from issuerURL.
func discoverOIDC(ctx context.Context, issuerURL string) (*oidcDiscovery, error) {
	discoveryURL := strings.TrimRight(issuerURL, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch OIDC discovery document: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC discovery returned HTTP %d", resp.StatusCode)
	}
	var doc oidcDiscovery
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode OIDC discovery document: %w", err)
	}
	if doc.Issuer != issuerURL {
		return nil, fmt.Errorf("OIDC discovery issuer %q does not match configured issuer %q", doc.Issuer, issuerURL)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return nil, fmt.Errorf("incomplete OIDC provider metadata")
	}
	return &doc, nil
}

// jwkKey is a single JWK entry from the JWKS response.
type jwkKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// fetchJWKS fetches RSA public keys from the JWKS URI, keyed by kid.
func fetchJWKS(ctx context.Context, jwksURI string) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read JWKS response: %w", err)
	}

	var jwks struct {
		Keys []jwkKey `json:"keys"`
	}
	if err := json.Unmarshal(body, &jwks); err != nil {
		return nil, fmt.Errorf("decode JWKS: %w", err)
	}

	keys := make(map[string]*rsa.PublicKey, len(jwks.Keys))
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" || k.N == "" || k.E == "" {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, fmt.Errorf("decode JWK modulus for kid %q: %w", k.Kid, err)
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, fmt.Errorf("decode JWK exponent for kid %q: %w", k.Kid, err)
		}
		e := int(new(big.Int).SetBytes(eBytes).Int64())
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}
	}
	return keys, nil
}

// jwksStore holds JWKS public keys with a mutex for concurrent refresh.
type jwksStore struct {
	mu      sync.RWMutex
	keys    map[string]*rsa.PublicKey
	jwksURI string
}

func newJWKSStore(jwksURI string, initial map[string]*rsa.PublicKey) *jwksStore {
	return &jwksStore{jwksURI: jwksURI, keys: initial}
}

func (s *jwksStore) get(kid string) (*rsa.PublicKey, bool) {
	s.mu.RLock()
	k, ok := s.keys[kid]
	s.mu.RUnlock()
	return k, ok
}

func (s *jwksStore) refresh(ctx context.Context) error {
	keys, err := fetchJWKS(ctx, s.jwksURI)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.keys = keys
	s.mu.Unlock()
	slog.Info("Refreshed JWKS keys", "count", len(keys))
	return nil
}

// startJWKSRefresh launches a background goroutine that refreshes the JWKS
// every interval. Stops when ctx is cancelled.
func startJWKSRefresh(ctx context.Context, store *jwksStore, interval time.Duration) {
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := store.refresh(ctx); err != nil {
					slog.Warn("JWKS refresh failed", "error", err)
				}
			}
		}
	}()
}

// checkAccess authenticates a Keycloak token
// both at issuance and before each tool request.
func (store *jwksStore) checkAccess(ctx context.Context, oc *oauthConfig, tokenStr string) int {
	keyFunc := func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		kid, _ := t.Header["kid"].(string)
		key, ok := store.get(kid)
		if !ok {
			// Key unknown — Keycloak may have rotated. Refresh once and retry.
			if err := store.refresh(ctx); err != nil {
				slog.Warn("JWKS refresh on unknown kid failed", "kid", kid, "error", err)
			}
			key, ok = store.get(kid)
			if !ok {
				return nil, fmt.Errorf("unknown key id: %q", kid)
			}
		}
		return key, nil
	}

	var claims struct {
		jwt.RegisteredClaims
		AuthorizedParty string `json:"azp"`
	}
	token, err := jwt.ParseWithClaims(tokenStr, &claims, keyFunc,
		jwt.WithIssuer(oc.issuerURL),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !token.Valid || claims.Subject == "" || claims.AuthorizedParty != oc.clientID {
		return http.StatusUnauthorized
	}
	return http.StatusOK
}

func writeUnauthorized(w http.ResponseWriter, resourceMetadataURL, errCode, errDesc string) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(
		`Bearer resource_metadata=%q, error=%q, error_description=%q`,
		resourceMetadataURL, errCode, errDesc,
	))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": errDesc,
	})
}

// protectedResourceMetadata is the RFC 9728 response served at
// /.well-known/oauth-protected-resource.
type protectedResourceMetadata struct {
	ScopesSupported      []string `json:"scopes_supported"`
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
}

// setupOAuthHandlers registers the OAuth proxy and protects the MCP endpoint.
func setupOAuthHandlers(ctx context.Context, mux *http.ServeMux, oc *oauthConfig, endpointPath string) (func(http.Handler) http.Handler, error) {
	if oc.issuerURL == "" && oc.baseURL == "" && oc.clientID == "" && oc.clientSecret == "" && os.Getenv("OIDC_CLIENT_SECRET") == "" {
		return nil, nil
	}
	if oc.issuerURL == "" || oc.baseURL == "" {
		return nil, fmt.Errorf("OAuth requires both --oidc-issuer-url and --oidc-base-url")
	}

	if oc.clientSecret == "" {
		oc.clientSecret = os.Getenv("OIDC_CLIENT_SECRET")
	}
	if oc.clientID == "" || oc.clientSecret == "" {
		return nil, fmt.Errorf("OAuth requires a client ID and secret")
	}
	slog.Info("Discovering OIDC provider", "issuer", oc.issuerURL)
	doc, err := discoverOIDC(ctx, oc.issuerURL)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}

	jwksKeys, err := fetchJWKS(ctx, doc.JWKSURI)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	store := newJWKSStore(doc.JWKSURI, jwksKeys)
	startJWKSRefresh(ctx, store, 5*time.Minute)
	slog.Info("Loaded JWKS keys", "count", len(jwksKeys))

	baseURL := strings.TrimRight(oc.baseURL, "/")

	prmJSON, err := json.Marshal(protectedResourceMetadata{
		Resource:             baseURL + endpointPath,
		AuthorizationServers: []string{baseURL},
		ScopesSupported:      proxyScopes(),
	})
	if err != nil {
		return nil, err
	}

	// RFC 9728: Protected Resource Metadata.
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(prmJSON)
	})

	proxy := newOAuthProxy(ctx, oc, doc, baseURL, endpointPath, func(ctx context.Context, token string) int {
		return store.checkAccess(ctx, oc, token)
	})
	proxy.registerRoutes(mux)
	return proxy.authenticate, nil
}

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"

	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestOAuthDiscoveryIssuer(t *testing.T) {
	// Model an external identity provider served from a different origin.
	provider := http.NewServeMux()
	realm := httptest.NewServer(provider)
	defer realm.Close()
	issuer := realm.URL + "/realms/test"
	provider.HandleFunc("GET /realms/test/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": issuer,

			"authorization_endpoint": issuer + "/auth",
			"token_endpoint":         issuer + "/token",
			"jwks_uri":               issuer + "/keys",
		})
	})
	provider.HandleFunc("GET /realms/test/keys", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	})

	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	config := oauthConfig{
		baseURL:   server.URL,
		issuerURL: issuer, clientID: "client", clientSecret: "fixture",
	}
	if _, err := setupOAuthHandlers(t.Context(), mux, &config, "/mcp"); err != nil {
		t.Fatal(err)
	}

	fetch := func(url string, target any) {
		t.Helper()
		response, err := server.Client().Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: %s", url, response.Status)
		}
		if err := json.NewDecoder(response.Body).Decode(target); err != nil {
			t.Fatal(err)
		}
	}

	var resource protectedResourceMetadata
	fetch(server.URL+"/.well-known/oauth-protected-resource", &resource)
	if len(resource.AuthorizationServers) != 1 {
		t.Fatalf("expected one authorization server, got %v", resource.AuthorizationServers)
	}
	advertised := resource.AuthorizationServers[0]
	if advertised != server.URL || resource.Resource != server.URL+"/mcp" {
		t.Fatalf("unexpected resource metadata: %+v", resource)
	}
	var metadata map[string]any
	fetch(advertised+"/.well-known/oauth-authorization-server", &metadata)
	for key, path := range map[string]string{
		"issuer": "", "registration_endpoint": "/oauth/register",
		"authorization_endpoint": "/oauth/authorize", "token_endpoint": "/oauth/token",
	} {
		if metadata[key] != server.URL+path {
			t.Errorf("%s: got %v, want %s", key, metadata[key], server.URL+path)
		}
	}
}

func TestOAuthRejectsIncompleteDiscovery(t *testing.T) {
	for _, test := range []struct {
		name        string
		wrongIssuer bool
	}{
		{name: "missing authorization endpoints"},
		{name: "wrong issuer", wrongIssuer: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				doc := oidcDiscovery{Issuer: "http://" + r.Host}
				if test.wrongIssuer {
					doc.AuthorizationEndpoint = doc.Issuer + "/authorize"
					doc.TokenEndpoint = doc.Issuer + "/token"
					doc.JWKSURI = doc.Issuer + "/jwks"
					doc.Issuer += "/other"
				}
				_ = json.NewEncoder(w).Encode(doc)
			}))
			defer provider.Close()
			if _, err := discoverOIDC(t.Context(), provider.URL); err == nil {
				t.Fatal("accepted invalid discovery metadata")
			}
		})
	}
}

func TestOAuthRejectsPartialConfiguration(t *testing.T) {
	for _, config := range []oauthConfig{{baseURL: "https://mcp.example"}, {issuerURL: "https://issuer.example"}} {
		if _, err := setupOAuthHandlers(t.Context(), http.NewServeMux(), &config, "/mcp"); err == nil {
			t.Fatal("expected an error for partial OAuth configuration")
		}
	}
}

func TestOAuthChecksUserAccess(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://issuer.example/realms/test"
	store := newJWKSStore("", map[string]*rsa.PublicKey{"fixture": &key.PublicKey})
	config := &oauthConfig{issuerURL: issuer, clientID: "client"}
	for _, test := range []struct {
		subject     string
		tokenIssuer string
		client      string
		status      int
	}{
		{"first", issuer, "client", http.StatusOK},
		{"", issuer, "client", http.StatusUnauthorized},
		{"unrelated", issuer, "other", http.StatusUnauthorized},
		{"other", issuer + "/other", "client", http.StatusUnauthorized},
	} {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": test.tokenIssuer, "sub": test.subject, "azp": test.client, "exp": time.Now().Add(time.Minute).Unix()})
		token.Header["kid"] = "fixture"
		signed, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		if got := store.checkAccess(t.Context(), config, signed); got != test.status {
			t.Errorf("%s: got %d, want %d", test.subject, got, test.status)
		}
	}
}

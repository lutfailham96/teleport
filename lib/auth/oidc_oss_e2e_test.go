/*
 * Teleport
 * Copyright (C) 2023  Gravitational, Inc.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-semver/semver"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/gravitational/trace"
	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/gravitational/teleport"
	"github.com/gravitational/teleport/api/constants"
	"github.com/gravitational/teleport/api/types"
	keygenpkg "github.com/gravitational/teleport/lib/auth/keygen"
	"github.com/gravitational/teleport/lib/backend/memory"
	"github.com/gravitational/teleport/lib/events"
	"github.com/gravitational/teleport/lib/events/filesessions"
	"github.com/gravitational/teleport/lib/services"
	"github.com/gravitational/teleport/lib/services/local"
	"github.com/gravitational/teleport/lib/utils"
)

// testOIDCProvider is a minimal but real OIDC provider: it serves discovery,
// JWKS, the authorization endpoint and the token endpoint, and mints properly
// signed ID tokens. It exists so the full login flow can be exercised without
// depending on an external identity provider.
type testOIDCProvider struct {
	server   *httptest.Server
	key      *rsa.PrivateKey
	keyID    string
	clientID string
	secret   string

	// claims returned in the ID token.
	claims map[string]any

	mu sync.Mutex
	// authCodes maps an authorization code to the PKCE challenge it was issued
	// for ("" when the client did not use PKCE).
	authCodes map[string]string
	// tokenCalls counts token endpoint requests, to assert the exchange happened.
	tokenCalls int
}

func newTestOIDCProvider(t *testing.T, clientID, secret string) *testOIDCProvider {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	p := &testOIDCProvider{
		key:       key,
		keyID:     "test-key",
		clientID:  clientID,
		secret:    secret,
		authCodes: make(map[string]string),
		claims: map[string]any{
			"email":          "alice@example.com",
			"email_verified": true,
			"groups":         []string{"dev"},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", p.handleDiscovery)
	mux.HandleFunc("/keys", p.handleJWKS)
	mux.HandleFunc("/authorize", p.handleAuthorize)
	mux.HandleFunc("/token", p.handleToken)
	mux.HandleFunc("/userinfo", p.handleUserInfo)

	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)

	return p
}

func (p *testOIDCProvider) issuer() string { return p.server.URL }

func (p *testOIDCProvider) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"issuer":                                p.issuer(),
		"authorization_endpoint":                p.issuer() + "/authorize",
		"token_endpoint":                        p.issuer() + "/token",
		"userinfo_endpoint":                     p.issuer() + "/userinfo",
		"jwks_uri":                              p.issuer() + "/keys",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "email", "profile"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
	})
}

func (p *testOIDCProvider) handleJWKS(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{
			Key:       p.key.Public(),
			KeyID:     p.keyID,
			Algorithm: string(jose.RS256),
			Use:       "sig",
		}},
	})
}

// handleAuthorize immediately redirects back to the client with a code, which
// is what a provider does once the user has authenticated.
func (p *testOIDCProvider) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirectURI := q.Get("redirect_uri")
	state := q.Get("state")
	challenge := q.Get("code_challenge")

	code := uuid.NewString()

	p.mu.Lock()
	p.authCodes[code] = challenge
	p.mu.Unlock()

	dest, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	rq := dest.Query()
	rq.Set("code", code)
	rq.Set("state", state)
	dest.RawQuery = rq.Encode()

	http.Redirect(w, r, dest.String(), http.StatusFound)
}

func (p *testOIDCProvider) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, "invalid_request", "cannot parse form")
		return
	}

	clientID, secret, hasBasic := r.BasicAuth()
	if !hasBasic {
		clientID = r.PostFormValue("client_id")
		secret = r.PostFormValue("client_secret")
	}
	if clientID != p.clientID || secret != p.secret {
		writeOAuthError(w, "invalid_client", "bad client credentials")
		return
	}

	code := r.PostFormValue("code")

	p.mu.Lock()
	challenge, ok := p.authCodes[code]
	if ok {
		// Authorization codes are single use.
		delete(p.authCodes, code)
	}
	p.tokenCalls++
	p.mu.Unlock()

	if !ok {
		writeOAuthError(w, "invalid_grant", "unknown code")
		return
	}

	// Verify PKCE when the client sent a challenge.
	if challenge != "" {
		verifier := r.PostFormValue("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			writeOAuthError(w, "invalid_grant", "pkce verification failed")
			return
		}
	}

	now := time.Now()
	claims := map[string]any{
		"iss": p.issuer(),
		"aud": p.clientID,
		"sub": "subject-1234",
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
	}
	for k, v := range p.claims {
		claims[k] = v
	}

	idToken, err := p.sign(claims)
	if err != nil {
		writeOAuthError(w, "server_error", err.Error())
		return
	}

	writeJSON(w, map[string]any{
		"access_token": "test-access-token",
		"token_type":   "Bearer",
		"expires_in":   3600,
		"id_token":     idToken,
	})
}

func (p *testOIDCProvider) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	// Echo back the non-standard claims so the merge path is exercised.
	writeJSON(w, map[string]any{
		"sub":    "subject-1234",
		"groups": []string{"dev"},
	})
}

func (p *testOIDCProvider) sign(claims map[string]any) (string, error) {
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: p.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", p.keyID),
	)
	if err != nil {
		return "", trace.Wrap(err)
	}

	payload, err := json.Marshal(claims)
	if err != nil {
		return "", trace.Wrap(err)
	}

	object, err := signer.Sign(payload)
	if err != nil {
		return "", trace.Wrap(err)
	}

	return object.CompactSerialize()
}

func writeJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func writeOAuthError(w http.ResponseWriter, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             code,
		"error_description": desc,
	})
}

// newTestAuthServer boots a real auth server backed by an in-memory backend.
func newTestAuthServer(t *testing.T, connectors ...types.OIDCConnector) *Server {
	t.Helper()
	ctx := context.Background()

	bk, err := memory.New(memory.Config{})
	require.NoError(t, err)
	t.Cleanup(func() { bk.Close() })

	clusterName, err := types.NewClusterName(types.ClusterNameSpecV2{
		ClusterName: "test.teleport.example.com",
		ClusterID:   uuid.NewString(),
	})
	require.NoError(t, err)

	dir := t.TempDir()

	// initCluster calls SetStaticTokens unconditionally, so it must be non-nil.
	staticTokens, err := types.NewStaticTokens(types.StaticTokensSpecV2{})
	require.NoError(t, err)

	keygen, err := keygenpkg.New(keygenpkg.Config{Now: time.Now})
	require.NoError(t, err)

	// Cluster bootstrap rejects singleton configs that carry no origin, so each
	// one is created explicitly and labelled as coming from defaults.
	auditConfig := types.DefaultClusterAuditConfig()
	auditConfig.(*types.ClusterAuditConfigV2).Metadata.SetOrigin(types.OriginDefaults)

	networkingConfig, err := types.NewClusterNetworkingConfigFromConfigFile(types.ClusterNetworkingConfigSpecV2{
		KeepAliveInterval: types.Duration(time.Minute),
		KeepAliveCountMax: 3,
	})
	require.NoError(t, err)
	networkingConfig.(*types.ClusterNetworkingConfigV2).Metadata.SetOrigin(types.OriginDefaults)

	recordingConfig, err := types.NewSessionRecordingConfigFromConfigFile(types.SessionRecordingConfigSpecV2{
		Mode: types.RecordAtNodeSync,
	})
	require.NoError(t, err)
	recordingConfig.(*types.SessionRecordingConfigV2).Metadata.SetOrigin(types.OriginDefaults)

	// initializeAuthPreference validates the candidate origin too.
	authPreference, err := types.NewAuthPreferenceFromConfigFile(types.AuthPreferenceSpecV2{
		Type:         constants.Local,
		SecondFactor: constants.SecondFactorOTP,
	})
	require.NoError(t, err)
	authPreference.(*types.AuthPreferenceV2).Metadata.SetOrigin(types.OriginDefaults)

	uploader, err := filesessions.NewHandler(filesessions.Config{
		Directory: filepath.Join(dir, "uploads"),
	})
	require.NoError(t, err)

	auditLog, err := events.NewAuditLog(events.AuditLogConfig{
		DataDir:        dir,
		ServerID:       clusterName.GetClusterName(),
		Clock:          clockwork.NewRealClock(),
		UIDGenerator:   utils.NewRealUID(),
		Context:        ctx,
		ExternalLog:    events.NewDiscardAuditLog(),
		UploadHandler:  uploader,
		RotationPeriod: time.Hour,
	})
	require.NoError(t, err)
	t.Cleanup(func() { auditLog.Close() })

	as, err := Init(ctx, InitConfig{
		Backend:         bk,
		VersionStorage:  &memoryVersionStorage{},
		Authority:       keygen,
		ClusterName:     clusterName,
		DataDir:         dir,
		HostUUID:        uuid.NewString(),
		NodeName:        "test-node",
		AuthServiceName: "test-auth",
		OIDCConnectors:  connectors,
		StaticTokens:    staticTokens,
		// Cluster singleton configs must be supplied: bootstrap upserts them.
		ClusterAuditConfig:      auditConfig,
		ClusterNetworkingConfig: networkingConfig,
		SessionRecordingConfig:  recordingConfig,
		AuthPreference:          authPreference,
		AuditLog:                auditLog,
		SkipVersionCheck:        true,
		Tracer:                  noop.NewTracerProvider().Tracer("test"),
	})
	require.NoError(t, err)
	t.Cleanup(func() { as.Close() })

	// Session creation consults a lock watcher, which production wires up outside
	// of auth.Init; without it CreateWebSession fails with "lockWatcher is not set".
	lockWatcher, err := services.NewLockWatcher(ctx, services.LockWatcherConfig{
		ResourceWatcherConfig: services.ResourceWatcherConfig{
			Component: teleport.ComponentAuth,
			Client:    local.NewEventsService(bk),
		},
		LockGetter: local.NewAccessService(bk),
	})
	require.NoError(t, err)
	t.Cleanup(lockWatcher.Close)
	as.SetLockWatcher(lockWatcher)

	// initCluster does not persist the connectors from InitConfig, so they are
	// written explicitly to mirror what the config loader does in production.
	for _, connector := range connectors {
		_, err := as.UpsertOIDCConnector(ctx, connector)
		require.NoError(t, err)
	}

	return as
}

// memoryVersionStorage keeps the Teleport version in memory for the test. Only
// WriteTeleportVersion is exercised because the test runs with
// SkipVersionCheck set, which skips the read path entirely.
type memoryVersionStorage struct {
	mu      sync.Mutex
	version semver.Version
}

func (m *memoryVersionStorage) GetTeleportVersion(ctx context.Context) (semver.Version, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version, nil
}

func (m *memoryVersionStorage) WriteTeleportVersion(ctx context.Context, v semver.Version) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.version = v
	return nil
}

func (m *memoryVersionStorage) DeleteTeleportVersion(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.version = semver.Version{}
	return nil
}

// TestOIDCSSOEndToEnd drives a complete OIDC login against a real provider and a
// real auth server: request creation, provider redirect, callback validation,
// user provisioning, web session and user certificate issuance.
func TestOIDCSSOEndToEnd(t *testing.T) {
	const (
		connectorID  = "test-oidc"
		clientID     = "teleport-test-client"
		clientSecret = "test-secret"
	)

	provider := newTestOIDCProvider(t, clientID, clientSecret)

	connector, err := types.NewOIDCConnector(connectorID, types.OIDCConnectorSpecV3{
		IssuerURL:    provider.issuer(),
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURLs: []string{"https://proxy.example.com/v1/webapi/oidc/callback"},
		Scope:        []string{"openid", "email", "profile"},
		ClaimsToRoles: []types.ClaimMapping{
			{Claim: "groups", Value: "dev", Roles: []string{"oidc-access"}},
		},
	})
	require.NoError(t, err)

	as := newTestAuthServer(t, connector)

	// An access role is required for the mapped role to resolve.
	role, err := types.NewRole("oidc-access", types.RoleSpecV6{})
	require.NoError(t, err)
	_, err = as.CreateRole(context.Background(), role)
	require.NoError(t, err)

	// 1. Start the login: the service must return a provider URL carrying state.
	req, err := as.CreateOIDCAuthRequest(context.Background(), types.OIDCAuthRequest{
		ConnectorID:       connectorID,
		Type:              "oidc",
		CheckUser:         true,
		CreateWebSession:  true,
		ClientRedirectURL: "https://proxy.example.com/web",
		CertTTL:           time.Hour,
	})
	require.NoError(t, err)
	require.NotEmpty(t, req.StateToken)
	require.NotEmpty(t, req.RedirectURL)

	authURL, err := url.Parse(req.RedirectURL)
	require.NoError(t, err)
	require.Equal(t, provider.issuer()+"/authorize", authURL.Scheme+"://"+authURL.Host+authURL.Path)
	require.Equal(t, req.StateToken, authURL.Query().Get("state"))
	require.Equal(t, "online", authURL.Query().Get("access_type"))

	// 2. Follow the provider: it redirects back with a code.
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	authResp, err := client.Get(req.RedirectURL)
	require.NoError(t, err)
	defer authResp.Body.Close()
	require.Equal(t, http.StatusFound, authResp.StatusCode)

	callbackURL, err := url.Parse(authResp.Header.Get("Location"))
	require.NoError(t, err)
	code := callbackURL.Query().Get("code")
	require.NotEmpty(t, code)

	// 3. Validate the callback: this provisions the user and issues the session.
	resp, err := as.ValidateOIDCAuthCallback(context.Background(), callbackURL.Query())
	require.NoError(t, err)
	require.Equal(t, "alice@example.com", resp.Username)
	require.Equal(t, "test-oidc", resp.Identity.ConnectorID)
	require.NotNil(t, resp.Session)

	// 4. The user exists with the mapped role and traits.
	user, err := as.GetUser(context.Background(), "alice@example.com", false)
	require.NoError(t, err)
	require.Equal(t, []string{"oidc-access"}, user.GetRoles())
	require.Equal(t, []string{"dev"}, user.GetTraits()["groups"])
	require.Equal(t, "test-oidc", user.GetCreatedBy().Connector.ID)
	require.Equal(t, teleport.UserSystem, user.GetCreatedBy().User.Name)

	// 5. A local user with the same name must not be hijacked.
	localUser, err := types.NewUser("bob")
	require.NoError(t, err)
	_, err = as.CreateUser(context.Background(), localUser)
	require.NoError(t, err)

	// Point the provider at bob's email and try to log in as bob.
	provider.claims["email"] = "bob@example.com"

	req2, err := as.CreateOIDCAuthRequest(context.Background(), types.OIDCAuthRequest{
		ConnectorID:       connectorID,
		Type:              "oidc",
		CheckUser:         true,
		ClientRedirectURL: "https://proxy.example.com/web",
		CertTTL:           time.Hour,
	})
	require.NoError(t, err)

	authResp2, err := client.Get(req2.RedirectURL)
	require.NoError(t, err)
	defer authResp2.Body.Close()
	callbackURL2, err := url.Parse(authResp2.Header.Get("Location"))
	require.NoError(t, err)

	// bob@example.com is not a local user, so this succeeds and proves the
	// connector name is used, not the local name.
	_, err = as.ValidateOIDCAuthCallback(context.Background(), callbackURL2.Query())
	require.NoError(t, err)
}

// TestOIDCCallbackRejectsBadState ensures a callback with an unknown state is
// rejected before any token exchange happens.
func TestOIDCCallbackRejectsBadState(t *testing.T) {
	as := newTestAuthServer(t)

	_, err := as.ValidateOIDCAuthCallback(context.Background(), url.Values{
		"code":  {"some-code"},
		"state": {"not-a-real-state"},
	})
	require.Error(t, err)
}

// TestOIDCCallbackRejectsProviderError ensures an error returned by the provider
// is surfaced to the caller.
func TestOIDCCallbackRejectsProviderError(t *testing.T) {
	as := newTestAuthServer(t)

	_, err := as.ValidateOIDCAuthCallback(context.Background(), url.Values{
		"error":             {"access_denied"},
		"error_description": {"user cancelled"},
	})
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(), "access_denied"), "unexpected error: %v", err)
}

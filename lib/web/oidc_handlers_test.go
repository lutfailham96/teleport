/*
 * Teleport
 * Copyright (C) 2026  Gravitational, Inc.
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

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gravitational/trace"
	"github.com/stretchr/testify/require"

	"github.com/gravitational/teleport/api/types"
	"github.com/gravitational/teleport/lib/auth"
	"github.com/gravitational/teleport/lib/auth/authclient"
	"github.com/gravitational/teleport/lib/client"
	"github.com/gravitational/teleport/lib/httplib/csrf"
	"github.com/gravitational/teleport/lib/secret"
)

// fakeOIDCProxyClient records the OIDC calls made by the web handlers and
// returns preconfigured responses.
type fakeOIDCProxyClient struct {
	authclient.ClientI

	lastCreateReq types.OIDCAuthRequest
	createResp    *types.OIDCAuthRequest
	createErr     error

	callbackResp *authclient.OIDCAuthResponse
	callbackErr  error

	authReq *types.OIDCAuthRequest
}

func (f *fakeOIDCProxyClient) CreateOIDCAuthRequest(ctx context.Context, req types.OIDCAuthRequest) (*types.OIDCAuthRequest, error) {
	f.lastCreateReq = req
	if f.createErr != nil {
		return nil, f.createErr
	}
	return f.createResp, nil
}

func (f *fakeOIDCProxyClient) GetOIDCAuthRequest(ctx context.Context, id string) (*types.OIDCAuthRequest, error) {
	if f.authReq == nil {
		return nil, trace.NotFound("auth request %q not found", id)
	}
	return f.authReq, nil
}

func (f *fakeOIDCProxyClient) ValidateOIDCAuthCallback(ctx context.Context, q url.Values) (*authclient.OIDCAuthResponse, error) {
	if f.callbackErr != nil {
		return nil, f.callbackErr
	}
	return f.callbackResp, nil
}

func newTestOIDCHandler(proxy *fakeOIDCProxyClient) *Handler {
	return &Handler{
		cfg:    Config{ProxyClient: proxy},
		logger: slog.Default(),
	}
}

const testCSRFToken = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func TestOIDCLoginWeb(t *testing.T) {
	proxy := &fakeOIDCProxyClient{
		createResp: &types.OIDCAuthRequest{RedirectURL: "https://idp.example.com/auth?state=abc"},
	}
	h := newTestOIDCHandler(proxy)

	req := httptest.NewRequest(http.MethodGet,
		"https://proxy.example.com:3080/webapi/oidc/login/web?connector_id=keycloak&login_hint=alice&scope=groups&redirect_url="+
			url.QueryEscape("https://proxy.example.com:3080/web/cluster"), nil)
	req.AddCookie(&http.Cookie{Name: csrf.CookieName, Value: testCSRFToken})
	req.RemoteAddr = "10.0.0.5:4567"
	req.Header.Set("User-Agent", "test-agent")

	got := h.oidcLoginWeb(httptest.NewRecorder(), req, nil)
	require.Equal(t, "https://idp.example.com/auth?state=abc", got)

	gotReq := proxy.lastCreateReq
	require.Equal(t, "keycloak", gotReq.ConnectorID)
	require.Equal(t, testCSRFToken, gotReq.CSRFToken)
	require.True(t, gotReq.CreateWebSession)
	require.True(t, gotReq.CheckUser)
	require.Equal(t, "https://proxy.example.com:3080/web/cluster", gotReq.ClientRedirectURL)
	require.Equal(t, "proxy.example.com:3080", gotReq.ProxyAddress)
	require.Equal(t, "10.0.0.5", gotReq.ClientLoginIP)
	require.Equal(t, "test-agent", gotReq.ClientUserAgent)
	require.Equal(t, "alice", gotReq.LoginHint)
	require.Equal(t, "groups", gotReq.Scope)
	require.NotEmpty(t, gotReq.PkceVerifier)
}

func TestOIDCLoginWebMissingCSRF(t *testing.T) {
	proxy := &fakeOIDCProxyClient{}
	h := newTestOIDCHandler(proxy)

	req := httptest.NewRequest(http.MethodGet,
		"/webapi/oidc/login/web?connector_id=keycloak&redirect_url="+url.QueryEscape("/web/cluster"), nil)

	got := h.oidcLoginWeb(httptest.NewRecorder(), req, nil)
	require.Equal(t, client.LoginFailedRedirectURL, got)
	require.Empty(t, proxy.lastCreateReq.ConnectorID, "no auth request must be created without a CSRF cookie")
}

func TestOIDCLoginConsole(t *testing.T) {
	proxy := &fakeOIDCProxyClient{
		createResp: &types.OIDCAuthRequest{RedirectURL: "https://idp.example.com/auth?state=def"},
	}
	h := newTestOIDCHandler(proxy)

	sshPubKey := []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest")
	tlsPubKey := []byte("-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----")
	body, err := json.Marshal(client.SSOLoginConsoleReq{
		RedirectURL: "http://localhost:12345/callback?secret_key=xyz",
		UserPublicKeys: client.UserPublicKeys{
			SSHPubKey: sshPubKey,
			TLSPubKey: tlsPubKey,
		},
		CertTTL:           time.Hour,
		ConnectorID:       "keycloak",
		Compatibility:     "1.0.0",
		RouteToCluster:    "root",
		PKCEVerifier:      "test-pkce-verifier",
		Scope:             "groups",
		KubernetesCluster: "kube",
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "https://proxy.example.com:3080/webapi/oidc/login/console", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "10.0.0.6:4567"
	req.Header.Set("User-Agent", "tsh/18.0.0")

	got, err := h.oidcLoginConsole(httptest.NewRecorder(), req, nil)
	require.NoError(t, err)
	resp, ok := got.(*client.SSOLoginConsoleResponse)
	require.True(t, ok)
	require.Equal(t, "https://idp.example.com/auth?state=def", resp.RedirectURL)

	gotReq := proxy.lastCreateReq
	require.Equal(t, "keycloak", gotReq.ConnectorID)
	require.Equal(t, "http://localhost:12345/callback?secret_key=xyz", gotReq.ClientRedirectURL)
	require.Equal(t, sshPubKey, gotReq.SshPublicKey)
	require.Equal(t, tlsPubKey, gotReq.TlsPublicKey)
	require.Equal(t, time.Hour, gotReq.CertTTL)
	require.True(t, gotReq.CheckUser)
	require.False(t, gotReq.CreateWebSession)
	require.Equal(t, "1.0.0", gotReq.Compatibility)
	require.Equal(t, "root", gotReq.RouteToCluster)
	require.Equal(t, "kube", gotReq.KubernetesCluster)
	require.Equal(t, "proxy.example.com:3080", gotReq.ProxyAddress)
	require.Equal(t, "10.0.0.6", gotReq.ClientLoginIP)
	require.Equal(t, "tsh/18.0.0", gotReq.ClientUserAgent)
	require.Equal(t, "test-pkce-verifier", gotReq.PkceVerifier)
	require.Equal(t, "groups", gotReq.Scope)
}

func TestOIDCLoginConsoleInvalidRedirect(t *testing.T) {
	proxy := &fakeOIDCProxyClient{
		createErr: trace.BadParameter("%s", auth.InvalidClientRedirectErrorMessage),
	}
	h := newTestOIDCHandler(proxy)

	body, err := json.Marshal(client.SSOLoginConsoleReq{
		RedirectURL:    "http://localhost:12345/callback?secret_key=xyz",
		UserPublicKeys: client.UserPublicKeys{SSHPubKey: []byte("ssh-ed25519 AAAA")},
		ConnectorID:    "keycloak",
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/webapi/oidc/login/console", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")

	_, err = h.oidcLoginConsole(httptest.NewRecorder(), req, nil)
	require.ErrorContains(t, err, SSOLoginFailureInvalidRedirect)
}

func TestOIDCCallbackWebSession(t *testing.T) {
	session, err := types.NewWebSession("web-session-id", types.KindWebSession, types.WebSessionSpecV2{
		User:    "alice",
		Expires: time.Now().Add(time.Hour),
	})
	require.NoError(t, err)

	proxy := &fakeOIDCProxyClient{
		callbackResp: &authclient.OIDCAuthResponse{
			Username: "alice",
			Session:  session,
			Req: authclient.OIDCAuthRequest{
				CreateWebSession:  true,
				CSRFToken:         testCSRFToken,
				ClientRedirectURL: "https://proxy.example.com:3080/web/cluster",
			},
		},
	}
	h := newTestOIDCHandler(proxy)

	req := httptest.NewRequest(http.MethodGet, "/webapi/oidc/callback?state=s1&code=c1", nil)
	req.AddCookie(&http.Cookie{Name: csrf.CookieName, Value: testCSRFToken})
	w := httptest.NewRecorder()

	got := h.oidcCallback(w, req, nil)
	// SSOSetWebSessionAndRedirectURL normalizes an absolute client redirect
	// URL down to its local path, as in the GitHub flow.
	require.Equal(t, "/web/cluster", got)
	require.NotEmpty(t, w.Result().Cookies(), "web session cookie must be set")
}

func TestOIDCCallbackConsole(t *testing.T) {
	key, err := secret.NewKey()
	require.NoError(t, err)

	cert := []byte("ssh-cert-bytes")
	tlsCert := []byte("tls-cert-bytes")
	clientRedirectURL := "http://localhost:12345/callback?secret_key=" + url.QueryEscape(key.String())

	proxy := &fakeOIDCProxyClient{
		callbackResp: &authclient.OIDCAuthResponse{
			Username: "alice",
			Cert:     cert,
			TLSCert:  tlsCert,
			Req: authclient.OIDCAuthRequest{
				SSHPubKey:         []byte("ssh-ed25519 AAAA"),
				ClientRedirectURL: clientRedirectURL,
			},
		},
	}
	h := newTestOIDCHandler(proxy)

	req := httptest.NewRequest(http.MethodGet, "/webapi/oidc/callback?state=s1&code=c1", nil)
	got := h.oidcCallback(httptest.NewRecorder(), req, nil)

	u, err := url.Parse(got)
	require.NoError(t, err)
	require.Equal(t, "localhost:12345", u.Host)

	encrypted := u.Query().Get("response")
	require.NotEmpty(t, encrypted)

	plaintext, err := key.Open([]byte(encrypted))
	require.NoError(t, err)

	var loginResp authclient.CLILoginResponse
	require.NoError(t, json.Unmarshal(plaintext, &loginResp))
	require.Equal(t, "alice", loginResp.Username)
	require.Equal(t, cert, loginResp.Cert)
	require.Equal(t, tlsCert, loginResp.TLSCert)
}

func TestOIDCCallbackErrors(t *testing.T) {
	t.Run("no roles", func(t *testing.T) {
		proxy := &fakeOIDCProxyClient{
			callbackErr: auth.ErrOIDCNoRoles,
		}
		h := newTestOIDCHandler(proxy)

		req := httptest.NewRequest(http.MethodGet, "/webapi/oidc/callback?state=s1&code=c1", nil)
		got := h.oidcCallback(httptest.NewRecorder(), req, nil)
		require.Equal(t, client.LoginFailedUnauthorizedRedirectURL, got)
	})

	t.Run("console error is relayed to client", func(t *testing.T) {
		proxy := &fakeOIDCProxyClient{
			callbackErr: trace.BadParameter("failed to exchange code"),
			authReq: &types.OIDCAuthRequest{
				ClientRedirectURL: "http://localhost:12345/callback?secret_key=xyz",
				CreateWebSession:  false,
			},
		}
		h := newTestOIDCHandler(proxy)

		req := httptest.NewRequest(http.MethodGet, "/webapi/oidc/callback?state=s1&code=c1", nil)
		got := h.oidcCallback(httptest.NewRecorder(), req, nil)
		require.True(t, strings.HasPrefix(got, "http://localhost:12345/callback?"))
		require.Contains(t, got, "err=")
	})

	t.Run("unknown state", func(t *testing.T) {
		proxy := &fakeOIDCProxyClient{
			callbackErr: trace.BadParameter("invalid state"),
		}
		h := newTestOIDCHandler(proxy)

		req := httptest.NewRequest(http.MethodGet, "/webapi/oidc/callback?state=unknown&code=c1", nil)
		got := h.oidcCallback(httptest.NewRecorder(), req, nil)
		require.Equal(t, client.LoginFailedBadCallbackRedirectURL, got)
	})
}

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
	"bytes"
	"context"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gravitational/trace"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/gravitational/teleport"
	"github.com/gravitational/teleport/api/constants"
	apidefaults "github.com/gravitational/teleport/api/defaults"
	"github.com/gravitational/teleport/api/types"
	apievents "github.com/gravitational/teleport/api/types/events"
	apikeys "github.com/gravitational/teleport/api/utils/keys/hardwarekey"
	"github.com/gravitational/teleport/lib/auth/authclient"
	"github.com/gravitational/teleport/lib/defaults"
	"github.com/gravitational/teleport/lib/events"
	"github.com/gravitational/teleport/lib/services"
	"github.com/gravitational/teleport/lib/utils"
)

// ErrOIDCNoRoles results from not mapping any roles from OIDC claims.
var ErrOIDCNoRoles = trace.AccessDenied("No roles mapped from claims. The mappings may contain typos.")

// OIDCAuthService is the OSS implementation of the OIDCService interface: it
// drives the OIDC authorization code flow against a configured connector and
// provisions the local Teleport user from the resulting claims.
type OIDCAuthService struct {
	auth         *Server
	emitter      apievents.Emitter
	clients      map[string]*oidcClient
	lock         sync.Mutex
	getClaimsFun func(ctx context.Context, client *oidcClient, connector types.OIDCConnector, code, pkceVerifier string) (map[string]any, error)
}

// OIDCAuthServiceConfig is the config for OIDCAuthService.
type OIDCAuthServiceConfig struct {
	Auth    *Server
	Emitter apievents.Emitter
}

// CheckAndSetDefaults validates the config and fills in defaults.
func (cfg *OIDCAuthServiceConfig) CheckAndSetDefaults() error {
	if cfg.Auth == nil {
		return trace.BadParameter("auth.Server not provided")
	}
	if cfg.Emitter == nil {
		cfg.Emitter = events.NewDiscardEmitter()
	}
	return nil
}

// NewOIDCAuthService returns a new OIDC auth service bound to the given auth
// server.
func NewOIDCAuthService(cfg *OIDCAuthServiceConfig) (*OIDCAuthService, error) {
	if err := cfg.CheckAndSetDefaults(); err != nil {
		return nil, trace.Wrap(err)
	}

	return &OIDCAuthService{
		auth:         cfg.Auth,
		emitter:      cfg.Emitter,
		clients:      make(map[string]*oidcClient),
		getClaimsFun: getClaims,
	}, nil
}

// oidcClient caches a relying party along with the connector version it was
// built from, so a connector update invalidates the cached provider metadata.
type oidcClient struct {
	rp        rp.RelyingParty
	connector types.OIDCConnector
	revision  string
	createdAt time.Time
}

// needsRefresh reports whether the cached client is stale relative to the
// connector that was just loaded.
func (c *oidcClient) needsRefresh(conn types.OIDCConnector) bool {
	if c.connector.GetRevision() != conn.GetRevision() {
		return true
	}
	return c.connector.GetIssuerURL() != conn.GetIssuerURL() ||
		c.connector.GetClientID() != conn.GetClientID() ||
		c.connector.GetClientSecret() != conn.GetClientSecret()
}

// getOIDCConnectorAndClient returns the connector and its relying party for the
// given auth request.
func (oas *OIDCAuthService) getOIDCConnectorAndClient(ctx context.Context, request types.OIDCAuthRequest) (types.OIDCConnector, *oidcClient, error) {
	// Stateless test flow: the connector comes with the request and is never
	// cached, because it is not (necessarily) persisted in the backend.
	if request.SSOTestFlow {
		if request.ConnectorSpec == nil {
			return nil, nil, trace.BadParameter("ConnectorSpec cannot be nil when SSOTestFlow is true")
		}
		if request.ConnectorID == "" {
			return nil, nil, trace.BadParameter("ConnectorID cannot be empty")
		}

		connector, err := types.NewOIDCConnector(request.ConnectorID, *request.ConnectorSpec)
		if err != nil {
			return nil, nil, trace.Wrap(err)
		}

		client, err := oas.newOIDCClient(ctx, connector, request.ProxyAddress)
		if err != nil {
			return nil, nil, trace.Wrap(err)
		}

		return connector, client, nil
	}

	connector, err := oas.auth.GetOIDCConnector(ctx, request.ConnectorID, true /* withSecrets */)
	if err != nil {
		return nil, nil, trace.Wrap(err)
	}

	client, err := oas.getCachedOIDCClient(ctx, connector, request.ProxyAddress)
	if err != nil {
		return nil, nil, trace.Wrap(err)
	}

	return connector, client, nil
}

// getCachedOIDCClient returns a cached relying party for the connector and
// proxy address combination, building a new one when it is missing or stale.
func (oas *OIDCAuthService) getCachedOIDCClient(ctx context.Context, conn types.OIDCConnector, proxyAddr string) (*oidcClient, error) {
	oas.lock.Lock()
	defer oas.lock.Unlock()

	// Each connector and proxy combination has a distinct client, so a
	// composite key captures all combinations.
	clientMapKey := conn.GetName() + "_" + proxyAddr

	if cachedClient, ok := oas.clients[clientMapKey]; ok {
		if !cachedClient.needsRefresh(conn) {
			return cachedClient, nil
		}
		delete(oas.clients, clientMapKey)
	}

	client, err := oas.newOIDCClient(ctx, conn, proxyAddr)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	oas.clients[clientMapKey] = client
	return client, nil
}

// newOIDCClient performs OIDC discovery against the connector's issuer and
// returns a relying party ready for the authorization code flow.
func (oas *OIDCAuthService) newOIDCClient(ctx context.Context, conn types.OIDCConnector, proxyAddr string) (*oidcClient, error) {
	redirectURL, err := services.GetRedirectURL(conn, proxyAddr)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	ctx, cancel := context.WithTimeout(ctx, defaults.WebHeadersTimeout)
	defer cancel()

	relyingParty, err := rp.NewRelyingPartyOIDC(ctx,
		conn.GetIssuerURL(),
		conn.GetClientID(),
		conn.GetClientSecret(),
		redirectURL,
		conn.GetScope(),
	)
	if err != nil {
		return nil, trace.Wrap(err, "failed to perform OIDC discovery for connector %q", conn.GetName())
	}

	return &oidcClient{
		rp:        relyingParty,
		connector: conn,
		revision:  conn.GetRevision(),
		createdAt: oas.auth.GetClock().Now().UTC(),
	}, nil
}

// CreateOIDCAuthRequest creates an OIDC auth request and returns the URL the
// client must be redirected to.
func (oas *OIDCAuthService) CreateOIDCAuthRequest(ctx context.Context, req types.OIDCAuthRequest) (*types.OIDCAuthRequest, error) {
	return oas.createOIDCAuthRequest(ctx, req)
}

// CreateOIDCAuthRequestForMFA creates an OIDC auth request used as a second
// factor challenge. The PKCE verifier is generated by the caller and stored with
// the request so the callback can complete the code exchange.
func (oas *OIDCAuthService) CreateOIDCAuthRequestForMFA(ctx context.Context, req types.OIDCAuthRequest) (*types.OIDCAuthRequest, error) {
	if req.PkceVerifier == "" {
		return nil, trace.BadParameter("PkceVerifier is required for OIDC MFA requests")
	}
	return oas.createOIDCAuthRequest(ctx, req)
}

// createOIDCAuthRequest is the shared implementation of the two request
// builders.
func (oas *OIDCAuthService) createOIDCAuthRequest(ctx context.Context, req types.OIDCAuthRequest) (*types.OIDCAuthRequest, error) {
	connector, client, err := oas.getOIDCConnectorAndClient(ctx, req)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	stateToken, err := utils.CryptoRandomHex(defaults.TokenLenBytes)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	req.StateToken = stateToken

	// "online" tells the provider this login must only be usable online, which
	// keeps the ID token short-lived and bound to this exchange.
	authOpts := []rp.AuthURLOpt{
		rp.AuthURLOpt(rp.WithURLParam("access_type", "online")),
	}
	if prompt := connector.GetPrompt(); prompt != "" {
		authOpts = append(authOpts, rp.WithPrompt(prompt))
	}
	// PKCE: the verifier is stored on the auth request, so the challenge has to
	// be derived from it rather than generated per call.
	if req.PkceVerifier != "" {
		authOpts = append(authOpts, rp.WithCodeChallenge(zoidc.NewSHACodeChallenge(req.PkceVerifier)))
	}
	// If the connector has an Authentication Context Class Reference (ACR)
	// value set, ask the provider to satisfy it.
	if acrValue := connector.GetACR(); acrValue != "" {
		authOpts = append(authOpts, rp.AuthURLOpt(rp.WithURLParam("acr_values", acrValue)))
	}

	req.RedirectURL = rp.AuthURL(req.StateToken, client.rp, authOpts...)

	if err := oas.auth.Services.CreateOIDCAuthRequest(ctx, req, defaults.OIDCAuthRequestTTL); err != nil {
		return nil, trace.Wrap(err)
	}

	return &req, nil
}

// ValidateOIDCAuthCallback validates the query parameters returned by the OIDC
// provider and, when the flow succeeds, provisions the user and returns the
// auth response (session, certificates and client options).
func (oas *OIDCAuthService) ValidateOIDCAuthCallback(ctx context.Context, q url.Values) (*authclient.OIDCAuthResponse, error) {
	diagCtx := NewSSODiagContext(types.KindOIDC, oas.auth)
	resp, err := oas.validateOIDCAuthCallback(ctx, diagCtx, q)
	diagCtx.WriteToBackend(ctx)
	return resp, trace.Wrap(err)
}

func (oas *OIDCAuthService) validateOIDCAuthCallback(ctx context.Context, diagCtx *SSODiagContext, q url.Values) (*authclient.OIDCAuthResponse, error) {
	if errParam := q.Get("error"); errParam != "" {
		// Try to find the request so the error is logged against it.
		if state := q.Get("state"); state != "" {
			diagCtx.RequestID = state
			if req, err := oas.auth.GetOIDCAuthRequest(ctx, state); err == nil {
				diagCtx.Info.TestFlow = req.SSOTestFlow
			}
		}

		errDesc := q.Get("error_description")
		oauthErr := trace.OAuth2("invalid_request", errParam, q)
		return nil, trace.WithUserMessage(oauthErr, "OIDC provider returned error: %v [%v]", errDesc, errParam)
	}

	code := q.Get("code")
	if code == "" {
		oauthErr := trace.OAuth2("invalid_request", "code query param must be set", q)
		return nil, trace.WithUserMessage(oauthErr, "Invalid parameters received from OIDC provider.")
	}

	stateToken := q.Get("state")
	if stateToken == "" {
		oauthErr := trace.OAuth2("invalid_request", "missing state query param", q)
		return nil, trace.WithUserMessage(oauthErr, "Invalid parameters received from OIDC provider.")
	}
	diagCtx.RequestID = stateToken

	req, err := oas.auth.GetOIDCAuthRequest(ctx, stateToken)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to get OIDC Auth Request.")
	}
	diagCtx.Info.TestFlow = req.SSOTestFlow

	connector, client, err := oas.getOIDCConnectorAndClient(ctx, *req)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to get OIDC connector and client.")
	}

	claims, err := oas.getClaimsFun(ctx, client, connector, code, req.PkceVerifier)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to extract OIDC claims. This may indicate the need to set the 'provider' flag in the connector definition.")
	}
	diagCtx.Info.OIDCClaims = types.OIDCClaims(claims)

	if !connector.GetAllowUnverifiedEmail() {
		if err := checkEmailVerifiedClaim(claims); err != nil {
			return nil, trace.Wrap(err, "OIDC provider did not verify email.")
		}
	}

	// If we are sending acr values, make sure the provider honoured them.
	if acrValue := connector.GetACR(); acrValue != "" {
		if err := validateACRValues(acrValue, connector.GetProvider(), claims); err != nil {
			return nil, trace.Wrap(err, "OIDC ACR validation failure.")
		}
	}

	if len(connector.GetClaimsToRoles()) == 0 {
		return nil, trace.WithUserMessage(
			trace.BadParameter("no claims to roles mapping, check connector documentation"),
			"Claims-to-roles mapping is empty, SSO user will never have any roles.",
		)
	}
	diagCtx.Info.OIDCClaimsToRoles = connector.GetClaimsToRoles()

	// Figure out the user's name, roles, traits and session TTL, then create
	// or update the user in the backend.
	params, err := oas.calculateOIDCUser(diagCtx, connector, claims, req)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to calculate user attributes.")
	}

	diagCtx.Info.CreateUserParams = &types.CreateUserParams{
		ConnectorName: params.ConnectorName,
		Username:      params.Username,
		KubeGroups:    params.KubeGroups,
		KubeUsers:     params.KubeUsers,
		Roles:         params.Roles,
		Traits:        params.Traits,
		SessionTTL:    types.Duration(params.SessionTTL),
	}

	user, err := oas.createOIDCUser(params, req.SSOTestFlow)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to create user from provided parameters.")
	}

	resp := &authclient.OIDCAuthResponse{
		Req: OIDCAuthRequestFromProto(req),
		Identity: types.ExternalIdentity{
			ConnectorID: params.ConnectorName,
			Username:    params.Username,
		},
		Username: user.GetName(),
	}

	// In test flow skip signing and creating web sessions.
	if req.SSOTestFlow {
		diagCtx.Info.Success = true
		return resp, nil
	}

	if !req.CheckUser {
		return resp, nil
	}

	// The user state carries roles and traits resolved through access
	// requests, which is what session creation needs.
	userState, err := oas.auth.GetUserOrLoginState(ctx, user.GetName())
	if err != nil {
		return nil, trace.Wrap(err, "Failed to fetch user login state.")
	}

	if req.CreateWebSession {
		session, err := oas.auth.CreateWebSessionFromReq(ctx, NewWebSessionRequest{
			User:                 user.GetName(),
			Roles:                user.GetRoles(),
			Traits:               user.GetTraits(),
			SessionTTL:           params.SessionTTL,
			LoginTime:            oas.auth.GetClock().Now().UTC(),
			LoginIP:              req.ClientLoginIP,
			LoginUserAgent:       req.ClientUserAgent,
			AttestWebSession:     true,
			CreateDeviceWebToken: true,
		})
		if err != nil {
			return nil, trace.Wrap(err, "Failed to create web session.")
		}
		resp.Session = session
	}

	if len(req.SshPublicKey) != 0 || len(req.TlsPublicKey) != 0 {
		sshCert, tlsCert, err := oas.auth.CreateSessionCerts(ctx, &SessionCertsRequest{
			UserState:               userState,
			SessionTTL:              params.SessionTTL,
			SSHPubKey:               req.SshPublicKey,
			TLSPubKey:               req.TlsPublicKey,
			SSHAttestationStatement: apikeys.AttestationStatementFromProto(req.SshAttestationStatement),
			TLSAttestationStatement: apikeys.AttestationStatementFromProto(req.TlsAttestationStatement),
			Compatibility:           req.Compatibility,
			RouteToCluster:          req.RouteToCluster,
			KubernetesCluster:       req.KubernetesCluster,
			LoginIP:                 req.ClientLoginIP,
		})
		if err != nil {
			return nil, trace.Wrap(err, "Failed to create session certificate.")
		}

		clusterName, err := oas.auth.GetClusterName(ctx)
		if err != nil {
			return nil, trace.Wrap(err, "Failed to obtain cluster name.")
		}

		resp.Cert = sshCert
		resp.TLSCert = tlsCert

		// Return the host CA for this cluster only.
		authority, err := oas.auth.GetCertAuthority(ctx, types.CertAuthID{
			Type:       types.HostCA,
			DomainName: clusterName.GetClusterName(),
		}, false)
		if err != nil {
			return nil, trace.Wrap(err, "Failed to obtain cluster's host CA.")
		}
		resp.HostSigners = append(resp.HostSigners, authority)
	}

	if o, err := oas.auth.ClientOptionsForLogin(userState); err == nil {
		resp.ClientOptions = o
	} else {
		logger.WarnContext(ctx, "Failed to calculate client options for OIDC login",
			"username", user.GetName(), "error", err)
	}

	return resp, nil
}

// OIDCAuthRequestFromProto converts the types.OIDCAuthRequest to the
// authclient representation returned to callers.
func OIDCAuthRequestFromProto(req *types.OIDCAuthRequest) authclient.OIDCAuthRequest {
	out := authclient.OIDCAuthRequest{
		ConnectorID:       req.ConnectorID,
		CSRFToken:         req.CSRFToken,
		SSHPubKey:         req.SshPublicKey,
		TLSPubKey:         req.TlsPublicKey,
		CreateWebSession:  req.CreateWebSession,
		ClientRedirectURL: req.ClientRedirectURL,
	}
	// The authclient struct predates split SSH/TLS keys: only set PublicKey
	// when both are identical, otherwise callers must use the specific fields.
	if len(req.SshPublicKey) > 0 && bytes.Equal(req.SshPublicKey, req.TlsPublicKey) {
		out.PublicKey = req.SshPublicKey
	}
	return out
}

// calculateOIDCUser maps the provider claims onto a local user definition.
func (oas *OIDCAuthService) calculateOIDCUser(diagCtx *SSODiagContext, connector types.OIDCConnector, claims map[string]any, request *types.OIDCAuthRequest) (*CreateUserParams, error) {
	username, err := usernameFromClaims(connector, claims)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	p := CreateUserParams{
		ConnectorName: connector.GetName(),
		Username:      username,
		Traits:        services.OIDCClaimsToTraits(claims),
	}

	diagCtx.Info.OIDCTraitsFromClaims = p.Traits
	diagCtx.Info.OIDCConnectorTraitMapping = connector.GetTraitMappings()

	warnings, roles := services.TraitsToRoles(connector.GetTraitMappings(), p.Traits)
	p.Roles = roles
	if len(p.Roles) == 0 {
		if len(warnings) != 0 {
			logger.WarnContext(context.TODO(), "No roles mapped from claims",
				"connector", connector.GetName(), "warnings", warnings)
			diagCtx.Info.OIDCClaimsToRolesWarnings = &types.SSOWarnings{
				Message:  "No roles mapped for the user",
				Warnings: warnings,
			}
		} else {
			diagCtx.Info.OIDCClaimsToRolesWarnings = &types.SSOWarnings{
				Message: "No roles mapped for the user. The mappings may contain typos.",
			}
		}
		return nil, trace.Wrap(ErrOIDCNoRoles)
	}

	// Pick the smaller of the role session TTL and the requested TTL.
	roleSet, err := services.FetchRoles(p.Roles, oas.auth, p.Traits)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	roleTTL := roleSet.AdjustSessionTTL(apidefaults.MaxCertDuration)
	p.SessionTTL = utils.MinTTL(roleTTL, request.CertTTL)

	return &p, nil
}

// createOIDCUser creates or updates the local user that backs the OIDC identity.
func (oas *OIDCAuthService) createOIDCUser(p *CreateUserParams, dryRun bool) (types.User, error) {
	now := oas.auth.GetClock().Now().UTC()
	expires := now.Add(p.SessionTTL)

	user := &types.UserV2{
		Kind:    types.KindUser,
		Version: types.V2,
		Metadata: types.Metadata{
			Name:      p.Username,
			Namespace: apidefaults.Namespace,
			Expires:   &expires,
		},
		Spec: types.UserSpecV2{
			Roles:  p.Roles,
			Traits: p.Traits,
			OIDCIdentities: []types.ExternalIdentity{
				{
					ConnectorID: p.ConnectorName,
					Username:    p.Username,
				},
			},
			CreatedBy: types.CreatedBy{
				User: types.UserRef{Name: teleport.UserSystem},
				Time: now,
				Connector: &types.ConnectorRef{
					Type:     constants.OIDC,
					ID:       p.ConnectorName,
					Identity: p.Username,
				},
			},
		},
	}

	if dryRun {
		return user, nil
	}

	existingUser, err := oas.auth.GetUser(context.TODO(), p.Username, false)
	if err != nil && !trace.IsNotFound(err) {
		return nil, trace.Wrap(err)
	}

	if existingUser != nil {
		connectorRef := existingUser.GetCreatedBy().Connector
		// A local user with the same name must not be hijacked by an SSO
		// login: refuse instead of silently overwriting it.
		if connectorRef == nil {
			return nil, trace.AlreadyExists("local user with name %q already exists. Either change "+
				"the email in the OIDC identity or remove the local user and try again.", existingUser.GetName())
		}

		if _, err := oas.auth.UpdateUser(context.TODO(), user); err != nil {
			return nil, trace.Wrap(err)
		}
	} else {
		if _, err := oas.auth.CreateUser(context.TODO(), user); err != nil {
			return nil, trace.Wrap(err)
		}
	}

	return user, nil
}

// usernameFromClaims resolves the Teleport username from the connector's
// username_claim, falling back to the email claim.
func usernameFromClaims(connector types.OIDCConnector, claims map[string]any) (string, error) {
	if connector.GetUsernameClaim() == "" {
		username, ok := claims["email"].(string)
		if !ok {
			return "", trace.BadParameter("email claim is missing from OIDC claims, " +
				"either the provider did not return it or the 'email' scope is missing")
		}
		if username == "" {
			return "", trace.BadParameter("email claim is empty in OIDC claims")
		}
		return username, nil
	}

	claim, ok := claims[connector.GetUsernameClaim()]
	if !ok {
		return "", trace.BadParameter("username_claim %q not found in OIDC claims", connector.GetUsernameClaim())
	}
	username, ok := claim.(string)
	if !ok {
		return "", trace.BadParameter("username_claim %q is not a string", connector.GetUsernameClaim())
	}
	if username == "" {
		return "", trace.BadParameter("username_claim %q is empty", connector.GetUsernameClaim())
	}

	// Teleport usernames are lowercase; providers are not consistent about it.
	return strings.ToLower(username), nil
}

// checkEmailVerifiedClaim enforces the email_verified claim. Providers may
// return it as a JSON bool or a string, so both are accepted.
func checkEmailVerifiedClaim(claims map[string]any) error {
	const claimName = "email_verified"
	unverifiedErr := trace.AccessDenied("email not verified by OIDC provider")

	raw, ok := claims[claimName]
	if !ok {
		// Provider does not assert verification either way.
		return nil
	}

	switch value := raw.(type) {
	case bool:
		if !value {
			return unverifiedErr
		}
		return nil
	case string:
		switch strings.ToLower(value) {
		case "true":
			return nil
		case "false":
			return unverifiedErr
		default:
			return trace.BadParameter("unable to parse oidc claim: %q, must be either 'true' or 'false', got '%q'", claimName, value)
		}
	default:
		return trace.BadParameter("unable to parse oidc claim: %q, must be a string or bool", claimName)
	}
}

// validateACRValues makes sure the claims satisfy the requested ACR values.
// Google reports the satisfied values in the "acr" claim, every other provider
// uses "acr_values".
func validateACRValues(acrValue, identityProvider string, claims map[string]any) error {
	if acrValue == "" {
		return nil
	}

	claimName := "acr_values"
	if identityProvider == "google" {
		claimName = "acr"
	}

	value, ok := claims[claimName]
	if !ok {
		return trace.AccessDenied("OIDC provider did not return %q claim, ACR validation failed", claimName)
	}

	got, ok := value.(string)
	if !ok {
		return trace.BadParameter("OIDC claim %q is not a string", claimName)
	}

	requested := make(map[string]struct{})
	for _, v := range strings.Fields(acrValue) {
		requested[v] = struct{}{}
	}
	for _, v := range strings.Fields(got) {
		if _, ok := requested[v]; ok {
			return nil
		}
	}

	return trace.AccessDenied("OIDC provider returned %q, none of the requested ACR values %q were satisfied", got, acrValue)
}

// getClaims exchanges the authorization code and merges the claims from the ID
// token with the ones from the userinfo endpoint.
func getClaims(ctx context.Context, client *oidcClient, connector types.OIDCConnector, code, pkceVerifier string) (map[string]any, error) {
	var opts []rp.CodeExchangeOpt
	if pkceVerifier != "" {
		opts = append(opts, rp.WithCodeVerifier(pkceVerifier))
	}

	tokens, err := rp.CodeExchange[*zoidc.IDTokenClaims](ctx, code, client.rp, opts...)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	if tokens.IDTokenClaims == nil {
		return nil, trace.BadParameter("OIDC provider did not return an ID token")
	}

	claims := make(map[string]any, len(tokens.IDTokenClaims.Claims)+2)
	for k, v := range tokens.IDTokenClaims.Claims {
		claims[k] = v
	}
	claims["sub"] = tokens.IDTokenClaims.Subject

	// The userinfo endpoint is optional: providers may omit it from discovery
	// or the token may lack the openid scope.
	if client.rp.UserinfoEndpoint() == "" || !hasOpenIDScope(connector.GetScope()) {
		return claims, nil
	}

	userInfo, err := rp.Userinfo[*zoidc.UserInfo](ctx, tokens.AccessToken, tokens.TokenType, tokens.IDTokenClaims.Subject, client.rp)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	merged, err := mergeClaims(claims, userInfo.Claims)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	return merged, nil
}

// mergeClaims merges claims from the ID token and the userinfo endpoint. On a
// conflict the userinfo value wins: it is fetched live at login time, while the
// ID token was minted when the authorization started. The conflict is logged so
// misbehaving providers can be spotted.
func mergeClaims(a, b map[string]any) (map[string]any, error) {
	merged := make(map[string]any, len(a)+len(b))
	for k, v := range a {
		merged[k] = v
	}

	for key, value := range b {
		if existing, ok := merged[key]; ok && !claimValuesEqual(existing, value) {
			logger.WarnContext(context.TODO(), "OIDC claim mismatch between ID token and userinfo, using userinfo value",
				"claim", key)
		}
		merged[key] = value
	}

	return merged, nil
}

// claimValuesEqual compares two claim values, treating a single value and a
// one-element list as equal.
func claimValuesEqual(a, b any) bool {
	as, aok := normalizeClaimList(a)
	bs, bok := normalizeClaimList(b)
	if !aok || !bok {
		return false
	}
	if len(as) != len(bs) {
		return false
	}
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}

// normalizeClaimList flattens a claim into a []string.
func normalizeClaimList(v any) ([]string, bool) {
	switch value := v.(type) {
	case string:
		return []string{value}, true
	case []string:
		return value, true
	case []any:
		out := make([]string, 0, len(value))
		for _, item := range value {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

// hasOpenIDScope reports whether the connector requests the openid scope, which
// is what makes the userinfo endpoint meaningful.
func hasOpenIDScope(scopes []string) bool {
	for _, s := range scopes {
		for _, field := range strings.Fields(s) {
			if field == "openid" {
				return true
			}
		}
	}
	return false
}

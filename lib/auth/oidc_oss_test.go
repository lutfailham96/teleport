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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gravitational/teleport/api/types"
	"github.com/gravitational/teleport/lib/services"
)

func newTestOIDCConnector(t *testing.T, spec types.OIDCConnectorSpecV3) types.OIDCConnector {
	t.Helper()
	spec.IssuerURL = "https://accounts.example.com"
	spec.ClientID = "client-id"
	spec.ClientSecret = "client-secret"
	spec.RedirectURLs = []string{"https://proxy.example.com/v1/webapi/oidc/callback"}
	// Connector validation rejects a connector that can never assign roles.
	if len(spec.ClaimsToRoles) == 0 {
		spec.ClaimsToRoles = []types.ClaimMapping{
			{Claim: "groups", Value: "dev", Roles: []string{"access"}},
		}
	}
	connector, err := types.NewOIDCConnector("test-connector", spec)
	require.NoError(t, err)
	return connector
}

func TestUsernameFromClaims(t *testing.T) {
	tests := []struct {
		name       string
		spec       types.OIDCConnectorSpecV3
		claims     map[string]any
		wantErr    bool
		wantResult string
	}{
		{
			name:       "falls back to email claim",
			claims:     map[string]any{"email": "User@Example.com"},
			wantResult: "User@Example.com",
		},
		{
			name:    "email claim missing",
			claims:  map[string]any{},
			wantErr: true,
		},
		{
			name:    "email claim not a string",
			claims:  map[string]any{"email": 42},
			wantErr: true,
		},
		{
			name:    "empty email claim",
			claims:  map[string]any{"email": ""},
			wantErr: true,
		},
		{
			name:       "custom username claim is lowercased",
			spec:       types.OIDCConnectorSpecV3{UsernameClaim: "preferred_username"},
			claims:     map[string]any{"preferred_username": "Alice"},
			wantResult: "alice",
		},
		{
			name:    "custom username claim missing from claims",
			spec:    types.OIDCConnectorSpecV3{UsernameClaim: "preferred_username"},
			claims:  map[string]any{"email": "user@example.com"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			connector := newTestOIDCConnector(t, tc.spec)
			got, err := usernameFromClaims(connector, tc.claims)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantResult, got)
		})
	}
}

func TestCheckEmailVerifiedClaim(t *testing.T) {
	tests := []struct {
		name    string
		claims  map[string]any
		wantErr bool
	}{
		{name: "claim absent is accepted", claims: map[string]any{}},
		{name: "bool true", claims: map[string]any{"email_verified": true}},
		{name: "string true", claims: map[string]any{"email_verified": "true"}},
		{name: "bool false is rejected", claims: map[string]any{"email_verified": false}, wantErr: true},
		{name: "string false is rejected", claims: map[string]any{"email_verified": "false"}, wantErr: true},
		{name: "unparsable string is rejected", claims: map[string]any{"email_verified": "yes"}, wantErr: true},
		{name: "wrong type is rejected", claims: map[string]any{"email_verified": 1}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkEmailVerifiedClaim(tc.claims)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestValidateACRValues(t *testing.T) {
	tests := []struct {
		name     string
		acrValue string
		provider string
		claims   map[string]any
		wantErr  bool
	}{
		{
			name:     "no acr requested",
			acrValue: "",
			claims:   map[string]any{},
		},
		{
			name:     "default provider uses acr_values claim",
			acrValue: "urn:example:high",
			claims:   map[string]any{"acr_values": "urn:example:high"},
		},
		{
			name:     "google uses acr claim",
			acrValue: "https://refeds.org/profile/mfa",
			provider: "google",
			claims:   map[string]any{"acr": "https://refeds.org/profile/mfa"},
		},
		{
			name:     "google does not read acr_values",
			acrValue: "https://refeds.org/profile/mfa",
			provider: "google",
			claims:   map[string]any{"acr_values": "https://refeds.org/profile/mfa"},
			wantErr:  true,
		},
		{
			name:     "requested value not satisfied",
			acrValue: "urn:example:high",
			claims:   map[string]any{"acr_values": "urn:example:low"},
			wantErr:  true,
		},
		{
			name:     "claim missing",
			acrValue: "urn:example:high",
			claims:   map[string]any{},
			wantErr:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateACRValues(tc.acrValue, tc.provider, tc.claims)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestMergeClaims(t *testing.T) {
	t.Run("userinfo value wins on conflict", func(t *testing.T) {
		merged, err := mergeClaims(
			map[string]any{"email": "idtoken@example.com", "sub": "abc"},
			map[string]any{"email": "userinfo@example.com", "groups": []any{"dev", "ops"}},
		)
		require.NoError(t, err)
		require.Equal(t, "userinfo@example.com", merged["email"])
		require.Equal(t, "abc", merged["sub"])
		require.Equal(t, []any{"dev", "ops"}, merged["groups"])
	})

	t.Run("identical scalar and single-element list are equal", func(t *testing.T) {
		require.True(t, claimValuesEqual("dev", []any{"dev"}))
		require.True(t, claimValuesEqual([]string{"a", "b"}, []any{"a", "b"}))
		require.False(t, claimValuesEqual("dev", []any{"dev", "ops"}))
		require.False(t, claimValuesEqual([]any{"a", "b"}, []any{"b", "a"}))
	})
}

func TestHasOpenIDScope(t *testing.T) {
	require.True(t, hasOpenIDScope([]string{"openid", "email", "profile"}))
	require.True(t, hasOpenIDScope([]string{"email openid"}))
	require.False(t, hasOpenIDScope([]string{"email", "profile"}))
	require.False(t, hasOpenIDScope(nil))
	require.False(t, hasOpenIDScope([]string{"notopenid"}))
}

func TestOIDCClaimsToTraits(t *testing.T) {
	traits := services.OIDCClaimsToTraits(map[string]any{
		"email":  "user@example.com",
		"groups": []any{"dev", "ops"},
		"nested": map[string]any{"ignored": true},
		"mixed":  []any{"ok", 42},
	})

	require.Equal(t, []string{"user@example.com"}, traits["email"])
	require.Equal(t, []string{"dev", "ops"}, traits["groups"])
	// Nested objects cannot be represented as traits.
	require.NotContains(t, traits, "nested")
	// A list with a non-string element is dropped whole rather than partially mapped.
	require.NotContains(t, traits, "mixed")
}

func TestOIDCClientNeedsRefresh(t *testing.T) {
	first := newTestOIDCConnector(t, types.OIDCConnectorSpecV3{})
	client := &oidcClient{connector: first, revision: first.GetRevision()}

	require.False(t, client.needsRefresh(first), "unchanged connector must not refresh")

	second := newTestOIDCConnector(t, types.OIDCConnectorSpecV3{})
	second.SetClientID("other-client-id")
	require.True(t, client.needsRefresh(second), "client id change must refresh")

	third := newTestOIDCConnector(t, types.OIDCConnectorSpecV3{})
	third.SetIssuerURL("https://other.example.com")
	require.True(t, client.needsRefresh(third), "issuer change must refresh")
}

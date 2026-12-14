package main

// The OAuth part of the harness (CONTRACT_OAUTH=1): the package's own /oauth/* routes, with
// three clients seeded for the JS and Dart suites. Their ids are UUIDs; the confidential
// client's secret is random, held in memory and printed to the gate's pipe only.

import (
	"context"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
)

// seedOAuth creates a confidential client (client credentials, authorization code, refresh,
// token exchange), a public client (authorization code with PKCE, refresh) and a device-flow
// client, and returns the SP_CONTRACT_OAUTH_* lines.
func seedOAuth(ctx context.Context, pkg *spjwt.Package) ([]string, error) {
	svc, err := pkg.OAuth()
	if err != nil {
		return nil, err
	}
	conf, err := svc.CreateClient(ctx, oauth.ClientData{
		Name: "contract confidential", Confidential: true, RedirectURIs: []string{"https://app.example.test/callback"},
		AllowedGrants: []string{oauth.GrantClientCredentials, oauth.GrantAuthorizationCode, oauth.GrantRefreshToken, oauth.GrantTokenExchange},
		AllowedScopes: []string{"records:read", "records:write"},
	})
	if err != nil {
		return nil, err
	}
	pub, err := svc.CreateClient(ctx, oauth.ClientData{
		Name: "contract public", RedirectURIs: []string{"https://app.example.test/callback"},
		AllowedGrants: []string{oauth.GrantAuthorizationCode, oauth.GrantRefreshToken}, AllowedScopes: []string{"records:read"},
	})
	if err != nil {
		return nil, err
	}
	dev, err := svc.CreateClient(ctx, oauth.ClientData{
		Name: "contract device", AllowedGrants: []string{oauth.GrantDeviceCode, oauth.GrantRefreshToken}, AllowedScopes: []string{"records:read"},
	})
	if err != nil {
		return nil, err
	}
	return []string{
		"SP_CONTRACT_OAUTH_CLIENT_ID=" + conf.Client.ID,
		"SP_CONTRACT_OAUTH_CLIENT_SECRET=" + conf.Secret,
		"SP_CONTRACT_OAUTH_PUBLIC_CLIENT_ID=" + pub.Client.ID,
		"SP_CONTRACT_OAUTH_DEVICE_CLIENT_ID=" + dev.Client.ID,
	}, nil
}

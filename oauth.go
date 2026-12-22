package spjwt

import (
	"errors"
	"time"

	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/handlers"
	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
)

// ErrOAuthDisabled means the OAuth server is not enabled.
var ErrOAuthDisabled = errors.New("sp-jwt: the OAuth server is not enabled (spjwt.WithOAuthServer or SP_JWT_OAUTH_SERVER_ENABLED=true)")

// OAuth returns the OAuth server service: client management, authorization and device approval
// for the host's consent pages, and resource-token validation. The HTTP routes (token, revoke,
// introspect, device_authorization) are mounted by Register on app.Bare; consent screens are host code, and Service.Consents() is the repository that remembers what a user granted.
func (p *Package) OAuth() (*oauth.Service, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.oauth != nil {
		return p.oauth, nil
	}
	cfg, st := p.cfg, p.state
	if !cfg.OAuthEnabled && !st.oauth {
		return nil, ErrOAuthDisabled
	}
	data, err := p.dataStoreLocked()
	if err != nil {
		return nil, err
	}
	hasher, err := buildHasher(cfg)
	if err != nil {
		return nil, err
	}
	p.oauth, err = oauth.New(oauth.Options{
		Store: data, Hasher: hasher, Issuer: cfg.OAuthIssuer,
		AccessTTL: time.Duration(cfg.OAuthAccessTTLMin) * time.Minute, RefreshTTL: time.Duration(cfg.OAuthRefreshTTLDays) * 24 * time.Hour,
		AuthCodeTTL: time.Duration(cfg.OAuthAuthCodeTTLMin) * time.Minute, RequirePKCEForPublic: cfg.OAuthRequirePKCE, PKCEStrict: cfg.OAuthPKCEStrict, RevokeFamily: cfg.OAuthRevokeFamily,
		OwnerClaims: cfg.OAuthOwnerClaims, Resources: cfg.OAuthResources, RequireResource: cfg.OAuthRequireResource,
		AcceptUnlistedScopes: cfg.OAuthAcceptUnlistedScopes, TokenExchange: cfg.OAuthExchangeEnabled, TokenExchangeDepth: cfg.OAuthExchangeMaxDepth,
		LastUsedInterval: time.Duration(cfg.LastUsedIntervalMin) * time.Minute, Consents: st.oauthConsents,
		Device: oauth.DeviceOptions{
			Enabled: cfg.OAuthDeviceEnabled, TTL: time.Duration(cfg.OAuthDeviceTTLMin) * time.Minute, Interval: cfg.OAuthDeviceInterval,
			VerificationURI: cfg.OAuthDeviceURI, MaxUserCodeAttempts: cfg.OAuthDeviceMaxCodes,
		},
	})
	return p.oauth, err
}

// mountOAuthRoutes registers POST {prefix}/{token,revoke,introspect} and, with
// SP_JWT_OAUTH_DEVICE_ENABLED, POST {prefix}/device_authorization on app.Bare: no web-group
// middleware, RFC 6749 JSON errors, Cache-Control: no-store on every answer.
func (p *Package) mountOAuthRoutes(app interface {
	Bare(func(route *routing.Router, cfg *config.Config))
}, cfg Config) {
	ep := &handlers.OAuth{Service: p.OAuth, Legacy: cfg.OAuthLegacyResponses}
	prefix := "/" + cfg.OAuthPrefix
	if cfg.OAuthPrefix == "" {
		prefix = ""
	}
	app.Bare(func(route *routing.Router, _ *config.Config) {
		r := route.JSON().Middleware(handlers.OAuthNoStore()).Limits(web.Limits{Body: handlers.MaxBodyBytes})
		r.Post(prefix+"/token", ep.Token())
		if cfg.OAuthDeviceEnabled {
			r.Post(prefix+"/device_authorization", ep.DeviceAuthorization())
		}
		r.Post(prefix+"/revoke", ep.Revoke())
		r.Post(prefix+"/introspect", ep.Introspect())
		if cfg.OAuthDCREnabled {
			r.Post(prefix+"/register", ep.Register(oauth.Registration{
				AllowedRedirectHosts: cfg.OAuthDCRRedirectHosts, AllowedScopes: cfg.OAuthDCRScopes,
			}, cfg.OAuthDCRRate))
		}
		// The consent page is the host's, so there is nothing to advertise without its URL.
		if cfg.OAuthAuthorizationEndpoint != "" {
			metadata := handlers.Metadata{
				Issuer: cfg.OAuthIssuer, AuthorizationEndpoint: cfg.OAuthAuthorizationEndpoint, Prefix: prefix,
				Registration: cfg.OAuthDCREnabled, Scopes: cfg.OAuthDCRScopes,
			}.Handler()
			r.Get("/.well-known/oauth-authorization-server", metadata)
			r.Get("/.well-known/openid-configuration", metadata)
		}
	})
}

package spjwt

import (
	"strings"

	"go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/cookie"
	"github.com/sopheaksem9999/sp-jwt-go/guards"
	"github.com/sopheaksem9999/sp-jwt-go/handlers"
	"github.com/sopheaksem9999/sp-jwt-go/modules/sessions"
)

// refreshCookiePath is SP_JWT_REFRESH_COOKIE_PATH, else /{route_prefix}/token.
func refreshCookiePath(cfg Config) string {
	if cfg.RefreshCookiePath != "" {
		return cfg.RefreshCookiePath
	}
	return "/" + strings.Trim(strings.Trim(cfg.TokenEndpointsPrefix, "/")+"/token", "/")
}

func tokenRoute(cfg Config, name string) string {
	return "/" + strings.Trim(strings.Trim(cfg.TokenEndpointsPrefix, "/")+"/token/"+name, "/")
}

// endpoints builds the handler set of the token routes from the settings.
func (p *Package) endpoints(cfg Config, st settings) *handlers.Endpoints {
	return &handlers.Endpoints{
		Tokens: p.Tokens,
		Cookie: cookie.NewRefresh(cookie.Settings{
			Name: cfg.RefreshCookieName, Path: refreshCookiePath(cfg), SameSite: cfg.RefreshCookieSameSite,
			Secure: cfg.RefreshCookieSecure, Domain: cfg.RefreshCookieDomain,
			CSRFEnabled: cfg.CSRFEnabled, CSRFCookie: cfg.CSRFCookie, CSRFHeader: cfg.CSRFHeader,
		}),
		Transport: cfg.RefreshTransport,
		Mode:      cfg.TokenEndpointsEnvelope,
		Registry:  st.envelope,
		BearerSession: func(r *web.Request) (string, error) {
			svc, err := p.Tokens()
			if err != nil {
				return "", err
			}
			return guards.BearerSession(r, svc, st.userExists)
		},
	}
}

// mountTokenRoutes registers the refresh and revoke routes on app.Bare: no /api
// prefix and none of the web group's middleware (no cookie encryption, session or
// CSRF middleware), like the PHP routes. Errors render as JSON whatever the
// Accept header says, and every response is Cache-Control: no-store.
func (p *Package) mountTokenRoutes(app *laravel.Registrar, cfg Config, st settings) {
	ep := p.endpoints(cfg, st)
	app.Bare(func(route *routing.Router, _ *config.Config) {
		r := route.JSON().Middleware(handlers.NoStore()).Limits(web.Limits{Body: handlers.MaxBodyBytes})
		r.Post(tokenRoute(cfg, "refresh"), ep.Refresh())
		r.Post(tokenRoute(cfg, "revoke"), ep.Revoke())
	})
}

// TokenEndpoints returns the refresh/revoke handler set built from the settings
// of the last Register, for hosts and harnesses that mount the same handlers on
// their own paths.
func (p *Package) TokenEndpoints() *handlers.Endpoints {
	p.mu.Lock()
	cfg, st := p.cfg, p.state
	p.mu.Unlock()
	return p.endpoints(cfg, st)
}

// mountSessionRoutes registers the session routes on app.Bare, behind a guard
// that refuses device tokens and then the host's WithSessionMiddleware. The
// fixed devices/{deviceId} route is registered before {sessionId}; the router
// also ranks a fixed segment above a wildcard, and a startup test pins it.
func (p *Package) mountSessionRoutes(app *laravel.Registrar, cfg Config, st settings) {
	ep := &handlers.Sessions{
		Service: p.Sessions,
		Subject: func(r *web.Request) (sessions.Subject, bool) {
			u := r.User[guards.Subject]()
			if u == nil {
				return sessions.Subject{}, false
			}
			return sessions.Subject{UserType: u.UserType, UserID: u.UserID, SessionID: u.SessionID}, true
		},
		Mode: cfg.TokenEndpointsEnvelope, Registry: st.envelope,
	}
	prefix := "/" + cfg.SessionRoutesPrefix
	app.Bare(func(route *routing.Router, _ *config.Config) {
		r := route.JSON().Middleware(handlers.NoStore(), guards.AuthenticateSubject(p.Tokens, st.userExists))
		if len(st.sessionMiddleware) > 0 {
			r = r.Middleware(st.sessionMiddleware...)
		}
		r.Get(prefix, ep.List())
		r.Delete(prefix, ep.RevokeOthers())
		r.Delete(prefix+"/devices/{deviceId}", ep.RevokeDevice())
		r.Delete(prefix+"/{sessionId}", ep.Revoke())
	})
}

// Package spjwt is the Laravel for Go port of sopheak/sp-jwt-auth.
package spjwt

import (
	"context"
	"errors"
	"strings"
	"sync"

	"go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/schedule"

	"github.com/sopheaksem9999/sp-jwt-go/commands"
	"github.com/sopheaksem9999/sp-jwt-go/envelope"
	"github.com/sopheaksem9999/sp-jwt-go/handlers"
	"github.com/sopheaksem9999/sp-jwt-go/internal/args"
	"github.com/sopheaksem9999/sp-jwt-go/migrations"
	"github.com/sopheaksem9999/sp-jwt-go/modules/account"
	"github.com/sopheaksem9999/sp-jwt-go/modules/apikeys"
	"github.com/sopheaksem9999/sp-jwt-go/modules/devices"
	"github.com/sopheaksem9999/sp-jwt-go/modules/external"
	"github.com/sopheaksem9999/sp-jwt-go/modules/ffotp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/mfa"
	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
	"github.com/sopheaksem9999/sp-jwt-go/modules/sessions"
	"github.com/sopheaksem9999/sp-jwt-go/signing"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/store/memory"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// Package implements laravel.Package.
type Package struct {
	options []Option
	cfg     Config
	state   settings

	mu      sync.Mutex
	repo    *signing.Repository
	repoErr error
	loaded  bool

	tokens       *token.Service
	sessions     *sessions.Service
	sessionStore store.TokenStore
	tokensErr    error
	tokensSet    bool
	memory       *memory.Store
	data         any // the shared store, see dataStoreLocked
	mfa          *mfa.Service
	ffotp        *ffotp.Broker
	account      *account.Service
	apiKeys      *apikeys.Service
	devices      *devices.Service
	oauth        *oauth.Service
	external     *external.Service
}

// New builds the package. Options apply on Register.
func New(opts ...Option) *Package { return &Package{options: opts} }

// Config returns the settings read at Register.
func (p *Package) Config() Config { return p.cfg }

// Envelopes returns the registry of host envelopes.
func (p *Package) Envelopes() *envelope.Registry { return p.state.envelope }

// From returns the package registered on the running application.
func From(ctx context.Context) *Package { return laravel.ServicesOf[*Package](ctx) }

// unconfiguredCommands run without the strict checks (Registrar has no command
// accessor in v0.3.0, so the name comes from os.Args). Includes the PHP aliases.
var unconfiguredCommands = map[string]bool{
	"sp-jwt:keys": true, "sp-jwt:validate": true,
	"sp-jwt-auth:keys": true, "sp-jwt-auth:validate": true,
	"sp-jwt:install": true, "sp-jwt:setup": true, "sp-jwt:mcp": true,
	"sp-jwt-auth:install": true, "sp-jwt-auth:setup": true, "sp-jwt-auth:mcp": true,
}

func skipStrict(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		return unconfiguredCommands[a]
	}
	return false
}

// Register reads settings, validates them and wires the package. It runs more
// than once on one value, so it assigns and never appends to its own state. It
// does no database I/O.
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := ReadConfig(app.Env())
	if err := app.Env().Err(); err != nil {
		return err
	}
	st := settings{envelope: envelope.NewRegistry()}
	for _, opt := range p.options {
		opt(&st)
	}
	if st.envErr != nil {
		return st.envErr
	}
	if !skipStrict(args.Func()) {
		if err := errors.Join(cfg.Validate(st.envelope, st.resolver != nil, st.otp != nil), cfg.validateFFOTP(st.ffResolver != nil), cfg.validateAccount(st), cfg.validateOAuth()); err != nil {
			return err
		}
	}
	p.mu.Lock()
	p.cfg, p.state = cfg, st
	p.repo, p.repoErr, p.loaded = nil, nil, false // assign, never append: Register may run twice
	p.tokens, p.tokensErr, p.tokensSet, p.memory = nil, nil, false, nil
	p.sessions, p.sessionStore = nil, nil
	p.data, p.mfa, p.ffotp = nil, nil, nil
	p.account, p.apiKeys, p.devices, p.oauth, p.external = nil, nil, nil, nil, nil
	p.mu.Unlock()

	app.Services(p)
	app.Migrations(migrations.All(cfg.IDType)...)
	app.Commands(
		&commands.Keys{Current: p.currentKeys},
		&commands.JWKS{Repository: p.Keys},
		&commands.Validate{Report: p.validateReport},
		&commands.PruneDevices{Prune: p.pruneDevices, DefaultDays: cfg.DevicesPruneDays},
		&commands.Install{Current: p.currentKeys},
		&commands.Setup{Current: p.currentKeys, HashKeyPresent: func() bool { return cfg.RefreshHashKey != "" }},
		&commands.Prune{Prune: p.pruneTokens},
		&commands.MCP{Handler: p.mcpHandler()},
	)
	if cfg.SchedulePrune {
		app.Schedule(func(_ context.Context, s *schedule.Schedule) {
			s.Command("sp-jwt:prune").Daily().WithoutOverlapping().OnOneRunner()
			s.Command("sp-jwt:prune-devices").Daily().WithoutOverlapping().OnOneRunner()
		})
	}
	if cfg.JWKSEnabled {
		app.Bare(func(route *routing.Router, _ *config.Config) {
			route.Middleware(handlers.NoStore()).Get(jwksPath(cfg.JWKSRoute), handlers.JWKS(p.Keys))
		})
	}
	if cfg.TokenEndpointsEnabled {
		p.mountTokenRoutes(app, cfg, st)
	}
	if cfg.SessionRoutesEnabled {
		p.mountSessionRoutes(app, cfg, st)
	}
	if cfg.FFOTPEnabled {
		p.mountFFOTPRoutes(app, cfg, st)
	}
	if cfg.DevicesEnabled || st.devices {
		p.mountDeviceRoutes(app, cfg, st)
	}
	if cfg.OAuthEnabled || st.oauth {
		p.mountOAuthRoutes(app, cfg)
	}
	return nil
}

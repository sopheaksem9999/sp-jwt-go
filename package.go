// Package spjwt is the Laravel for Go port of sopheak/sp-jwt-auth.
package spjwt

import (
	"context"
	"os"
	"strings"

	"go.laravel.com"

	"github.com/sopheak/sp-jwt-go/envelope"
)

// Package implements laravel.Package.
type Package struct {
	options []Option
	cfg     Config
	state   settings
}

// New builds the package. Options apply on Register.
func New(opts ...Option) *Package { return &Package{options: opts} }

// Config returns the settings read at Register.
func (p *Package) Config() Config { return p.cfg }

// Envelopes returns the registry of host envelopes.
func (p *Package) Envelopes() *envelope.Registry { return p.state.envelope }

// From returns the package registered on the running application.
func From(ctx context.Context) *Package { return laravel.ServicesOf[*Package](ctx) }

// argsFunc returns the process arguments; tests replace it.
var argsFunc = func() []string { return os.Args[1:] }

// unconfiguredCommands run without the strict checks (Registrar has no command
// accessor in v0.3.0, so the name comes from os.Args). Includes the PHP aliases.
var unconfiguredCommands = map[string]bool{
	"sp-jwt:keys": true, "sp-jwt:validate": true,
	"sp-jwt-auth:keys": true, "sp-jwt-auth:validate": true,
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
	if !skipStrict(argsFunc()) {
		if err := cfg.Validate(st.envelope, st.resolver != nil, st.otp != nil); err != nil {
			return err
		}
	}
	p.cfg, p.state = cfg, st
	app.Services(p)
	return nil
}

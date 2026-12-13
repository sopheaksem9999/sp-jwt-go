package commands

import (
	"context"
	"flag"

	"go.laravel.com/console"
)

// Install is sp-jwt-auth:install. PHP publishes the config and the migrations; Go has neither
// to publish (settings are SP_JWT_* env, the migrations ship with the package and run with
// `migrate`), so it says so, and --keys generates a local key pair like PHP's.
type Install struct {
	Current func() Current

	keys bool
}

func (*Install) Name() string      { return "sp-jwt:install" }
func (*Install) Aliases() []string { return []string{"sp-jwt-auth:install"} }
func (*Install) Description() string {
	return "Install sp-jwt: nothing to publish; --keys generates a key pair."
}

func (i *Install) Flags(f *flag.FlagSet) {
	f.BoolVar(&i.keys, "keys", false, "Generate local key files")
}

func (i *Install) Run(ctx context.Context, c *console.Console) error {
	c.Line("The sp-jwt config is read from SP_JWT_* environment variables and its migrations ship with the package: nothing to publish. Run `migrate` to create the tables.")
	if !i.keys {
		return nil
	}
	return generateKeys(ctx, c, i.Current, false, false)
}

// generateKeys runs `sp-jwt:keys --generate` (with --pem and --force as asked).
func generateKeys(ctx context.Context, c *console.Console, cur func() Current, pem, force bool) error {
	k := &Keys{Current: cur, generate: true, pem: pem, force: force, path: "storage"}
	return k.Run(ctx, c)
}

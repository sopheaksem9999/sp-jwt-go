package commands

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"os"
	"regexp"
	"strings"

	"go.laravel.com/console"
)

// Setup is sp-jwt-auth:setup. PHP publishes files and patches config/auth.php; Go has none of
// that, so it explains the guard, optionally generates PEM keys, and ensures
// SP_JWT_REFRESH_HASH_KEY exists in .env (never printing it).
type Setup struct {
	Current        func() Current
	HashKeyPresent func() bool

	keys, force, skipMigrations, skipGuard bool
}

func (*Setup) Name() string        { return "sp-jwt:setup" }
func (*Setup) Aliases() []string   { return []string{"sp-jwt-auth:setup"} }
func (*Setup) Description() string { return "Set up sp-jwt: key files and the refresh hash key." }

func (s *Setup) Flags(f *flag.FlagSet) {
	f.BoolVar(&s.keys, "keys", false, "Generate local PEM key files")
	f.BoolVar(&s.force, "force", false, "Overwrite generated key files")
	f.BoolVar(&s.skipMigrations, "skip-migrations", false, "Accepted for PHP compatibility; migrations are never published")
	f.BoolVar(&s.skipGuard, "skip-auth-guard", false, "Do not print how to protect routes with the JWT guard")
}

func (s *Setup) Run(ctx context.Context, c *console.Console) error {
	if !s.skipMigrations {
		c.Line("The sp-jwt migrations ship with the package: nothing to publish. Run `migrate` to create the tables.")
	}
	if !s.skipGuard {
		c.Line("Go has no config/auth.php to patch: protect routes with the AuthenticateJwt middleware.")
	}
	if s.keys {
		if err := generateKeys(ctx, c, s.Current, true, s.force); err != nil {
			return err
		}
	}
	if s.HashKeyPresent == nil || !s.HashKeyPresent() {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return errors.New("unable to generate the refresh hash key")
		}
		created, err := putEnv(".env", "SP_JWT_REFRESH_HASH_KEY", hex.EncodeToString(secret))
		if err != nil {
			return err
		}
		if created {
			c.Line("Ensured SP_JWT_REFRESH_HASH_KEY exists in .env.")
		} else {
			c.Line("SP_JWT_REFRESH_HASH_KEY already exists in .env.")
		}
	}
	c.Line("Run `sp-jwt:validate` after reviewing your SP_JWT_* settings.")
	return nil
}

// putEnv adds KEY=value to the env file without overwriting an existing KEY (PHP EnvFile::put with
// overwrite: false). It reports whether it wrote. A new file is 0600.
func putEnv(path, key, value string) (bool, error) {
	line := key + "=" + value
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return true, os.WriteFile(path, []byte(line+"\n"), 0o600)
	}
	if err != nil {
		return false, errors.New("unable to read .env")
	}
	if regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(key) + `=.*$`).Match(body) {
		return false, nil
	}
	out := strings.TrimRight(string(body), " \t\r\n") + "\n" + line + "\n"
	if err := os.WriteFile(path, []byte(out), 0o600); err != nil {
		return false, errors.New("unable to write .env")
	}
	return true, nil
}

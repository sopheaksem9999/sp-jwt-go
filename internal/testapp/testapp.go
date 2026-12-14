// Package testapp builds a fresh application with the package installed.
package testapp

import (
	"os"
	"path/filepath"
	"testing"

	"go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/signing"
)

// Env is a valid minimal configuration for tests (non-secret test values).
func Env() map[string]string {
	return map[string]string{
		"SP_JWT_ACTIVE_KID":       "test-kid",
		"SP_JWT_PRIVATE_KEY_PATH": "testdata/private.pem",
		"SP_JWT_REFRESH_HASH_KEY": "0123456789abcdef0123456789abcdef",
	}
}

// New returns a test client over an app with sp-jwt-go installed, in-memory
// SQLite and a refreshed database. Env() is applied first; later options win.
func New(t testing.TB, opts []spjwt.Option, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()
	cfg := laraveltest.Config()
	cfg.Database.URL = "sqlite::memory:"
	options := laravel.Options{
		Config:   cfg,
		Drivers:  []db.Driver{postgres.Driver, mysql.Driver, sqlite.Driver},
		Packages: []laravel.Package{spjwt.New(opts...)},
	}
	all := append([]laraveltest.Option{laraveltest.Env(Env()), laraveltest.RefreshDatabase}, with...)
	return laraveltest.New(t, options, all...)
}

// WriteKeys generates a key pair for alg in dir and returns an Env() overlay
// that points SP_JWT_* at it. The keys are test-only and never committed.
func WriteKeys(t testing.TB, dir, alg, kid string) map[string]string {
	t.Helper()
	priv, pub, err := signing.GenerateKeyPair(signing.Algorithm(alg))
	if err != nil {
		t.Fatal(err)
	}
	privPath, pubPath := filepath.Join(dir, "private.pem"), filepath.Join(dir, "public.pem")
	for path, data := range map[string][]byte{privPath: priv, pubPath: pub} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := Env()
	env["SP_JWT_ALGORITHM"] = alg
	env["SP_JWT_ACTIVE_KID"] = kid
	env["SP_JWT_PRIVATE_KEY_PATH"] = privPath
	env["SP_JWT_PUBLIC_KEY_PATH"] = pubPath
	return env
}

package testapp

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/modules/account"
	"github.com/sopheaksem9999/sp-jwt-go/modules/apikeys"
	"github.com/sopheaksem9999/sp-jwt-go/modules/devices"
	"github.com/sopheaksem9999/sp-jwt-go/modules/external"
	"github.com/sopheaksem9999/sp-jwt-go/modules/mfa"
	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
	"github.com/sopheaksem9999/sp-jwt-go/modules/sessions"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// Kind names a database engine the store tests run against.
type Kind string

// The engines. PostgreSQL and MySQL are gated by SP_JWT_TEST_PG_URL and
// SP_JWT_TEST_MYSQL_URL (the databases must be empty test databases: the sp_jwt
// tables are dropped).
const (
	SQLite   Kind = "sqlite"
	Postgres Kind = "postgres"
	MySQL    Kind = "mysql"
)

// Kinds is every engine; use it with t.Run and RequireKind.
var Kinds = []Kind{SQLite, Postgres, MySQL}

func (k Kind) envName() string {
	switch k {
	case Postgres:
		return "SP_JWT_TEST_PG_URL"
	case MySQL:
		return "SP_JWT_TEST_MYSQL_URL"
	}
	return ""
}

// RequireKind skips the test when the engine is not configured.
func RequireKind(t testing.TB, k Kind) {
	t.Helper()
	if name := k.envName(); name != "" && os.Getenv(name) == "" {
		t.Skipf("%s is not set: %s tests not run", name, k)
	}
}

// DBApp is an application over a real (non-rolled-back) database with the
// package migrated, so transactions commit and concurrency is real.
type DBApp struct {
	*laraveltest.Client
	Kind   Kind
	Events *eventtest.Fake
}

// Service returns the package's token service.
func (a *DBApp) Service(t testing.TB) *token.Service {
	t.Helper()
	svc, err := spjwt.From(a.Context()).Tokens()
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// Sessions returns the package's session service.
func (a *DBApp) Sessions(t testing.TB) *sessions.Service {
	t.Helper()
	svc, err := spjwt.From(a.Context()).Sessions()
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// MFA returns the package's MFA brokers.
func (a *DBApp) MFA(t testing.TB) *mfa.Service {
	t.Helper()
	svc, err := spjwt.From(a.Context()).MFA()
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// Account returns the package's account security brokers.
func (a *DBApp) Account(t testing.TB) *account.Service {
	t.Helper()
	svc, err := spjwt.From(a.Context()).Account()
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// APIKeys returns the package's API key service.
func (a *DBApp) APIKeys(t testing.TB) *apikeys.Service {
	t.Helper()
	svc, err := spjwt.From(a.Context()).APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// Devices returns the package's device service.
func (a *DBApp) Devices(t testing.TB) *devices.Service {
	t.Helper()
	svc, err := spjwt.From(a.Context()).Devices()
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// OAuth returns the package's OAuth server.
func (a *DBApp) OAuth(t testing.TB) *oauth.Service {
	t.Helper()
	svc, err := spjwt.From(a.Context()).OAuth()
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// External returns the package's external identity store.
func (a *DBApp) External(t testing.TB) *external.Service {
	t.Helper()
	svc, err := spjwt.From(a.Context()).ExternalIdentities()
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// dropStatements removes every sp_jwt_* / sp_oauth_* table (children first).
var dropStatements = []string{
	"DROP TABLE IF EXISTS sp_oauth_device_codes", "DROP TABLE IF EXISTS sp_oauth_refresh_tokens", "DROP TABLE IF EXISTS sp_oauth_access_tokens",
	"DROP TABLE IF EXISTS sp_oauth_auth_codes", "DROP TABLE IF EXISTS sp_oauth_consents", "DROP TABLE IF EXISTS sp_oauth_clients",
	"DROP TABLE IF EXISTS sp_jwt_device_users", "DROP TABLE IF EXISTS sp_jwt_devices", "DROP TABLE IF EXISTS sp_jwt_external_identities",
	"DROP TABLE IF EXISTS sp_jwt_api_keys", "DROP TABLE IF EXISTS sp_jwt_password_reset_tokens", "DROP TABLE IF EXISTS sp_jwt_email_verification_tokens",
	"DROP TABLE IF EXISTS sp_jwt_totp_recovery_codes", "DROP TABLE IF EXISTS sp_jwt_totp_factors",
	"DROP TABLE IF EXISTS sp_jwt_first_factor_otp_codes", "DROP TABLE IF EXISTS sp_jwt_mfa_otp_codes", "DROP TABLE IF EXISTS sp_jwt_mfa_challenges",
	"DROP TABLE IF EXISTS sp_jwt_refresh_tokens", "DROP TABLE IF EXISTS sp_jwt_access_tokens",
}

// DropPackageTables empties a PostgreSQL/MySQL test database of the package tables; with
// dropMigrations the framework `migrations` table goes too (the database is then as empty as a new one).
func DropPackageTables(ctx context.Context, t testing.TB, dropMigrations bool) {
	t.Helper()
	for _, stmt := range dropStatements {
		if _, err := db.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if dropMigrations {
		if _, err := db.Exec(ctx, "DROP TABLE IF EXISTS migrations"); err != nil {
			t.Fatal(err)
		}
		return
	}
	_, _ = db.Exec(ctx, "DELETE FROM migrations WHERE migration LIKE '%sp_jwt_%' OR migration LIKE '%sp_oauth_%'")
}

// NewBare boots an app like NewDB but runs no migration: a PostgreSQL/MySQL database is emptied of the
// package tables and of `migrations` first, a SQLite database is a fresh file. The location is returned
// for tools that open the same database (a PHP migrate run).
func NewBare(t testing.TB, kind Kind, env map[string]string, opts ...spjwt.Option) (*DBApp, string) {
	t.Helper()
	RequireKind(t, kind)
	cfg := laraveltest.Config()
	var location string
	switch kind {
	case SQLite:
		location = filepath.Join(t.TempDir(), "sp-jwt-test.sqlite")
		cfg.Database.URL = "sqlite:" + location
	default:
		location = os.Getenv(kind.envName())
		cfg.Database.URL = location
	}
	cfg.Database.MaxConnections = 40
	all := Env()
	if _, ok := env["SP_JWT_PRIVATE_KEY_PATH"]; !ok {
		all = WriteKeys(t, t.TempDir(), "ES256", "test-kid")
	}
	for k, v := range env {
		all[k] = v
	}
	applyAppKey(cfg, all)
	client := laraveltest.New(t, laravel.Options{
		Config:   cfg,
		Drivers:  []db.Driver{postgres.Driver, mysql.Driver, sqlite.Driver},
		Packages: []laravel.Package{spjwt.New(opts...)},
	}, laraveltest.Env(all))
	if kind != SQLite {
		DropPackageTables(client.Context(), t, true)
	}
	return &DBApp{Client: client, Kind: kind, Events: eventtest.New(client)}, location
}

// NewDB boots an app on kind (SQLite in a file under t.TempDir) without
// RefreshDatabase, runs `migrate` and installs an event fake. env overlays
// Env() (ES256 test keys are generated unless env sets key paths).
func NewDB(t testing.TB, kind Kind, env map[string]string, opts ...spjwt.Option) *DBApp {
	t.Helper()
	RequireKind(t, kind)
	cfg := laraveltest.Config()
	switch kind {
	case SQLite:
		cfg.Database.URL = "sqlite:" + filepath.Join(t.TempDir(), "sp-jwt-test.sqlite")
	default:
		cfg.Database.URL = os.Getenv(kind.envName())
	}
	cfg.Database.MaxConnections = 40
	all := Env()
	if _, ok := env["SP_JWT_PRIVATE_KEY_PATH"]; !ok {
		all = WriteKeys(t, t.TempDir(), "ES256", "test-kid")
	}
	for k, v := range env {
		all[k] = v
	}
	applyAppKey(cfg, all)
	client := laraveltest.New(t, laravel.Options{
		Config:   cfg,
		Drivers:  []db.Driver{postgres.Driver, mysql.Driver, sqlite.Driver},
		Packages: []laravel.Package{spjwt.New(opts...)},
	}, laraveltest.Env(all))
	if kind != SQLite {
		DropPackageTables(client.Context(), t, false)
	}
	client.Command("migrate").AssertSuccessful()
	return &DBApp{Client: client, Kind: kind, Events: eventtest.New(client)}
}

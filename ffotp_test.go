package spjwt_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/schema"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/migrations"
	"github.com/sopheaksem9999/sp-jwt-go/modules/ffotp"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

type ffMailer struct {
	mu   sync.Mutex
	code string
}

func (m *ffMailer) Send(_ context.Context, _, _, code string) error {
	m.mu.Lock()
	m.code = code
	m.mu.Unlock()
	return nil
}

func (m *ffMailer) last() string { m.mu.Lock(); defer m.mu.Unlock(); return m.code }

type ffHost struct{}

func (ffHost) Resolve(context.Context, ffotp.Destination, string) (*ffotp.User, error) {
	return &ffotp.User{Type: "user", ID: "7"}, nil
}
func (ffHost) Create(context.Context, ffotp.Destination, string, string) (*ffotp.User, error) {
	return nil, nil
}

func ffOn(extra ...string) map[string]string {
	env := map[string]string{"SP_JWT_FFOTP_ENABLED": "true", "SP_JWT_FFOTP_RESEND_COOLDOWN_SECONDS": "0"}
	for i := 0; i+1 < len(extra); i += 2 {
		env[extra[i]] = extra[i+1]
	}
	return env
}

func TestFirstFactorOTPIsOffByDefaultWithPHPNames(t *testing.T) {
	a := testapp.New(t, nil)
	cfg := spjwt.From(a.Context()).Config()
	if cfg.FFOTPEnabled || cfg.FFOTPPrefix != "otp" || cfg.FFOTPDigits != 6 || cfg.FFOTPTTLMin != 5 || cfg.FFOTPMaxAttempts != 5 ||
		cfg.FFOTPCooldownSecs != 60 || cfg.FFOTPLimitDest != 5 || cfg.FFOTPLimitIP != 20 || cfg.FFOTPLimitVerifyIP != 30 ||
		cfg.FFOTPLimitDecayMin != 60 || cfg.FFOTPTestMode || cfg.FFOTPResponseEnvelope != "raw" {
		t.Fatalf("defaults = %+v", cfg)
	}
	if _, err := spjwt.From(a.Context()).FirstFactorOTP(); err == nil || !strings.Contains(err.Error(), "SP_JWT_FFOTP_ENABLED") {
		t.Fatalf("FirstFactorOTP() = %v, want the disabled error", err)
	}
}

func TestFirstFactorOTPStartupChecksNameTheKey(t *testing.T) {
	sender := spjwt.WithOTPSender(&ffMailer{})
	host := spjwt.WithFirstFactorOTP(ffHost{})
	on := with(ffOn())
	wantKey(t, start(on, sender), "SP_JWT_FFOTP_ENABLED") // no resolver
	wantKey(t, start(on, host), "SP_JWT_FFOTP_ENABLED")   // no sender
	if err := start(on, sender, host); err != nil {
		t.Fatalf("a complete setup must start: %v", err)
	}
	for key, val := range map[string]string{
		"SP_JWT_FFOTP_DIGITS": "0", "SP_JWT_FFOTP_TTL_MINUTES": "0", "SP_JWT_FFOTP_MAX_ATTEMPTS": "0",
		"SP_JWT_FFOTP_LIMIT_REQUEST_DESTINATION": "0", "SP_JWT_FFOTP_LIMIT_REQUEST_IP": "-1", "SP_JWT_FFOTP_LIMIT_VERIFY_IP": "0",
		"SP_JWT_FFOTP_LIMIT_DECAY_MINUTES": "0", "SP_JWT_FFOTP_ROUTE_PREFIX": "/",
	} {
		env := with(ffOn(key, val))
		wantKey(t, start(env, sender, host), key)
	}
	// a fixed code without the test mode is refused, never silently ignored
	for _, key := range []string{"SP_JWT_FFOTP_TEST_CODE", "SP_JWT_FFOTP_TEST_CODES"} {
		env := with(ffOn(key, "a@b.test:123456"))
		wantKey(t, start(env, sender, host), key)
	}
	ok := with(ffOn("SP_JWT_FFOTP_TEST_MODE", "true", "SP_JWT_FFOTP_TEST_CODE", "123456", "APP_ENV", "local"))
	if err := start(ok, sender, host); err != nil {
		t.Fatal(err)
	}
	prod := with(ffOn("SP_JWT_FFOTP_TEST_MODE", "true", "SP_JWT_FFOTP_TEST_CODE", "123456", "APP_ENV", "production"))
	wantKey(t, start(prod, sender, host), "SP_JWT_FFOTP_TEST_MODE")
	// disabled: the settings are not looked at
	if err := start(with(map[string]string{"SP_JWT_FFOTP_DIGITS": "0"})); err != nil {
		t.Fatal(err)
	}
}

func TestFirstFactorOTPEndToEndThroughThePackageOnEveryStore(t *testing.T) {
	for _, kind := range append([]testapp.Kind{"memory"}, testapp.Kinds...) {
		t.Run(string(kind), func(t *testing.T) {
			box := &ffMailer{}
			var a *testapp.DBApp
			env := ffOn()
			if kind == "memory" {
				env["SP_JWT_STORE"], env["APP_ENV"] = "memory", "local"
				a = testapp.NewDB(t, testapp.SQLite, env, spjwt.WithOTPSender(box), spjwt.WithFirstFactorOTP(ffHost{}))
			} else {
				a = testapp.NewDB(t, kind, env, spjwt.WithOTPSender(box), spjwt.WithFirstFactorOTP(ffHost{}))
			}
			res := a.PostJSON("/otp/request", map[string]any{"destination": "U@Example.test", "channel": "email", "purpose": "login", "requested_type": "driver"}).AssertStatus(202)
			var sent struct {
				OTPID string `json:"otp_id"`
			}
			if err := json.Unmarshal([]byte(res.Body), &sent); err != nil || sent.OTPID == "" {
				t.Fatalf("body = %s", res.Body)
			}
			if kind != "memory" {
				if n, err := db.Table("sp_jwt_first_factor_otp_codes").Count(a.Context()); err != nil || n != 1 {
					t.Fatalf("rows = %d, %v", n, err)
				}
			}
			a.PostJSON("/otp/verify", map[string]any{"otp_id": sent.OTPID, "code": "no-such"}).AssertStatus(401)
			a.PostJSON("/otp/verify", map[string]any{"otp_id": sent.OTPID, "code": box.last()}).AssertOK()
			a.Events.AssertDispatchedTimes[events.FirstFactorOtpFailed](1)
			a.Events.AssertDispatchedTimes[events.FirstFactorOtpVerified](1)
			a.Events.AssertDispatchedTimes[events.TokenIssued](1)
			a.PostJSON("/otp/verify", map[string]any{"otp_id": sent.OTPID, "code": box.last()}).AssertStatus(401)
		})
	}
}

// A row a PHP application wrote (NULL requested_type, its own hash) verifies in Go.
func TestAPHPWrittenFirstFactorRowVerifiesInGo(t *testing.T) {
	for _, kind := range testapp.Kinds {
		t.Run(string(kind), func(t *testing.T) {
			a := testapp.NewDB(t, kind, ffOn(), spjwt.WithOTPSender(&ffMailer{}), spjwt.WithFirstFactorOTP(ffHost{}))
			cfg := spjwt.From(a.Context()).Config()
			hasher, err := token.NewSecretHasher(token.HashKey{ID: cfg.RefreshHashKeyID, Key: cfg.RefreshHashKey})
			if err != nil {
				t.Fatal(err)
			}
			h := hasher.Hash("654321")
			id := "5b0d8f8e-6c0a-4c2e-9d45-0b8f1d2f9a10"
			now := time.Now().UTC().Format("2006-01-02 15:04:05")
			exp := time.Now().UTC().Add(5 * time.Minute).Format("2006-01-02 15:04:05")
			cast := func(s string) any {
				if kind == testapp.Postgres {
					return db.Raw("CAST(? AS timestamp)", s)
				}
				return s
			}
			var idv any = id
			if kind == testapp.Postgres {
				idv = db.Raw("CAST(? AS uuid)", id)
			}
			if err := db.Table("sp_jwt_first_factor_otp_codes").Insert(a.Context(), db.Values{
				"id": idv, "channel": "email", "destination_hash": hasher.Hash("php@example.test").Hash,
				"destination_masked": "p***@example.test", "purpose": "login", "requested_type": nil,
				"code_hash": h.Hash, "hash_key_id": h.KeyID, "attempts": 0, "max_attempts": 5,
				"last_sent_at": cast(now), "expires_at": cast(exp), "verified_at": nil,
				"created_at": cast(now), "updated_at": cast(now),
			}); err != nil {
				t.Fatal(err)
			}
			a.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": "654321", "destination": "PHP@example.test", "channel": "email"}).AssertOK()
		})
	}
}

func TestFirstFactorMigrationUsesThePHPNameAndTheSchemaAndIsANoOpOnAnExistingTable(t *testing.T) {
	if migrations.FFOTPName != "2026_08_10_000001_create_sp_jwt_first_factor_otp_codes_table" {
		t.Fatalf("migration name %q is not the PHP name", migrations.FFOTPName)
	}
	a := testapp.NewDB(t, testapp.SQLite, nil)
	ctx := a.Context()
	if has, err := schema.HasTable(ctx, "sp_jwt_first_factor_otp_codes"); err != nil || !has {
		t.Fatalf("the table is missing: %v", err)
	}
	if has, err := schema.HasColumns(ctx, "sp_jwt_first_factor_otp_codes", "id", "channel", "destination_hash", "destination_masked", "purpose",
		"requested_type", "code_hash", "hash_key_id", "attempts", "max_attempts", "last_sent_at", "expires_at", "verified_at", "created_at", "updated_at"); err != nil || !has {
		t.Fatalf("columns are missing: %v", err)
	}
	for _, idx := range []string{"sp_jwt_ffotp_channel_index", "sp_jwt_ffotp_destination_index", "sp_jwt_ffotp_purpose_index",
		"sp_jwt_ffotp_expiry_index", "sp_jwt_ffotp_verified_index", "sp_jwt_ffotp_active_index"} {
		if has, err := schema.HasIndex(ctx, "sp_jwt_first_factor_otp_codes", idx); err != nil || !has {
			t.Fatalf("index %s is missing: %v", idx, err)
		}
	}
	if n, err := db.Table("migrations").WhereEq("migration", migrations.FFOTPName).Count(ctx); err != nil || n != 1 {
		t.Fatalf("the PHP migration row: %d, %v", n, err)
	}
	if err := db.Table("sp_jwt_first_factor_otp_codes").Insert(ctx, db.Values{
		"id": "11111111-1111-4111-8111-111111111111", "channel": "email", "destination_hash": "h", "destination_masked": "m", "purpose": "login",
		"code_hash": "c", "hash_key_id": "k", "last_sent_at": "2026-01-01 00:00:00", "expires_at": "2026-01-01 00:05:00",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("migrations").WhereEq("migration", migrations.FFOTPName).Delete(ctx); err != nil {
		t.Fatal(err)
	}
	a.Command("migrate").AssertSuccessful()
	if n, err := db.Table("sp_jwt_first_factor_otp_codes").Count(ctx); err != nil || n != 1 {
		t.Fatalf("rows after the re-run: %d, %v", n, err)
	}
}

func TestFirstFactorPolicyEnvIsOffByDefaultAndStartupNamesABadKey(t *testing.T) {
	cfg := spjwt.From(testapp.New(t, nil).Context()).Config()
	if cfg.FFOTPPolicySendDest != "" || cfg.FFOTPPolicySendIP != "" || cfg.FFOTPPolicySMSProject != "" || cfg.FFOTPPolicyVerifyIP != "" {
		t.Fatalf("policies are on by default: %+v", cfg)
	}
	sender := spjwt.WithOTPSender(&ffMailer{})
	host := spjwt.WithFirstFactorOTP(ffHost{})
	for _, key := range []string{
		"SP_JWT_FFOTP_POLICY_SEND_PER_DESTINATION", "SP_JWT_FFOTP_POLICY_SEND_PER_IP",
		"SP_JWT_FFOTP_POLICY_SMS_PER_PROJECT", "SP_JWT_FFOTP_POLICY_VERIFY_PER_IP",
	} {
		if err := start(with(ffOn(key, "30:3600")), sender, host); err != nil {
			t.Fatalf("%s=30:3600: %v", key, err)
		}
		wantKey(t, start(with(ffOn(key, "many")), sender, host), key)
	}
}

func TestFirstFactorPolicyEnvLimitsTheBrokerThroughThePackage(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, ffOn("SP_JWT_FFOTP_POLICY_SEND_PER_DESTINATION", "1:3600"), spjwt.WithOTPSender(&ffMailer{}), spjwt.WithFirstFactorOTP(ffHost{}))
	broker, err := spjwt.From(a.Context()).FirstFactorOTP()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := broker.Request(a.Context(), ffotp.Email("p@example.test"), "login", "", "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := broker.Request(a.Context(), ffotp.Email("p@example.test"), "login", "", "198.51.100.2"); err == nil {
		t.Fatal("the second request passed a 1-per-hour destination policy")
	}
}

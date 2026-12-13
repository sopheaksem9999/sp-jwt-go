package spjwt_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/schema"

	spjwt "github.com/sopheak/sp-jwt-go"
	"github.com/sopheak/sp-jwt-go/internal/testapp"
	"github.com/sopheak/sp-jwt-go/migrations"
	"github.com/sopheak/sp-jwt-go/modules/account"
	"github.com/sopheak/sp-jwt-go/modules/apikeys"
	"github.com/sopheak/sp-jwt-go/token"
)

func TestAccountAndAPIKeysAreOffUnlessEnabled(t *testing.T) {
	a := testapp.New(t, nil)
	p := spjwt.From(a.Context())
	if _, err := p.Account(); !errors.Is(err, spjwt.ErrAccountDisabled) {
		t.Fatalf("Account() = %v, want ErrAccountDisabled", err)
	}
	if _, err := p.APIKeys(); !errors.Is(err, spjwt.ErrAPIKeysDisabled) {
		t.Fatalf("APIKeys() = %v, want ErrAPIKeysDisabled", err)
	}
	for name, p := range map[string]*spjwt.Package{
		"WithAccountSecurity": spjwt.From(testapp.New(t, []spjwt.Option{spjwt.WithAccountSecurity()}).Context()),
		"env both":            spjwt.From(testapp.New(t, nil, withEnv(map[string]string{"SP_JWT_PASSWORD_RESET_ENABLED": "true", "SP_JWT_EMAIL_VERIFICATION_ENABLED": "1"})).Context()),
	} {
		svc, err := p.Account()
		if err != nil || svc.Reset == nil || svc.Verification == nil {
			t.Errorf("%s: %+v, %v", name, svc, err)
		}
	}
	// each flag alone turns on its own broker
	only := spjwt.From(testapp.New(t, nil, withEnv(map[string]string{"SP_JWT_PASSWORD_RESET_ENABLED": "true"})).Context())
	if svc, err := only.Account(); err != nil || svc.Reset == nil || svc.Verification != nil {
		t.Errorf("password reset alone: %+v, %v", svc, err)
	}
	only = spjwt.From(testapp.New(t, nil, withEnv(map[string]string{"SP_JWT_EMAIL_VERIFICATION_ENABLED": "true"})).Context())
	if svc, err := only.Account(); err != nil || svc.Reset != nil || svc.Verification == nil {
		t.Errorf("e-mail verification alone: %+v, %v", svc, err)
	}
	for name, p := range map[string]*spjwt.Package{
		"WithAPIKeys": spjwt.From(testapp.New(t, []spjwt.Option{spjwt.WithAPIKeys()}).Context()),
		"env":         spjwt.From(testapp.New(t, nil, withEnv(map[string]string{"SP_JWT_API_KEYS_ENABLED": "true"})).Context()),
	} {
		if svc, err := p.APIKeys(); err != nil || svc == nil {
			t.Errorf("%s: %v %v", name, svc, err)
		}
	}
}

func TestAccountAndAPIKeySettingsAreValidatedAtStartupNamingTheKey(t *testing.T) {
	on := map[string]string{"SP_JWT_API_KEYS_ENABLED": "true"}
	if err := start(with(on)); err != nil {
		t.Fatalf("the defaults must start: %v", err)
	}
	cases := []struct {
		key string
		env map[string]string
	}{
		{"SP_JWT_API_KEY_PREFIX", map[string]string{"SP_JWT_API_KEY_PREFIX": "Sp_Ak"}},
		{"SP_JWT_API_KEY_ENVIRONMENT", map[string]string{"SP_JWT_API_KEY_ENVIRONMENT": "li_ve"}},
		{"SP_JWT_API_KEY_MAX_TTL_DAYS", map[string]string{"SP_JWT_API_KEY_MAX_TTL_DAYS": "-5"}},
		{"SP_JWT_API_KEY_DEFAULT_TTL_DAYS", map[string]string{"SP_JWT_API_KEY_DEFAULT_TTL_DAYS": "-1"}},
		// never-expires is refused unless the operator allows it: no cap, no default, no allow = no way to resolve an expiry
		{"SP_JWT_API_KEY_ALLOW_NEVER_EXPIRES", map[string]string{"SP_JWT_API_KEY_MAX_TTL_DAYS": "0"}},
	}
	for _, c := range cases {
		env := map[string]string{"SP_JWT_API_KEYS_ENABLED": "true"}
		for k, v := range c.env {
			env[k] = v
		}
		wantKey(t, start(with(env)), c.key)
	}
	ok := map[string]string{"SP_JWT_API_KEYS_ENABLED": "true", "SP_JWT_API_KEY_MAX_TTL_DAYS": "0", "SP_JWT_API_KEY_ALLOW_NEVER_EXPIRES": "true"}
	if err := start(with(ok)); err != nil {
		t.Fatalf("an explicit opt-in to never-expiring keys starts: %v", err)
	}
	// module off: the key settings are not looked at
	if err := start(with(map[string]string{"SP_JWT_API_KEY_PREFIX": "Bad_Prefix"})); err != nil {
		t.Fatal(err)
	}
	wantKey(t, start(with(map[string]string{"SP_JWT_PASSWORD_RESET_ENABLED": "true", "SP_JWT_PASSWORD_RESET_TTL_MINUTES": "0"})), "SP_JWT_PASSWORD_RESET_TTL_MINUTES")
	wantKey(t, start(with(map[string]string{"SP_JWT_PASSWORD_RESET_ENABLED": "true", "SP_JWT_PASSWORD_RESET_MAX_ATTEMPTS": "0"})), "SP_JWT_PASSWORD_RESET_MAX_ATTEMPTS")
	wantKey(t, start(with(map[string]string{"SP_JWT_EMAIL_VERIFICATION_ENABLED": "true", "SP_JWT_EMAIL_VERIFICATION_TTL_MINUTES": "-3"})), "SP_JWT_EMAIL_VERIFICATION_TTL_MINUTES")
}

func TestAccountAndAPIKeySettingsAreRead(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, map[string]string{
		"SP_JWT_PASSWORD_RESET_ENABLED": "true", "SP_JWT_PASSWORD_RESET_TTL_MINUTES": "15", "SP_JWT_PASSWORD_RESET_MAX_ATTEMPTS": "3",
		"SP_JWT_EMAIL_VERIFICATION_ENABLED": "true", "SP_JWT_EMAIL_VERIFICATION_TTL_MINUTES": "30",
		"SP_JWT_API_KEYS_ENABLED": "true", "SP_JWT_API_KEY_PREFIX": "acme", "SP_JWT_API_KEY_ENVIRONMENT": "test", "SP_JWT_API_KEY_DEFAULT_TTL_DAYS": "30",
	})
	acc := a.Account(t)
	sub := account.Subject{Type: "user", ID: "9"}
	rd, err := acc.Reset.CreateResetToken(a.Context(), sub, "a@example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := time.Until(rd.ExpiresAt); got < 14*time.Minute || got > 15*time.Minute+time.Second {
		t.Fatalf("reset ttl: %v", got)
	}
	vd, _ := acc.Verification.CreateVerificationToken(a.Context(), sub, "a@example.test", nil)
	if got := time.Until(vd.ExpiresAt); got < 29*time.Minute || got > 30*time.Minute+time.Second {
		t.Fatalf("verification ttl: %v", got)
	}
	for i := 0; i < 3; i++ {
		_, _ = acc.Reset.ConsumeResetToken(a.Context(), rd.TokenID+"."+strings.Repeat("0", 64))
	}
	if _, err := acc.Reset.ConsumeResetToken(a.Context(), rd.Token); !errors.Is(err, account.ErrInvalidToken) {
		t.Fatalf("max_attempts=3 did not lock the token: %v", err)
	}
	k, err := a.APIKeys(t).Create(a.Context(), apikeysContext())
	if err != nil || !strings.HasPrefix(k.Plaintext, "acme_test_") {
		t.Fatalf("%v %v", k, err)
	}
	if k.Key.ExpiresAt == nil || time.Until(*k.Key.ExpiresAt) < 29*24*time.Hour {
		t.Fatalf("default ttl: %v", k.Key.ExpiresAt)
	}
}

// The reset flow a host runs: verify the e-mail, consume, hash the password, then
// revoke every session of the subject through the token service.
func TestResetFlowEndsWithRevokeAllForSubject(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, map[string]string{"SP_JWT_ID_TYPE": "integer"}, spjwt.WithAccountSecurity())
	ctx := a.Context()
	tokens := a.Service(t)
	pair1, err := tokens.Issue(ctx, token.IssueRequest{UserType: "user", UserID: "42"})
	if err != nil {
		t.Fatal(err)
	}
	pair2, err := tokens.Issue(ctx, token.IssueRequest{UserType: "user", UserID: "42"})
	if err != nil {
		t.Fatal(err)
	}
	other, _ := tokens.Issue(ctx, token.IssueRequest{UserType: "user", UserID: "43"})

	acc := a.Account(t)
	d, err := acc.Reset.CreateResetToken(ctx, account.Subject{Type: "user", ID: "42"}, "user42@example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := acc.Reset.ConsumeResetTokenForEmail(ctx, d.Token, "USER42@example.test")
	if err != nil {
		t.Fatal(err)
	}
	// the host hashes the new password here (hash.Make), never with the token hasher, then:
	if err := tokens.RevokeAllForSubject(ctx, res.Subject.Type, res.Subject.ID, ""); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*token.TokenPair{pair1, pair2} {
		if _, err := tokens.ValidateAccess(ctx, p.AccessToken); err == nil {
			t.Fatal("a session of the subject survived the password reset")
		}
		if _, err := tokens.Rotate(ctx, p.RefreshToken); err == nil {
			t.Fatal("a refresh token of the subject survived the password reset")
		}
	}
	if _, err := tokens.ValidateAccess(ctx, other.AccessToken); err != nil {
		t.Fatalf("another subject's session was revoked: %v", err)
	}
}

func TestMemoryStoreServesAccountAndAPIKeys(t *testing.T) {
	a := testapp.New(t, []spjwt.Option{spjwt.WithAccountSecurity(), spjwt.WithAPIKeys()}, withEnv(map[string]string{"SP_JWT_STORE": "memory", "APP_ENV": "testing"}))
	p := spjwt.From(a.Context())
	acc, err := p.Account()
	if err != nil {
		t.Fatal(err)
	}
	d, err := acc.Reset.CreateResetToken(a.Context(), account.Subject{Type: "user", ID: "1"}, "a@example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acc.Reset.ConsumeResetToken(a.Context(), d.Token); err != nil {
		t.Fatal(err)
	}
	keys, err := p.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	k, err := keys.Create(a.Context(), apikeysContext())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Validate(a.Context(), k.Plaintext, "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
}

type sentRecorder struct{ got []account.Dispatch }

func (s *sentRecorder) Send(_ context.Context, d account.Dispatch) error {
	s.got = append(s.got, d)
	return nil
}

func TestSendersFromTheOptionsDeliverTheTokens(t *testing.T) {
	reset, verify := &sentRecorder{}, &sentRecorder{}
	a := testapp.NewDB(t, testapp.SQLite, nil, spjwt.WithAccountSecurity(), spjwt.WithPasswordResetSender(reset), spjwt.WithEmailVerificationSender(verify))
	acc := a.Account(t)
	if _, err := acc.Reset.CreateResetToken(a.Context(), account.Subject{Type: "user", ID: "1"}, "a@example.test", nil); err != nil || len(reset.got) != 1 || len(verify.got) != 0 {
		t.Fatalf("reset sender: %d %d %v", len(reset.got), len(verify.got), err)
	}
	if _, err := acc.Verification.CreateVerificationToken(a.Context(), account.Subject{Type: "user", ID: "1"}, "a@example.test", nil); err != nil || len(verify.got) != 1 {
		t.Fatalf("verification sender: %d %v", len(verify.got), err)
	}
}

func TestAccountMigrationsUseThePHPNamesAndSchemaAndAreNoOpsOnAPHPDatabase(t *testing.T) {
	if migrations.AccountName != "2026_06_11_000003_create_sp_jwt_account_security_tables" || migrations.APIKeysName != "2026_06_11_000004_create_sp_jwt_api_keys_table" {
		t.Fatalf("migration names %q %q are not the PHP names", migrations.AccountName, migrations.APIKeysName)
	}
	a := testapp.NewDB(t, testapp.SQLite, nil)
	ctx := a.Context()
	want := map[string]struct {
		cols []string
		idx  []string
	}{
		"sp_jwt_email_verification_tokens": {
			[]string{"id", "user_type", "user_id", "email_hash", "email_masked", "token_hash", "hash_key_id", "metadata", "sent_at", "verified_at", "expires_at", "created_at", "updated_at"},
			[]string{"sp_jwt_email_verification_tokens_email_index", "sp_jwt_email_verification_tokens_hash_key_index", "sp_jwt_email_verification_tokens_sent_index", "sp_jwt_email_verification_tokens_verified_index", "sp_jwt_email_verification_tokens_expiry_index", "sp_jwt_email_verification_tokens_user_index"},
		},
		"sp_jwt_password_reset_tokens": {
			[]string{"id", "user_type", "user_id", "email_hash", "email_masked", "token_hash", "hash_key_id", "attempts", "max_attempts", "metadata", "sent_at", "used_at", "expires_at", "created_at", "updated_at"},
			[]string{"sp_jwt_password_reset_tokens_email_index", "sp_jwt_password_reset_tokens_hash_key_index", "sp_jwt_password_reset_tokens_sent_index", "sp_jwt_password_reset_tokens_used_index", "sp_jwt_password_reset_tokens_expiry_index", "sp_jwt_password_reset_tokens_user_index"},
		},
		"sp_jwt_api_keys": {
			[]string{"id", "owner_type", "owner_id", "created_by_type", "created_by_id", "name", "prefix", "environment", "public_id", "secret_hash", "hash_key_id", "key_preview", "scopes", "claims", "allowed_ips", "last_used_at", "revoked_at", "expires_at", "created_at", "updated_at"},
			[]string{"sp_jwt_api_keys_prefix_index", "sp_jwt_api_keys_public_id_unique", "sp_jwt_api_keys_hash_key_index", "sp_jwt_api_keys_last_used_index", "sp_jwt_api_keys_revoked_index", "sp_jwt_api_keys_expiry_index", "sp_jwt_api_keys_owner_index", "sp_jwt_api_keys_creator_index"},
		},
		"sp_jwt_mfa_challenges": {[]string{"id", "user_type", "user_id", "session_id", "context", "methods", "completed_at", "expires_at"}, []string{"sp_jwt_mfa_challenges_user_index"}},
		"sp_jwt_mfa_otp_codes":  {[]string{"id", "challenge_id", "channel", "destination_hash", "code_hash", "attempts", "max_attempts", "resend_count"}, []string{"sp_jwt_mfa_otp_codes_challenge_index"}},
	}
	for table, w := range want {
		if has, err := schema.HasTable(ctx, table); err != nil || !has {
			t.Fatalf("table %s is missing: %v", table, err)
		}
		if has, err := schema.HasColumns(ctx, table, w.cols...); err != nil || !has {
			t.Fatalf("table %s: columns are missing: %v", table, err)
		}
		for _, idx := range w.idx {
			if has, err := schema.HasIndex(ctx, table, idx); err != nil || !has {
				t.Fatalf("table %s: index %s is missing: %v", table, idx, err)
			}
		}
	}
	for _, name := range []string{migrations.AccountName, migrations.APIKeysName} {
		if n, err := db.Table("migrations").WhereEq("migration", name).Count(ctx); err != nil || n != 1 {
			t.Fatalf("the PHP migration row %s: %d, %v", name, n, err)
		}
	}
	// A PHP database already holds the tables (and rows): re-running the migrations changes nothing.
	if err := db.Table("sp_jwt_api_keys").Insert(ctx, db.Values{
		"id": "11111111-1111-4111-8111-111111111111", "owner_type": "company", "owner_id": "1", "name": "php", "prefix": "spak", "environment": "live",
		"public_id": "phpwrittenkey001", "secret_hash": "h", "key_preview": "p", "scopes": "[]", "claims": "[]",
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Table("sp_jwt_email_verification_tokens").Insert(ctx, db.Values{
		"id": "22222222-2222-4222-8222-222222222222", "user_type": "u", "user_id": 1, "email_hash": "h", "email_masked": "m", "token_hash": "t", "expires_at": "2026-01-01 00:05:00",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("migrations").WhereEq("migration", migrations.AccountName).Delete(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("migrations").WhereEq("migration", migrations.APIKeysName).Delete(ctx); err != nil {
		t.Fatal(err)
	}
	a.Command("migrate").AssertSuccessful()
	for _, table := range []string{"sp_jwt_api_keys", "sp_jwt_email_verification_tokens"} {
		if n, err := db.Table(table).Count(ctx); err != nil || n != 1 {
			t.Fatalf("%s rows after the re-run: %d, %v", table, n, err)
		}
	}
}

// PHP creates sp_jwt_mfa_challenges / sp_jwt_mfa_otp_codes in the account migration, Go's
// MFA migration creates them too when missing: whichever runs first, the other is a no-op.
func TestMFAChallengeTablesAreGuardedInBothMigrationOrders(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, nil)
	ctx := a.Context()
	account, mfa := migrations.Account("integer")[0], migrations.MFA("integer")[0]
	drop := func() {
		for _, stmt := range []string{"DROP TABLE IF EXISTS sp_jwt_mfa_otp_codes", "DROP TABLE IF EXISTS sp_jwt_mfa_challenges"} {
			if _, err := db.Exec(ctx, stmt); err != nil {
				t.Fatal(err)
			}
		}
	}
	has := func() bool {
		c, _ := schema.HasTable(ctx, "sp_jwt_mfa_challenges")
		o, _ := schema.HasTable(ctx, "sp_jwt_mfa_otp_codes")
		return c && o
	}
	for name, order := range map[string][]func(context.Context) error{
		"account then mfa": {account.Run, mfa.Run}, "mfa then account": {mfa.Run, account.Run},
		"account twice": {account.Run, account.Run}, "mfa twice": {mfa.Run, mfa.Run},
	} {
		drop()
		// the tables the account migration owns would exist after a first run; drop them too so each order starts clean
		for _, stmt := range []string{"DROP TABLE IF EXISTS sp_jwt_password_reset_tokens", "DROP TABLE IF EXISTS sp_jwt_email_verification_tokens"} {
			if _, err := db.Exec(ctx, stmt); err != nil {
				t.Fatal(err)
			}
		}
		for i, run := range order {
			if i == 1 {
				// a row written between the two runs must survive the second one
				if name == "account then mfa" || name == "account twice" {
					if err := db.Table("sp_jwt_mfa_challenges").Insert(ctx, db.Values{
						"id": "33333333-3333-4333-8333-333333333333", "user_type": "u", "user_id": 1, "session_id": "44444444-4444-4444-8444-444444444444",
						"context": "{}", "methods": "[]", "expires_at": "2026-01-01 00:05:00",
					}); err != nil {
						t.Fatalf("%s: %v", name, err)
					}
				}
			}
			if err := run(ctx); err != nil {
				t.Fatalf("%s: step %d: %v", name, i+1, err)
			}
		}
		if !has() {
			t.Fatalf("%s: the MFA challenge tables are missing", name)
		}
		if name == "account then mfa" || name == "account twice" {
			if n, err := db.Table("sp_jwt_mfa_challenges").Count(ctx); err != nil || n != 1 {
				t.Fatalf("%s: the second migration dropped or replaced a row: %d, %v", name, n, err)
			}
		}
	}
}

func apikeysContext() apikeys.Context {
	return apikeys.Context{OwnerType: "company", OwnerID: "7", Name: "ci", Scopes: []string{"records:read"}}
}

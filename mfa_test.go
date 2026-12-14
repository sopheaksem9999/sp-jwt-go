package spjwt_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/migrations"
	"github.com/sopheaksem9999/sp-jwt-go/modules/mfa"
	"github.com/sopheaksem9999/sp-jwt-go/totp"
)

const totpKey = "base64:6uesDkqWNsS2pqbI1JR0v+IkbQnO/MfooYdCeooAtgA=" // TEST-ONLY, the PHP fixture key

func TestTOTPKeyIsValidatedAtStartupNamingTheKey(t *testing.T) {
	on := map[string]string{"SP_JWT_TOTP_ENABLED": "true"}
	wantKey(t, start(with(on)), "SP_JWT_TOTP_ENCRYPTION_KEY") // missing
	for name, key := range map[string]string{
		"raw 31 bytes without the prefix": "0123456789abcdef0123456789abcde",
		"raw 33 bytes without the prefix": "0123456789abcdef0123456789abcdef0",
		"prefix but 16 bytes":             "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 16)),
		"prefix but 33 bytes":             "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 33)),
		"prefix but not base64":           "base64:@@@not base64@@@",
	} {
		env := with(on)
		env["SP_JWT_TOTP_ENCRYPTION_KEY"] = key
		err := start(env)
		wantKey(t, err, "SP_JWT_TOTP_ENCRYPTION_KEY")
		if strings.Contains(err.Error(), key) {
			t.Errorf("%s: the error repeats the key", name)
		}
	}
	env := with(on)
	env["SP_JWT_TOTP_ENCRYPTION_KEY"] = totpKey
	if err := start(env); err != nil {
		t.Fatalf("a valid key must start: %v", err)
	}
	// TOTP off: the key is not looked at
	if err := start(with(map[string]string{"SP_JWT_TOTP_ENCRYPTION_KEY": "garbage"})); err != nil {
		t.Fatal(err)
	}
}

// PHP's Encrypter also takes a raw 32-byte key (TotpFactorBroker.php:404-418), so Go
// accepts both shapes and nothing else.
func TestTOTPKeyMayBeRawThirtyTwoBytesLikePHP(t *testing.T) {
	const raw = "0123456789abcdef0123456789abcdef" // TEST-ONLY
	on := with(map[string]string{"SP_JWT_TOTP_ENABLED": "true", "SP_JWT_TOTP_ENCRYPTION_KEY": raw})
	if err := start(on); err != nil {
		t.Fatalf("a raw 32-byte key must start: %v", err)
	}
	// raw 32 bytes in the other shape: the same bytes, base64-encoded
	on["SP_JWT_TOTP_ENCRYPTION_KEY"] = "base64:" + base64.StdEncoding.EncodeToString([]byte(raw))
	if err := start(on); err != nil {
		t.Fatalf("the base64: shape of the same key: %v", err)
	}
	// a "base64:" prefix on a key that does not decode to 32 bytes stays refused even when the whole string is 32 chars long
	on["SP_JWT_TOTP_ENCRYPTION_KEY"] = "base64:!!!!!!!!!!!!!!!!!!!!!!!!!"
	wantKey(t, start(on), "SP_JWT_TOTP_ENCRYPTION_KEY")

	a := testapp.NewDB(t, testapp.SQLite, map[string]string{"SP_JWT_TOTP_ENABLED": "true", "SP_JWT_TOTP_ENCRYPTION_KEY": raw}, spjwt.WithMFA())
	svc := a.MFA(t)
	subj := mfa.Subject{Type: "App\\Models\\User", ID: "7", Account: "u7@example.test"}
	if _, err := svc.TOTP.Enrol(a.Context(), subj); err != nil {
		t.Fatal(err)
	}
	enc, err := db.Table("sp_jwt_totp_factors").Value[string](a.Context(), "secret_encrypted")
	if err != nil {
		t.Fatal(err)
	}
	other, err := crypt.New("base64:"+base64.StdEncoding.EncodeToString([]byte(raw)), crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := other.DecryptString(enc); err != nil || len(plain) < 16 {
		t.Fatalf("a secret sealed with the raw key does not open with its base64: twin: %v", err)
	}
}

func TestMFAIsOffUnlessEnabled(t *testing.T) {
	a := testapp.New(t, nil)
	if _, err := spjwt.From(a.Context()).MFA(); !errors.Is(err, spjwt.ErrMFADisabled) {
		t.Fatalf("MFA() = %v, want ErrMFADisabled", err)
	}
	for name, run := range map[string]func() *spjwt.Package{
		"WithMFA": func() *spjwt.Package {
			return spjwt.From(testapp.New(t, []spjwt.Option{spjwt.WithMFA()}).Context())
		},
		"env": func() *spjwt.Package {
			return spjwt.From(testapp.New(t, nil, withEnv(map[string]string{"SP_JWT_MFA_ENABLED": "true"})).Context())
		},
	} {
		svc, err := run().MFA()
		if err != nil || svc.Challenges == nil || svc.OTP == nil {
			t.Errorf("%s: %+v, %v", name, svc, err)
		}
		if svc != nil && svc.TOTP != nil {
			t.Errorf("%s: TOTP is on without SP_JWT_TOTP_ENABLED", name)
		}
	}
}

func TestMFAReadsTheSettings(t *testing.T) {
	a := testapp.New(t, []spjwt.Option{spjwt.WithMFA()}, withEnv(map[string]string{
		"SP_JWT_TOTP_ENABLED": "true", "SP_JWT_TOTP_ENCRYPTION_KEY": totpKey, "SP_JWT_TOTP_ISSUER": "Acme Corp",
		"SP_JWT_TOTP_DIGITS": "8", "SP_JWT_TOTP_PERIOD": "60", "SP_JWT_TOTP_RECOVERY_CODES": "4",
	}))
	svc, err := spjwt.From(a.Context()).MFA()
	if err != nil || svc.TOTP == nil {
		t.Fatalf("MFA() = %+v, %v", svc, err)
	}
	en, err := svc.TOTP.Enrol(a.Context(), mfa.Subject{Type: "App\\Models\\User", ID: "1", Account: "a@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(en.URI, "digits=8") || !strings.Contains(en.URI, "period=60") || !strings.Contains(en.URI, "issuer=Acme%20Corp") {
		t.Fatalf("uri %s", en.URI)
	}
	c := spjwt.From(a.Context()).Config()
	if c.TOTPWindow != 1 || c.TOTPMaxAttempts != 5 || c.TOTPLockoutMin != 15 || c.MFAChallengeTTLMin != 5 || c.OTPTTLMin != 5 || c.OTPDigits != 6 || c.OTPMaxAttempts != 5 {
		t.Fatalf("defaults: %+v", c)
	}
}

type mailer struct {
	mu   sync.Mutex
	code string
}

func (m *mailer) Send(_ context.Context, _, _, code string) error {
	m.mu.Lock()
	m.code = code
	m.mu.Unlock()
	return nil
}

// The whole module on a real database through the package: the migration made the
// tables, the sender is the host's, events reach the framework dispatcher.
func TestMFAEndToEndThroughThePackage(t *testing.T) {
	for _, kind := range testapp.Kinds {
		t.Run(string(kind), func(t *testing.T) {
			testapp.RequireKind(t, kind)
			m := &mailer{}
			a := testapp.NewDB(t, kind, map[string]string{
				"SP_JWT_TOTP_ENABLED": "true", "SP_JWT_TOTP_ENCRYPTION_KEY": totpKey, "SP_JWT_OTP_ENABLED": "true",
			}, spjwt.WithMFA(), spjwt.WithOTPSender(m))
			svc := a.MFA(t)
			subj := mfa.Subject{Type: "App\\Models\\User", ID: "7", Account: "u7@example.test"}
			ctx := a.Context()

			en, err := svc.TOTP.Enrol(ctx, subj)
			if err != nil {
				t.Fatal(err)
			}
			a.Events.AssertDispatchedTimes[events.TotpEnrolled](1)
			code, _ := totp.Code(en.Secret, totp.Step(time.Now().Unix(), 30), 6)
			if _, err := svc.TOTP.Confirm(ctx, subj, code); err != nil {
				t.Fatal(err)
			}
			a.Events.AssertDispatchedTimes[events.TotpConfirmed](1)

			ch, err := svc.Challenges.Create(ctx, subj, mfa.Context{Scopes: []string{"records:read"}})
			if err != nil || len(ch.Methods) != 2 {
				t.Fatalf("challenge = %+v, %v", ch, err)
			}
			d, err := svc.OTP.Create(ctx, ch, mfa.Destination{Channel: "email", Normalized: "u7@example.test", Masked: "u***@example.test"})
			if err != nil || m.code != d.Code {
				t.Fatalf("the host sender did not get the code: %v", err)
			}
			done, err := svc.OTP.Verify(ctx, ch.ID, d.Code)
			if err != nil || done.UserID != "7" {
				t.Fatalf("Verify = %+v, %v", done, err)
			}
			a.Events.AssertDispatchedTimes[events.MfaChallengeCompleted](1)
			a.Events.AssertDispatchedTimes[events.OtpCodeVerified](1)
		})
	}
}

func TestMFAUsesTheMemoryStoreWhenConfigured(t *testing.T) {
	a := testapp.New(t, []spjwt.Option{spjwt.WithMFA()}, withEnv(map[string]string{"SP_JWT_STORE": "memory", "APP_ENV": "local"}))
	svc, err := spjwt.From(a.Context()).MFA()
	if err != nil {
		t.Fatal(err)
	}
	ch, err := svc.Challenges.Create(a.Context(), mfa.Subject{Type: "T", ID: "1"}, mfa.Context{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Challenges.Resolve(a.Context(), ch.ID); err != nil {
		t.Fatal(err)
	}
}

// Re-running the migration against tables that already exist (a PHP database)
// changes nothing and loses no row.
func TestMFAMigrationIsANoOpOnExistingTables(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, nil)
	ctx := a.Context()
	if err := db.Table("sp_jwt_totp_factors").Insert(ctx, db.Values{
		"id": "11111111-1111-4111-8111-111111111111", "user_type": "T", "user_id": 1, "secret_encrypted": "x",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("migrations").WhereEq("migration", migrations.TotpName).Delete(ctx); err != nil {
		t.Fatal(err)
	}
	a.Command("migrate").AssertSuccessful()
	if n, err := db.Table("sp_jwt_totp_factors").Count(ctx); err != nil || n != 1 {
		t.Fatalf("rows after the re-run: %d, %v", n, err)
	}
	for _, name := range []string{"2026_11_30_000001_create_sp_jwt_totp_tables"} {
		if migrations.TotpName != name {
			t.Fatalf("migration name %q is not the PHP name", migrations.TotpName)
		}
	}
}

func withEnv(env map[string]string) laraveltest.Option { return laraveltest.Env(env) }

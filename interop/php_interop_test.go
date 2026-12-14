// Package interop_test pins both directions of the PHP interop that a cutover relies on. The
// PHP side is the contract owner itself (projects/sp-jwt-auth: its services, its SecretHasher,
// firebase/php-jwt, the Laravel Encrypter) driven by the scripts in testdata/php. Fixtures are
// committed (TEST-ONLY keys and data); the directions that need a PHP process are skipped,
// loudly, when php or the sp-jwt-auth vendor directory is missing.
package interop_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/account"
	"github.com/sopheaksem9999/sp-jwt-go/modules/external"
	"github.com/sopheaksem9999/sp-jwt-go/modules/mfa"
	"github.com/sopheaksem9999/sp-jwt-go/signing"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

const phpDir = "../testdata/php"

type flows struct {
	IAT               int64               `json:"iat"`
	AppKey            string              `json:"app_key"`
	AppCipher         string              `json:"app_cipher"`
	HashKey           string              `json:"hash_key"`
	TotpKey           string              `json:"totp_key"`
	UserType          string              `json:"user_type"`
	AccessJWT         string              `json:"access_jwt"`
	RefreshToken      string              `json:"refresh_token"`
	APIKey            string              `json:"api_key"`
	ResetToken        string              `json:"reset_token"`
	DeviceCredential  string              `json:"device_credential"`
	TotpRecoveryCodes []string            `json:"totp_recovery_codes"`
	TotpNextCode      string              `json:"totp_next_code"`
	TotpNextCodeTime  int64               `json:"totp_next_code_time"`
	Tables            map[string][]row    `json:"tables"`
	External          map[string]string   `json:"external"`
	_                 map[string][]string `json:"-"`
}

type row map[string]*string

func loadFlows(t *testing.T) flows {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(phpDir, "flows_fixture.json"))
	if err != nil {
		t.Fatalf("flows_fixture.json is missing (php testdata/php/generate_flows.php): %v", err)
	}
	var fx flows
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	return fx
}

func phpPublicPEM(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(phpDir, "fixtures.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		RS256 struct {
			PublicPEM string `json:"public_pem"`
		} `json:"rs256"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f.RS256.PublicPEM
}

// requirePHP finds the php binary and the contract owner's vendor directory.
func requirePHP(t *testing.T) string {
	t.Helper()
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("php is not installed: this direction was NOT run")
	}
	if _, err := os.Stat("../../sp-jwt-auth/vendor/autoload.php"); err != nil {
		t.Skip("projects/sp-jwt-auth/vendor is not installed (composer install): this direction was NOT run")
	}
	return php
}

func (fx flows) env(t *testing.T, extra map[string]string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	pub := filepath.Join(dir, "php-rs256.pub.pem")
	if err := os.WriteFile(pub, []byte(phpPublicPEM(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	env := testapp.WriteKeys(t, dir, "RS256", "go-rs256")
	env["SP_JWT_PREVIOUS_KIDS"] = "php-rs256"
	env["SP_JWT_PREVIOUS_KEY_PATHS"] = "php-rs256=" + pub
	env["SP_JWT_REFRESH_HASH_KEY"] = fx.HashKey
	env["SP_JWT_ISSUER"] = "https://api.example.com"
	env["SP_JWT_AUDIENCE"] = "https://app.example.com"
	env["APP_KEY"], env["APP_CIPHER"] = fx.AppKey, fx.AppCipher
	for k, v := range extra {
		env[k] = v
	}
	return env
}

// insert writes the rows exactly as PHP stored them (text timestamps and JSON, NULLs kept).
func insert(t *testing.T, a *testapp.DBApp, fx flows, tables ...string) {
	t.Helper()
	for _, table := range tables {
		for _, r := range fx.Tables[table] {
			vals := db.Values{}
			for k, v := range r {
				if v == nil {
					vals[k] = nil
				} else {
					vals[k] = *v
				}
			}
			if err := db.Table(table).Insert(a.Context(), vals); err != nil {
				t.Fatalf("%s: %v", table, err)
			}
		}
	}
}

// col reads one text column of the table's only row (optionally filtered by one column).
func col(t *testing.T, ctx context.Context, table, column string, filter ...string) string {
	t.Helper()
	q := db.Table(table)
	if len(filter) == 2 {
		q = q.WhereEq(filter[0], filter[1])
	}
	vals, err := q.Pluck[*string](ctx, column)
	if err != nil || len(vals) != 1 || vals[0] == nil {
		t.Fatalf("%s.%s: %v rows, err %v", table, column, len(vals), err)
	}
	return *vals[0]
}

func secretOf(credential string) string { return credential[strings.LastIndex(credential, ".")+1:] }

// PHP -> Go: a JWT minted by the PHP TokenService verifies, and the refresh token PHP issued rotates.
func TestGoVerifiesAPHPMintedJWTAndRotatesAPHPMintedRefreshToken(t *testing.T) {
	fx := loadFlows(t)
	a := testapp.NewDB(t, testapp.SQLite, fx.env(t, nil))
	a.TravelTo(time.Unix(fx.IAT+60, 0))
	insert(t, a, fx, "sp_jwt_access_tokens", "sp_jwt_refresh_tokens")
	svc, ctx := a.Service(t), a.Context()

	v, err := svc.ValidateAccess(ctx, fx.AccessJWT)
	if err != nil {
		t.Fatalf("a PHP-minted access JWT must validate: %v", err)
	}
	if v.Claims.Subject != "42" || v.Claims.Extra["tenant"] != "acme" || len(v.Claims.Scopes) != 1 || v.Claims.Scopes[0] != "records:read" {
		t.Fatalf("claims %+v", v.Claims)
	}
	next, err := svc.Rotate(ctx, fx.RefreshToken)
	if err != nil {
		t.Fatalf("a PHP-minted refresh token must rotate in Go: %v", err)
	}
	if nv, err := svc.ValidateAccess(ctx, next.AccessToken); err != nil || nv.Claims.Extra["tenant"] != "acme" {
		t.Fatalf("the rotated pair continues the PHP session: %+v %v", nv, err)
	}
	if _, err := svc.Rotate(ctx, fx.RefreshToken); err == nil {
		t.Fatal("a rotated PHP refresh token must not rotate twice")
	}
}

// PHP -> Go: API key, password reset token and device credential hashed by the PHP SecretHasher.
func TestGoVerifiesPHPHashedAPIKeyResetTokenAndDeviceCredential(t *testing.T) {
	fx := loadFlows(t)
	a := testapp.NewDB(t, testapp.SQLite, fx.env(t, map[string]string{
		"SP_JWT_API_KEYS_ENABLED": "true", "SP_JWT_PASSWORD_RESET_ENABLED": "true", "SP_JWT_DEVICES_ENABLED": "true",
	}))
	a.TravelTo(time.Unix(fx.IAT+60, 0))
	insert(t, a, fx, "sp_jwt_access_tokens", "sp_jwt_refresh_tokens", "sp_jwt_api_keys", "sp_jwt_password_reset_tokens", "sp_jwt_devices")
	ctx := a.Context()

	// Also open question (b): the PHP key was created with max_ttl_days=0 (expires_at NULL) and still validates.
	if n, _ := db.Table("sp_jwt_api_keys").WhereNull("expires_at").Count(ctx); n != 1 {
		t.Fatal("the fixture must hold a never-expiring PHP key")
	}
	p, err := a.APIKeys(t).Validate(ctx, fx.APIKey, "")
	if err != nil {
		t.Fatalf("a PHP-hashed API key must validate: %v", err)
	}
	if p.OwnerType != "company" || p.OwnerID != "7" || p.ExpiresAt != nil || !p.Can("records:read") {
		t.Fatalf("principal %+v", p)
	}
	if _, err := a.APIKeys(t).Validate(ctx, fx.APIKey[:len(fx.APIKey)-1]+"0", ""); err == nil {
		t.Fatal("a wrong secret must not validate")
	}

	res, err := a.Account(t).Reset.VerifyResetToken(ctx, fx.ResetToken)
	if err != nil || res == nil {
		t.Fatalf("a PHP-hashed reset token must verify: %v", err)
	}
	if _, err := a.Account(t).Reset.VerifyResetToken(ctx, fx.ResetToken[:len(fx.ResetToken)-1]+"0"); err == nil {
		t.Fatal("a wrong reset secret must not verify")
	}
	if _, err := a.Account(t).Reset.ConsumeResetToken(ctx, fx.ResetToken); err != nil {
		t.Fatalf("consume: %v", err)
	}

	proof, err := a.Devices(t).Authenticate(ctx, fx.DeviceCredential, nil)
	if err != nil || proof == nil {
		t.Fatalf("a PHP-hashed device credential must authenticate: %v", err)
	}
	if _, err := a.Devices(t).Authenticate(ctx, fx.DeviceCredential[:len(fx.DeviceCredential)-1]+"0", nil); err == nil {
		t.Fatal("a wrong device secret must not authenticate")
	}
}

// PHP -> Go: a TOTP secret encrypted by the Laravel Encrypter (aes-256-gcm, its own key) and the recovery
// codes hashed by PHP, created through the real PHP TotpFactorBroker.
func TestGoDecryptsAPHPEncryptedTOTPSecretAndAcceptsItsCodes(t *testing.T) {
	fx := loadFlows(t)
	a := testapp.NewDB(t, testapp.SQLite, fx.env(t, map[string]string{
		"SP_JWT_MFA_ENABLED": "true", "SP_JWT_TOTP_ENABLED": "true", "SP_JWT_TOTP_ENCRYPTION_KEY": fx.TotpKey,
	}))
	insert(t, a, fx, "sp_jwt_totp_factors", "sp_jwt_totp_recovery_codes")
	a.TravelTo(time.Unix(fx.TotpNextCodeTime, 0))
	svc, ctx := a.MFA(t), a.Context()
	who := mfa.Subject{Type: fx.UserType, ID: "42", Account: "user@example.com"}
	if has, err := svc.TOTP.HasConfirmedFactor(ctx, who); err != nil || !has {
		t.Fatalf("the PHP factor is not seen as confirmed: %v %v", has, err)
	}
	ch, err := svc.Challenges.Create(ctx, who, mfa.Context{Scopes: []string{"records:read"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.TOTP.VerifyTOTP(ctx, ch.ID, fx.TotpNextCode); err != nil {
		t.Fatalf("the PHP-generated code must verify against the PHP-encrypted secret: %v", err)
	}
	ch2, _ := svc.Challenges.Create(ctx, who, mfa.Context{Scopes: []string{"records:read"}})
	if _, err := svc.TOTP.VerifyRecoveryCode(ctx, ch2.ID, fx.TotpRecoveryCodes[0]); err != nil {
		t.Fatalf("a PHP-hashed recovery code must verify: %v", err)
	}
}

// Go -> PHP: php-jwt (the library behind sp-jwt-auth) verifies a Go-minted JWT against Go's JWKS, and PHP's own
// SecretHasher accepts every secret Go hashed (refresh token, API key, reset token, device credential).
func TestPHPVerifiesAGoMintedJWTAndGoHashedSecrets(t *testing.T) {
	php := requirePHP(t)
	fx := loadFlows(t)
	a := testapp.NewDB(t, testapp.SQLite, fx.env(t, map[string]string{
		"SP_JWT_API_KEYS_ENABLED": "true", "SP_JWT_PASSWORD_RESET_ENABLED": "true", "SP_JWT_DEVICES_ENABLED": "true",
		"SP_JWT_HASH_KEY_ID": "default",
	}))
	ctx := a.Context()
	pair, err := a.Service(t).Issue(ctx, token.IssueRequest{UserType: "App\\Models\\User", UserID: "42", Scopes: []string{"records:read"}})
	if err != nil {
		t.Fatal(err)
	}

	// JWT
	repo, err := spjwt.From(ctx).Keys()
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := signing.FormatJWKS(repo.PublicKeys(false))
	if err != nil {
		t.Fatal(err)
	}
	jwksPath := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(jwksPath, jwks, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(php, filepath.Join(phpDir, "verify.php"), pair.AccessToken, jwksPath, itoa(time.Now().Unix())).CombinedOutput()
	if err != nil || !strings.Contains(string(out), `"sub":"42"`) {
		t.Fatalf("php-jwt rejected the Go JWT: %v\n%s", err, out)
	}

	// hashed secrets
	type hashed struct{ name, secret, hash, keyID string }
	var cases []hashed
	cases = append(cases, hashed{"refresh token", secretOf(pair.RefreshToken), col(t, ctx, "sp_jwt_refresh_tokens", "secret_hash"), col(t, ctx, "sp_jwt_refresh_tokens", "hash_key_id")})

	created, err := a.APIKeys(t).Create(ctx, apiKeyContext())
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, hashed{"api key", secretOf(created.Plaintext), col(t, ctx, "sp_jwt_api_keys", "secret_hash"), col(t, ctx, "sp_jwt_api_keys", "hash_key_id")})

	dispatch, err := a.Account(t).Reset.CreateResetToken(ctx, account.Subject{Type: "App\\Models\\User", ID: "42"}, "User@Example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, hashed{"reset token", secretOf(dispatch.Token), col(t, ctx, "sp_jwt_password_reset_tokens", "token_hash"), col(t, ctx, "sp_jwt_password_reset_tokens", "hash_key_id")})

	reg, err := a.Devices(t).Register(ctx, deviceRegistration())
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, hashed{"device credential", secretOf(reg.Credential), col(t, ctx, "sp_jwt_devices", "secret_hash"), col(t, ctx, "sp_jwt_devices", "hash_key_id")})

	for _, c := range cases {
		if err := exec.Command(php, filepath.Join(phpDir, "verify_hash.php"), c.secret, c.hash, c.keyID).Run(); err != nil {
			t.Errorf("PHP's SecretHasher rejected the Go-hashed %s: %v", c.name, err)
		}
		if err := exec.Command(php, filepath.Join(phpDir, "verify_hash.php"), c.secret+"0", c.hash, c.keyID).Run(); err == nil {
			t.Errorf("PHP's SecretHasher accepted a wrong %s secret", c.name)
		}
	}
}

// Go -> PHP and PHP -> Go: external identity provider tokens (Crypt::encryptString with APP_KEY).
func TestExternalIdentityProviderTokensInteroperateBothWays(t *testing.T) {
	fx := loadFlows(t)
	a := testapp.NewDB(t, testapp.SQLite, fx.env(t, map[string]string{
		"SP_JWT_EXTERNAL_IDENTITIES_ENABLED": "true", "SP_JWT_EXTERNAL_STORE_PROVIDER_TOKENS": "true",
	}))
	svc, ctx := a.External(t), a.Context()

	// PHP -> Go
	insert(t, a, fx, "sp_jwt_external_identities")
	got, err := svc.Find(ctx, fx.External["provider"], fx.External["provider_user_id"])
	if err != nil || got == nil || got.ProviderTokens["access_token"] != fx.External["access_token"] {
		t.Fatalf("Go must read the PHP-encrypted tokens: %+v %v", got, err)
	}

	// Go -> PHP
	php := requirePHP(t)
	if _, err := svc.Store(ctx, external.Identity{
		Provider: "google", ProviderUserID: "g-9", Email: "g@example.test",
		ProviderTokens: map[string]any{"access_token": "ya29.go-written", "scope": []string{"a", "b"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	column := col(t, ctx, "sp_jwt_external_identities", "provider_tokens", "provider", "google")
	out, err := exec.Command(php, filepath.Join(phpDir, "decrypt_external.php"), column).Output()
	if err != nil {
		t.Fatalf("PHP could not decrypt the Go-written column: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(out, &decoded); err != nil || decoded["access_token"] != "ya29.go-written" {
		t.Fatalf("PHP read %q (%v)", out, err)
	}
}

package spjwt_test

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"go.laravel.com"
	"go.laravel.com/config"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/envelope"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
)

const secret = "SECRETVALUE0123456789SECRETVALUE0123456789"

func start(env map[string]string, opts ...spjwt.Option) error {
	_, err := laravel.New(laravel.Options{Env: config.NewEnv(env), Packages: []laravel.Package{spjwt.New(opts...)}})
	return err
}

func with(over map[string]string) map[string]string {
	m := testapp.Env()
	for k, v := range over {
		if v == "" {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return m
}

func wantKey(t *testing.T, err error, key string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), key) {
		t.Fatalf("want an error naming %s, got %v", key, err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "0123456789abcdef0123456789abcdef") {
		t.Fatalf("error leaks a value: %v", err)
	}
}

func TestDefaultsAreValidForTheMinimalEnv(t *testing.T) {
	if err := start(testapp.Env()); err != nil {
		t.Fatal(err)
	}
}

func TestMissingActiveKidStopsStartupNamingTheKey(t *testing.T) {
	err := start(with(map[string]string{"SP_JWT_ACTIVE_KID": "", "SP_JWT_PRIVATE_KEY": secret}))
	wantKey(t, err, "SP_JWT_ACTIVE_KID")
}

func TestShortHashKeyStopsStartup(t *testing.T) {
	wantKey(t, start(with(map[string]string{"SP_JWT_REFRESH_HASH_KEY": "short-" + secret[:4]})), "SP_JWT_REFRESH_HASH_KEY")
}

func TestUnregisteredEnvelopeNameStopsStartup(t *testing.T) {
	env := with(map[string]string{"SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE": "acme"})
	wantKey(t, start(env), "SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE")
	if err := start(env, spjwt.WithEnvelope("acme", acme{})); err != nil {
		t.Fatalf("registered name must start: %v", err)
	}
}

type acme struct{}

func (acme) Wrap(p map[string]any) map[string]any { return p }

var _ envelope.Envelope = acme{}

func TestSameSiteNoneWithoutSecureStopsStartup(t *testing.T) {
	env := with(map[string]string{"SP_JWT_REFRESH_COOKIE_SAME_SITE": "none", "SP_JWT_REFRESH_COOKIE_SECURE": "false"})
	wantKey(t, start(env), "SP_JWT_REFRESH_COOKIE_SECURE")
	env["SP_JWT_REFRESH_COOKIE_SECURE"] = "true"
	if err := start(env); err != nil {
		t.Fatal(err)
	}
}

func TestFFOTPTestModeOutsideLocalStopsStartup(t *testing.T) {
	env := with(map[string]string{"SP_JWT_FFOTP_TEST_MODE": "true", "APP_ENV": "production"})
	wantKey(t, start(env), "SP_JWT_FFOTP_TEST_MODE")
	env["APP_ENV"] = "local"
	if err := start(env); err != nil {
		t.Fatal(err)
	}
}

func TestMemoryStoreRefusedOutsideLocal(t *testing.T) {
	env := with(map[string]string{"SP_JWT_STORE": "memory", "APP_ENV": "production"})
	wantKey(t, start(env), "SP_JWT_STORE")
}

func TestKeysAndValidateCommandsRunUnconfigured(t *testing.T) {
	if err := start(map[string]string{}); err == nil {
		t.Fatal("empty env must fail strict checks")
	}
	for _, cmd := range []string{"sp-jwt:keys", "sp-jwt:validate", "sp-jwt-auth:keys", "sp-jwt-auth:validate"} {
		restore := spjwt.SetArgs(cmd, "--flag")
		err := start(map[string]string{})
		restore()
		if err != nil {
			t.Fatalf("%s must skip strict checks: %v", cmd, err)
		}
	}
	restore := spjwt.SetArgs("migrate")
	defer restore()
	if err := start(map[string]string{}); err == nil {
		t.Fatal("other commands stay strict")
	}
}

func TestRegisterIsIdempotent(t *testing.T) {
	pkg := spjwt.New(spjwt.WithEnvelope("acme", acme{}))
	for range 2 {
		_, err := laravel.New(laravel.Options{Env: config.NewEnv(testapp.Env()), Packages: []laravel.Package{pkg}})
		if err != nil {
			t.Fatal(err)
		}
		if !pkg.Envelopes().Has("acme") || pkg.Config().ActiveKID != "test-kid" {
			t.Fatalf("state after register: %v", pkg.Config())
		}
	}
}

func TestConfigNeverPrintsSecrets(t *testing.T) {
	cfg := spjwt.ReadConfig(config.NewEnv(with(map[string]string{"SP_JWT_REFRESH_HASH_KEY": secret, "SP_JWT_PRIVATE_KEY": secret})))
	for _, s := range []string{cfg.String(), strings.TrimSpace(fmt.Sprintf("%v %+v %#v", cfg, cfg, cfg))} {
		if strings.Contains(s, secret) {
			t.Fatalf("config printed a secret: %s", s)
		}
	}
}

func TestClockSkewIsNotCapped(t *testing.T) {
	c := spjwt.ReadConfig(config.NewEnv(map[string]string{"SP_JWT_CLOCK_SKEW_SECONDS": "900"}))
	if c.ClockSkewSecs != 900 {
		t.Fatalf("skew %d", c.ClockSkewSecs)
	}
	c = spjwt.ReadConfig(config.NewEnv(map[string]string{"SP_JWT_CLOCK_SKEW_SECONDS": "-5"}))
	if c.ClockSkewSecs != 0 {
		t.Fatalf("negative skew %d", c.ClockSkewSecs)
	}
}

func TestFailClosedDefaults(t *testing.T) {
	c := spjwt.ReadConfig(config.NewEnv(nil))
	if !c.RefreshCookieSecure || !c.CSRFEnabled || c.FFOTPTestMode || c.TokenEndpointsEnabled || c.OTPEnabled ||
		c.TOTPEnabled || c.FFOTPEnabled || c.SchedulePrune || !c.JWKSEnabled || c.Store != "database" ||
		c.TokenEndpointsEnvelope != "raw" || c.RefreshCookieSameSite != "strict" {
		t.Fatalf("defaults drifted: %v", c)
	}
}

func TestTestAppBuildsWithThePackageInstalled(t *testing.T) {
	client := testapp.New(t, nil)
	if spjwt.From(client.Context()) == nil {
		t.Fatal("package not registered as a service")
	}
}

func TestNoSpAPIGoImport(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "./...").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "sp-api-go") {
		t.Fatal("sp-api-go is in the dependency graph")
	}
}

func TestSessionAndNewDeviceSettingsAreOffByDefaultWithPHPNames(t *testing.T) {
	c := spjwt.ReadConfig(config.NewEnv(nil))
	if c.SessionRoutesEnabled || c.NewDeviceEvent || c.SessionRoutesPrefix != "auth/sessions" {
		t.Fatalf("defaults: %+v", c)
	}
	c = spjwt.ReadConfig(config.NewEnv(map[string]string{
		"SP_JWT_SESSION_ROUTES_ENABLED": "true", "SP_JWT_NEW_DEVICE_EVENT": "true", "SP_JWT_SESSION_ROUTES_PREFIX": "/me/sessions/",
	}))
	if !c.SessionRoutesEnabled || !c.NewDeviceEvent || c.SessionRoutesPrefix != "me/sessions" {
		t.Fatalf("read: %+v", c)
	}
}

func TestDeviceSettingsAreOffByDefaultWithPHPNamesAndDefaults(t *testing.T) {
	c := spjwt.ReadConfig(config.NewEnv(nil))
	if c.DevicesEnabled || c.DevicesPrefix != "auth" || c.DevicesRateLimit != 10 || c.DevicesAttestationReq || c.DevicesAttestOnAuth || c.DevicesPruneDays != 180 {
		t.Fatalf("defaults: %+v", c)
	}
	if fmt.Sprint(c.DevicesPlatforms) != "[web ios android desktop]" || fmt.Sprint(c.DevicesDefaultScopes) != "[device]" {
		t.Fatalf("lists: %v %v", c.DevicesPlatforms, c.DevicesDefaultScopes)
	}
	c = spjwt.ReadConfig(config.NewEnv(map[string]string{
		"SP_JWT_DEVICES_ENABLED": "true", "SP_JWT_DEVICES_ROUTE_PREFIX": "/api/v1/", "SP_JWT_DEVICES_RATE_LIMIT": "0",
		"SP_JWT_DEVICES_ATTESTATION_REQUIRED": "true", "SP_JWT_DEVICES_PRUNE_INACTIVE_DAYS": "-4",
		"SP_JWT_DEVICES_PLATFORMS": "web, ios", "SP_JWT_DEVICES_DEFAULT_SCOPES": "device,sync",
	}))
	if !c.DevicesEnabled || c.DevicesPrefix != "api/v1" || c.DevicesRateLimit != 1 || !c.DevicesAttestationReq || c.DevicesPruneDays != 1 {
		t.Fatalf("read: %+v", c)
	}
	if fmt.Sprint(c.DevicesPlatforms) != "[web ios]" || fmt.Sprint(c.DevicesDefaultScopes) != "[device sync]" {
		t.Fatalf("lists: %v %v", c.DevicesPlatforms, c.DevicesDefaultScopes)
	}
}

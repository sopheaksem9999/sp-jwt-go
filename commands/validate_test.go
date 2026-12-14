package commands_test

import (
	"context"
	"strings"
	"testing"

	"go.laravel.com/laraveltest"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/internal/args"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/devices"
)

func validEnv(t *testing.T) map[string]string {
	t.Helper()
	return testapp.WriteKeys(t, t.TempDir(), "ES256", "validate-kid")
}

func TestValidateSucceedsOnAValidSetupUnderBothNames(t *testing.T) {
	for _, name := range []string{"sp-jwt:validate", "sp-jwt-auth:validate"} {
		c := testapp.New(t, nil, laraveltest.Env(validEnv(t)))
		c.Command(name).AssertSuccessful().AssertOutputContains("looks valid")
	}
}

func TestValidateExitsOneAndNamesTheKeyOnErrorsNeverPrintingValues(t *testing.T) {
	env := validEnv(t)
	env["SP_JWT_REFRESH_HASH_KEY"] = "short-secret-value"
	env["SP_JWT_REFRESH_TRANSPORT"] = "carrier-pigeon"
	defer args.Set("sp-jwt:validate")()
	c := testapp.New(t, nil, laraveltest.Env(env))
	res := c.Command("sp-jwt:validate").AssertFailed()
	out := res.Stdout + res.Stderr
	for _, want := range []string{"SP_JWT_REFRESH_HASH_KEY", "SP_JWT_REFRESH_TRANSPORT"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %s:\n%s", want, out)
		}
	}
	for _, leak := range []string{"short-secret-value", "carrier-pigeon"} {
		if strings.Contains(out, leak) {
			t.Fatalf("output leaks a configured value %q:\n%s", leak, out)
		}
	}
}

func TestValidateWorksWhollyUnconfiguredAndReportsEveryMissingSetting(t *testing.T) {
	defer args.Set("sp-jwt:validate")()
	env := map[string]string{"SP_JWT_ACTIVE_KID": "", "SP_JWT_PRIVATE_KEY_PATH": "", "SP_JWT_REFRESH_HASH_KEY": ""}
	c := testapp.New(t, nil, laraveltest.Env(env))
	res := c.Command("sp-jwt:validate").AssertFailed()
	out := res.Stdout + res.Stderr
	for _, want := range []string{"SP_JWT_ACTIVE_KID", "SP_JWT_REFRESH_HASH_KEY"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s in:\n%s", want, out)
		}
	}
}

func TestValidateWarningsAloneExitZero(t *testing.T) {
	env := validEnv(t)
	env["SP_JWT_CLOCK_SKEW_SECONDS"] = "600"
	env["SP_JWT_REFRESH_CSRF_ENABLED"] = "false"
	env["SP_JWT_REFRESH_TRANSPORT"] = "cookie"
	c := testapp.New(t, nil, laraveltest.Env(env))
	res := c.Command("sp-jwt:validate").AssertSuccessful()
	out := res.Stdout + res.Stderr
	if !strings.Contains(out, "SP_JWT_CLOCK_SKEW_SECONDS") || !strings.Contains(out, "SP_JWT_REFRESH_CSRF_ENABLED") {
		t.Fatalf("expected warnings, got:\n%s", out)
	}
}

func TestValidateReportsUnreadableKeysWithoutThePath(t *testing.T) {
	env := validEnv(t)
	env["SP_JWT_PRIVATE_KEY_PATH"] = "/nonexistent/secret-dir/private.pem"
	env["SP_JWT_PUBLIC_KEY_PATH"] = ""
	c := testapp.New(t, nil, laraveltest.Env(env))
	res := c.Command("sp-jwt:validate").AssertFailed()
	out := res.Stdout + res.Stderr
	if !strings.Contains(out, "SP_JWT_PRIVATE_KEY_PATH") || strings.Contains(out, "secret-dir") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestValidateJSONReport(t *testing.T) {
	c := testapp.New(t, nil, laraveltest.Env(validEnv(t)))
	res := c.Command("sp-jwt:validate --json").AssertSuccessful()
	if !strings.Contains(res.Stdout, `"status": "ok"`) || !strings.Contains(res.Stdout, `"errors": []`) {
		t.Fatalf("json: %s", res.Stdout)
	}
	env := validEnv(t)
	env["SP_JWT_REFRESH_HASH_KEY"] = "x"
	defer args.Set("sp-jwt:validate")()
	bad := testapp.New(t, nil, laraveltest.Env(env)).Command("sp-jwt:validate --json").AssertFailed()
	if !strings.Contains(bad.Stdout, `"status": "error"`) {
		t.Fatalf("json: %s", bad.Stdout)
	}
}

func TestValidateWarnsAboutRiskySettings(t *testing.T) {
	env := validEnv(t)
	env["SP_JWT_STORE"] = "memory"
	env["APP_ENV"] = "local"
	env["SP_JWT_REFRESH_COOKIE_SAME_SITE"] = "none"
	env["SP_JWT_REFRESH_TRANSPORT"] = "cookie"
	c := testapp.New(t, nil, laraveltest.Env(env))
	res := c.Command("sp-jwt:validate").AssertSuccessful()
	out := res.Stdout + res.Stderr
	if !strings.Contains(out, "SP_JWT_STORE") || !strings.Contains(out, "SP_JWT_REFRESH_COOKIE_SAME_SITE") {
		t.Fatalf("warnings missing:\n%s", out)
	}
}

func TestValidateReportsRequiredAttestationWithoutAVerifier(t *testing.T) {
	env := validEnv(t)
	env["SP_JWT_DEVICES_ENABLED"] = "true"
	env["SP_JWT_DEVICES_ATTESTATION_REQUIRED"] = "true"
	for name, opts := range map[string][]spjwt.Option{"no option": nil, "nil verifier": {spjwt.WithDevices(spjwt.WithAttestation(nil))}} {
		c := testapp.New(t, opts, laraveltest.Env(env))
		res := c.Command("sp-jwt:validate").AssertFailed()
		if out := res.Stdout + res.Stderr; !strings.Contains(out, "SP_JWT_DEVICES_ATTESTATION_REQUIRED") {
			t.Fatalf("%s: %s", name, out)
		}
	}
	verifier := devices.VerifierFunc(func(context.Context, devices.AttestationRequest) (bool, error) { return true, nil })
	c := testapp.New(t, []spjwt.Option{spjwt.WithDevices(spjwt.WithAttestation(verifier))}, laraveltest.Env(env))
	c.Command("sp-jwt:validate").AssertSuccessful()
	// and the check is only about the module being on
	env["SP_JWT_DEVICES_ENABLED"] = "false"
	testapp.New(t, nil, laraveltest.Env(env)).Command("sp-jwt:validate").AssertSuccessful()
}

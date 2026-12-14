package spjwt_test

import (
	"strings"
	"testing"

	"go.laravel.com/laraveltest"

	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
)

// Open question (b): a PHP host that set SP_JWT_API_KEY_MAX_TTL_DAYS=0 (no cap; PHP then creates keys
// that never expire) must still start under Go. Creation stays refused (fail closed) and validate warns.
func TestAPHPConfiguredNoCapHostStartsAndValidateWarns(t *testing.T) {
	env := map[string]string{"SP_JWT_API_KEYS_ENABLED": "true", "SP_JWT_API_KEY_MAX_TTL_DAYS": "0"}
	if err := start(with(env)); err != nil {
		t.Fatalf("a PHP-configured host must not be stopped at startup: %v", err)
	}
	e := validEnv(t)
	for k, v := range env {
		e[k] = v
	}
	c := testapp.New(t, nil, laraveltest.Env(e))
	res := c.Command("sp-jwt:validate")
	out := res.Stdout + res.Stderr
	if res.Code != 0 {
		t.Fatalf("a warning alone exits 0, got %d:\n%s", res.Code, out)
	}
	if !strings.Contains(out, "SP_JWT_API_KEY_ALLOW_NEVER_EXPIRES") {
		t.Fatalf("validate must warn that new keys will be refused:\n%s", out)
	}
	e["SP_JWT_API_KEY_ALLOW_NEVER_EXPIRES"] = "true"
	ok := testapp.New(t, nil, laraveltest.Env(e)).Command("sp-jwt:validate")
	if strings.Contains(ok.Stdout+ok.Stderr, "SP_JWT_API_KEY_ALLOW_NEVER_EXPIRES") {
		t.Fatal("no warning once never-expiring keys are allowed")
	}
}

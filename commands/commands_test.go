package commands_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.laravel.com/laraveltest"

	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/signing"
)

func app(t *testing.T) *laraveltest.Client {
	t.Helper()
	t.Chdir(t.TempDir())
	return testapp.New(t, nil)
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func TestKeysGenerateWritesPrivateAndPublicFilesWith0600(t *testing.T) {
	c := app(t)
	res := c.Command("sp-jwt:keys --generate --kid=2026-12-abc --algorithm=ES256").AssertSuccessful()
	for _, f := range []string{"storage/jwt-private-2026-12-abc.key", "storage/jwt-public-2026-12-abc.key"} {
		if m := mode(t, f); m != 0o600 {
			t.Fatalf("%s mode %o, want 0600", f, m)
		}
	}
	priv, _ := os.ReadFile("storage/jwt-private-2026-12-abc.key")
	if strings.Contains(res.Stdout+res.Stderr, "PRIVATE KEY") || strings.Contains(res.Stdout+res.Stderr, string(priv[30:60])) {
		t.Fatal("the private key was printed")
	}
	res.AssertOutputContains("SP_JWT_ACTIVE_KID=2026-12-abc")
	res.AssertOutputContains("SP_JWT_PRIVATE_KEY_PATH=storage/jwt-private-2026-12-abc.key")

	// the files form a usable pair for the configured algorithm
	pub, _ := os.ReadFile("storage/jwt-public-2026-12-abc.key")
	if _, err := signing.NewRepository(signing.Options{Algorithm: "ES256", ActiveKID: "k", Entries: []signing.Entry{{KID: "k", PrivatePEM: priv, PublicPEM: pub}}}); err != nil {
		t.Fatal(err)
	}
}

func TestKeysGenerateUsesPemExtensionAndPathOptions(t *testing.T) {
	c := app(t)
	c.Command("sp-jwt:keys --generate --kid=k1 --algorithm=EdDSA --pem --path=keys/dev").AssertSuccessful()
	if mode(t, "keys/dev/jwt-private-k1.pem") != 0o600 {
		t.Fatal("bad mode")
	}
}

func TestKeysRefusesToOverwriteExistingFiles(t *testing.T) {
	c := app(t)
	c.Command("sp-jwt:keys --generate --kid=k1 --algorithm=ES256").AssertSuccessful()
	before, _ := os.ReadFile("storage/jwt-private-k1.key")

	c.Command("sp-jwt:keys --generate --kid=k1 --algorithm=ES256").AssertFailed()
	after, _ := os.ReadFile("storage/jwt-private-k1.key")
	if string(before) != string(after) {
		t.Fatal("existing key file was overwritten")
	}
	// even when only the public half exists, nothing is written
	if err := os.Remove("storage/jwt-private-k1.key"); err != nil {
		t.Fatal(err)
	}
	c.Command("sp-jwt:keys --generate --kid=k1 --algorithm=ES256").AssertFailed()
	if _, err := os.Stat("storage/jwt-private-k1.key"); err == nil {
		t.Fatal("private file created next to an existing public file")
	}
}

func TestKeysForceReplacesWith0600(t *testing.T) {
	c := app(t)
	c.Command("sp-jwt:keys --generate --kid=k1 --algorithm=ES256").AssertSuccessful()
	before, _ := os.ReadFile("storage/jwt-private-k1.key")
	c.Command("sp-jwt:keys --generate --kid=k1 --algorithm=ES256 --force").AssertSuccessful()
	after, _ := os.ReadFile("storage/jwt-private-k1.key")
	if string(before) == string(after) {
		t.Fatal("--force did not replace the key")
	}
	if mode(t, "storage/jwt-private-k1.key") != 0o600 {
		t.Fatal("bad mode after --force")
	}
}

func TestKeysRejectsUnsafePathsAndKids(t *testing.T) {
	c := app(t)
	c.Command("sp-jwt:keys --generate --kid=k1 --path=../outside").AssertFailed()
	c.Command("sp-jwt:keys --generate --kid=k1 --path=/tmp/abs").AssertFailed()
	c.Command("sp-jwt:keys --generate --kid=../evil").AssertFailed()
	if _, err := os.Stat("../outside"); err == nil {
		t.Fatal("wrote outside the project")
	}
}

func TestKeysRotateRetireRevokeAndNoAction(t *testing.T) {
	c := app(t)
	c.Command("sp-jwt:keys --rotate --kid=new1 --algorithm=ES256").AssertSuccessful().
		AssertOutputContains("SP_JWT_ACTIVE_KID=new1").
		AssertOutputContains("SP_JWT_PREVIOUS_KIDS=")
	c.Command("sp-jwt:keys --retire --kid=old1").AssertSuccessful().AssertOutputContains("SP_JWT_PREVIOUS_KIDS")
	c.Command("sp-jwt:keys --revoke --kid=old1").AssertSuccessful().AssertOutputContains("SP_JWT_COMPROMISED_KIDS")
	c.Command("sp-jwt:keys --retire").AssertFailed() // --kid required
	c.Command("sp-jwt:keys").AssertFailed()
}

func TestPHPCommandNamesAreAliases(t *testing.T) {
	c := app(t)
	c.Command("sp-jwt-auth:keys --generate --kid=alias1 --algorithm=ES256").AssertSuccessful()
	if _, err := os.Stat("storage/jwt-private-alias1.key"); err != nil {
		t.Fatal(err)
	}
	c.Command("sp-jwt-auth:jwks").AssertFailed() // test app has no key at its configured path: fails, never panics
}

func TestJWKSCommandPrintsWritesAndFiltersActiveOnly(t *testing.T) {
	dir := t.TempDir()
	env := testapp.WriteKeys(t, dir, "ES256", "act")
	_, prev, _ := signing.GenerateKeyPair(signing.ES256)
	prevPath := filepath.Join(dir, "prev.pem")
	_ = os.WriteFile(prevPath, prev, 0o600)
	env["SP_JWT_PREVIOUS_KIDS"] = "prev"
	env["SP_JWT_PREVIOUS_KEY_PATHS"] = "prev=" + prevPath
	t.Chdir(t.TempDir())
	c := testapp.New(t, nil, laraveltest.Env(env))

	c.Command("sp-jwt:jwks").AssertSuccessful().AssertOutputContains(`"kid":"act"`).AssertOutputContains(`"kid":"prev"`)
	c.Command("sp-jwt:jwks --active-only").AssertSuccessful().AssertOutputContains(`"kid":"act"`).AssertOutputMissing(`"kid":"prev"`)
	c.Command("sp-jwt:jwks --pretty").AssertSuccessful().AssertOutputContains("\n    ")
	c.Command("sp-jwt:jwks --output=jwks.json").AssertSuccessful()
	b, err := os.ReadFile("jwks.json")
	if err != nil || !strings.HasPrefix(string(b), `{"keys":[`) {
		t.Fatalf("output file: %v %s", err, b)
	}
	if strings.Contains(string(b), `"d":`) {
		t.Fatal("private member in JWKS file")
	}
}

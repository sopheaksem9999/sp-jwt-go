package commands_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"github.com/sopheaksem9999/sp-jwt-go/commands"
	"github.com/sopheaksem9999/sp-jwt-go/internal/args"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

var allCommands = []string{"keys", "jwks", "validate", "prune", "prune-devices", "install", "setup", "mcp"}

func TestEveryCommandIsRegisteredUnderBothNames(t *testing.T) {
	c := testapp.New(t, nil, laraveltest.Env(validEnv(t)))
	list := c.Command("list").AssertSuccessful()
	out := list.Stdout + list.Stderr
	for _, name := range allCommands {
		for _, full := range []string{"sp-jwt:" + name, "sp-jwt-auth:" + name} {
			if !strings.Contains(out, full) {
				t.Errorf("%s is not listed:\n%s", full, out)
			}
		}
	}
}

// install, setup and mcp must run on a half-configured host (before any SP_JWT_* is set), like keys and validate.
func TestInstallSetupAndMCPRunUnconfigured(t *testing.T) {
	bare := map[string]string{"SP_JWT_ACTIVE_KID": "", "SP_JWT_PRIVATE_KEY_PATH": "", "SP_JWT_REFRESH_HASH_KEY": ""}
	for _, name := range []string{"sp-jwt:install", "sp-jwt-auth:install", "sp-jwt:setup --skip-auth-guard", "sp-jwt-auth:setup --skip-auth-guard", "sp-jwt:mcp", "sp-jwt-auth:mcp"} {
		t.Run(name, func(t *testing.T) {
			defer args.Set(strings.Fields(name)[0])()
			t.Chdir(t.TempDir())
			c := testapp.New(t, nil, laraveltest.Env(bare))
			c.Command(name).AssertSuccessful()
		})
	}
}

func TestInstallSaysThereIsNothingToPublishAndGeneratesKeysOnRequest(t *testing.T) {
	defer args.Set("sp-jwt:install")()
	t.Chdir(t.TempDir())
	c := testapp.New(t, nil, laraveltest.Env(map[string]string{"SP_JWT_ACTIVE_KID": "", "SP_JWT_PRIVATE_KEY_PATH": "", "SP_JWT_REFRESH_HASH_KEY": ""}))
	c.Command("sp-jwt:install").AssertSuccessful().AssertOutputContains("nothing to publish")
	if files, _ := filepath.Glob("storage/jwt-*"); len(files) != 0 {
		t.Fatalf("install without --keys wrote %v", files)
	}
	res := c.Command("sp-jwt-auth:install --keys").AssertSuccessful()
	priv, _ := filepath.Glob("storage/jwt-private-*.key")
	pub, _ := filepath.Glob("storage/jwt-public-*.key")
	if len(priv) != 1 || len(pub) != 1 {
		t.Fatalf("--keys must generate one key pair: %v %v", priv, pub)
	}
	body, _ := os.ReadFile(priv[0])
	if strings.Contains(res.Stdout+res.Stderr, "PRIVATE KEY") || strings.Contains(res.Stdout+res.Stderr, string(body[40:70])) {
		t.Fatal("the private key was printed")
	}
}

var hashLine = regexp.MustCompile(`(?m)^SP_JWT_REFRESH_HASH_KEY=([0-9a-f]{64})$`)

func TestSetupEnsuresTheRefreshHashKeyInDotEnvWithoutPrintingIt(t *testing.T) {
	defer args.Set("sp-jwt:setup")()
	t.Chdir(t.TempDir())
	c := testapp.New(t, nil, laraveltest.Env(map[string]string{"SP_JWT_ACTIVE_KID": "", "SP_JWT_PRIVATE_KEY_PATH": "", "SP_JWT_REFRESH_HASH_KEY": ""}))

	res := c.Command("sp-jwt:setup --skip-auth-guard").AssertSuccessful()
	res.AssertOutputContains("Ensured SP_JWT_REFRESH_HASH_KEY exists in .env.")
	res.AssertOutputContains("sp-jwt:validate")
	env, err := os.ReadFile(".env")
	if err != nil {
		t.Fatal(err)
	}
	m := hashLine.FindSubmatch(env)
	if m == nil {
		t.Fatalf(".env lacks a 64-hex SP_JWT_REFRESH_HASH_KEY:\n%s", env)
	}
	if strings.Contains(res.Stdout+res.Stderr, string(m[1])) {
		t.Fatal("the generated hash key was printed")
	}

	// second run: nothing is overwritten
	res = c.Command("sp-jwt-auth:setup --skip-auth-guard --skip-migrations").AssertSuccessful()
	res.AssertOutputContains("SP_JWT_REFRESH_HASH_KEY already exists in .env.")
	again, _ := os.ReadFile(".env")
	if !bytes.Equal(env, again) {
		t.Fatalf(".env changed on the second run:\n%s", again)
	}
}

func TestSetupAppendsToAnExistingDotEnvAndKeepsItsContent(t *testing.T) {
	defer args.Set("sp-jwt:setup")()
	t.Chdir(t.TempDir())
	if err := os.WriteFile(".env", []byte("APP_NAME=Acme\nOTHER=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := testapp.New(t, nil, laraveltest.Env(map[string]string{"SP_JWT_ACTIVE_KID": "", "SP_JWT_PRIVATE_KEY_PATH": "", "SP_JWT_REFRESH_HASH_KEY": ""}))
	c.Command("sp-jwt:setup --skip-auth-guard").AssertSuccessful()
	env, _ := os.ReadFile(".env")
	if !strings.HasPrefix(string(env), "APP_NAME=Acme\nOTHER=1\nSP_JWT_REFRESH_HASH_KEY=") || !strings.HasSuffix(string(env), "\n") {
		t.Fatalf("existing lines must stay, the key is appended:\n%s", env)
	}
}

func TestSetupKeepsAConfiguredHashKeyQuietAndExplainsTheGuard(t *testing.T) {
	defer args.Set("sp-jwt:setup")()
	t.Chdir(t.TempDir())
	c := testapp.New(t, nil, laraveltest.Env(validEnv(t)))
	res := c.Command("sp-jwt:setup").AssertSuccessful()
	res.AssertOutputContains("AuthenticateJwt")
	res.AssertOutputMissing("SP_JWT_REFRESH_HASH_KEY")
	if _, err := os.Stat(".env"); err == nil {
		t.Fatal("a configured hash key must not create .env")
	}
	skipped := c.Command("sp-jwt:setup --skip-auth-guard --skip-migrations --force").AssertSuccessful()
	skipped.AssertOutputMissing("AuthenticateJwt")
}

func TestSetupKeysFlagWritesPemKeyFilesAndForceReplacesThem(t *testing.T) {
	defer args.Set("sp-jwt:setup")()
	t.Chdir(t.TempDir())
	c := testapp.New(t, nil, laraveltest.Env(validEnv(t)))
	res := c.Command("sp-jwt:setup --keys --skip-auth-guard").AssertSuccessful()
	priv, _ := filepath.Glob("storage/jwt-private-*.pem")
	if len(priv) != 1 {
		t.Fatalf("--keys must write PEM files: %v", priv)
	}
	if strings.Contains(res.Stdout+res.Stderr, "PRIVATE KEY") {
		t.Fatal("a private key was printed")
	}
	c.Command("sp-jwt:setup --keys --force --skip-auth-guard").AssertSuccessful()
	if again, _ := filepath.Glob("storage/jwt-private-*.pem"); len(again) != 2 {
		t.Fatalf("each run generates a fresh kid: %v", again)
	}
}

// ---- prune ----

const ts = "2006-01-02 15:04:05"

type seedKind int

const (
	expiredLong seedKind = iota // expired 40 days ago, refresh too
	expiredRecent
	revokedLong
	revokedRecent
	liveRefreshOldAccess // access expired 40 days ago but its refresh token is still live
	live
)

func seedTokens(t *testing.T, a *testapp.DBApp, kinds ...seedKind) {
	t.Helper()
	ctx := a.Context()
	ago := func(days int) string { return time.Now().UTC().AddDate(0, 0, -days).Format(ts) }
	future := time.Now().UTC().AddDate(0, 0, 20).Format(ts)
	for i, k := range kinds {
		p, err := a.Service(t).Issue(ctx, token.IssueRequest{UserType: "App\\Models\\User", UserID: fmt.Sprint(i + 1), Scopes: []string{"a"}})
		if err != nil {
			t.Fatal(err)
		}
		set := func(table string, v db.Values) {
			if _, err := db.Table(table).WhereEq("session_id", p.SessionID).Update(ctx, v); err != nil {
				t.Fatal(err)
			}
		}
		switch k {
		case expiredLong:
			set("sp_jwt_access_tokens", db.Values{"expires_at": ago(40)})
			set("sp_jwt_refresh_tokens", db.Values{"expires_at": ago(40)})
		case expiredRecent:
			set("sp_jwt_access_tokens", db.Values{"expires_at": ago(5)})
			set("sp_jwt_refresh_tokens", db.Values{"expires_at": ago(5)})
		case revokedLong:
			set("sp_jwt_access_tokens", db.Values{"revoked_at": ago(40), "expires_at": future})
			set("sp_jwt_refresh_tokens", db.Values{"revoked_at": ago(40), "expires_at": future})
		case revokedRecent:
			set("sp_jwt_access_tokens", db.Values{"revoked_at": ago(5), "expires_at": future})
			set("sp_jwt_refresh_tokens", db.Values{"revoked_at": ago(5), "expires_at": future})
		case liveRefreshOldAccess:
			set("sp_jwt_access_tokens", db.Values{"expires_at": ago(40)})
			set("sp_jwt_refresh_tokens", db.Values{"expires_at": future})
		}
	}
}

func tokenRows(t *testing.T, a *testapp.DBApp) (access, refresh int) {
	t.Helper()
	access, _ = db.Table("sp_jwt_access_tokens").Count(a.Context())
	refresh, _ = db.Table("sp_jwt_refresh_tokens").Count(a.Context())
	return
}

func pruneApp(t *testing.T) *testapp.DBApp {
	return testapp.NewDB(t, testapp.SQLite, map[string]string{"SP_JWT_REFRESH_TTL_DAYS": "90"})
}

func TestPruneDryRunReportsAndDeletesNothing(t *testing.T) {
	a := pruneApp(t)
	seedTokens(t, a, expiredLong, revokedLong, expiredRecent, revokedRecent, liveRefreshOldAccess, live)
	a.Command("sp-jwt:prune --dry-run").AssertSuccessful().AssertOutputContains("Would prune 4 token records.")
	if acc, ref := tokenRows(t, a); acc != 6 || ref != 6 {
		t.Fatalf("a dry run deleted rows: access=%d refresh=%d", acc, ref)
	}
}

func TestPruneDeletesOnlyStaleRowsAndSparesAnAccessTokenWithALiveRefreshToken(t *testing.T) {
	a := pruneApp(t)
	seedTokens(t, a, expiredLong, revokedLong, expiredRecent, revokedRecent, liveRefreshOldAccess, live)
	a.Command("sp-jwt:prune").AssertSuccessful().AssertOutputContains("Pruned 4 token records.")
	if acc, ref := tokenRows(t, a); acc != 4 || ref != 4 {
		t.Fatalf("access=%d refresh=%d, want 4 and 4", acc, ref)
	}
	a.Command("sp-jwt-auth:prune").AssertSuccessful().AssertOutputContains("Pruned 0 token records.")
}

func TestPruneWindowsChunkAndLenientNumbers(t *testing.T) {
	a := pruneApp(t)
	seedTokens(t, a, expiredLong, expiredRecent, revokedRecent, live)
	// a 3-day window now also covers the 5-day-old rows: 3 pairs = 6 rows, in chunks of one
	a.Command("sp-jwt:prune --expired-days=3 --revoked-days=3 --chunk=1 --dry-run").AssertSuccessful().AssertOutputContains("Would prune 6 token records.")
	a.Command("sp-jwt:prune --expired-days=3 --revoked-days=3 --chunk=1").AssertSuccessful().AssertOutputContains("Pruned 6 token records.")
	if acc, ref := tokenRows(t, a); acc != 1 || ref != 1 {
		t.Fatalf("access=%d refresh=%d", acc, ref)
	}
	// PHP (int) casts: text is 0, the chunk is raised to 1, and 0 days means "everything not live right now"
	b := pruneApp(t)
	seedTokens(t, b, expiredRecent, revokedRecent, live)
	b.Command("sp-jwt:prune --chunk=abc --expired-days=x --revoked-days=0").AssertSuccessful().AssertOutputContains("Pruned 4 token records.")
	if acc, ref := tokenRows(t, b); acc != 1 || ref != 1 {
		t.Fatalf("access=%d refresh=%d", acc, ref)
	}
}

func TestPruneOutputHoldsNoSecrets(t *testing.T) {
	a := pruneApp(t)
	seedTokens(t, a, expiredLong)
	res := a.Command("sp-jwt:prune").AssertSuccessful()
	secrets := []string{"0123456789abcdef0123456789abcdef"} // the test hash key
	for _, s := range secrets {
		if strings.Contains(res.Stdout+res.Stderr, s) {
			t.Fatal("a secret is in the output")
		}
	}
}

// ---- mcp ----

func mcpHandler() commands.MCPHandler {
	return commands.MCPHandler{
		Version: "9.9.9",
		Report: func(context.Context) commands.Report {
			return commands.Report{Errors: []string{"sp-jwt: SP_JWT_ISSUER is required"}, Warnings: []string{"sp-jwt: SP_JWT_STORE is memory"}}
		},
		JWKS: func(context.Context) ([]byte, error) { return []byte(`{"keys":[{"kty":"EC","kid":"k"}]}`), nil },
		Config: func() map[string]any {
			return map[string]any{"issuer": "https://api.example.com", "algorithm": "ES256", "jwks_enabled": true}
		},
	}
}

func serve(t *testing.T, lines ...string) []string {
	t.Helper()
	var out bytes.Buffer
	if err := commands.ServeMCP(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out, mcpHandler()); err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
}

func TestMCPInitializePingAndToolListMatchPHPBytes(t *testing.T) {
	got := serve(t,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"abc","method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
	)
	want := []string{
		`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"sp-jwt-auth","version":"9.9.9"}}}`,
		`{"jsonrpc":"2.0","id":"abc","result":[]}`,
		`{"jsonrpc":"2.0","id":3,"result":{"tools":[` +
			`{"name":"validate","description":"Validate the client sp-jwt-auth setup. Returns {\"status\":\"ok\"|\"error\",\"errors\":[...],\"warnings\":[...]}.","inputSchema":{"type":"object","properties":[],"additionalProperties":false}},` +
			`{"name":"jwks","description":"Return the public JWKS document for token verification.","inputSchema":{"type":"object","properties":[],"additionalProperties":false}},` +
			`{"name":"config","description":"Return safe (non-secret) sp-jwt-auth configuration values.","inputSchema":{"type":"object","properties":[],"additionalProperties":false}}]}}`,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d lines (a notification answers nothing): %q", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d\n got: %s\nwant: %s", i, got[i], want[i])
		}
	}
}

func TestMCPToolsAndErrors(t *testing.T) {
	got := serve(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"validate","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"jwks"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"config"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nope"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"jwks","arguments":"x"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"nope"}`,
		`{"jsonrpc":"2.0","id":8}`,
		`not json at all`,
		`42`,
		`{"jsonrpc":"2.0","method":"nope"}`,
	)
	type result struct {
		ID     any `json:"id"`
		Result struct {
			Content []struct{ Type, Text string } `json:"content"`
			IsError bool                          `json:"isError"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	parse := func(line string) result {
		var r result
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		return r
	}
	if len(got) != 9 {
		t.Fatalf("got %d lines, want 9 (invalid JSON and scalars are skipped): %q", len(got), got)
	}
	v := parse(got[0])
	if !v.Result.IsError || !strings.Contains(v.Result.Content[0].Text, "\n    \"status\": \"error\"") || !strings.Contains(v.Result.Content[0].Text, "SP_JWT_ISSUER") {
		t.Fatalf("validate: %+v", v)
	}
	if j := parse(got[1]); j.Result.IsError || !strings.Contains(j.Result.Content[0].Text, `"kid": "k"`) {
		t.Fatalf("jwks: %+v", j)
	}
	if c := parse(got[2]); !strings.Contains(c.Result.Content[0].Text, `"issuer": "https://api.example.com"`) {
		t.Fatalf("config (PHP_JSON_UNESCAPED_SLASHES): %+v", c)
	}
	if u := parse(got[3]); !u.Result.IsError || u.Result.Content[0].Text != "Unknown tool [nope]." {
		t.Fatalf("unknown tool: %+v", u)
	}
	for i, want := range []struct {
		code int
		msg  string
	}{{-32602, "Invalid params: missing tool name."}, {-32602, "Invalid params: arguments must be an object."}, {-32601, "Method not found."}, {-32600, "Invalid request: missing method."}} {
		e := parse(got[4+i])
		if e.Error == nil || e.Error.Code != want.code || e.Error.Message != want.msg {
			t.Fatalf("line %d: %+v", 4+i, e)
		}
	}
	if last := parse(got[8]); last.Error == nil || last.Error.Code != -32601 {
		t.Fatalf("a request without an id still answers (id null): %q", got[8])
	}
}

func TestMCPOutputHoldsNoSecret(t *testing.T) {
	got := strings.Join(serve(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"config"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"validate"}}`), "\n")
	for _, secret := range []string{"PRIVATE KEY", "0123456789abcdef0123456789abcdef"} {
		if strings.Contains(got, secret) {
			t.Fatalf("secret %q in the MCP output", secret)
		}
	}
}

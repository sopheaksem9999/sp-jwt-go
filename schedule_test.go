package spjwt_test

import (
	"encoding/json"
	"strings"
	"testing"

	"go.laravel.com/laraveltest"

	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
)

type listed struct {
	Expression  string `json:"expression"`
	Command     string `json:"command"`
	OnOneServer bool   `json:"on_one_server"`
}

func scheduleList(t *testing.T, env map[string]string) ([]listed, string) {
	t.Helper()
	c := testapp.New(t, nil, laraveltest.Env(env))
	res := c.Command("schedule:list --json").AssertSuccessful()
	var rows []listed
	if err := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &rows); err != nil {
		t.Fatalf("schedule:list --json: %v\n%s", err, res.Stdout)
	}
	return rows, res.Stdout + res.Stderr
}

func TestTheScheduleHoldsNoPruneTaskByDefault(t *testing.T) {
	rows, out := scheduleList(t, nil)
	if len(rows) != 0 {
		t.Fatalf("SP_JWT_SCHEDULE_PRUNE is off by default (PHP has no schedule): %v", rows)
	}
	if strings.Contains(out, "sp-jwt:prune") {
		t.Fatal(out)
	}
	rows, _ = scheduleList(t, map[string]string{"SP_JWT_SCHEDULE_PRUNE": "false"})
	if len(rows) != 0 {
		t.Fatalf("%v", rows)
	}
}

func TestTheScheduleListsBothPruneCommandsDailyOnOneRunnerWhenEnabled(t *testing.T) {
	rows, out := scheduleList(t, map[string]string{"SP_JWT_SCHEDULE_PRUNE": "true"})
	got := map[string]listed{}
	for _, r := range rows {
		got[strings.TrimPrefix(r.Command, "app ")] = r
	}
	for _, name := range []string{"sp-jwt:prune", "sp-jwt:prune-devices"} {
		r, ok := got[name]
		if !ok {
			t.Fatalf("%s is not scheduled: %v", name, rows)
		}
		if r.Expression != "0 0 * * *" || !r.OnOneServer {
			t.Fatalf("%s must be daily on one runner: %+v", name, r)
		}
	}
	if len(rows) != 2 {
		t.Fatalf("only the two prune commands are scheduled: %v", rows)
	}
	if !strings.Contains(out, "locks") {
		t.Fatalf("WithoutOverlapping/OnOneRunner must register locks (the framework warns that the memory cache keeps them per process):\n%s", out)
	}
}

func hasWarning(out, key string) bool {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, key) {
			return true
		}
	}
	return false
}

func TestValidateWarnsWhenTheScheduleNeedsASharedCacheStore(t *testing.T) {
	base := func(extra map[string]string) map[string]string {
		e := validEnv(t)
		for k, v := range extra {
			e[k] = v
		}
		return e
	}
	run := func(extra map[string]string) (string, int) {
		c := testapp.New(t, nil, laraveltest.Env(base(extra)))
		res := c.Command("sp-jwt:validate")
		return res.Stdout + res.Stderr, res.Code
	}

	out, code := run(map[string]string{"SP_JWT_SCHEDULE_PRUNE": "true"}) // CACHE_STORE defaults to memory
	if code != 0 || !hasWarning(out, "SP_JWT_SCHEDULE_PRUNE") || !strings.Contains(out, "CACHE_STORE") {
		t.Fatalf("exit %d, want 0 plus a SP_JWT_SCHEDULE_PRUNE/CACHE_STORE warning:\n%s", code, out)
	}
	for _, shared := range []string{"database", "redis"} {
		if out, _ := run(map[string]string{"SP_JWT_SCHEDULE_PRUNE": "true", "CACHE_STORE": shared}); hasWarning(out, "SP_JWT_SCHEDULE_PRUNE") {
			t.Fatalf("CACHE_STORE=%s is shared, no warning expected:\n%s", shared, out)
		}
	}
	if out, _ := run(nil); hasWarning(out, "SP_JWT_SCHEDULE_PRUNE") {
		t.Fatalf("schedule off: no warning expected:\n%s", out)
	}
}

func validEnv(t *testing.T) map[string]string {
	t.Helper()
	return testapp.WriteKeys(t, t.TempDir(), "ES256", "validate-kid")
}

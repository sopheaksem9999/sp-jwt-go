package apikeys_test

import (
	"context"
	"fmt"
	"reflect"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/apikeys"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/store/memory"
	sqlstore "github.com/sopheaksem9999/sp-jwt-go/store/sql"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

var keyShape = regexp.MustCompile(`^spak_live_[a-z0-9]{16}\.[0-9a-f]{64}$`)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now(context.Context) time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration)       { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type recorder struct {
	mu sync.Mutex
	ev []any
}

func (r *recorder) dispatch(_ context.Context, e any) error {
	r.mu.Lock()
	r.ev = append(r.ev, e)
	r.mu.Unlock()
	return nil
}

func (r *recorder) count(sample any) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, e := range r.ev {
		if reflect.TypeOf(e) == reflect.TypeOf(sample) {
			n++
		}
	}
	return n
}

func (r *recorder) dump() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return fmt.Sprintf("%+v %#v", r.ev, r.ev)
}

type env struct {
	t      testing.TB
	ctx    context.Context
	kind   string
	svc    *apikeys.Service
	st     store.APIKeyStore
	clk    *clock
	rec    *recorder
	hasher *token.SecretHasher
}

var kinds = []string{"memory", "sqlite", "postgres", "mysql"}

func forEachStore(t *testing.T, fn func(t *testing.T, kind string)) {
	for _, k := range kinds {
		t.Run(k, func(t *testing.T) {
			if k != "memory" {
				testapp.RequireKind(t, testapp.Kind(k))
			}
			fn(t, k)
		})
	}
}

// newEnv builds a service with the package defaults (max lifetime 365 days) unless mut changes them.
func newEnv(t testing.TB, kind string, mut ...func(*apikeys.Options)) *env {
	t.Helper()
	e := &env{t: t, kind: kind, clk: &clock{t: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}, rec: &recorder{}}
	var err error
	if e.hasher, err = token.NewSecretHasher(token.HashKey{ID: "k1", Key: "0123456789abcdef0123456789abcdef"}); err != nil {
		t.Fatal(err)
	}
	e.ctx = context.Background()
	if kind == "memory" {
		m, err := memory.New("testing")
		if err != nil {
			t.Fatal(err)
		}
		e.st = m
	} else {
		a := testapp.NewDB(t, testapp.Kind(kind), nil)
		e.ctx, e.st = a.Context(), sqlstore.New("integer")
	}
	o := apikeys.Options{Store: e.st, Hasher: e.hasher, MaxTTLDays: 365, Clock: e.clk.Now, Dispatch: e.rec.dispatch}
	for _, m := range mut {
		m(&o)
	}
	if e.svc, err = apikeys.New(o); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) create(c apikeys.Context) *apikeys.Created {
	e.t.Helper()
	if c.OwnerType == "" {
		c.OwnerType, c.OwnerID, c.Name = "company", "7", "ci key"
	}
	k, err := e.svc.Create(e.ctx, c)
	if err != nil {
		e.t.Fatal(err)
	}
	return k
}

func secretOf(plain string) string {
	for i := len(plain) - 1; i >= 0; i-- {
		if plain[i] == '.' {
			return plain[i+1:]
		}
	}
	return ""
}

func in(d time.Duration, clk *clock) *time.Time {
	t := clk.Now(context.Background()).Add(d)
	return &t
}

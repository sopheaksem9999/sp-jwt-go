package token_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/signing"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/store/memory"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

const hashKey = "unit-test-hash-key-0123456789abcdef"

var t0 = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now(context.Context) time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration)       { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type recorder struct {
	mu     sync.Mutex
	events []any
}

func (r *recorder) Dispatch(_ context.Context, e any) error {
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
	return nil
}

func (r *recorder) all() []any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]any(nil), r.events...)
}

func count[E any](r *recorder) int {
	n := 0
	for _, e := range r.all() {
		if _, ok := e.(E); ok {
			n++
		}
	}
	return n
}

type env struct {
	svc    *token.Service
	store  *memory.Store
	rec    *recorder
	clock  *clock
	hasher *token.SecretHasher
	repo   *signing.Repository
}

type mod func(*token.Options)

func newEnv(t testing.TB, mods ...mod) *env {
	t.Helper()
	priv, pub, err := signing.GenerateKeyPair(signing.ES256)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := signing.NewRepository(signing.Options{
		Algorithm: "ES256", ActiveKID: "unit-kid",
		Entries: []signing.Entry{{KID: "unit-kid", PrivatePEM: priv, PublicPEM: pub}},
	})
	if err != nil {
		t.Fatal(err)
	}
	hasher, err := token.NewSecretHasher(token.HashKey{ID: "default", Key: hashKey, State: token.KeyActive})
	if err != nil {
		t.Fatal(err)
	}
	ms, err := memory.New("testing")
	if err != nil {
		t.Fatal(err)
	}
	e := &env{store: ms, rec: &recorder{}, clock: &clock{t: t0}, hasher: hasher, repo: repo}
	opts := token.Options{
		Store: ms, Keys: repo, Hasher: hasher, Issuer: "https://api.example.com",
		AccessTTL: 15 * time.Minute, RefreshTTL: 60 * 24 * time.Hour, ClockSkewSeconds: 60,
		Reuse: token.ReuseSession, Clock: e.clock.Now, Dispatch: e.rec.Dispatch,
	}
	for _, m := range mods {
		m(&opts)
	}
	if e.svc, err = token.NewService(opts); err != nil {
		t.Fatal(err)
	}
	return e
}

func req(user string) token.IssueRequest {
	return token.IssueRequest{UserType: "App\\Models\\User", UserID: user, Scopes: []string{"records:read"}}
}

func (e *env) issue(t testing.TB, user string) *token.TokenPair {
	t.Helper()
	p, err := e.svc.Issue(context.Background(), req(user))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func liveRefresh(t testing.TB, s store.TokenStore, userType, userID string) int {
	t.Helper()
	n, err := s.CountLive(context.Background(), userType, userID)
	if err != nil {
		t.Fatal(err)
	}
	return n.Refresh
}

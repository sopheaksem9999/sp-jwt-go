package ffotp_test

import (
	"context"
	"reflect"
	"sync"
	"testing"
	"time"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/ffotp"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/store/memory"
	sqlstore "github.com/sopheaksem9999/sp-jwt-go/store/sql"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now(context.Context) time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration)       { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type sentCode struct{ Destination, Channel, Code string }

type sender struct {
	mu   sync.Mutex
	sent []sentCode
	fail error
}

func (s *sender) Send(_ context.Context, destination, channel, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	s.sent = append(s.sent, sentCode{destination, channel, code})
	return nil
}

func (s *sender) count() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.sent) }

func (s *sender) last(t testing.TB) sentCode {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sent) == 0 {
		t.Fatal("no code was sent")
	}
	return s.sent[len(s.sent)-1]
}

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

// resolver is a host: it knows no one, creates user "42" on first sight and records
// the destinations it was asked about.
type resolver struct {
	mu       sync.Mutex
	resolved []ffotp.Destination
	created  int
	reject   bool
}

func (r *resolver) Resolve(_ context.Context, d ffotp.Destination, _ string) (*ffotp.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resolved = append(r.resolved, d)
	return nil, nil
}

func (r *resolver) Create(_ context.Context, _ ffotp.Destination, _, _ string) (*ffotp.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.reject {
		return nil, nil
	}
	r.created++
	return &ffotp.User{Type: "user", ID: "42", Attributes: map[string]any{"id": 42}}, nil
}

type env struct {
	t      testing.TB
	ctx    context.Context
	kind   string
	st     store.FFOTPStore
	clk    *clock
	send   *sender
	rec    *recorder
	res    *resolver
	hasher *token.SecretHasher
	svc    *ffotp.Broker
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

var emailDest = ffotp.Email(" User@Example.test ")

func newEnv(t testing.TB, kind string, mut ...func(*ffotp.Options)) *env {
	t.Helper()
	e := &env{t: t, kind: kind, clk: &clock{t: time.Now().UTC().Truncate(time.Second)}, send: &sender{}, rec: &recorder{}, res: &resolver{}}
	var err error
	if e.hasher, err = token.NewSecretHasher(token.HashKey{ID: "k1", Key: "0123456789abcdef0123456789abcdef"}); err != nil {
		t.Fatal(err)
	}
	kindOfApp := testapp.SQLite
	if kind != "memory" {
		kindOfApp = testapp.Kind(kind)
	}
	a := testapp.NewDB(t, kindOfApp, nil)
	e.ctx = a.Context()
	if kind == "memory" {
		if e.st, err = memory.New("testing"); err != nil {
			t.Fatal(err)
		}
	} else {
		e.st = sqlstore.New("integer")
	}
	o := ffotp.Options{
		Store: e.st, Hasher: e.hasher, Resolver: e.res, Sender: e.send, AppEnv: "testing",
		Tokens: func() (*token.Service, error) { return spjwt.From(e.ctx).Tokens() },
		Clock:  e.clk.Now, Dispatch: e.rec.dispatch,
		// the cooldown is off unless a test turns it on
		Cooldown: -1,
	}
	for _, m := range mut {
		m(&o)
	}
	if e.svc, err = ffotp.New(o); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) request(d ffotp.Destination, purpose string) (*ffotp.Dispatch, string) {
	e.t.Helper()
	disp, err := e.svc.Request(e.ctx, d, purpose, "", "203.0.113.9")
	if err != nil {
		e.t.Fatalf("Request: %v", err)
	}
	return disp, e.send.last(e.t).Code
}

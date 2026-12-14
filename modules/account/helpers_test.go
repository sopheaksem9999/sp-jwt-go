package account_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/account"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/store/memory"
	sqlstore "github.com/sopheaksem9999/sp-jwt-go/store/sql"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

const userType = "App\\Models\\User"

var tokenShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[0-9a-f]{64}$`)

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

// dump renders every recorded event, to prove no secret is in one.
func (r *recorder) dump() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return fmt.Sprintf("%+v %#v", r.ev, r.ev)
}

type sender struct {
	mu   sync.Mutex
	sent []account.Dispatch
	fail error
}

func (s *sender) Send(_ context.Context, d account.Dispatch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	s.sent = append(s.sent, d)
	return nil
}

func (s *sender) last(t testing.TB) account.Dispatch {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sent) == 0 {
		t.Fatal("nothing was sent")
	}
	return s.sent[len(s.sent)-1]
}

type env struct {
	t      testing.TB
	ctx    context.Context
	kind   string
	idType string
	svc    *account.Service
	st     store.AccountStore
	clk    *clock
	verify *sender
	reset  *sender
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

func newEnv(t testing.TB, kind, idType string, mut ...func(*account.Options)) *env {
	t.Helper()
	e := &env{t: t, kind: kind, idType: idType, clk: &clock{t: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)},
		verify: &sender{}, reset: &sender{}, rec: &recorder{}}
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
		a := testapp.NewDB(t, testapp.Kind(kind), map[string]string{"SP_JWT_ID_TYPE": idType})
		e.ctx, e.st = a.Context(), sqlstore.New(idType)
	}
	o := account.Options{
		Store: e.st, Hasher: e.hasher, Clock: e.clk.Now, Dispatch: e.rec.dispatch,
		VerificationSender: e.verify, ResetSender: e.reset,
	}
	for _, m := range mut {
		m(&o)
	}
	if e.svc, err = account.New(o); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) subject(n int) account.Subject {
	if e.idType == "uuid" {
		return account.Subject{Type: userType, ID: fmt.Sprintf("5d0c7c1e-2b5e-4a0e-9b0e-0d1f6c1f9a%02d", n)}
	}
	return account.Subject{Type: userType, ID: fmt.Sprint(40 + n)}
}

// secretOf splits "<uuid>.<secret>".
func secretOf(tok string) (id, secret string) {
	id, secret, _ = strings.Cut(tok, ".")
	return id, secret
}

func wrongSecretOf(tok string) string {
	id, secret := secretOf(tok)
	if secret == "" {
		return tok + "x"
	}
	flip := "0"
	if secret[0] == '0' {
		flip = "1"
	}
	return id + "." + flip + secret[1:]
}

func isInvalid(err error) bool { return errors.Is(err, account.ErrInvalidToken) }

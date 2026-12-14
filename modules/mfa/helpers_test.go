package mfa_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"regexp"
	"sync"
	"testing"
	"time"

	"go.laravel.com/crypt"

	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/mfa"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/store/memory"
	sqlstore "github.com/sopheaksem9999/sp-jwt-go/store/sql"
	"github.com/sopheaksem9999/sp-jwt-go/token"
	"github.com/sopheaksem9999/sp-jwt-go/totp"
)

const userType = "App\\Models\\User"

var recoveryShape = regexp.MustCompile(`^[a-hjkmnp-z2-9]{5}-[a-hjkmnp-z2-9]{5}$`)

// phpFixture is testdata/php/totp_fixture.json, written by testdata/php/generate_totp.php.
type phpFixture struct {
	EncryptionKey   string `json:"encryption_key"`
	HashKey         string `json:"hash_key"`
	HashKeyID       string `json:"hash_key_id"`
	Secret          string `json:"secret"`
	SecretEncrypted string `json:"secret_encrypted"`
	Unix            int64  `json:"unix"`
	Step            int64  `json:"step"`
	CodePrev        string `json:"code_prev"`
	CodeNow         string `json:"code_now"`
	CodeNext        string `json:"code_next"`
	CodeNow8        string `json:"code_now_8"`
	Factor          struct {
		ID              string `json:"id"`
		UserType        string `json:"user_type"`
		UserID          string `json:"user_id"`
		SecretEncrypted string `json:"secret_encrypted"`
		ConfirmedAt     string `json:"confirmed_at"`
	} `json:"factor"`
	Recovery struct {
		ID        string `json:"id"`
		Plain     string `json:"plain"`
		CodeHash  string `json:"code_hash"`
		HashKeyID string `json:"hash_key_id"`
	} `json:"recovery"`
}

func loadFixture(t testing.TB) phpFixture {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/php/totp_fixture.json")
	if err != nil {
		t.Fatalf("testdata/php/totp_fixture.json missing (run testdata/php/generate_totp.php): %v", err)
	}
	var fx phpFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	return fx
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now(context.Context) time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration)       { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }
func (c *clock) Step() int64                   { return totp.Step(c.Now(context.Background()).Unix(), 30) }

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

// count returns how many events have the same dynamic type as sample.
func (r *recorder) count(sample any) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, e := range r.ev {
		if typeName(e) == typeName(sample) {
			n++
		}
	}
	return n
}

func typeName(v any) string { return reflect.TypeOf(v).String() }

type env struct {
	t      testing.TB
	ctx    context.Context
	kind   string
	idType string
	svc    *mfa.Service
	st     store.MFAStore
	clk    *clock
	send   *sender
	rec    *recorder
	hasher *token.SecretHasher
	cipher *crypt.Encrypter
	fx     phpFixture
	opts   mfa.Options
}

// kinds runs fn on the memory store and every database engine.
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

func newEnv(t testing.TB, kind, idType string, mut ...func(*mfa.Options)) *env {
	t.Helper()
	fx := loadFixture(t)
	e := &env{t: t, kind: kind, idType: idType, fx: fx, clk: &clock{t: time.Unix(fx.Unix, 0).UTC()}, send: &sender{}, rec: &recorder{}}
	var err error
	if e.hasher, err = token.NewSecretHasher(token.HashKey{ID: fx.HashKeyID, Key: fx.HashKey}); err != nil {
		t.Fatal(err)
	}
	if e.cipher, err = crypt.New(fx.EncryptionKey, crypt.AES256GCM); err != nil {
		t.Fatal(err)
	}
	e.ctx = context.Background()
	if kind == "memory" {
		if e.st, err = memory.New("testing"); err != nil {
			t.Fatal(err)
		}
	} else {
		a := testapp.NewDB(t, testapp.Kind(kind), map[string]string{"SP_JWT_ID_TYPE": idType})
		e.ctx, e.st = a.Context(), sqlstore.New(idType)
	}
	e.opts = mfa.Options{
		Store: e.st, Hasher: e.hasher, Cipher: e.cipher, Sender: e.send,
		Clock: e.clk.Now, Dispatch: e.rec.dispatch,
		TOTP: mfa.TOTPOptions{Issuer: "Acme Corp"},
	}
	for _, m := range mut {
		m(&e.opts)
	}
	if e.svc, err = mfa.New(e.opts); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) subject(id string) mfa.Subject {
	return mfa.Subject{Type: userType, ID: id, Account: "user" + id + "@example.test"}
}

func (e *env) challenge(id string) *mfa.Challenge {
	e.t.Helper()
	c, err := e.svc.Challenges.Create(e.ctx, e.subject(id), mfa.Context{Scopes: []string{"records:read"}})
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// enrolled enrols and confirms an authenticator, returning the secret and the recovery codes.
func (e *env) enrolled(id string) (string, []string) {
	e.t.Helper()
	en, err := e.svc.TOTP.Enrol(e.ctx, e.subject(id))
	if err != nil {
		e.t.Fatal(err)
	}
	codes, err := e.svc.TOTP.Confirm(e.ctx, e.subject(id), e.code(en.Secret, 0))
	if err != nil {
		e.t.Fatal(err)
	}
	return en.Secret, codes
}

// code is the authenticator code of the current step plus offset.
func (e *env) code(secret string, offset int64) string {
	c, err := totp.Code(secret, e.clk.Step()+offset, 6)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func isUnauth(err error) bool { return errors.Is(err, mfa.ErrUnauthenticated) }

func totpCode(secret string, step int64, digits int) (string, error) {
	return totp.Code(secret, step, digits)
}

package token_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/store/memory"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

var bg = context.Background()

func TestFiftyWayConcurrentRotateHasExactlyOneWinner(t *testing.T) {
	e := newEnv(t, func(o *token.Options) { o.Reuse = token.ReuseNone })
	p := e.issue(t, "42")

	var wins, rejects, other int
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := e.svc.Rotate(bg, p.RefreshToken)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case errors.Is(err, token.ErrUnauthenticated):
				rejects++
			default:
				other++
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins != 1 || rejects != 49 || other != 0 {
		t.Fatalf("wins=%d rejects=%d other=%d", wins, rejects, other)
	}
	if live := liveRefresh(t, e.store, "App\\Models\\User", "42"); live != 1 {
		t.Fatalf("want one live successor, got %d", live)
	}
	if n := e.store.RowCounts(); n.Refresh != 2 || n.Access != 2 {
		t.Fatalf("orphan rows: %+v", n)
	}
	if count[events.TokenRefreshed](e.rec) != 1 {
		t.Fatalf("TokenRefreshed emitted %d times", count[events.TokenRefreshed](e.rec))
	}
}

func TestWrongSecretReplayOnRevokedRowRevokesNothingAndEmitsNothing(t *testing.T) {
	e := newEnv(t)
	first := e.issue(t, "42")
	second, err := e.svc.Rotate(bg, first.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	before := len(e.rec.all())

	id := strings.SplitN(first.RefreshToken, ".", 2)[0]
	forged := token.FormatRefresh(id, strings.Repeat("0", 64))
	if _, err := e.svc.Rotate(bg, forged); !errors.Is(err, token.ErrUnauthenticated) {
		t.Fatalf("err = %v", err)
	}
	if ok, err := e.svc.RevokeSessionByRefreshToken(bg, forged); ok || err != nil {
		t.Fatalf("a wrong secret must not revoke: %v %v", ok, err)
	}
	if got := len(e.rec.all()); got != before {
		t.Fatalf("%d events after the forged replay: %v", got-before, e.rec.all()[before:])
	}
	if live := liveRefresh(t, e.store, "App\\Models\\User", "42"); live != 1 {
		t.Fatalf("the live successor was revoked (live=%d)", live)
	}
	if _, err := e.svc.Rotate(bg, second.RefreshToken); err != nil {
		t.Fatalf("the victim's session must still work: %v", err)
	}
}

func TestValidSecretReuseEmitsAndAppliesTheConfiguredMode(t *testing.T) {
	cases := []struct {
		mode         token.ReuseMode
		otherSession bool // is another session of the same user still live afterwards?
	}{{token.ReuseSession, true}, {token.ReuseUser, false}}
	for _, tc := range cases {
		t.Run(string(tc.mode), func(t *testing.T) {
			e := newEnv(t, func(o *token.Options) { o.Reuse = tc.mode })
			a := e.issue(t, "42")
			e.issue(t, "42") // a second session
			if _, err := e.svc.Rotate(bg, a.RefreshToken); err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.Rotate(bg, a.RefreshToken); !errors.Is(err, token.ErrUnauthenticated) {
				t.Fatalf("reuse must answer unauthenticated, got %v", err)
			}
			if count[events.RefreshTokenReuseDetected](e.rec) != 1 {
				t.Fatal("RefreshTokenReuseDetected missing")
			}
			live := liveRefresh(t, e.store, "App\\Models\\User", "42")
			if tc.otherSession && live != 1 || !tc.otherSession && live != 0 {
				t.Fatalf("live refresh rows = %d", live)
			}
		})
	}
}

func TestRevokeAllIsAnAliasOfRevokeUser(t *testing.T) {
	mode, err := token.ParseReuseMode("revoke_all")
	if err != nil || mode != token.ReuseUser {
		t.Fatalf("revoke_all => %q %v", mode, err)
	}
	if m, err := token.ParseReuseMode(""); err != nil || m != token.ReuseSession {
		t.Fatalf("default => %q %v", m, err)
	}
	if _, err := token.ParseReuseMode("revoke-everything"); err == nil {
		t.Fatal("an unknown mode must be refused")
	}
}

func TestUnknownMalformedExpiredAndBadSecretAreIndistinguishable(t *testing.T) {
	e := newEnv(t)
	p := e.issue(t, "42")
	id, secret, _ := token.ParseRefresh(p.RefreshToken)
	expired := e.issue(t, "43")

	cases := map[string]string{
		"unknown id":    token.FormatRefresh(token.NewUUID(), secret),
		"malformed":     "garbage",
		"no secret":     id + ".",
		"bad secret":    token.FormatRefresh(id, strings.Repeat("a", 64)),
		"non-uuid":      "x." + secret,
		"expired token": expired.RefreshToken,
	}
	e.clock.Advance(61 * 24 * time.Hour)
	var first error
	for name, tok := range cases {
		dummies := e.hasher.DummyCount()
		_, err := e.svc.Rotate(bg, tok)
		if !errors.Is(err, token.ErrUnauthenticated) {
			t.Fatalf("%s: %v", name, err)
		}
		if first == nil {
			first = err
		} else if err.Error() != first.Error() {
			t.Fatalf("%s: error text differs: %q vs %q", name, err, first)
		}
		if (name == "unknown id" || name == "malformed" || name == "no secret" || name == "non-uuid") && e.hasher.DummyCount() != dummies+1 {
			t.Fatalf("%s: no dummy HMAC was computed", name)
		}
	}
	if count[events.RefreshTokenReuseDetected](e.rec) != 0 {
		t.Fatal("none of these may look like reuse")
	}
}

func TestRevokeSessionRevokesBothTablesAndEmitsOnce(t *testing.T) {
	e := newEnv(t)
	a := e.issue(t, "42")
	b := e.issue(t, "42")
	if err := e.svc.RevokeSession(bg, a.SessionID); err != nil {
		t.Fatal(err)
	}
	if count[events.SessionRevoked](e.rec) != 1 {
		t.Fatal("SessionRevoked must be emitted once")
	}
	if _, err := e.svc.ValidateAccess(bg, a.AccessToken); !errors.Is(err, token.ErrUnauthenticated) {
		t.Fatalf("revoked session still validates: %v", err)
	}
	if _, err := e.svc.ValidateAccess(bg, b.AccessToken); err != nil {
		t.Fatalf("other session must survive: %v", err)
	}
}

func TestRevokeSessionByRefreshTokenIsIdempotentButVerifiesTheSecret(t *testing.T) {
	e := newEnv(t)
	p := e.issue(t, "42")
	e.clock.Advance(90 * 24 * time.Hour) // expired: logout must still work
	for range 2 {
		if ok, err := e.svc.RevokeSessionByRefreshToken(bg, p.RefreshToken); !ok || err != nil {
			t.Fatalf("ok=%v err=%v", ok, err)
		}
	}
	for _, bad := range []string{"junk", token.FormatRefresh(token.NewUUID(), strings.Repeat("b", 64))} {
		if ok, err := e.svc.RevokeSessionByRefreshToken(bg, bad); ok || err != nil {
			t.Fatalf("%q: ok=%v err=%v", bad, ok, err)
		}
	}
}

func TestRevokeAllForSubjectHonoursExceptSession(t *testing.T) {
	e := newEnv(t)
	a, b := e.issue(t, "42"), e.issue(t, "42")
	other := e.issue(t, "99")
	if err := e.svc.RevokeAllForSubject(bg, "App\\Models\\User", "42", a.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ValidateAccess(bg, a.AccessToken); err != nil {
		t.Fatalf("excepted session revoked: %v", err)
	}
	if _, err := e.svc.ValidateAccess(bg, b.AccessToken); err == nil {
		t.Fatal("session b must be revoked")
	}
	if _, err := e.svc.ValidateAccess(bg, other.AccessToken); err != nil {
		t.Fatalf("another user's session revoked: %v", err)
	}
	ev := e.rec.all()[len(e.rec.all())-1]
	if got, ok := ev.(events.AllUserTokensRevoked); !ok || got.UserID != "42" {
		t.Fatalf("last event %#v", ev)
	}
}

func TestRevokeAccessTokenEmitsTokenRevoked(t *testing.T) {
	e := newEnv(t)
	p := e.issue(t, "42")
	if err := e.svc.RevokeAccessToken(bg, p.AccessTokenID); err != nil {
		t.Fatal(err)
	}
	if count[events.TokenRevoked](e.rec) != 1 {
		t.Fatal("TokenRevoked missing")
	}
	if _, err := e.svc.ValidateAccess(bg, p.AccessToken); err == nil {
		t.Fatal("revoked token validates")
	}
	if _, err := e.svc.Rotate(bg, p.RefreshToken); err == nil {
		t.Fatal("the refresh token of a revoked access token must not rotate")
	}
}

func TestRotateKeepsSessionScopesClaimsSubjectAndAudience(t *testing.T) {
	e := newEnv(t, func(o *token.Options) { o.Audience = "https://app.example.com" })
	r := req("42")
	r.Claims = map[string]any{"tenant": "acme"}
	r.SubjectType, r.SubjectID, r.DeviceID, r.DeviceName = "user", "42", "dev-1", "Phone"
	p, err := e.svc.Issue(bg, r)
	if err != nil {
		t.Fatal(err)
	}
	next, err := e.svc.Rotate(bg, p.RefreshToken, token.WithMeta("203.0.113.9", "UA/1"))
	if err != nil {
		t.Fatal(err)
	}
	if next.SessionID != p.SessionID || next.AccessTokenID == p.AccessTokenID {
		t.Fatal("session must persist, access id must change")
	}
	m := payload(t, next.AccessToken)
	if m["tenant"] != "acme" || m["aud"] != "https://app.example.com" || m["sid"] != p.SessionID {
		t.Fatalf("claims %v", m)
	}
	rec, _ := e.store.FindAccess(bg, next.AccessTokenID)
	if rec.DeviceID != "dev-1" || rec.DeviceName != "Phone" || rec.SubjectType != "user" || rec.IPAddress != "203.0.113.9" || rec.UserAgent != "UA/1" {
		t.Fatalf("rotated access row %+v", rec)
	}
	old, _ := e.store.FindRefresh(bg, p.RefreshTokenID, false)
	if old.RevokedAt == nil || old.ReplacedByID != next.RefreshTokenID {
		t.Fatalf("old row %+v", old)
	}
	if count[events.TokenIssued](e.rec) != 2 || count[events.TokenRefreshed](e.rec) != 1 {
		t.Fatalf("events %v", e.rec.all())
	}
}

func TestValidateAccessIsStateful(t *testing.T) {
	e := newEnv(t, func(o *token.Options) { o.Audience = "https://app.example.com" })
	p := e.issue(t, "42")
	v, err := e.svc.ValidateAccess(bg, p.AccessToken)
	if err != nil || v.Claims.Subject != "42" || v.Record.ID != p.AccessTokenID {
		t.Fatalf("%+v %v", v, err)
	}

	tamper := func(name string, mutate func(r *store.AccessRecord), want bool) {
		t.Helper()
		e := newEnv(t, func(o *token.Options) { o.Audience = "https://app.example.com" })
		p := e.issue(t, "42")
		e.store.Mutate(p.AccessTokenID, mutate)
		_, err := e.svc.ValidateAccess(bg, p.AccessToken)
		if (err == nil) != want {
			t.Fatalf("%s: err=%v", name, err)
		}
	}
	tamper("untouched", func(*store.AccessRecord) {}, true)
	tamper("revoked", func(r *store.AccessRecord) { n := t0; r.RevokedAt = &n }, false)
	tamper("sub mismatch", func(r *store.AccessRecord) { r.UserID = "43" }, false)
	tamper("sid mismatch", func(r *store.AccessRecord) { r.SessionID = token.NewUUID() }, false)
	tamper("scopes mismatch", func(r *store.AccessRecord) { r.Scopes = []string{"admin"} }, false)

	if _, err := e.svc.ValidateAccess(bg, "garbage"); !errors.Is(err, token.ErrUnauthenticated) {
		t.Fatal("garbage must be unauthenticated")
	}
}

func TestValidateAccessChecksIssuerAudienceAndExpiryWithSkew(t *testing.T) {
	e := newEnv(t, func(o *token.Options) { o.Audience = "https://app.example.com" })
	p := e.issue(t, "42")

	// minted with the same keys and store, but a foreign issuer / audience: the row exists, the claim check must refuse it
	foreign := newEnv(t, func(o *token.Options) {
		o.Keys, o.Store = e.repo, e.store
		o.Issuer, o.Audience = "https://evil.example.com", "https://app.example.com"
	})
	if _, err := e.svc.ValidateAccess(bg, foreign.issue(t, "42").AccessToken); !errors.Is(err, token.ErrUnauthenticated) {
		t.Fatalf("a foreign issuer must be refused: %v", err)
	}
	wrongAud := newEnv(t, func(o *token.Options) { o.Keys, o.Store = e.repo, e.store; o.Audience = "https://other.example.com" })
	if _, err := e.svc.ValidateAccess(bg, wrongAud.issue(t, "42").AccessToken); !errors.Is(err, token.ErrUnauthenticated) {
		t.Fatalf("a foreign audience must be refused: %v", err)
	}

	e.clock.Advance(15*time.Minute + 59*time.Second) // inside the 60 s skew
	if _, err := e.svc.ValidateAccess(bg, p.AccessToken); err != nil {
		t.Fatalf("inside skew: %v", err)
	}
	e.clock.Advance(2 * time.Second)
	if _, err := e.svc.ValidateAccess(bg, p.AccessToken); err == nil {
		t.Fatal("past expiry + skew must be refused")
	}
}

type failingTouch struct{ *memory.Store }

func (f failingTouch) TouchAccess(context.Context, string, time.Time) error {
	return errors.New("disk full")
}

func TestLastUsedWritesAreThrottledAndNeverFailTheRequest(t *testing.T) {
	e := newEnv(t, func(o *token.Options) { o.LastUsedInterval = 5 * time.Minute })
	p := e.issue(t, "42")
	rec := func() *time.Time { r, _ := e.store.FindAccess(bg, p.AccessTokenID); return r.LastUsedAt }

	e.svc.ValidateAccess(bg, p.AccessToken)
	first := rec()
	if first == nil {
		t.Fatal("first use must be recorded")
	}
	e.clock.Advance(2 * time.Minute)
	e.svc.ValidateAccess(bg, p.AccessToken)
	if !rec().Equal(*first) {
		t.Fatal("a write inside the interval must be skipped")
	}
	e.clock.Advance(4 * time.Minute)
	e.svc.ValidateAccess(bg, p.AccessToken)
	if !rec().After(*first) {
		t.Fatal("a write past the interval must happen")
	}

	ms, _ := memory.New("testing")
	broken := newEnv(t, func(o *token.Options) { o.Store = failingTouch{ms} })
	bp := broken.issue(t, "42")
	if _, err := broken.svc.ValidateAccess(bg, bp.AccessToken); err != nil {
		t.Fatalf("a failed last_used_at write must not fail the request: %v", err)
	}
}

func TestLastUsedThrottleRule(t *testing.T) {
	now := t0
	old := now.Add(-6 * time.Minute)
	recent := now.Add(-time.Minute)
	future := now.Add(time.Hour)
	cases := []struct {
		last     *time.Time
		interval time.Duration
		want     bool
	}{{nil, 5 * time.Minute, true}, {&old, 5 * time.Minute, true}, {&recent, 5 * time.Minute, false}, {&recent, 0, true}, {&future, 5 * time.Minute, false}}
	for i, c := range cases {
		if got := token.LastUsedDue(c.last, c.interval, now); got != c.want {
			t.Fatalf("case %d: got %v", i, got)
		}
	}
}

func TestMemoryStoreIsRefusedOutsideDevEnvironments(t *testing.T) {
	for _, env := range []string{"local", "testing", "dev", "development", "LOCAL"} {
		if _, err := memory.New(env); err != nil {
			t.Fatalf("%s: %v", env, err)
		}
	}
	for _, env := range []string{"production", "staging", "", "prod"} {
		if _, err := memory.New(env); err == nil {
			t.Fatalf("%q must be refused", env)
		}
	}
}

func TestEventsCarryIDsOnly(t *testing.T) {
	for _, ev := range []any{events.TokenIssued{}, events.TokenRefreshed{}, events.TokenRevoked{}, events.RefreshTokenReuseDetected{}, events.AllUserTokensRevoked{}, events.SessionRevoked{}} {
		typ := reflect.TypeOf(ev)
		for i := range typ.NumField() {
			f := typ.Field(i)
			name := strings.ToLower(f.Name)
			if f.Type.Kind() != reflect.String || strings.Contains(name, "secret") || strings.Contains(name, "hash") || name == "accesstoken" || name == "refreshtoken" {
				t.Fatalf("%s.%s (%s) is not an id", typ.Name(), f.Name, f.Type)
			}
		}
	}
	e := newEnv(t)
	p := e.issue(t, "42")
	secret := strings.SplitN(p.RefreshToken, ".", 2)[1]
	if s := fmt.Sprintf("%+v", e.rec.all()); strings.Contains(s, secret) || strings.Contains(s, p.AccessToken) {
		t.Fatalf("events leak tokens: %s", s)
	}
}

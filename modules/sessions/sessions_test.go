package sessions_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/sessions"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

const userType = "App\\Models\\User"

var t0 = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

func forEachDB(t *testing.T, fn func(t *testing.T, kind testapp.Kind)) {
	for _, kind := range testapp.Kinds {
		t.Run(string(kind), func(t *testing.T) {
			testapp.RequireKind(t, kind)
			fn(t, kind)
		})
	}
}

func login(t testing.TB, a *testapp.DBApp, user, device, ip, ua string) *token.TokenPair {
	t.Helper()
	p, err := a.Service(t).Issue(a.Context(), token.IssueRequest{
		UserType: userType, UserID: user, Scopes: []string{"a"},
		DeviceID: device, DeviceName: device, IPAddress: ip, UserAgent: ua,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func subject(user, current string) sessions.Subject {
	return sessions.Subject{UserType: userType, UserID: user, SessionID: current}
}

func liveRows(t testing.TB, a *testapp.DBApp, where string, args ...any) (access, refresh int) {
	t.Helper()
	ctx := a.Context()
	var err error
	if access, err = db.Table("sp_jwt_access_tokens").WhereNull("revoked_at").WhereRaw(where, args...).Count(ctx); err != nil {
		t.Fatal(err)
	}
	if refresh, err = db.Table("sp_jwt_refresh_tokens").WhereNull("revoked_at").WhereRaw(where, args...).Count(ctx); err != nil {
		t.Fatal(err)
	}
	return
}

func TestListShapeCurrentFlagNewestActivityFirstAndScoping(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, nil)
		svc := a.Sessions(t)
		a.TravelTo(t0)
		s1 := login(t, a, "42", "dev-a", "10.0.0.1", "UA-A")
		a.TravelTo(t0.Add(time.Minute))
		s2 := login(t, a, "42", "dev-b", "10.0.0.2", "UA-B")
		login(t, a, "43", "dev-z", "10.0.0.9", "UA-Z") // another subject
		// s1 is used later than s2 was created, so it sorts first
		a.TravelTo(t0.Add(5 * time.Minute))
		if _, err := a.Service(t).ValidateAccess(a.Context(), s1.AccessToken); err != nil {
			t.Fatal(err)
		}

		list, err := svc.List(a.Context(), subject("42", s2.SessionID))
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 2 || list[0].ID != s1.SessionID || list[1].ID != s2.SessionID {
			t.Fatalf("order: %+v", list)
		}
		if list[0].Current || !list[1].Current {
			t.Fatalf("current flag: %+v", list)
		}
		first := list[0]
		if first.DeviceID != "dev-a" || first.DeviceName != "dev-a" || first.IPAddress != "10.0.0.1" || first.UserAgent != "UA-A" {
			t.Fatalf("fields: %+v", first)
		}
		if first.CreatedAt == nil || !first.CreatedAt.Equal(t0) || first.LastUsedAt == nil || !first.LastUsedAt.Equal(t0.Add(5*time.Minute)) {
			t.Fatalf("times: %+v", first)
		}
		if list[1].LastUsedAt != nil {
			t.Fatalf("an unused session has no last_used_at: %+v", list[1])
		}
	})
}

func TestListLeavesOutRevokedAndExpiredSessions(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, map[string]string{"SP_JWT_REFRESH_TTL_DAYS": "1"})
		svc := a.Sessions(t)
		a.TravelTo(t0)
		old := login(t, a, "42", "dev-old", "1.1.1.1", "UA")
		a.TravelTo(t0.Add(23 * time.Hour))
		gone := login(t, a, "42", "dev-gone", "1.1.1.1", "UA")
		keep := login(t, a, "42", "dev-keep", "1.1.1.1", "UA")
		if err := a.Service(t).RevokeSession(a.Context(), gone.SessionID); err != nil {
			t.Fatal(err)
		}
		a.TravelTo(t0.Add(25 * time.Hour)) // old's refresh token is past its day
		list, err := svc.List(a.Context(), subject("42", ""))
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 || list[0].ID != keep.SessionID {
			t.Fatalf("want only the live session, got %+v (old=%s)", list, old.SessionID)
		}
	})
}

func TestListIsCappedAtFiveHundredNewestFirst(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, nil)
	svc := a.Sessions(t)
	a.TravelTo(t0)
	for i := range 505 {
		a.TravelTo(t0.Add(time.Duration(i) * time.Second))
		login(t, a, "42", fmt.Sprintf("d%d", i), "1.1.1.1", "UA")
	}
	list, err := svc.List(a.Context(), subject("42", ""))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != sessions.MaxSessions || list[0].DeviceID != "d504" || list[499].DeviceID != "d5" {
		t.Fatalf("len=%d first=%s last=%s", len(list), list[0].DeviceID, list[len(list)-1].DeviceID)
	}
}

func TestRevokeOthersKeepsTheCallersSession(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, nil)
		svc := a.Sessions(t)
		mine := login(t, a, "42", "dev-a", "1.1.1.1", "UA")
		other := login(t, a, "42", "dev-b", "1.1.1.2", "UA")
		foreign := login(t, a, "43", "dev-c", "1.1.1.3", "UA")
		if err := svc.RevokeOthers(a.Context(), subject("42", mine.SessionID)); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Service(t).ValidateAccess(a.Context(), mine.AccessToken); err != nil {
			t.Fatalf("the caller's own token was revoked: %v", err)
		}
		if _, err := a.Service(t).ValidateAccess(a.Context(), other.AccessToken); err == nil {
			t.Fatal("the other session survived")
		}
		if _, err := a.Service(t).ValidateAccess(a.Context(), foreign.AccessToken); err != nil {
			t.Fatalf("another subject was touched: %v", err)
		}
		a.Events.AssertDispatchedTimes[events.AllUserTokensRevoked](1)
	})
}

func TestRevokeUnknownForeignAndMalformedAreNotFoundButAlreadyRevokedIsIdempotent(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, nil)
		svc := a.Sessions(t)
		mine := login(t, a, "42", "dev-a", "1.1.1.1", "UA")
		theirs := login(t, a, "43", "dev-b", "1.1.1.2", "UA")
		ctx := a.Context()
		for name, id := range map[string]string{
			"foreign": theirs.SessionID, "unknown": token.NewUUID(), "malformed": "not-a-uuid", "empty": "",
			"sql": "x' OR '1'='1", "uppercase": "ABCDEF01-2345-6789-ABCD-EF0123456789",
		} {
			ok, err := svc.Revoke(ctx, subject("42", mine.SessionID), id)
			if ok || err != nil {
				t.Fatalf("%s: ok=%v err=%v", name, ok, err)
			}
		}
		if _, err := a.Service(t).ValidateAccess(ctx, theirs.AccessToken); err != nil {
			t.Fatalf("a foreign revoke must not touch the other subject: %v", err)
		}
		a.Events.AssertNotDispatched[events.SessionRevoked]()

		ok, err := svc.Revoke(ctx, subject("42", mine.SessionID), mine.SessionID)
		if !ok || err != nil {
			t.Fatalf("own session: ok=%v err=%v", ok, err)
		}
		a.Events.AssertDispatchedTimes[events.SessionRevoked](1)
		// PHP only checks that an access row of the caller exists: a second DELETE answers 200 again.
		if ok, err := svc.Revoke(ctx, subject("42", ""), mine.SessionID); !ok || err != nil {
			t.Fatalf("already revoked must stay found (PHP is idempotent): ok=%v err=%v", ok, err)
		}
		a.Events.AssertDispatchedTimes[events.SessionRevoked](1) // nothing was revoked the second time
		// a foreign subject still cannot probe it
		if ok, err := svc.Revoke(ctx, subject("43", ""), mine.SessionID); ok || err != nil {
			t.Fatalf("foreign: ok=%v err=%v", ok, err)
		}
	})
}

func TestRevokeDeviceRevokesEverySessionOfThatDeviceOnly(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, nil)
		svc := a.Sessions(t)
		d1 := login(t, a, "42", "dev-a", "1.1.1.1", "UA")
		d2 := login(t, a, "42", "dev-a", "1.1.1.1", "UA")
		keep := login(t, a, "42", "dev-b", "1.1.1.1", "UA")
		foreign := login(t, a, "43", "dev-a", "1.1.1.1", "UA")
		ctx := a.Context()
		ok, err := svc.RevokeDevice(ctx, subject("42", keep.SessionID), "dev-a")
		if !ok || err != nil {
			t.Fatalf("ok=%v err=%v", ok, err)
		}
		for _, p := range []*token.TokenPair{d1, d2} {
			if _, err := a.Service(t).ValidateAccess(ctx, p.AccessToken); err == nil {
				t.Fatal("a session of the device survived")
			}
		}
		for _, p := range []*token.TokenPair{keep, foreign} {
			if _, err := a.Service(t).ValidateAccess(ctx, p.AccessToken); err != nil {
				t.Fatalf("a session of another device or subject was revoked: %v", err)
			}
		}
		if ac, rc := liveRows(t, a, "user_id = ?", "42"); ac != 1 || rc != 1 {
			t.Fatalf("live rows of 42: access=%d refresh=%d", ac, rc)
		}
		// PHP: a device with any session of the caller (revoked or not) is found, so the retry is a 200 again
		if ok, err := svc.RevokeDevice(ctx, subject("42", ""), "dev-a"); !ok || err != nil {
			t.Fatalf("already revoked device must stay found: ok=%v err=%v", ok, err)
		}
		a.Events.AssertDispatchedTimes[events.SessionRevoked](2) // the retry revoked nothing
		// unknown devices and a case variant (exact match)
		for _, id := range []string{"nope", "DEV-B"} {
			if ok, err := svc.RevokeDevice(ctx, subject("42", ""), id); ok || err != nil {
				t.Fatalf("device %q: ok=%v err=%v", id, ok, err)
			}
		}
	})
}

func TestRevokeVersusConcurrentRotateLeavesNoLiveRows(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, nil)
		svc, tokens := a.Sessions(t), a.Service(t)
		for round := range 12 {
			user := fmt.Sprint(100 + round)
			p := login(t, a, user, "dev", "1.1.1.1", "UA")
			var wg sync.WaitGroup
			errs := make(chan error, 2)
			wg.Add(2)
			go func() { defer wg.Done(); _, err := tokens.Rotate(a.Context(), p.RefreshToken); errs <- err }()
			go func() {
				defer wg.Done()
				_, err := svc.Revoke(a.Context(), subject(user, ""), p.SessionID)
				errs <- err
			}()
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil && !errors.Is(err, token.ErrUnauthenticated) {
					t.Fatalf("round %d: %v", round, err)
				}
			}
			if ac, rc := liveRows(t, a, "user_id = ?", user); ac != 0 || rc != 0 {
				t.Fatalf("round %d left live rows: access=%d refresh=%d", round, ac, rc)
			}
		}
	})
}

func TestRevokeDeviceVersusConcurrentRotateLeavesNoLiveRows(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, nil)
		svc, tokens := a.Sessions(t), a.Service(t)
		for round := range 12 {
			user := fmt.Sprint(200 + round)
			p := login(t, a, user, "dev", "1.1.1.1", "UA")
			var wg sync.WaitGroup
			errs := make(chan error, 2)
			wg.Add(2)
			go func() { defer wg.Done(); _, err := tokens.Rotate(a.Context(), p.RefreshToken); errs <- err }()
			go func() {
				defer wg.Done()
				_, err := svc.RevokeDevice(a.Context(), subject(user, ""), "dev")
				errs <- err
			}()
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil && !errors.Is(err, token.ErrUnauthenticated) {
					t.Fatalf("round %d: %v", round, err)
				}
			}
			if ac, rc := liveRows(t, a, "user_id = ?", user); ac != 0 || rc != 0 {
				t.Fatalf("round %d left live rows: access=%d refresh=%d", round, ac, rc)
			}
		}
	})
}

func TestSubjectLookupsAreCaseSensitive(t *testing.T) {
	// "App\Models\User" and "app\models\user" differ only by case: a case-insensitive
	// MySQL collation would merge them without BINARY.
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, map[string]string{"SP_JWT_NEW_DEVICE_EVENT": "true"})
		svc, tokens := a.Sessions(t), a.Service(t)
		ctx := a.Context()
		lower := "app\\models\\user"
		up, err := tokens.Issue(ctx, token.IssueRequest{UserType: userType, UserID: "42", DeviceID: "dev"})
		if err != nil {
			t.Fatal(err)
		}
		lo, err := tokens.Issue(ctx, token.IssueRequest{UserType: lower, UserID: "42", DeviceID: "dev"})
		if err != nil {
			t.Fatal(err)
		}
		list, err := svc.List(ctx, sessions.Subject{UserType: userType, UserID: "42"})
		if err != nil || len(list) != 1 || list[0].ID != up.SessionID {
			t.Fatalf("list merged the case variants: %+v %v", list, err)
		}
		if ok, err := svc.Revoke(ctx, sessions.Subject{UserType: userType, UserID: "42"}, lo.SessionID); ok || err != nil {
			t.Fatalf("revoked another subject's session: ok=%v err=%v", ok, err)
		}
		if ok, err := svc.RevokeDevice(ctx, sessions.Subject{UserType: userType, UserID: "42"}, "dev"); !ok || err != nil {
			t.Fatalf("ok=%v err=%v", ok, err)
		}
		if _, err := tokens.ValidateAccess(ctx, lo.AccessToken); err != nil {
			t.Fatalf("revoking %q revoked %q: %v", userType, lower, err)
		}
		// the second type's first login is its first ever: no event for either
		a.Events.AssertNotDispatched[events.NewDeviceLogin]()
	})
}

func TestNewDeviceLoginFiresForAnUnseenDeviceNeverForTheFirstEverLogin(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, map[string]string{"SP_JWT_NEW_DEVICE_EVENT": "true"})
		login(t, a, "42", "dev-a", "1.1.1.1", "UA")
		a.Events.AssertNotDispatched[events.NewDeviceLogin]() // first ever
		login(t, a, "42", "dev-a", "9.9.9.9", "Other")        // known device id wins over ip/ua
		a.Events.AssertNotDispatched[events.NewDeviceLogin]()
		p := login(t, a, "42", "dev-b", "1.1.1.1", "UA") // unseen device id
		a.Events.AssertDispatchedTimes[events.NewDeviceLogin](1)
		a.Events.AssertDispatched(func(e events.NewDeviceLogin) bool {
			return e.UserType == userType && e.UserID == "42" && e.DeviceID == "dev-b" &&
				e.SessionID == p.SessionID && e.AccessTokenID == p.AccessTokenID && e.IPAddress == "1.1.1.1" && e.UserAgent == "UA"
		})
		login(t, a, "43", "dev-b", "1.1.1.1", "UA") // first ever of 43: history is per subject
		a.Events.AssertDispatchedTimes[events.NewDeviceLogin](1)
	})
}

func TestNewDeviceLoginWithoutADeviceIdUsesIPAndUserAgent(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, map[string]string{"SP_JWT_NEW_DEVICE_EVENT": "true"})
		login(t, a, "42", "", "1.1.1.1", "UA")
		login(t, a, "42", "", "1.1.1.1", "UA") // same pair
		a.Events.AssertNotDispatched[events.NewDeviceLogin]()
		login(t, a, "42", "", "1.1.1.2", "UA") // new ip
		a.Events.AssertDispatchedTimes[events.NewDeviceLogin](1)
		login(t, a, "42", "", "1.1.1.1", "UA2") // new user agent
		a.Events.AssertDispatchedTimes[events.NewDeviceLogin](2)
		login(t, a, "42", "", "", "") // no ip and no user agent (NULL = NULL)
		a.Events.AssertDispatchedTimes[events.NewDeviceLogin](3)
		login(t, a, "42", "", "", "")
		a.Events.AssertDispatchedTimes[events.NewDeviceLogin](3)
	})
}

func TestNewDeviceLoginIsOffByDefaultAndNotFiredByARefresh(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, nil)
	login(t, a, "42", "dev-a", "1.1.1.1", "UA")
	login(t, a, "42", "dev-b", "1.1.1.1", "UA")
	a.Events.AssertNotDispatched[events.NewDeviceLogin]()

	b := testapp.NewDB(t, testapp.SQLite, map[string]string{"SP_JWT_NEW_DEVICE_EVENT": "true"})
	p := login(t, b, "42", "dev-a", "1.1.1.1", "UA")
	if _, err := b.Service(t).Rotate(b.Context(), p.RefreshToken, token.WithMeta("8.8.8.8", "Other")); err != nil {
		t.Fatal(err)
	}
	b.Events.AssertNotDispatched[events.NewDeviceLogin]()
}

func TestNewDeviceLoginIsDispatchedWithTheTransactionContext(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, map[string]string{"SP_JWT_NEW_DEVICE_EVENT": "true"})
	login(t, a, "42", "dev-a", "1.1.1.1", "UA")
	boom := errors.New("boom")
	err := db.Transaction(a.Context(), func(ctx context.Context) error {
		if _, err := a.Service(t).Issue(ctx, token.IssueRequest{UserType: userType, UserID: "42", DeviceID: "dev-new"}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	a.Events.AssertNotDispatched[events.NewDeviceLogin]() // held until commit, dropped on rollback
	login(t, a, "42", "dev-new", "1.1.1.1", "UA")
	a.Events.AssertDispatchedTimes[events.NewDeviceLogin](1)
}

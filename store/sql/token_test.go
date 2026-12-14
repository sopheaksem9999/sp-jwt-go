package sqlstore_test

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/schema"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

const userType = "App\\Models\\User"

func forEachDB(t *testing.T, fn func(t *testing.T, kind testapp.Kind)) {
	for _, kind := range testapp.Kinds {
		t.Run(string(kind), func(t *testing.T) {
			testapp.RequireKind(t, kind)
			fn(t, kind)
		})
	}
}

func issue(t testing.TB, a *testapp.DBApp, svc *token.Service, user string) *token.TokenPair {
	t.Helper()
	p, err := svc.Issue(a.Context(), token.IssueRequest{UserType: userType, UserID: user, Scopes: []string{"records:read"}, Claims: map[string]any{"tenant": "acme"}})
	if err != nil {
		t.Fatal(err)
	}
	return p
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

func TestRotationRoundTripStoresTheContractColumns(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		for _, idType := range []string{"integer", "uuid"} {
			t.Run(idType, func(t *testing.T) {
				a := testapp.NewDB(t, kind, map[string]string{"SP_JWT_ID_TYPE": idType, "SP_JWT_ISSUER": "https://api.example.com"})
				svc := a.Service(t)
				user := "42"
				if idType == "uuid" {
					user = token.NewUUID()
				}
				ctx := a.Context()
				a.TravelTo(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
				p, err := svc.Issue(ctx, token.IssueRequest{UserType: userType, UserID: user, Scopes: []string{"a", "b"}, Claims: map[string]any{"tenant": "acme"}, SubjectType: "user", SubjectID: user})
				if err != nil {
					t.Fatal(err)
				}
				refresh := func() *db.Query { return db.Table("sp_jwt_refresh_tokens").WhereEq("id", p.RefreshTokenID) }
				hash, err := refresh().Value[string](ctx, "secret_hash")
				if err != nil {
					t.Fatal(err)
				}
				keyID, _ := refresh().Value[string](ctx, "hash_key_id")
				secret := strings.SplitN(p.RefreshToken, ".", 2)[1]
				if len(hash) != 64 || hash == secret || keyID != "default" {
					t.Fatalf("stored hash/key id wrong: %q %q", hash, keyID)
				}
				next, err := svc.Rotate(ctx, p.RefreshToken)
				if err != nil {
					t.Fatal(err)
				}
				v, err := svc.ValidateAccess(ctx, next.AccessToken)
				if err != nil || v.Claims.Subject != user || v.Claims.Extra["tenant"] != "acme" || len(v.Record.Scopes) != 2 {
					t.Fatalf("%+v %v", v, err)
				}
				revokedAt, _ := refresh().Value[*time.Time](ctx, "revoked_at")
				replaced, _ := refresh().Value[string](ctx, "replaced_by_id")
				if revokedAt == nil || replaced != next.RefreshTokenID {
					t.Fatalf("old row: revoked_at=%v replaced_by_id=%q", revokedAt, replaced)
				}
				if _, err := svc.Rotate(ctx, p.RefreshToken); !errors.Is(err, token.ErrUnauthenticated) {
					t.Fatalf("replay: %v", err)
				}
				// the reuse revoked the whole session
				if _, err := svc.ValidateAccess(ctx, next.AccessToken); err == nil {
					t.Fatal("reuse detection must revoke the session")
				}
			})
		}
	})
}

func TestFiftyWayConcurrentRotateExactlyOneWinner(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		for _, mode := range []string{"revoke_session", "none"} {
			t.Run(mode, func(t *testing.T) {
				a := testapp.NewDB(t, kind, map[string]string{"SP_JWT_REUSE_DETECTION": mode})
				svc := a.Service(t)
				p := issue(t, a, svc, "42")

				var mu sync.Mutex
				wins, rejects := 0, 0
				var other []error
				var wg sync.WaitGroup
				start := make(chan struct{})
				for range 50 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						_, err := svc.Rotate(a.Context(), p.RefreshToken)
						mu.Lock()
						defer mu.Unlock()
						switch {
						case err == nil:
							wins++
						case errors.Is(err, token.ErrUnauthenticated):
							rejects++
						default:
							other = append(other, err)
						}
					}()
				}
				close(start)
				wg.Wait()
				if wins != 1 || rejects != 49 || len(other) != 0 {
					t.Fatalf("wins=%d rejects=%d other=%v", wins, rejects, other)
				}
				ctx := a.Context()
				ac, _ := db.Table("sp_jwt_access_tokens").Count(ctx)
				rc, _ := db.Table("sp_jwt_refresh_tokens").Count(ctx)
				if ac != 2 || rc != 2 {
					t.Fatalf("orphan rows: access=%d refresh=%d", ac, rc)
				}
				_, live := liveRows(t, a, "1 = 1")
				want := 0
				if mode == "none" {
					want = 1
				}
				if live != want {
					t.Fatalf("live refresh rows = %d, want %d", live, want)
				}
			})
		}
	})
}

func TestRevokeVersusRotateRaceLeavesNoLiveRows(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, nil)
		svc := a.Service(t)
		for round := range 15 {
			p := issue(t, a, svc, fmt.Sprint(100+round))
			var wg sync.WaitGroup
			wg.Add(2)
			errs := make(chan error, 2)
			go func() { defer wg.Done(); _, err := svc.Rotate(a.Context(), p.RefreshToken); errs <- err }()
			go func() { defer wg.Done(); errs <- svc.RevokeSession(a.Context(), p.SessionID) }()
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil && !errors.Is(err, token.ErrUnauthenticated) {
					t.Fatalf("round %d: %v", round, err)
				}
			}
			ac, rc := liveRows(t, a, "user_id = ?", fmt.Sprint(100+round))
			if ac != 0 || rc != 0 {
				t.Fatalf("round %d left live rows: access=%d refresh=%d", round, ac, rc)
			}
		}
	})
}

func TestRolledBackRotationDispatchesNoEventAndKeepsTheToken(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, nil)
	svc := a.Service(t)
	p := issue(t, a, svc, "42")
	a.Events.AssertDispatchedTimes[events.TokenIssued](1)

	boom := errors.New("boom")
	err := db.Transaction(a.Context(), func(ctx context.Context) error {
		if _, err := svc.Rotate(ctx, p.RefreshToken); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	a.Events.AssertDispatchedTimes[events.TokenIssued](1)
	a.Events.AssertNotDispatched[events.TokenRefreshed]()
	if _, live := liveRows(t, a, "id = ?", p.RefreshTokenID); live != 1 {
		t.Fatal("the rolled-back rotation consumed the token")
	}

	// and the same rotation committed does dispatch, once, after the commit
	if _, err := svc.Rotate(a.Context(), p.RefreshToken); err != nil {
		t.Fatal(err)
	}
	a.Events.AssertDispatchedTimes[events.TokenRefreshed](1)
}

func TestWrongSecretReplayRevokesNothingOnSQLAndEmitsNothing(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, nil)
		svc := a.Service(t)
		p := issue(t, a, svc, "42")
		if _, err := svc.Rotate(a.Context(), p.RefreshToken); err != nil {
			t.Fatal(err)
		}
		_, liveBefore := liveRows(t, a, "1 = 1")
		forged := token.FormatRefresh(p.RefreshTokenID, strings.Repeat("0", 64))
		if _, err := svc.Rotate(a.Context(), forged); !errors.Is(err, token.ErrUnauthenticated) {
			t.Fatal(err)
		}
		if _, liveAfter := liveRows(t, a, "1 = 1"); liveAfter != liveBefore || liveBefore != 1 {
			t.Fatalf("live %d -> %d", liveBefore, liveAfter)
		}
		a.Events.AssertNotDispatched[events.RefreshTokenReuseDetected]()
		a.Events.AssertNotDispatched[events.SessionRevoked]()
	})
}

func TestIdentityLookupsAreCaseSensitive(t *testing.T) {
	// user_type differs only by case: a case-insensitive MySQL collation would merge them without BINARY
	const lowerType = "app\\models\\user"
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, map[string]string{"SP_JWT_REUSE_DETECTION": "revoke_user"})
		svc := a.Service(t)
		ctx := a.Context()
		upper, err := svc.Issue(ctx, token.IssueRequest{UserType: userType, UserID: "42", Scopes: []string{"a"}})
		if err != nil {
			t.Fatal(err)
		}
		lower, err := svc.Issue(ctx, token.IssueRequest{UserType: lowerType, UserID: "42", Scopes: []string{"a"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RevokeAllForSubject(ctx, userType, "42", ""); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.ValidateAccess(ctx, lower.AccessToken); err != nil {
			t.Fatalf("revoking %q revoked %q: %v", userType, lowerType, err)
		}
		if _, err := svc.ValidateAccess(ctx, upper.AccessToken); err == nil {
			t.Fatal("the exact subject must be revoked")
		}
		// reuse under revoke_user must not cross the case boundary either
		next, err := svc.Rotate(ctx, lower.RefreshToken)
		if err != nil {
			t.Fatal(err)
		}
		again, err := svc.Issue(ctx, token.IssueRequest{UserType: userType, UserID: "42", Scopes: []string{"a"}})
		if err != nil {
			t.Fatal(err)
		}
		svc.Rotate(ctx, lower.RefreshToken) // replay -> revoke_user for the lower-case type only
		if _, err := svc.ValidateAccess(ctx, next.AccessToken); err == nil {
			t.Fatal("the replayed subject's own tokens must be revoked")
		}
		if _, err := svc.ValidateAccess(ctx, again.AccessToken); err != nil {
			t.Fatalf("the other-case subject was revoked by reuse: %v", err)
		}
	})
}

var phpIndexes = []string{
	"sp_jwt_access_tokens_session_index", "sp_jwt_access_tokens_device_index", "sp_jwt_access_tokens_key_index",
	"sp_jwt_access_tokens_last_used_index", "sp_jwt_access_tokens_revoked_index", "sp_jwt_access_tokens_expiry_index",
	"sp_jwt_access_tokens_user_index", "sp_jwt_access_tokens_subject_index",
	"sp_jwt_refresh_tokens_session_index", "sp_jwt_refresh_tokens_hash_key_index", "sp_jwt_refresh_tokens_replaced_index",
	"sp_jwt_refresh_tokens_revoked_index", "sp_jwt_refresh_tokens_expiry_index", "sp_jwt_refresh_tokens_access_index",
	"sp_jwt_refresh_tokens_user_index",
}

func TestMigrationsCreateThePHPColumnsAndIndexNames(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, nil)
		ctx := a.Context()
		for table, cols := range map[string][]string{
			"sp_jwt_access_tokens":  {"id", "user_type", "user_id", "session_id", "device_id", "device_name", "subject_type", "subject_id", "scopes", "claims", "issuer", "audience", "key_id", "ip_address", "user_agent", "last_used_at", "revoked_at", "expires_at", "created_at", "updated_at"},
			"sp_jwt_refresh_tokens": {"id", "access_token_id", "user_type", "user_id", "session_id", "secret_hash", "hash_key_id", "scopes", "claims", "replaced_by_id", "revoked_at", "expires_at", "created_at", "updated_at"},
		} {
			if ok, err := schema.HasColumns(ctx, table, cols...); err != nil || !ok {
				t.Fatalf("%s columns: %v %v", table, ok, err)
			}
		}
		for _, idx := range phpIndexes {
			table := "sp_jwt_access_tokens"
			if strings.HasPrefix(idx, "sp_jwt_refresh") {
				table = "sp_jwt_refresh_tokens"
			}
			if ok, err := schema.HasIndex(ctx, table, idx); err != nil || !ok {
				t.Fatalf("index %s missing (%v)", idx, err)
			}
		}
	})
}

func TestMigrationsAreANoOpOnExistingPHPTables(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, nil)
	ctx := a.Context()
	// a PHP database: tables exist (with a marker row), the migrate bookkeeping does not know our run
	if _, err := db.Exec(ctx, "INSERT INTO sp_jwt_access_tokens (id, user_type, user_id, session_id, scopes, claims, issuer, expires_at) VALUES ('a','t','1','s','[]','[]','i','2026-01-01 00:00:00')"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "DELETE FROM migrations WHERE migration LIKE '%sp_jwt_%'"); err != nil {
		t.Fatal(err)
	}
	a.Command("migrate").AssertSuccessful()
	if n, err := db.Table("sp_jwt_access_tokens").Count(ctx); err != nil || n != 1 {
		t.Fatalf("rows after the second migrate: %d %v", n, err)
	}
	names, err := db.Table("migrations").Pluck[string](ctx, "migration")
	if err != nil {
		t.Fatal(err)
	}
	want := regexp.MustCompile(`^2026_06_11_00000[12]_create_sp_jwt_(access|refresh)_tokens_table$`)
	found := 0
	for _, n := range names {
		if want.MatchString(n) {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("PHP migration names not recorded verbatim: %v", names)
	}
}

var _ = laraveltest.New

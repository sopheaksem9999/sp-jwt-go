package external_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/db"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/external"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/store/memory"
)

const table = "sp_jwt_external_identities"

// TEST-ONLY application key and cipher of the PHP fixture app (testdata/php/laravel_app.php).
const (
	appKey    = "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	appCipher = "AES-256-CBC"
)

func forEachDB(t *testing.T, fn func(t *testing.T, kind testapp.Kind)) {
	for _, kind := range testapp.Kinds {
		t.Run(string(kind), func(t *testing.T) {
			testapp.RequireKind(t, kind)
			fn(t, kind)
		})
	}
}

func env(extra map[string]string) map[string]string {
	e := map[string]string{
		"APP_KEY": appKey, "APP_CIPHER": appCipher,
		"SP_JWT_EXTERNAL_IDENTITIES_ENABLED": "true", "SP_JWT_EXTERNAL_STORE_PROVIDER_TOKENS": "true",
	}
	for k, v := range extra {
		e[k] = v
	}
	return e
}

func gh(email string) external.Identity {
	return external.Identity{
		Provider: "github", ProviderUserID: "gh-1001", Email: email, EmailVerified: true, Name: "Ada", Avatar: "https://example.test/a.png",
		RawProfile:     map[string]any{"login": "ada"},
		ProviderTokens: map[string]any{"access_token": "gho_secret_token", "refresh_token": "ghr_secret_token"},
	}
}

func rawTokens(t *testing.T, a *testapp.DBApp, provider, id string) (string, bool) {
	t.Helper()
	vals, err := db.Table(table).WhereEq("provider", provider).WhereEq("provider_user_id", id).Pluck[*string](a.Context(), "provider_tokens")
	if err != nil || len(vals) != 1 {
		t.Fatalf("rows=%d err=%v", len(vals), err)
	}
	if vals[0] == nil {
		return "", false
	}
	return *vals[0], true
}

func TestProviderTokensAreEncryptedAtRestAndReadBack(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, env(nil))
		svc := a.External(t)
		rec, err := svc.Store(a.Context(), gh("ada@example.test"), &external.User{Type: "App\\Models\\User", ID: "42"})
		if err != nil {
			t.Fatal(err)
		}
		if rec.ProviderTokens["access_token"] != "gho_secret_token" || rec.UserType != "App\\Models\\User" || rec.UserID != "42" {
			t.Fatalf("record %+v", rec)
		}
		raw, ok := rawTokens(t, a, "github", "gh-1001")
		if !ok {
			t.Fatal("provider_tokens is NULL")
		}
		var col map[string]string
		if err := json.Unmarshal([]byte(raw), &col); err != nil || len(col) != 1 || col["enc"] == "" {
			t.Fatalf("column must be {\"enc\":\"<ciphertext>\"}: %q %v", raw, err)
		}
		if strings.Contains(raw, "gho_secret_token") || strings.Contains(raw, "ghr_") {
			t.Fatal("a provider token is readable at rest")
		}
		got, err := svc.Find(a.Context(), "github", "gh-1001")
		if err != nil || got == nil || got.ProviderTokens["refresh_token"] != "ghr_secret_token" || got.RawProfile["login"] != "ada" || !got.EmailVerified {
			t.Fatalf("find: %+v %v", got, err)
		}
	})
}

func TestProviderTokensAreNotKeptUnlessEnabled(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, env(map[string]string{"SP_JWT_EXTERNAL_STORE_PROVIDER_TOKENS": "false"}))
	if _, err := a.External(t).Store(a.Context(), gh("a@example.test"), nil); err != nil {
		t.Fatal(err)
	}
	if raw, ok := rawTokens(t, a, "github", "gh-1001"); ok {
		t.Fatalf("provider_tokens must be NULL, got %q", raw)
	}
}

func TestPlainTokensWhenEncryptionIsOff(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, env(map[string]string{"SP_JWT_EXTERNAL_ENCRYPT_PROVIDER_TOKENS": "false"}))
	svc := a.External(t)
	if _, err := svc.Store(a.Context(), gh("a@example.test"), nil); err != nil {
		t.Fatal(err)
	}
	raw, _ := rawTokens(t, a, "github", "gh-1001")
	if !strings.Contains(raw, "gho_secret_token") || strings.Contains(raw, `"enc"`) {
		t.Fatalf("expected plain JSON, got %q", raw)
	}
	got, _ := svc.Find(a.Context(), "github", "gh-1001")
	if got == nil || got.ProviderTokens["access_token"] != "gho_secret_token" {
		t.Fatalf("%+v", got)
	}
}

func TestLegacyPlaintextRowReadsAndIsEncryptedOnTheNextWrite(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, env(nil))
		svc := a.External(t)
		now := "2025-12-10 03:00:00"
		var tokens, profile any = `{"access_token":"legacy_plain"}`, `{"login":"old"}`
		if kind == testapp.Postgres {
			tokens, profile = db.Raw("CAST(? AS json)", tokens), db.Raw("CAST(? AS json)", profile)
		}
		id, ts := any("0195f7e0-aaaa-7bbb-8ccc-ddddeeeeffff"), any(now)
		if kind == testapp.Postgres {
			id, ts = db.Raw("CAST(? AS uuid)", id), db.Raw("CAST(? AS timestamp)", now)
		}
		if err := db.Table(table).Insert(a.Context(), db.Values{
			"id": id, "provider": "google", "provider_user_id": "g-1", "email": "l@example.test", "raw_profile": profile,
			"provider_tokens": tokens, "created_at": ts, "updated_at": ts,
		}); err != nil {
			t.Fatal(err)
		}
		got, err := svc.Find(a.Context(), "google", "g-1")
		if err != nil || got == nil || got.ProviderTokens["access_token"] != "legacy_plain" || got.ID != "0195f7e0-aaaa-7bbb-8ccc-ddddeeeeffff" {
			t.Fatalf("legacy row: %+v %v", got, err)
		}
		in := gh("l@example.test")
		in.Provider, in.ProviderUserID = "google", "g-1"
		in.ProviderTokens = map[string]any{"access_token": "fresh"}
		rec, err := svc.Store(a.Context(), in, nil)
		if err != nil || rec.ID != "0195f7e0-aaaa-7bbb-8ccc-ddddeeeeffff" {
			t.Fatalf("rewrite must update the PHP row in place: %+v %v", rec, err)
		}
		raw, _ := rawTokens(t, a, "google", "g-1")
		if !strings.HasPrefix(raw, `{"enc":`) || strings.Contains(raw, "fresh") {
			t.Fatalf("the rewritten row must be encrypted: %q", raw)
		}
	})
}

func TestOmittingTheUserKeepsTheLinkAndUnlinkRemovesIt(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, env(nil))
		svc := a.External(t)
		ctx := a.Context()
		if _, err := svc.Store(ctx, gh("a@example.test"), &external.User{Type: "App\\Models\\User", ID: "7"}); err != nil {
			t.Fatal(err)
		}
		rec, err := svc.Store(ctx, gh("changed@example.test"), nil)
		if err != nil || rec.UserID != "7" || rec.UserType != "App\\Models\\User" || rec.Email != "changed@example.test" {
			t.Fatalf("a second store without a user keeps the link: %+v %v", rec, err)
		}
		if err := svc.Unlink(ctx, "github", "gh-1001"); err != nil {
			t.Fatal(err)
		}
		got, err := svc.Find(ctx, "github", "gh-1001")
		if err != nil || got == nil || got.UserID != "" || got.UserType != "" || got.Email != "changed@example.test" {
			t.Fatalf("unlink clears only the link: %+v %v", got, err)
		}
		if _, err := svc.Store(ctx, gh("a@example.test"), &external.User{Type: "App\\Models\\User", ID: "9"}); err != nil {
			t.Fatal(err)
		}
		got, _ = svc.Find(ctx, "github", "gh-1001")
		if got.UserID != "9" {
			t.Fatalf("relink: %+v", got)
		}
	})
}

func TestTheSameIdentityUpdatesOneRow(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, env(nil))
		svc := a.External(t)
		ctx := a.Context()
		first, err := svc.Store(ctx, gh("a@example.test"), nil)
		if err != nil {
			t.Fatal(err)
		}
		a.TravelTo(time.Now().Add(2 * time.Hour))
		second, err := svc.Store(ctx, gh("b@example.test"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := db.Table(table).Count(ctx); n != 1 || first.ID != second.ID || second.Email != "b@example.test" {
			t.Fatalf("rows=%d ids %s %s", n, first.ID, second.ID)
		}
		if !second.LastResolvedAt.After(*first.LastResolvedAt) || !second.CreatedAt.Equal(first.CreatedAt) {
			t.Fatalf("last_resolved_at moves, created_at stays: %+v %+v", first, second)
		}
	})
}

func TestConcurrentFirstStoresCreateOneRow(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, env(nil))
		svc := a.External(t)
		var wg sync.WaitGroup
		errs := make(chan error, 30)
		for i := 0; i < 30; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := svc.Store(a.Context(), gh("race@example.test"), &external.User{Type: "App\\Models\\User", ID: "5"})
				errs <- err
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		if n, _ := db.Table(table).Count(a.Context()); n != 1 {
			t.Fatalf("rows = %d, want 1", n)
		}
	})
}

func TestFindIsExactOnBothKeys(t *testing.T) {
	forEachDB(t, func(t *testing.T, kind testapp.Kind) {
		a := testapp.NewDB(t, kind, env(nil))
		svc := a.External(t)
		if _, err := svc.Store(a.Context(), gh("a@example.test"), nil); err != nil {
			t.Fatal(err)
		}
		for _, k := range [][2]string{{"github", "GH-1001"}, {"GitHub", "gh-1001"}, {"github", "gh-1001 "}, {"github", ""}, {"", ""}} {
			if got, err := svc.Find(a.Context(), k[0], k[1]); got != nil || err != nil {
				t.Fatalf("Find%v = %+v, %v; want nil, nil", k, got, err)
			}
		}
		if got, _ := svc.Find(a.Context(), "github", "gh-1001"); got == nil {
			t.Fatal("exact key must be found")
		}
	})
}

func TestResolvedEventCarriesIdentifiersOnly(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, env(nil))
	rec, err := a.External(t).Store(a.Context(), gh("a@example.test"), &external.User{Type: "App\\Models\\User", ID: "42"})
	if err != nil {
		t.Fatal(err)
	}
	a.Events.AssertDispatchedTimes[events.ExternalIdentityResolved](1)
	ev := events.ExternalIdentityResolved{RecordID: rec.ID, Provider: "github", ProviderUserID: "gh-1001", UserType: "App\\Models\\User", UserID: "42"}
	typ := reflect.TypeOf(ev)
	for i := 0; i < typ.NumField(); i++ {
		if typ.Field(i).Type.Kind() != reflect.String {
			t.Fatalf("event field %s is %s: identifiers (strings) only", typ.Field(i).Name, typ.Field(i).Type)
		}
	}
	if s := fmt.Sprintf("%+v", ev); strings.Contains(s, "gho_") {
		t.Fatal("token in the event")
	}
}

type failingCipher struct{}

func (failingCipher) Encrypt(context.Context, string) (string, error) {
	return "", errors.New("cipher down: gho_secret_token")
}
func (failingCipher) Decrypt(context.Context, string) (string, error) { return "", errors.New("bad") }

func TestACipherFailureStoresNothingAndLeaksNoToken(t *testing.T) {
	mem, err := memory.New("testing")
	if err != nil {
		t.Fatal(err)
	}
	var seen []any
	svc, err := external.New(external.Options{
		Store: mem, StoreProviderTokens: true, EncryptProviderTokens: true, Cipher: failingCipher{}, Clock: func(context.Context) time.Time { return time.Unix(1765335600, 0).UTC() },
		Dispatch: func(_ context.Context, e any) error { seen = append(seen, e); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Store(context.Background(), gh("a@example.test"), nil)
	if err == nil {
		t.Fatal("a failing cipher must fail the store")
	}
	if strings.Contains(err.Error(), "gho_secret_token") {
		t.Fatalf("the error leaks a token: %v", err)
	}
	if got, _ := mem.FindExternalIdentity(context.Background(), "github", "gh-1001"); got != nil || len(seen) != 0 {
		t.Fatalf("nothing is stored or dispatched on failure: %+v %v", got, seen)
	}
}

func TestMemoryStoreFollowsTheSameContract(t *testing.T) {
	mem, _ := memory.New("testing")
	var st store.ExternalIdentityStore = mem
	r1, err := st.SaveExternalIdentity(context.Background(), store.ExternalIdentityRecord{ID: "id-1", Provider: "p", ProviderUserID: "u", Email: "a"}, false)
	if err != nil || r1.ID != "id-1" {
		t.Fatalf("%+v %v", r1, err)
	}
	r2, err := st.SaveExternalIdentity(context.Background(), store.ExternalIdentityRecord{ID: "id-2", Provider: "p", ProviderUserID: "u", Email: "b", UserType: "T", UserID: "1"}, true)
	if err != nil || r2.ID != "id-1" || r2.Email != "b" || r2.UserID != "1" {
		t.Fatalf("an existing row keeps its id: %+v %v", r2, err)
	}
	r3, _ := st.SaveExternalIdentity(context.Background(), store.ExternalIdentityRecord{ID: "id-3", Provider: "p", ProviderUserID: "u", Email: "c"}, false)
	if r3.UserID != "1" {
		t.Fatalf("link=false keeps the link: %+v", r3)
	}
	if err := st.UnlinkExternalIdentity(context.Background(), "p", "u"); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.FindExternalIdentity(context.Background(), "p", "u"); got == nil || got.UserID != "" {
		t.Fatalf("%+v", got)
	}
}

type phpFlows struct {
	Tables map[string][]map[string]string `json:"tables"`
	Ext    struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	} `json:"external"`
}

func TestAPHPWrittenEncryptedRowReadsInGo(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/php/flows_fixture.json")
	if err != nil {
		t.Skipf("flows_fixture.json missing: %v", err)
	}
	var fx phpFlows
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	row := fx.Tables[table][0]
	a := testapp.NewDB(t, testapp.SQLite, env(nil))
	vals := db.Values{}
	for k, v := range row {
		vals[k] = v
	}
	if err := db.Table(table).Insert(a.Context(), vals); err != nil {
		t.Fatal(err)
	}
	got, err := a.External(t).Find(a.Context(), "github", "gh-1001")
	if err != nil || got == nil {
		t.Fatalf("%v %v", got, err)
	}
	if got.ProviderTokens["access_token"] != fx.Ext.AccessToken || got.ProviderTokens["refresh_token"] != fx.Ext.RefreshToken {
		t.Fatalf("the PHP ciphertext must decrypt in Go: %+v", got.ProviderTokens)
	}
	if got.UserType != "Illuminate\\Auth\\GenericUser" || got.UserID != "42" || got.RawProfile["login"] != "phpuser" {
		t.Fatalf("%+v", got)
	}
}

func TestModuleIsOffByDefault(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, map[string]string{"APP_KEY": appKey})
	if _, err := spjwt.From(a.Context()).ExternalIdentities(); !errors.Is(err, spjwt.ErrExternalDisabled) {
		t.Fatalf("ExternalIdentities() = %v, want ErrExternalDisabled", err)
	}
}

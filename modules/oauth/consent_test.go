package oauth_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"go.laravel.com/db"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
)

var ada = oauth.User{Type: userType, ID: "42"}

func mustHas(t *testing.T, r *rig, u oauth.User, c *oauth.ClientSecret, want bool, scopes ...string) {
	t.Helper()
	got, err := r.svc.Consents().HasConsent(r.ctx, u, c.Client.ID, scopes)
	if err != nil || got != want {
		t.Fatalf("HasConsent(%v, %v) = %v, %v; want %v", u, scopes, got, err, want)
	}
}

func TestConsentRepositoryRemembersReplacesAndIsolatesPerUserAndClient(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, nil)
		c := r.client(false, []string{"authorization_code"}, []string{"a", "b", "c"})
		other := r.client(false, []string{"authorization_code"}, []string{"a"})
		repo := r.svc.Consents()

		mustHas(t, r, ada, c, false, "a")
		if err := repo.RememberConsent(r.ctx, ada, c.Client.ID, []string{"a", "b"}); err != nil {
			t.Fatal(err)
		}
		mustHas(t, r, ada, c, true, "a")
		mustHas(t, r, ada, c, true, "b", "a")
		mustHas(t, r, ada, c, true) // PHP: array_diff of nothing is empty
		mustHas(t, r, ada, c, false, "a", "c")
		mustHas(t, r, oauth.User{Type: userType, ID: "43"}, c, false, "a")
		mustHas(t, r, oauth.User{Type: "App\\Models\\Admin", ID: "42"}, c, false, "a")
		mustHas(t, r, ada, other, false, "a")

		// remembering again replaces the scopes (PHP does not merge) and keeps one row
		if err := repo.RememberConsent(r.ctx, ada, c.Client.ID, []string{"c"}); err != nil {
			t.Fatal(err)
		}
		mustHas(t, r, ada, c, false, "a")
		mustHas(t, r, ada, c, true, "c")
		if e.name != "memory" {
			if n, err := db.Table("sp_oauth_consents").Count(r.ctx); err != nil || n != 1 {
				t.Fatalf("rows = %d, %v", n, err)
			}
		}
	})
}

func TestConsentRevokeKeepsTheRowDispatchesTheEventAndARememberRestoresIt(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, nil)
		c := r.client(false, []string{"authorization_code"}, []string{"a"})
		repo := r.svc.Consents()
		if err := repo.RememberConsent(r.ctx, ada, c.Client.ID, []string{"a"}); err != nil {
			t.Fatal(err)
		}
		if err := repo.RevokeConsent(r.ctx, ada, c.Client.ID); err != nil {
			t.Fatal(err)
		}
		mustHas(t, r, ada, c, false, "a")
		r.app.Events.AssertDispatchedTimes[events.OAuthConsentRevoked](1)
		if e.name != "memory" {
			if n, err := db.Table("sp_oauth_consents").WhereNotNull("revoked_at").Count(r.ctx); err != nil || n != 1 {
				t.Fatalf("revoked rows = %d, %v", n, err)
			}
		}
		// like PHP the event fires even when there was nothing to revoke
		if err := repo.RevokeConsent(r.ctx, oauth.User{Type: userType, ID: "99"}, c.Client.ID); err != nil {
			t.Fatal(err)
		}
		r.app.Events.AssertDispatchedTimes[events.OAuthConsentRevoked](2)
		// remembering again clears revoked_at on the same row
		if err := repo.RememberConsent(r.ctx, ada, c.Client.ID, []string{"a"}); err != nil {
			t.Fatal(err)
		}
		mustHas(t, r, ada, c, true, "a")
		if e.name != "memory" {
			if n, err := db.Table("sp_oauth_consents").Count(r.ctx); err != nil || n != 1 {
				t.Fatalf("rows = %d, %v", n, err)
			}
		}
	})
}

func TestTheConsentRevokedEventCarriesIdsOnly(t *testing.T) {
	r := newRig(t, engine{"memory", testapp.SQLite, map[string]string{"SP_JWT_STORE": "memory"}}, nil)
	c := r.client(false, []string{"authorization_code"}, []string{"a"})
	_ = r.svc.Consents().RememberConsent(r.ctx, ada, c.Client.ID, []string{"a"})
	_ = r.svc.Consents().RevokeConsent(r.ctx, ada, c.Client.ID)
	r.app.Events.AssertDispatched(func(e events.OAuthConsentRevoked) bool {
		return e.ClientID == c.Client.ID && e.UserType == userType && e.UserID == "42"
	})
}

func TestApprovingWithRememberRecordsTheApprovedScopesOnlyThen(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, nil)
		c := r.client(false, []string{"authorization_code"}, []string{"a", "b"})
		req, err := r.svc.ValidateAuthorizationRequest(r.ctx, oauth.AuthorizationParams{
			ResponseType: "code", ClientID: c.Client.ID, RedirectURI: redirect, Scope: "a b", CodeChallenge: oauth.S256Challenge("v"), CodeChallengeMethod: "S256",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.svc.ApproveAuthorizationRequest(r.ctx, req, ada, &oauth.Consent{Scopes: []string{"a"}}); err != nil {
			t.Fatal(err)
		}
		mustHas(t, r, ada, c, false, "a") // no Remember: nothing recorded
		if _, err := r.svc.ApproveAuthorizationRequest(r.ctx, req, ada, &oauth.Consent{Scopes: []string{"a"}, Remember: true}); err != nil {
			t.Fatal(err)
		}
		mustHas(t, r, ada, c, true, "a")
		mustHas(t, r, ada, c, false, "a", "b") // the approved scopes, not the requested ones
	})
}

type fakeConsents struct {
	mu       sync.Mutex
	remember []string
	fail     error
}

func (f *fakeConsents) HasConsent(context.Context, oauth.User, string, []string) (bool, error) {
	return true, nil
}

func (f *fakeConsents) RememberConsent(_ context.Context, u oauth.User, clientID string, scopes []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.remember = append(f.remember, u.ID+"|"+clientID+"|"+scopes[0])
	return f.fail
}

func (f *fakeConsents) RevokeConsent(context.Context, oauth.User, string) error { return nil }

func TestTheHostCanReplaceTheConsentRepository(t *testing.T) {
	fake := &fakeConsents{}
	a := testapp.NewDB(t, testapp.SQLite, map[string]string{"SP_JWT_OAUTH_SERVER_ENABLED": "true", "SP_JWT_ISSUER": "https://api.example.test"},
		spjwt.WithOAuthServer(), spjwt.WithOAuthConsentRepository(fake))
	svc := a.OAuth(t)
	if svc.Consents() != oauth.ConsentRepository(fake) {
		t.Fatal("Consents() is not the host's repository")
	}
	c, err := svc.CreateClient(a.Context(), oauth.ClientData{Name: "c", RedirectURIs: []string{redirect}, AllowedGrants: []string{"authorization_code"}, AllowedScopes: []string{"a"}})
	if err != nil {
		t.Fatal(err)
	}
	req, err := svc.ValidateAuthorizationRequest(a.Context(), oauth.AuthorizationParams{
		ResponseType: "code", ClientID: c.Client.ID, RedirectURI: redirect, Scope: "a", CodeChallenge: oauth.S256Challenge("v"), CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveAuthorizationRequest(a.Context(), req, ada, &oauth.Consent{Remember: true}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fake.remember, []string{"42|" + c.Client.ID + "|a"}) {
		t.Fatalf("remember calls = %v", fake.remember)
	}
	// a failing repository fails the approval, as PHP's throw does
	fake.fail = errors.New("down")
	if _, err := svc.ApproveAuthorizationRequest(a.Context(), req, ada, &oauth.Consent{Remember: true}); err == nil {
		t.Fatal("a failed remember was swallowed")
	}
}

func TestAConsentNeedsAUser(t *testing.T) {
	r := newRig(t, engine{"memory", testapp.SQLite, map[string]string{"SP_JWT_STORE": "memory"}}, nil)
	c := r.client(false, []string{"authorization_code"}, []string{"a"})
	for _, u := range []oauth.User{{}, {Type: userType}, {ID: "1"}} {
		if err := r.svc.Consents().RememberConsent(r.ctx, u, c.Client.ID, []string{"a"}); err == nil {
			t.Fatalf("remembered a consent for %+v", u)
		}
	}
}

// A consent row PHP wrote (scopes as a JSON list) is read by Go, and Go's row is the same shape.
func TestAPHPWrittenConsentRowIsReadByGo(t *testing.T) {
	for _, e := range engines() {
		if e.name == "memory" {
			continue
		}
		t.Run(e.name, func(t *testing.T) {
			testapp.RequireKind(t, e.kind)
			r := newRig(t, e, nil)
			c := r.client(false, []string{"authorization_code"}, []string{"a", "b"})
			if err := db.Table("sp_oauth_consents").Insert(r.ctx, db.Values{
				"id": "0195f7e0-1111-7222-8333-444455556666", "client_id": c.Client.ID, "user_type": userType, "user_id": "42",
				"scopes": `["a","b"]`, "created_at": "2026-12-01 10:00:00", "updated_at": "2026-12-01 10:00:00",
			}); err != nil {
				t.Skipf("raw insert not portable on %s: %v", e.name, err)
			}
			mustHas(t, r, ada, c, true, "a", "b")
			if err := r.svc.Consents().RememberConsent(r.ctx, ada, c.Client.ID, []string{"a"}); err != nil {
				t.Fatal(err)
			}
			if n, _ := db.Table("sp_oauth_consents").Count(r.ctx); n != 1 {
				t.Fatalf("the PHP row was not reused: %d rows", n)
			}
			mustHas(t, r, ada, c, false, "b")
		})
	}
}

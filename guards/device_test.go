package guards_test

import (
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/devices"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

func deviceRoutes(route *routing.Router, pkg *spjwt.Package) {
	ok := func(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) }
	route.Middleware(spjwt.AuthenticateJwt[testapp.User](pkg)).Get("/user-only", ok)
	route.Middleware(spjwt.AuthenticateJwt[testapp.User](pkg), spjwt.RequireScope("device")).Get("/user-scope-device", ok)
	route.Middleware(spjwt.AuthenticateJwt[testapp.User](pkg), spjwt.RequireAnyScope("device", "*")).Get("/user-any-device", ok)
	route.Middleware(spjwt.AuthenticateDevice(pkg)).Get("/device-only", func(r *web.Request) *web.Response {
		d := r.User[spjwt.Device]()
		c, hasClaims := spjwt.ClaimsFrom(r.Context())
		return web.JSON(map[string]any{"device_id": d.PublicID, "platform": d.Platform, "id": d.AuthIdentifier(), "claims": hasClaims, "sub": c.Subject, "proof": d.Proof != nil})
	})
	route.Middleware(spjwt.AuthenticateDevice(pkg), spjwt.RequireScope("device")).Get("/device-then-user-scope", ok)
	route.Middleware(spjwt.AuthenticateDevice(pkg), spjwt.RequireDeviceScope("device")).Get("/device-scope", ok)
	route.Middleware(spjwt.AuthenticateDevice(pkg), spjwt.RequireDeviceScope("device", "other")).Get("/device-scope-missing", ok)
	route.Middleware(spjwt.AuthenticateDevice(pkg), spjwt.RequireAnyDeviceScope("other", "device")).Get("/device-any-scope", ok)
	route.Middleware(spjwt.AuthenticateDevice(pkg), spjwt.RequireAnyDeviceScope()).Get("/device-any-empty", ok)
	route.Middleware(spjwt.AuthenticateUserOrDevice[testapp.User](pkg)).Get("/either", func(r *web.Request) *web.Response {
		p := r.User[spjwt.Principal]()
		out := map[string]any{"device": p.IsDevice(), "sid": p.SessionID != ""}
		if p.IsDevice() {
			out["id"] = p.Device.PublicID
		} else if u, ok := spjwt.UserAs[testapp.User](*p); ok {
			out["id"] = u.ID
		}
		if _, ok := spjwt.ClaimsFrom(r.Context()); ok {
			out["claims"] = true
		}
		return web.JSON(out)
	})
	route.Middleware(spjwt.AuthenticateUserOrDevice[testapp.User](pkg), spjwt.RequireScope("device")).Get("/either-user-scope", ok)
	route.Middleware(spjwt.AuthenticateUserOrDevice[testapp.User](pkg), spjwt.RequireScope("a")).Get("/either-user-scope-a", ok)
	route.Middleware(spjwt.AuthenticateUserOrDevice[testapp.User](pkg), spjwt.RequireDeviceScope("device")).Get("/either-device-scope", ok)
}

func devApp(t *testing.T, env ...string) *testapp.HTTP {
	t.Helper()
	e := map[string]string{"SP_JWT_DEVICES_ENABLED": "true"}
	for i := 0; i+1 < len(env); i += 2 {
		e[env[i]] = env[i+1]
	}
	return testapp.NewHTTPRoutes(t, e, deviceRoutes)
}

func newDevice(t *testing.T, h *testapp.HTTP) *devices.Registered {
	t.Helper()
	svc, err := h.Pkg.Devices()
	if err != nil {
		t.Fatal(err)
	}
	r, err := svc.Register(h.Context(), devices.Registration{Platform: "ios", Name: "iPhone"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestADeviceTokenIsRefusedByEveryUserGuardWhateverItsScopes(t *testing.T) {
	h := devApp(t)
	d := newDevice(t, h)
	tok := d.Tokens.AccessToken
	for _, path := range []string{"/user-only", "/user-scope-device", "/user-any-device"} {
		res := h.WithToken(tok).GetJSON(path).AssertStatus(401)
		if res.Body != `{"message":"Unauthenticated."}` {
			t.Fatalf("%s: %s", path, res.Body)
		}
	}
}

func TestAPHPMintedDeviceTokenWithoutASubjectClaimIsRefusedEvenWhenItsIdMatchesAUser(t *testing.T) {
	h := devApp(t)
	// PHP stores user_type = the Device class and issues no "subject" claim; "42" is a user the resolver knows
	p, err := h.Svc.Issue(h.Context(), token.IssueRequest{UserType: token.DeviceUserType, UserID: "42", Scopes: []string{"device"}})
	if err != nil {
		t.Fatal(err)
	}
	h.WithToken(p.AccessToken).GetJSON("/user-only").AssertStatus(401)
	h.WithToken(p.AccessToken).GetJSON("/user-scope-device").AssertStatus(401)
	h.WithToken(p.AccessToken).GetJSON("/either").AssertStatus(401) // 42 is no device row: not a device either
	// the Rust spelling of the same
	p2, _ := h.Svc.Issue(h.Context(), token.IssueRequest{UserType: "device", UserID: "42", Scopes: []string{"x"}})
	h.WithToken(p2.AccessToken).GetJSON("/user-only").AssertStatus(401)
	// a subject claim of type device on any user type is refused too
	p3, _ := h.Svc.Issue(h.Context(), token.IssueRequest{UserType: "user", UserID: "42", Scopes: []string{"x"}, SubjectType: "device", SubjectID: "whatever"})
	h.WithToken(p3.AccessToken).GetJSON("/user-only").AssertStatus(401)
	// while a plain user token passes
	h.WithToken(h.Issue(t, "42", "x").AccessToken).GetJSON("/user-only").AssertOK()
}

func TestAuthenticateDeviceAcceptsADeviceTokenAndExposesTheDevice(t *testing.T) {
	h := devApp(t)
	d := newDevice(t, h)
	res := h.WithToken(d.Tokens.AccessToken).GetJSON("/device-only").AssertOK()
	res.AssertExactJSON(map[string]any{"device_id": d.Device.PublicID, "platform": "ios", "id": d.Device.ID, "claims": true, "sub": d.Device.ID, "proof": true})
}

func TestAuthenticateDeviceRefusesUserTokensMissingAndGarbledBearersAndRevokedDevices(t *testing.T) {
	h := devApp(t)
	d := newDevice(t, h)
	user := h.Issue(t, "42", "device") // even with the scope "device"
	h.WithToken(user.AccessToken).GetJSON("/device-only").AssertStatus(401)
	h.GetJSON("/device-only").AssertStatus(401).AssertExactJSON(map[string]any{"message": "Unauthenticated."})
	for _, b := range []string{"garbage", "a.b.c", user.RefreshToken, d.Credential} {
		h.WithToken(b).GetJSON("/device-only").AssertStatus(401)
	}
	svc, _ := h.Pkg.Devices()
	h.WithToken(d.Tokens.AccessToken).GetJSON("/device-only").AssertOK()
	if ok, err := svc.Revoke(h.Context(), d.Device.PublicID); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	h.WithToken(d.Tokens.AccessToken).GetJSON("/device-only").AssertStatus(401)
}

func TestARevokedDeviceRowRefusesAStillLiveToken(t *testing.T) {
	h := devApp(t)
	d := newDevice(t, h)
	// the device row is revoked behind the token service's back: the guard checks the row
	if _, err := db.Table("sp_jwt_devices").WhereEq("public_id", d.Device.PublicID).Update(h.Context(), db.Values{"revoked_at": "2026-01-01 00:00:00"}); err != nil {
		t.Fatal(err)
	}
	h.WithToken(d.Tokens.AccessToken).GetJSON("/device-only").AssertStatus(401)
	h.WithToken(d.Tokens.AccessToken).GetJSON("/either").AssertStatus(401)
}

func TestAUnknownDeviceRowRefusesAToken(t *testing.T) {
	h := devApp(t)
	p, _ := h.Svc.Issue(h.Context(), token.IssueRequest{UserType: token.DeviceUserType, UserID: "9999", Scopes: []string{"device"}, SubjectType: "device", SubjectID: "x"})
	h.WithToken(p.AccessToken).GetJSON("/device-only").AssertStatus(401)
}

func TestRequireScopeRefusesDeviceTokensAndRequireDeviceScopeChecksThem(t *testing.T) {
	h := devApp(t)
	d := newDevice(t, h)
	tok := d.Tokens.AccessToken
	h.WithToken(tok).GetJSON("/device-then-user-scope").AssertStatus(403) // user scope middleware on a device: fail closed
	h.WithToken(tok).GetJSON("/device-scope").AssertOK()
	h.WithToken(tok).GetJSON("/device-scope-missing").AssertStatus(403)
	h.WithToken(tok).GetJSON("/device-any-scope").AssertOK()
	h.WithToken(tok).GetJSON("/device-any-empty").AssertStatus(403)
	// device scope middleware never passes a user token, whatever its scopes
	u := h.Issue(t, "42", "device", "a")
	h.WithToken(u.AccessToken).GetJSON("/either-device-scope").AssertStatus(403)
	// a device even holding "*" does not pass RequireScope
	svc, _ := h.Pkg.Devices()
	wild, err := h.Svc.Issue(h.Context(), token.IssueRequest{UserType: token.DeviceUserType, UserID: d.Device.ID, Scopes: []string{"*"}, SubjectType: "device", SubjectID: d.Device.PublicID, DeviceID: d.Device.PublicID})
	if err != nil {
		t.Fatal(err)
	}
	_ = svc
	h.WithToken(wild.AccessToken).GetJSON("/device-then-user-scope").AssertStatus(403)
	h.WithToken(wild.AccessToken).GetJSON("/device-scope").AssertOK()
}

func TestAuthenticateUserOrDeviceHasOnePrincipalTypeForBoth(t *testing.T) {
	h := devApp(t)
	d := newDevice(t, h)
	u := h.Issue(t, "42", "a")
	h.WithToken(d.Tokens.AccessToken).GetJSON("/either").AssertOK().
		AssertExactJSON(map[string]any{"device": true, "sid": true, "id": d.Device.PublicID, "claims": true})
	h.WithToken(u.AccessToken).GetJSON("/either").AssertOK().
		AssertExactJSON(map[string]any{"device": false, "sid": true, "id": "42", "claims": true})
	h.GetJSON("/either").AssertStatus(401)
	h.WithToken("garbage").GetJSON("/either").AssertStatus(401)
	h.WithToken(h.Issue(t, "999").AccessToken).GetJSON("/either").AssertStatus(401) // a user the resolver does not know
	// RequireScope works for the user side and refuses the device side
	h.WithToken(u.AccessToken).GetJSON("/either-user-scope-a").AssertOK()
	h.WithToken(d.Tokens.AccessToken).GetJSON("/either-user-scope-a").AssertStatus(403)
	h.WithToken(d.Tokens.AccessToken).GetJSON("/either-device-scope").AssertOK()
}

func TestTheDeviceGuardThrottlesLastSeenWrites(t *testing.T) {
	h := devApp(t, "SP_JWT_LAST_USED_INTERVAL_MINUTES", "10")
	h.TravelTo(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	d := newDevice(t, h)
	seen := func() time.Time {
		rows, err := db.Table("sp_jwt_devices").WhereEq("public_id", d.Device.PublicID).Pluck[time.Time](h.Context(), "last_seen_at")
		if err != nil || len(rows) != 1 {
			t.Fatalf("%v %v", err, rows)
		}
		return rows[0].UTC()
	}
	first := seen()
	h.TravelTo(time.Date(2026, 12, 13, 10, 5, 0, 0, time.UTC))
	h.WithToken(d.Tokens.AccessToken).GetJSON("/device-only").AssertOK()
	if got := seen(); !got.Equal(first) {
		t.Fatalf("last_seen_at moved inside the interval: %s -> %s", first, got)
	}
	h.TravelTo(time.Date(2026, 12, 13, 10, 11, 0, 0, time.UTC))
	h.WithToken(d.Tokens.AccessToken).GetJSON("/device-only").AssertOK()
	if got := seen(); !got.Equal(time.Date(2026, 12, 13, 10, 11, 0, 0, time.UTC)) {
		t.Fatalf("last_seen_at not updated after the interval: %s", got)
	}
}

func TestADeviceProofFromTheGuardUpgradesTheDevice(t *testing.T) {
	h := devApp(t)
	d := newDevice(t, h)
	svc, _ := h.Pkg.Devices()
	var proof *devices.Proof
	// the guard's proof is what the host hands to UpgradeToUser
	v, err := h.Svc.ValidateAccess(h.Context(), d.Tokens.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if proof, err = svc.ProofFromToken(h.Context(), v); err != nil {
		t.Fatal(err)
	}
	pair, err := svc.UpgradeToUser(h.Context(), proof, "user", "42", devices.UpgradeOptions{Scopes: []string{"a"}})
	if err != nil {
		t.Fatal(err)
	}
	h.WithToken(pair.AccessToken).GetJSON("/user-only").AssertOK()
	h.WithToken(pair.AccessToken).GetJSON("/device-only").AssertStatus(401)
	h.WithToken(d.Tokens.AccessToken).GetJSON("/device-only").AssertStatus(401) // the guest session ended
}

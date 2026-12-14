package oauth_test

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
)

var (
	deviceCodeRe = regexp.MustCompile(`^spdc_[a-z0-9]{24}\.[0-9a-f]{64}$`)
	userCodeRe   = regexp.MustCompile(`^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$`)
)

func deviceRig(t *testing.T, e engine, env map[string]string) (*rig, *oauth.ClientSecret) {
	t.Helper()
	all := map[string]string{"SP_JWT_OAUTH_DEVICE_ENABLED": "true"}
	for k, v := range env {
		all[k] = v
	}
	r := newRig(t, e, all)
	return r, r.client(false, []string{deviceGrant, "refresh_token"}, []string{"a", "b"})
}

func start(t *testing.T, r *rig, c *oauth.ClientSecret) *oauth.DeviceAuthorization {
	t.Helper()
	d, err := r.svc.DeviceAuthorization(r.ctx, creds(c), oauth.Params{"scope": "a b"})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func poll(r *rig, c *oauth.ClientSecret, code string) (*oauth.TokenResponse, error) {
	return r.token(c, oauth.Params{"grant_type": deviceGrant, "device_code": code})
}

func TestDeviceAuthorizationShapeAndHashedStorage(t *testing.T) {
	r, c := deviceRig(t, engines()[0], map[string]string{"SP_JWT_OAUTH_DEVICE_VERIFICATION_URI": "https://app.example.test/device"})
	d := start(t, r, c)
	if !deviceCodeRe.MatchString(d.DeviceCode) || !userCodeRe.MatchString(d.UserCode) || d.ExpiresIn != 900 || d.Interval != 5 {
		t.Fatalf("%+v", d)
	}
	if d.VerificationURI != "https://app.example.test/device" || d.VerificationURIComplete != d.VerificationURI+"?user_code="+d.UserCode {
		t.Fatalf("%+v", d)
	}
	for _, col := range []string{"device_public_id", "device_secret_hash", "user_code_hash"} {
		v, err := db.Table("sp_oauth_device_codes").Value[string](r.ctx, col)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(v, strings.SplitN(d.DeviceCode, ".", 2)[1]) || strings.Contains(v, strings.ReplaceAll(d.UserCode, "-", "")) {
			t.Fatalf("column %s holds a plaintext secret", col)
		}
		if col != "device_public_id" && len(v) != 64 {
			t.Fatalf("column %s must be an HMAC: %q", col, v)
		}
	}
	if strings.Contains(d.String(), d.DeviceCode) || strings.Contains(d.String(), d.UserCode) {
		t.Fatal("String must hide the codes")
	}
}

func TestDevicePollingPendingSlowDownApproveOnceAndInvalidAfter(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r, c := deviceRig(t, e, nil)
		r.app.Freeze()
		d := start(t, r, c)
		_, err := poll(r, c, d.DeviceCode)
		wantErr(t, err, "authorization_pending", 400)
		_, err = poll(r, c, d.DeviceCode) // within the 5 s interval
		wantErr(t, err, "slow_down", 400)
		r.app.Travel(5 * time.Second) // the interval is now 10
		_, err = poll(r, c, d.DeviceCode)
		wantErr(t, err, "slow_down", 400)
		r.app.Travel(16 * time.Second) // the interval is now 15
		_, err = poll(r, c, d.DeviceCode)
		wantErr(t, err, "authorization_pending", 400)

		// the user types the code in any case, with or without the dash
		req, err := r.svc.ResolveDeviceUserCode(r.ctx, strings.ToLower(strings.ReplaceAll(d.UserCode, "-", " ")), "u1")
		if err != nil || req.Client.ID != c.Client.ID || strings.Join(req.Scopes, " ") != "a b" {
			t.Fatalf("%+v %v", req, err)
		}
		if err := r.svc.ApproveDeviceCode(r.ctx, d.UserCode, oauth.User{Type: userType, ID: "42"}, []string{"a"}, "u1"); err != nil {
			t.Fatal(err)
		}
		r.app.Travel(16 * time.Second)
		res, err := poll(r, c, d.DeviceCode)
		if err != nil || !accessRe.MatchString(res.AccessToken) || !refreshRe.MatchString(res.RefreshToken) || strings.Join(res.Scopes, " ") != "a" {
			t.Fatalf("%+v %v", res, err)
		}
		in, _ := r.svc.Introspect(r.ctx, creds(c), res.AccessToken)
		if !in.Active || in.Subject != "42" {
			t.Fatalf("%+v", in)
		}
		r.app.Travel(30 * time.Second)
		_, err = poll(r, c, d.DeviceCode)
		wantErr(t, err, "invalid_grant", 400)
	})
}

func TestDeviceSlowDownGrowsByFiveSecondsAndIsCappedAtThreeHundred(t *testing.T) {
	r, c := deviceRig(t, engines()[0], map[string]string{"SP_JWT_OAUTH_DEVICE_INTERVAL_SECONDS": "298"})
	r.app.Freeze()
	d := start(t, r, c)
	_, _ = poll(r, c, d.DeviceCode)
	_, err := poll(r, c, d.DeviceCode)
	wantErr(t, err, "slow_down", 400)
	interval, _ := db.Table("sp_oauth_device_codes").Value[int](r.ctx, "interval_seconds")
	if interval != 300 {
		t.Fatalf("298+5 must be capped at 300, got %d", interval)
	}
	_, err = poll(r, c, d.DeviceCode)
	wantErr(t, err, "slow_down", 400)
	if interval, _ = db.Table("sp_oauth_device_codes").Value[int](r.ctx, "interval_seconds"); interval != 300 {
		t.Fatalf("still 300, got %d", interval)
	}
}

func TestDeviceDeniedExpiredAndForeignCodes(t *testing.T) {
	r, c := deviceRig(t, engines()[0], nil)
	r.app.Freeze()
	d := start(t, r, c)
	if err := r.svc.DenyDeviceCode(r.ctx, d.UserCode, "u1"); err != nil {
		t.Fatal(err)
	}
	r.app.Travel(6 * time.Second)
	_, err := poll(r, c, d.DeviceCode)
	wantErr(t, err, "access_denied", 400)
	r.app.Travel(6 * time.Second)
	_, err = poll(r, c, d.DeviceCode)
	wantErr(t, err, "invalid_grant", 400) // consumed

	d2 := start(t, r, c)
	other := r.client(false, []string{deviceGrant}, []string{"a"})
	_, err = poll(r, other, d2.DeviceCode)
	wantErr(t, err, "invalid_grant", 400)
	_, err = poll(r, c, d2.DeviceCode[:strings.Index(d2.DeviceCode, ".")+1]+strings.Repeat("0", 64))
	wantErr(t, err, "invalid_grant", 400)
	_, err = poll(r, c, "garbage")
	wantErr(t, err, "invalid_grant", 400)
	_, err = r.token(c, oauth.Params{"grant_type": deviceGrant})
	wantErr(t, err, "invalid_request", 400)
	r.app.Travel(16 * time.Minute)
	_, err = poll(r, c, d2.DeviceCode)
	wantErr(t, err, "expired_token", 400)
	if err := r.svc.ApproveDeviceCode(r.ctx, d2.UserCode, oauth.User{Type: userType, ID: "42"}, nil, "u1"); err == nil {
		t.Fatal("an expired user code cannot be approved")
	}
}

func TestDeviceApprovalCannotWidenScopeAndUserCodeGuessingIsThrottled(t *testing.T) {
	r, c := deviceRig(t, engines()[0], map[string]string{"SP_JWT_OAUTH_DEVICE_MAX_USER_CODE_ATTEMPTS": "3"})
	d := start(t, r, c)
	wantErr(t, r.svc.ApproveDeviceCode(r.ctx, d.UserCode, oauth.User{Type: userType, ID: "42"}, []string{"a", "zz"}, "u1"), "invalid_scope", 400)
	for range 3 {
		_, err := r.svc.ResolveDeviceUserCode(r.ctx, "BBBB-BBBB", "guesser")
		wantErr(t, err, "invalid_grant", 400)
	}
	_, err := r.svc.ResolveDeviceUserCode(r.ctx, d.UserCode, "guesser")
	oe := wantErr(t, err, "invalid_grant", 400)
	if !strings.Contains(oe.Description, "Too many") {
		t.Fatalf("%s", oe.Description)
	}
	if _, err := r.svc.ResolveDeviceUserCode(r.ctx, d.UserCode, "someone-else"); err != nil {
		t.Fatalf("another key is unaffected: %v", err)
	}
}

func TestDeviceFlowIsOffUnlessEnabledAndNeedsTheGrant(t *testing.T) {
	r := newRig(t, engines()[0], nil)
	c := r.client(false, []string{deviceGrant}, []string{"a"})
	_, err := r.svc.DeviceAuthorization(r.ctx, creds(c), oauth.Params{})
	wantErr(t, err, "unsupported_grant_type", 400)
	_, err = r.token(c, oauth.Params{"grant_type": deviceGrant, "device_code": "x"})
	wantErr(t, err, "unsupported_grant_type", 400)

	r2, _ := deviceRig(t, engines()[0], nil)
	plain := r2.client(false, []string{"authorization_code"}, []string{"a"})
	_, err = r2.svc.DeviceAuthorization(r2.ctx, creds(plain), oauth.Params{})
	wantErr(t, err, "invalid_client", 401)
}

func TestDevicePollIsSingleWinnerUnderConcurrency(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r, c := deviceRig(t, e, map[string]string{"SP_JWT_OAUTH_DEVICE_INTERVAL_SECONDS": "1"})
		d := start(t, r, c)
		if err := r.svc.ApproveDeviceCode(r.ctx, d.UserCode, oauth.User{Type: userType, ID: "42"}, nil, "u1"); err != nil {
			t.Fatal(err)
		}
		r.app.Travel(2 * time.Second)
		wins := fanOut(50, func(int) bool {
			_, err := poll(r, c, d.DeviceCode)
			return err == nil
		})
		if wins != 1 {
			t.Fatalf("one poll may redeem an approved code, %d did", wins)
		}
		if n := r.counts(c); n.Access != 1 || n.Refresh != 1 {
			t.Fatalf("%+v", n)
		}
	})
}

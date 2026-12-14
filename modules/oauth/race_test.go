package oauth_test

import (
	"sync"
	"testing"

	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
)

// fanOut runs fn(i) from n goroutines released together and counts the true results.
func fanOut(n int, fn func(i int) bool) int {
	var wg sync.WaitGroup
	start := make(chan struct{})
	var mu sync.Mutex
	wins := 0
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if fn(i) {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	return wins
}

func grantPair(t *testing.T, r *rig, c *oauth.ClientSecret) *oauth.TokenResponse {
	t.Helper()
	code := r.code(c, "a", "", "")
	return r.mustToken(c, oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect})
}

func TestFiftyWayAuthorizationCodeConsumeHasOneWinner(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, nil)
		c := r.client(true, []string{"authorization_code", "refresh_token"}, []string{"a"})
		code := r.code(c, "a", "", "")
		wins := fanOut(50, func(int) bool {
			_, err := r.token(c, oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect})
			return err == nil
		})
		if wins != 1 {
			t.Fatalf("one code, %d winners", wins)
		}
		if n := r.counts(c); n.Access != 1 || n.Refresh != 1 || n.AuthCodes != 0 {
			t.Fatalf("exactly one pair may exist: %+v", n)
		}
	})
}

func TestFiftyWayRefreshRotateHasOneWinner(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, map[string]string{"SP_JWT_OAUTH_REFRESH_REVOKE_FAMILY": "true"})
		c := r.client(true, []string{"authorization_code", "refresh_token"}, []string{"a"})
		first := grantPair(t, r, c)
		wins := fanOut(50, func(int) bool {
			_, err := r.token(c, oauth.Params{"grant_type": "refresh_token", "refresh_token": first.RefreshToken})
			return err == nil
		})
		if wins != 1 {
			t.Fatalf("one refresh token, %d winners", wins)
		}
		// the 49 losers presented a retired token with its real secret: reuse revokes the family
		if n := r.counts(c); n.Access != 0 || n.Refresh != 0 {
			t.Fatalf("reuse must leave nothing live: %+v", n)
		}
	})
}

func TestFiftyWayRotateVersusRevokeLeavesNoLiveRowsInFamilyMode(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, map[string]string{"SP_JWT_OAUTH_REFRESH_REVOKE_FAMILY": "true"})
		c := r.client(true, []string{"authorization_code", "refresh_token"}, []string{"a"})
		for round := range 3 {
			first := grantPair(t, r, c)
			fanOut(50, func(i int) bool {
				if i%2 == 0 {
					_, err := r.token(c, oauth.Params{"grant_type": "refresh_token", "refresh_token": first.RefreshToken})
					return err == nil
				}
				return r.svc.Revoke(r.ctx, creds(c), first.RefreshToken, "refresh_token") == nil
			})
			if n := r.counts(c); n.Access != 0 || n.Refresh != 0 {
				t.Fatalf("round %d: live rows left after the revoke race: %+v", round, n)
			}
		}
	})
}

func TestFiftyWayRefreshRotateHasOneWinnerByDefault(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, nil)
		c := r.client(true, []string{"authorization_code", "refresh_token"}, []string{"a"})
		first := grantPair(t, r, c)
		wins := fanOut(50, func(int) bool {
			_, err := r.token(c, oauth.Params{"grant_type": "refresh_token", "refresh_token": first.RefreshToken})
			return err == nil
		})
		if wins != 1 {
			t.Fatalf("one refresh token, %d winners", wins)
		}
		// PHP parity: the losers revoke nothing, so the winner's pair survives
		if n := r.counts(c); n.Refresh != 1 || n.Access != 2 {
			t.Fatalf("%+v", n)
		}
	})
}

func TestFiftyWayRevokeOfTheSameTokenIsHarmless(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, map[string]string{"SP_JWT_OAUTH_REFRESH_REVOKE_FAMILY": "true"})
		c := r.client(true, []string{"authorization_code", "refresh_token"}, []string{"a"})
		first := grantPair(t, r, c)
		ok := fanOut(50, func(i int) bool {
			hint := "refresh_token"
			if i%2 == 1 {
				hint = ""
			}
			return r.svc.Revoke(r.ctx, creds(c), first.RefreshToken, hint) == nil
		})
		if ok != 50 {
			t.Fatalf("a revoke never errors: %d of 50", ok)
		}
		if n := r.counts(c); n.Access != 0 || n.Refresh != 0 {
			t.Fatalf("%+v", n)
		}
		// default mode: the same fan-out revokes just the refresh row
		d := newRig(t, e, nil)
		dc := d.client(true, []string{"authorization_code", "refresh_token"}, []string{"a"})
		dfirst := grantPair(t, d, dc)
		fanOut(50, func(i int) bool { return d.svc.Revoke(d.ctx, creds(dc), dfirst.RefreshToken, "refresh_token") == nil })
		if n := d.counts(dc); n.Refresh != 0 || n.Access != 1 {
			t.Fatalf("%+v", n)
		}
	})
}

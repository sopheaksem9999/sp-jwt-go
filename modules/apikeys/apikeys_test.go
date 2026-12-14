package apikeys_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/modules/apikeys"
	"github.com/sopheaksem9999/sp-jwt-go/store"
)

func isInvalid(err error) bool { return errors.Is(err, apikeys.ErrInvalidKey) }

func TestCreateStoresOnlyTheHMACOfTheSecret(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		k := e.create(apikeys.Context{
			OwnerType: "company", OwnerID: "7", Name: "ci", Scopes: []string{"records:read"}, Claims: map[string]any{"company_id": 7},
			CreatedByType: "user", CreatedByID: "42",
		})
		if !keyShape.MatchString(k.Plaintext) {
			t.Fatalf("shape: %q", k.Plaintext)
		}
		secret := secretOf(k.Plaintext)
		rec, err := e.st.FindAPIKey(e.ctx, k.Key.ID)
		if err != nil || rec == nil {
			t.Fatalf("row: %v %v", rec, err)
		}
		if rec.SecretHash == secret || rec.SecretHash != e.hasher.Hash(secret).Hash || rec.HashKeyID != "k1" {
			t.Fatal("the secret must be stored as its HMAC only")
		}
		raw, _ := json.Marshal(rec)
		if strings.Contains(string(raw), secret) || strings.Contains(fmt.Sprintf("%+v %#v %v", k.Key, k.Key, k), secret) {
			t.Fatal("the secret appears in a stored or printed value")
		}
		wantPrev := k.Plaintext[:18] + "..." + k.Plaintext[len(k.Plaintext)-4:]
		if rec.KeyPreview != wantPrev || len(rec.KeyPreview) != 25 {
			t.Fatalf("key_preview %q want %q", rec.KeyPreview, wantPrev)
		}
		if rec.Prefix != "spak" || rec.Environment != "live" || rec.PublicID != k.Plaintext[10:26] || rec.OwnerType != "company" || rec.OwnerID != "7" ||
			rec.Name != "ci" || rec.CreatedByType != "user" || rec.CreatedByID != "42" || !reflect.DeepEqual(rec.Scopes, []string{"records:read"}) ||
			rec.RevokedAt != nil || rec.LastUsedAt != nil {
			t.Fatalf("row: %+v", rec)
		}
		if f, ok := rec.Claims["company_id"].(float64); !ok && rec.Claims["company_id"] != 7 || ok && f != 7 {
			t.Fatalf("claims: %+v", rec.Claims)
		}
		// default policy: no expiry requested -> the maximum lifetime
		if rec.ExpiresAt == nil || !rec.ExpiresAt.Equal(e.clk.Now(e.ctx).Add(365*24*time.Hour)) {
			t.Fatalf("expires_at %v", rec.ExpiresAt)
		}
		if e.rec.count(events.ApiKeyCreated{}) != 1 || strings.Contains(e.rec.dump(), secret) {
			t.Fatal("ApiKeyCreated missing or carries the secret")
		}
	})
}

func TestKeysAreUniqueAndPrefixAndEnvironmentFollowTheOptions(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, func(o *apikeys.Options) {
			o.Prefix, o.Environment, o.PublicIDLength, o.SecretBytes = "acme", "test", 20, 16
		})
		seen := map[string]bool{}
		for i := 0; i < 25; i++ {
			k := e.create(apikeys.Context{})
			head, secret, _ := strings.Cut(k.Plaintext, ".")
			parts := strings.Split(head, "_")
			if len(parts) != 3 || parts[0] != "acme" || parts[1] != "test" || len(parts[2]) != 20 || len(secret) != 32 || seen[parts[2]] {
				t.Fatalf("key %q", k.Plaintext)
			}
			seen[parts[2]] = true
			if _, err := e.svc.Validate(e.ctx, k.Plaintext, "203.0.113.9"); err != nil {
				t.Fatalf("a key with a custom shape must validate: %v", err)
			}
		}
	})
}

func TestStoreRefusesADuplicatePublicID(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		k := e.create(apikeys.Context{})
		rec, _ := e.st.FindAPIKey(e.ctx, k.Key.ID)
		dup := *rec
		dup.ID = "0195f7e0-1111-7222-8333-444455556666"
		if err := e.st.InsertAPIKey(e.ctx, dup); !errors.Is(err, store.ErrDuplicate) {
			t.Fatalf("duplicate public id: %v", err)
		}
	})
}

func TestValidateAcceptsAGoodKey(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		exp := in(48*time.Hour, e.clk)
		k := e.create(apikeys.Context{OwnerType: "company", OwnerID: "7", Name: "x", Scopes: []string{"a", "b"}, Claims: map[string]any{"tenant": "acme"}, ExpiresAt: exp})
		p, err := e.svc.Validate(e.ctx, k.Plaintext, "203.0.113.9")
		if err != nil {
			t.Fatal(err)
		}
		if p.APIKeyID != k.Key.ID || p.OwnerType != "company" || p.OwnerID != "7" || !reflect.DeepEqual(p.Scopes, []string{"a", "b"}) ||
			p.Claims["tenant"] != "acme" || p.ExpiresAt == nil || !p.ExpiresAt.Equal(*exp) {
			t.Fatalf("principal: %+v", p)
		}
		if !p.Can("a") || p.Can("c") || p.Can("") {
			t.Fatal("Can")
		}
		if !(apikeys.Principal{Scopes: []string{"*"}}).Can("anything") {
			t.Fatal("* grants every scope")
		}
		if e.rec.count(events.ApiKeyUsed{}) != 1 {
			t.Fatal("ApiKeyUsed missing")
		}
		rec, _ := e.st.FindAPIKey(e.ctx, k.Key.ID)
		if rec.LastUsedAt == nil || !rec.LastUsedAt.Equal(e.clk.Now(e.ctx)) {
			t.Fatalf("last_used_at %v", rec.LastUsedAt)
		}
	})
}

func TestValidateRefusesEveryBadKeyTheSameWay(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		k := e.create(apikeys.Context{})
		revoked := e.create(apikeys.Context{})
		if err := e.svc.Revoke(e.ctx, revoked.Key.ID); err != nil {
			t.Fatal(err)
		}
		expired := e.create(apikeys.Context{ExpiresAt: in(time.Hour, e.clk)})
		head, secret, _ := strings.Cut(k.Plaintext, ".")
		flip := "0"
		if secret[0] == '0' {
			flip = "1"
		}
		parts := strings.Split(head, "_")
		bad := map[string]string{
			"empty": "", "no dot": head, "no secret": head + ".", "no head": "." + secret, "wrong secret": head + "." + flip + secret[1:],
			"short secret": head + "." + secret[:62], "long secret": head + "." + secret + "00", "uppercase secret": head + "." + strings.ToUpper(secret),
			"non hex secret": head + "." + strings.Repeat("z", 64), "unknown public id": "spak_live_" + strings.Repeat("a", 16) + "." + secret,
			"uppercase public id": parts[0] + "_" + parts[1] + "_" + strings.ToUpper(parts[2]) + "." + secret,
			"other prefix":        "evil_" + parts[1] + "_" + parts[2] + "." + secret, "other environment": parts[0] + "_test_" + parts[2] + "." + secret,
			"two parts": parts[0] + "_" + parts[2] + "." + secret, "four parts": head + "_x." + secret, "revoked": revoked.Plaintext,
			"a jwt": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiI0MiJ9.c2ln", "a device credential": "0195f7e0-1111-7222-8333-444455556666." + secret,
			"a refresh token": "0195f7e0-1111-7222-8333-444455556666." + strings.Repeat("a", 64), "space": " " + k.Plaintext, "newline": k.Plaintext + "\n",
			"huge": strings.Repeat("a", apikeys.MaxBearerBytes+1),
		}
		for name, key := range bad {
			if _, err := e.svc.Validate(e.ctx, key, "203.0.113.9"); !isInvalid(err) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		e.clk.Advance(2 * time.Hour)
		if _, err := e.svc.Validate(e.ctx, expired.Plaintext, "203.0.113.9"); !isInvalid(err) {
			t.Fatalf("expired: %v", err)
		}
		if _, err := e.svc.Validate(e.ctx, k.Plaintext, "203.0.113.9"); err != nil {
			t.Fatalf("the good key still works: %v", err)
		}
		if e.rec.count(events.ApiKeyUsed{}) != 1 {
			t.Fatalf("a refused key dispatched ApiKeyUsed: %d", e.rec.count(events.ApiKeyUsed{}))
		}
	})
}

// Every refusal costs one HMAC, so the time tells nothing about which check failed.
func TestUnknownAndMalformedKeysStillCostOneHMAC(t *testing.T) {
	e := newEnv(t, "memory")
	k := e.create(apikeys.Context{})
	secret := secretOf(k.Plaintext)
	before := e.hasher.DummyCount()
	for _, key := range []string{"", "junk", "spak_live_" + strings.Repeat("a", 16) + "." + secret, "a.b.c"} {
		_, _ = e.svc.Validate(e.ctx, key, "")
	}
	if got := e.hasher.DummyCount() - before; got != 4 {
		t.Fatalf("dummy HMACs: %d, want 4", got)
	}
}

func TestValidateComparesInConstantTimeThroughTheHasher(t *testing.T) {
	// The comparison is token.SecretHasher.Verify (subtle.ConstantTimeCompare over the HMACs); a key
	// whose row names a compromised hash key never verifies.
	e := newEnv(t, "memory")
	k := e.create(apikeys.Context{})
	rec, _ := e.st.FindAPIKey(e.ctx, k.Key.ID)
	if rec.SecretHash == "" || len(rec.SecretHash) != 64 {
		t.Fatal("hash column shape")
	}
	rec2 := *rec
	rec2.ID, rec2.PublicID, rec2.HashKeyID = "0195f7e0-1111-7222-8333-444455556667", "bbbbbbbbbbbbbbbb", "gone"
	if err := e.st.InsertAPIKey(e.ctx, rec2); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Validate(e.ctx, "spak_live_bbbbbbbbbbbbbbbb."+secretOf(k.Plaintext), ""); !isInvalid(err) {
		t.Fatalf("a row naming an unknown hash key must not verify: %v", err)
	}
}

func TestLastUsedWritesFollowTheInterval(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, func(o *apikeys.Options) { o.LastUsedInterval = 10 * time.Minute })
		k := e.create(apikeys.Context{})
		for i := 0; i < 3; i++ {
			if _, err := e.svc.Validate(e.ctx, k.Plaintext, "203.0.113.9"); err != nil {
				t.Fatal(err)
			}
		}
		first := e.clk.Now(e.ctx)
		if rec, _ := e.st.FindAPIKey(e.ctx, k.Key.ID); rec.LastUsedAt == nil || !rec.LastUsedAt.Equal(first) {
			t.Fatalf("first write %v", rec.LastUsedAt)
		}
		e.clk.Advance(5 * time.Minute)
		_, _ = e.svc.Validate(e.ctx, k.Plaintext, "")
		if rec, _ := e.st.FindAPIKey(e.ctx, k.Key.ID); !rec.LastUsedAt.Equal(first) {
			t.Fatalf("written again inside the interval: %v", rec.LastUsedAt)
		}
		e.clk.Advance(6 * time.Minute)
		_, _ = e.svc.Validate(e.ctx, k.Plaintext, "")
		if rec, _ := e.st.FindAPIKey(e.ctx, k.Key.ID); !rec.LastUsedAt.Equal(e.clk.Now(e.ctx)) {
			t.Fatalf("not written after the interval: %v", rec.LastUsedAt)
		}
	})
}

func TestAllowedIPsNilEmptyAndListOnAKey(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		anyIP := e.create(apikeys.Context{})
		none := e.create(apikeys.Context{AllowedIPs: []string{}})
		some := e.create(apikeys.Context{AllowedIPs: []string{"203.0.113.0/24", "2001:db8::/32"}})
		if r, _ := e.st.FindAPIKey(e.ctx, anyIP.Key.ID); r.AllowedIPs != nil {
			t.Fatalf("nil must stay NULL: %#v", r.AllowedIPs)
		}
		if r, _ := e.st.FindAPIKey(e.ctx, none.Key.ID); r.AllowedIPs == nil || len(r.AllowedIPs) != 0 {
			t.Fatalf("[] must stay []: %#v", r.AllowedIPs)
		}
		if anyIP.Key.AllowedIPs != nil || none.Key.AllowedIPs == nil {
			t.Fatal("Created.Key must report nil and [] apart")
		}
		for _, ip := range []string{"203.0.113.9", "198.51.100.1", "2001:db8::5", "", "junk"} {
			if _, err := e.svc.Validate(e.ctx, anyIP.Plaintext, ip); err != nil {
				t.Fatalf("nil allows %q: %v", ip, err)
			}
			if _, err := e.svc.Validate(e.ctx, none.Plaintext, ip); !isInvalid(err) {
				t.Fatalf("[] must allow nobody (%q): %v", ip, err)
			}
		}
		for ip, want := range map[string]bool{"203.0.113.9": true, "2001:db8::5": true, "::ffff:203.0.113.9": true, "198.51.100.1": false, "": false, "2001:db9::1": false} {
			_, err := e.svc.Validate(e.ctx, some.Plaintext, ip)
			if (err == nil) != want {
				t.Fatalf("list vs %q: %v (want allowed=%v)", ip, err, want)
			}
		}
	})
}

func TestCreateRefusesABadAllowlist(t *testing.T) {
	e := newEnv(t, "memory")
	many := make([]string, 65)
	for i := range many {
		many[i] = fmt.Sprintf("10.0.%d.1", i)
	}
	for _, list := range [][]string{many, {"nope"}, {"10.0.0.0/40"}} {
		if _, err := e.svc.Create(e.ctx, apikeys.Context{OwnerType: "c", OwnerID: "1", Name: "n", AllowedIPs: list}); !errors.Is(err, apikeys.ErrInvalidAllowedIPs) {
			t.Fatalf("%v: %v", list, err)
		}
	}
	if _, err := e.svc.Create(e.ctx, apikeys.Context{OwnerType: "c", OwnerID: "1", Name: "n", AllowedIPs: many[:64]}); err != nil {
		t.Fatalf("64 entries are allowed: %v", err)
	}
}

func TestExpiryPolicy(t *testing.T) {
	day := 24 * time.Hour
	cases := []struct {
		name      string
		opts      func(*apikeys.Options)
		requested func(*clock) *time.Time
		want      func(now time.Time) *time.Time
		err       error
	}{
		{"never expires is refused by default", func(o *apikeys.Options) { o.MaxTTLDays = 0 }, func(*clock) *time.Time { return nil }, nil, apikeys.ErrNeverExpires},
		{"never expires allowed on request of the operator", func(o *apikeys.Options) { o.MaxTTLDays, o.AllowNeverExpires = 0, true }, func(*clock) *time.Time { return nil }, func(time.Time) *time.Time { return nil }, nil},
		{"no expiry gets the cap", func(o *apikeys.Options) { o.MaxTTLDays = 90 }, func(*clock) *time.Time { return nil }, func(n time.Time) *time.Time { x := n.Add(90 * day); return &x }, nil},
		{"no expiry gets the default ttl", func(o *apikeys.Options) { o.DefaultTTLDays, o.MaxTTLDays = 30, 90 }, func(*clock) *time.Time { return nil }, func(n time.Time) *time.Time { x := n.Add(30 * day); return &x }, nil},
		{"allow-never with a cap leaves an unset expiry unset (PHP)", func(o *apikeys.Options) { o.AllowNeverExpires, o.MaxTTLDays = true, 90 }, func(*clock) *time.Time { return nil }, func(time.Time) *time.Time { return nil }, nil},
		{"requested within the cap", func(o *apikeys.Options) { o.MaxTTLDays = 90 }, func(c *clock) *time.Time { return in(89*day, c) }, func(n time.Time) *time.Time { x := n.Add(89 * day); return &x }, nil},
		{"requested a minute over the cap is tolerated", func(o *apikeys.Options) { o.MaxTTLDays = 90 }, func(c *clock) *time.Time { return in(90*day+time.Minute, c) }, func(n time.Time) *time.Time { x := n.Add(90*day + time.Minute); return &x }, nil},
		{"requested over the cap", func(o *apikeys.Options) { o.MaxTTLDays = 90 }, func(c *clock) *time.Time { return in(91*day, c) }, nil, apikeys.ErrLifetimeTooLong},
		{"requested with no cap", func(o *apikeys.Options) { o.MaxTTLDays = 0 }, func(c *clock) *time.Time { return in(900*day, c) }, func(n time.Time) *time.Time { x := n.Add(900 * day); return &x }, nil},
	}
	forEachStore(t, func(t *testing.T, kind string) {
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				e := newEnv(t, kind, c.opts)
				k, err := e.svc.Create(e.ctx, apikeys.Context{OwnerType: "c", OwnerID: "1", Name: "n", ExpiresAt: c.requested(e.clk)})
				if c.err != nil {
					if !errors.Is(err, c.err) {
						t.Fatalf("err = %v, want %v", err, c.err)
					}
					if rows, _ := e.st.ListAPIKeys(e.ctx, "c", "1"); len(rows) != 0 {
						t.Fatal("a refused key was stored")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				want := c.want(e.clk.Now(e.ctx))
				rec, _ := e.st.FindAPIKey(e.ctx, k.Key.ID)
				if (want == nil) != (rec.ExpiresAt == nil) || want != nil && !want.Equal(*rec.ExpiresAt) {
					t.Fatalf("expires_at = %v, want %v", rec.ExpiresAt, want)
				}
			})
		}
	})
}

func TestRotateKeepsTheOriginalExpiryAndEverythingElse(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		exp := in(10*24*time.Hour, e.clk)
		old := e.create(apikeys.Context{
			OwnerType: "company", OwnerID: "7", Name: "ci", Scopes: []string{"a", "b"}, Claims: map[string]any{"tenant": "acme"},
			AllowedIPs: []string{"203.0.113.0/24"}, ExpiresAt: exp, CreatedByType: "user", CreatedByID: "42",
		})
		e.clk.Advance(3 * 24 * time.Hour) // rotating later must not extend the lifetime
		n, err := e.svc.Rotate(e.ctx, old.Key.ID)
		if err != nil {
			t.Fatal(err)
		}
		if n.Key.ID == old.Key.ID || n.Plaintext == old.Plaintext || !keyShape.MatchString(n.Plaintext) || n.Key.PublicID == old.Key.PublicID {
			t.Fatalf("a rotation must make a new key: %+v", n.Key)
		}
		rec, _ := e.st.FindAPIKey(e.ctx, n.Key.ID)
		if rec.ExpiresAt == nil || !rec.ExpiresAt.Equal(*exp) {
			t.Fatalf("expires_at %v, want the original %v", rec.ExpiresAt, exp)
		}
		if rec.OwnerType != "company" || rec.OwnerID != "7" || rec.Name != "ci" || !reflect.DeepEqual(rec.Scopes, []string{"a", "b"}) ||
			rec.Claims["tenant"] != "acme" || !reflect.DeepEqual(rec.AllowedIPs, []string{"203.0.113.0/24"}) || rec.CreatedByType != "user" || rec.CreatedByID != "42" {
			t.Fatalf("attributes lost: %+v", rec)
		}
		if _, err := e.svc.Validate(e.ctx, old.Plaintext, "203.0.113.9"); !isInvalid(err) {
			t.Fatalf("the old key still works: %v", err)
		}
		if _, err := e.svc.Validate(e.ctx, n.Plaintext, "203.0.113.9"); err != nil {
			t.Fatalf("the new key: %v", err)
		}
		if e.rec.count(events.ApiKeyRotated{}) != 1 || e.rec.count(events.ApiKeyRevoked{}) != 1 || e.rec.count(events.ApiKeyCreated{}) != 2 {
			t.Fatal("events: rotated/revoked/created")
		}
		// a key without an expiry rotates under the policy (the cap), never into "never"
		plain := e.create(apikeys.Context{})
		again, err := e.svc.Rotate(e.ctx, plain.Key.ID)
		if err != nil || again.Key.ExpiresAt == nil {
			t.Fatalf("%v %v", again, err)
		}
	})
}

func TestRotateRefusesRevokedExpiredAndUnknownKeys(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		revoked := e.create(apikeys.Context{})
		_ = e.svc.Revoke(e.ctx, revoked.Key.ID)
		expired := e.create(apikeys.Context{ExpiresAt: in(time.Hour, e.clk)})
		e.clk.Advance(2 * time.Hour)
		for name, id := range map[string]string{"revoked": revoked.Key.ID, "expired": expired.Key.ID, "unknown": "0195f7e0-1111-7222-8333-444455556666", "malformed": "nope"} {
			if _, err := e.svc.Rotate(e.ctx, id); !errors.Is(err, apikeys.ErrNotFound) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if rows, _ := e.st.ListAPIKeys(e.ctx, "company", "7"); len(rows) != 2 {
			t.Fatalf("a refused rotation created a key: %d rows", len(rows))
		}
	})
}

func TestRotateHasOneWinner(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		old := e.create(apikeys.Context{})
		var wins atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 10; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := e.svc.Rotate(e.ctx, old.Key.ID); err == nil {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		rows, _ := e.st.ListAPIKeys(e.ctx, "company", "7")
		live := 0
		for _, r := range rows {
			if r.RevokedAt == nil {
				live++
			}
		}
		if wins.Load() != 1 || live != 1 || len(rows) != 2 {
			t.Fatalf("%d winners, %d live of %d rows", wins.Load(), live, len(rows))
		}
	})
}

func TestRevokeAndRevokeForOwner(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		a := e.create(apikeys.Context{OwnerType: "company", OwnerID: "7", Name: "a"})
		b := e.create(apikeys.Context{OwnerType: "company", OwnerID: "7", Name: "b"})
		c := e.create(apikeys.Context{OwnerType: "company", OwnerID: "8", Name: "c"})
		// owners differing only in case are other owners (BINARY on MySQL/MariaDB)
		d := e.create(apikeys.Context{OwnerType: "Company", OwnerID: "7", Name: "d"})
		f := e.create(apikeys.Context{OwnerType: "company", OwnerID: "7X", Name: "f"})
		g := e.create(apikeys.Context{OwnerType: "company", OwnerID: "7x", Name: "g"})
		if err := e.svc.Revoke(e.ctx, a.Key.ID); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.Revoke(e.ctx, a.Key.ID); err != nil { // idempotent
			t.Fatal(err)
		}
		if e.rec.count(events.ApiKeyRevoked{}) != 1 {
			t.Fatalf("ApiKeyRevoked dispatched %d times for one revocation", e.rec.count(events.ApiKeyRevoked{}))
		}
		if _, err := e.svc.Validate(e.ctx, a.Plaintext, ""); !isInvalid(err) {
			t.Fatalf("revoked: %v", err)
		}
		if err := e.svc.Revoke(e.ctx, "nope"); err != nil {
			t.Fatalf("an unknown id is a no-op: %v", err)
		}
		if n, err := e.svc.RevokeForOwner(e.ctx, "company", "7"); err != nil || n != 1 {
			t.Fatalf("RevokeForOwner = %d, %v (a was already revoked, b was live)", n, err)
		}
		if _, err := e.svc.Validate(e.ctx, b.Plaintext, ""); !isInvalid(err) {
			t.Fatalf("b: %v", err)
		}
		for name, k := range map[string]*apikeys.Created{"other owner id": c, "owner type in another case": d, "7X": f, "7x": g} {
			if _, err := e.svc.Validate(e.ctx, k.Plaintext, ""); err != nil {
				t.Fatalf("%s was revoked with someone else's keys: %v", name, err)
			}
		}
		if n, _ := e.svc.RevokeForOwner(e.ctx, "company", "7"); n != 0 {
			t.Fatalf("second run revoked %d", n)
		}
		if n, _ := e.svc.RevokeForOwner(e.ctx, "company", "none"); n != 0 {
			t.Fatalf("unknown owner revoked %d", n)
		}
	})
}

func TestListIsPerOwnerNewestFirst(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		first := e.create(apikeys.Context{OwnerType: "company", OwnerID: "7", Name: "first"})
		e.clk.Advance(time.Minute)
		second := e.create(apikeys.Context{OwnerType: "company", OwnerID: "7", Name: "second"})
		e.create(apikeys.Context{OwnerType: "company", OwnerID: "8", Name: "other"})
		rows, err := e.svc.List(e.ctx, "company", "7")
		if err != nil || len(rows) != 2 || rows[0].ID != second.Key.ID || rows[1].ID != first.Key.ID {
			t.Fatalf("%+v %v", rows, err)
		}
		raw, _ := json.Marshal(rows)
		if strings.Contains(string(raw), "secret_hash") || strings.Contains(string(raw), secretOf(first.Plaintext)) {
			t.Fatal("a listed key leaks its secret")
		}
	})
}

// A row PHP wrote (claims "[]", NULL allowed_ips, its own preview) validates.
func TestPHPShapedRowsValidate(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		secret := strings.Repeat("ab", 32)
		h := e.hasher.Hash(secret)
		now := e.clk.Now(e.ctx)
		exp := now.Add(time.Hour)
		err := e.st.InsertAPIKey(e.ctx, store.APIKeyRecord{
			ID: "0195f7e0-1111-7222-8333-444455556666", OwnerType: "company", OwnerID: "99", Name: "php", Prefix: "spak", Environment: "live",
			PublicID: "phpwrittenkey001", SecretHash: h.Hash, HashKeyID: h.KeyID, KeyPreview: "spak_live_phpwritt...abab", Scopes: []string{"*"}, Claims: nil,
			ExpiresAt: &exp, CreatedAt: now,
		})
		if err != nil {
			t.Fatal(err)
		}
		p, err := e.svc.Validate(e.ctx, "spak_live_phpwrittenkey001."+secret, "203.0.113.1")
		if err != nil || p.OwnerID != "99" || !p.Can("anything") {
			t.Fatalf("%+v %v", p, err)
		}
	})
}

func TestNewValidatesItsOptions(t *testing.T) {
	e := newEnv(t, "memory")
	base := apikeys.Options{Store: e.st, Hasher: e.hasher}
	for name, mut := range map[string]func(*apikeys.Options){
		"no store": func(o *apikeys.Options) { o.Store = nil }, "no hasher": func(o *apikeys.Options) { o.Hasher = nil },
		"upper prefix": func(o *apikeys.Options) { o.Prefix = "Spak" }, "underscore prefix": func(o *apikeys.Options) { o.Prefix = "sp_ak" },
		"underscore env": func(o *apikeys.Options) { o.Environment = "li_ve" }, "short secret": func(o *apikeys.Options) { o.SecretBytes = 8 },
		"huge secret": func(o *apikeys.Options) { o.SecretBytes = 65 }, "huge id": func(o *apikeys.Options) { o.PublicIDLength = 65 },
		"negative cap": func(o *apikeys.Options) { o.MaxTTLDays = -1 },
	} {
		o := base
		mut(&o)
		if _, err := apikeys.New(o); err == nil {
			t.Fatalf("%s: want an error", name)
		}
	}
	if _, err := apikeys.New(base); err != nil {
		t.Fatalf("defaults: %v", err)
	}
}

// public_id and owner lookups are exact: a case-insensitive collation (MySQL/MariaDB) must
// never merge two identities, so those queries use BINARY.
func TestStoreLooksUpPublicIDAndOwnersExactly(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		k := e.create(apikeys.Context{OwnerType: "Company", OwnerID: "Ab1", Name: "n"})
		if r, err := e.st.FindAPIKeyByPublicID(e.ctx, k.Key.PublicID); err != nil || r == nil || r.ID != k.Key.ID {
			t.Fatalf("exact public id: %v %v", r, err)
		}
		if r, err := e.st.FindAPIKeyByPublicID(e.ctx, strings.ToUpper(k.Key.PublicID)); err != nil || r != nil {
			t.Fatalf("an upper-cased public id matched: %v %v", r, err)
		}
		for _, o := range [][2]string{{"company", "Ab1"}, {"COMPANY", "Ab1"}, {"Company", "ab1"}, {"Company", "AB1"}} {
			if rows, err := e.st.ListAPIKeys(e.ctx, o[0], o[1]); err != nil || len(rows) != 0 {
				t.Fatalf("owner %v matched: %v %v", o, rows, err)
			}
			if ids, err := e.st.LiveAPIKeyIDs(e.ctx, o[0], o[1]); err != nil || len(ids) != 0 {
				t.Fatalf("owner %v live ids matched: %v %v", o, ids, err)
			}
		}
		if rows, _ := e.st.ListAPIKeys(e.ctx, "Company", "Ab1"); len(rows) != 1 {
			t.Fatal("the exact owner must match")
		}
	})
}

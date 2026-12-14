package cookie_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/cookie"
)

func settings() cookie.Settings {
	return cookie.Settings{
		Name: "sp_refresh_token", Path: "/auth/token", SameSite: "strict", Secure: true,
		CSRFEnabled: true, CSRFCookie: "sp_csrf", CSRFHeader: "X-SP-CSRF",
	}
}

var now = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

func byName(cs []*http.Cookie, name string) *http.Cookie {
	for _, c := range cs {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestAttachSetsBothCookiesWithExplicitAttributesAndTheHeaderValue(t *testing.T) {
	exp := now.Add(60 * 24 * time.Hour)
	cs, csrf := cookie.NewRefresh(settings()).Attach("tok", exp, now)
	r, c := byName(cs, "sp_refresh_token"), byName(cs, "sp_csrf")
	if r == nil || c == nil || len(cs) != 2 {
		t.Fatalf("cookies: %v", cs)
	}
	if r.Value != "tok" || r.Path != "/auth/token" || !r.HttpOnly || !r.Secure || r.SameSite != http.SameSiteStrictMode || !r.Expires.Equal(exp) {
		t.Fatalf("refresh cookie: %+v", r)
	}
	if r.MaxAge != int(exp.Sub(now).Seconds()) {
		t.Fatalf("max-age %d", r.MaxAge)
	}
	if c.Path != "/" || c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || !c.Expires.Equal(exp) {
		t.Fatalf("csrf cookie: %+v", c)
	}
	if len(csrf) != 64 || c.Value != csrf || strings.Trim(csrf, "0123456789abcdef") != "" {
		t.Fatalf("csrf value %q vs cookie %q", csrf, c.Value)
	}
	_, other := cookie.NewRefresh(settings()).Attach("tok", exp, now)
	if other == csrf {
		t.Fatal("csrf value repeats")
	}
}

func TestAttachWithoutCSRFSetsOnlyTheRefreshCookie(t *testing.T) {
	s := settings()
	s.CSRFEnabled = false
	cs, csrf := cookie.NewRefresh(s).Attach("tok", now.Add(time.Hour), now)
	if len(cs) != 1 || csrf != "" || cs[0].Name != "sp_refresh_token" {
		t.Fatalf("cs=%v csrf=%q", cs, csrf)
	}
}

func TestSameSiteNoneForcesSecureAndUnknownFallsBackToStrict(t *testing.T) {
	cases := map[string]http.SameSite{"none": http.SameSiteNoneMode, "lax": http.SameSiteLaxMode, "STRICT": http.SameSiteStrictMode, "bogus": http.SameSiteStrictMode, "": http.SameSiteStrictMode}
	for in, want := range cases {
		s := settings()
		s.SameSite, s.Secure = in, false
		for _, c := range func() []*http.Cookie { cs, _ := cookie.NewRefresh(s).Attach("t", now.Add(time.Hour), now); return cs }() {
			if c.SameSite != want {
				t.Fatalf("%q: samesite %v, want %v", in, c.SameSite, want)
			}
			if c.Secure != (in == "none") {
				t.Fatalf("%q: secure=%v", in, c.Secure)
			}
		}
	}
}

func TestDomainIsOptional(t *testing.T) {
	s := settings()
	s.Domain = "example.test"
	cs, _ := cookie.NewRefresh(s).Attach("t", now.Add(time.Hour), now)
	for _, c := range cs {
		if c.Domain != "example.test" {
			t.Fatalf("domain %q", c.Domain)
		}
	}
	cs, _ = cookie.NewRefresh(settings()).Attach("t", now.Add(time.Hour), now)
	if cs[0].Domain != "" {
		t.Fatal("domain set without config")
	}
}

func TestForgetExpiresBothCookiesAtTheirOwnPaths(t *testing.T) {
	cs := cookie.NewRefresh(settings()).Forget()
	r, c := byName(cs, "sp_refresh_token"), byName(cs, "sp_csrf")
	if r == nil || c == nil || r.Path != "/auth/token" || c.Path != "/" {
		t.Fatalf("forget: %v", cs)
	}
	for _, x := range cs {
		if x.Value != "" || x.MaxAge >= 0 || !x.Expires.Equal(time.Unix(1, 0)) || x.SameSite != http.SameSiteStrictMode || !x.Secure {
			t.Fatalf("not expired explicitly: %+v", x)
		}
	}
	if !r.HttpOnly || c.HttpOnly {
		t.Fatal("httponly flags differ from the issued cookies")
	}
}

func TestFromRequestDuplicatesAndOversizeCountAsAbsent(t *testing.T) {
	c := cookie.NewRefresh(settings())
	one := []*http.Cookie{{Name: "sp_refresh_token", Value: "abc"}, {Name: "other", Value: "x"}}
	if got := c.FromRequest(one); got != "abc" {
		t.Fatalf("got %q", got)
	}
	dup := []*http.Cookie{{Name: "sp_refresh_token", Value: "abc"}, {Name: "sp_refresh_token", Value: "abc"}}
	if got := c.FromRequest(dup); got != "" {
		t.Fatalf("duplicate accepted: %q", got)
	}
	if got := c.FromRequest([]*http.Cookie{{Name: "sp_refresh_token", Value: strings.Repeat("a", 513)}}); got != "" {
		t.Fatal("513-byte value accepted")
	}
	if got := c.FromRequest([]*http.Cookie{{Name: "sp_refresh_token", Value: strings.Repeat("a", 512)}}); got == "" {
		t.Fatal("512-byte value refused")
	}
	if got := c.FromRequest([]*http.Cookie{{Name: "sp_refresh_token", Value: ""}}); got != "" {
		t.Fatal("empty value accepted")
	}
}

func TestCSRFValid(t *testing.T) {
	c := cookie.NewRefresh(settings())
	jar := []*http.Cookie{{Name: "sp_csrf", Value: "secret-value"}}
	cases := []struct {
		name   string
		jar    []*http.Cookie
		header string
		want   bool
	}{
		{"match", jar, "secret-value", true},
		{"mismatch", jar, "other", false},
		{"missing header", jar, "", false},
		{"missing cookie", nil, "secret-value", false},
		{"duplicate cookie", append(jar, &http.Cookie{Name: "sp_csrf", Value: "secret-value"}), "secret-value", false},
		{"oversize cookie", []*http.Cookie{{Name: "sp_csrf", Value: strings.Repeat("a", 513)}}, strings.Repeat("a", 513), false},
	}
	for _, tc := range cases {
		if got := c.CSRFValid(tc.jar, tc.header); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	off := settings()
	off.CSRFEnabled = false
	if !cookie.NewRefresh(off).CSRFValid(nil, "") {
		t.Fatal("disabled CSRF must pass")
	}
}

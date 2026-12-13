// Package cookie builds and reads the refresh-token cookie and its double-submit
// CSRF pair (PHP: Support/RefreshCookie). It is pure net/http: the framework
// completes unset attributes when a cookie is sent, so every attribute is set
// explicitly here and never left to the session cookie defaults.
package cookie

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strings"
	"time"
)

// MaxValueBytes is the longest cookie value read; longer ones count as absent.
const MaxValueBytes = 512

// Settings are the refresh cookie settings (SP_JWT_REFRESH_*).
type Settings struct {
	Name     string // refresh cookie name
	Path     string // refresh cookie path (default /{prefix}/token, resolved by the caller)
	SameSite string // strict|lax|none, anything else strict
	Secure   bool
	Domain   string

	CSRFEnabled bool
	CSRFCookie  string // CSRF cookie name
	CSRFHeader  string // CSRF header name
}

// Refresh issues, clears and reads the refresh and CSRF cookies.
type Refresh struct{ s Settings }

// NewRefresh returns the cookie helper for s.
func NewRefresh(s Settings) *Refresh { return &Refresh{s: s} }

// CSRFEnabled reports whether the double-submit check is on.
func (c *Refresh) CSRFEnabled() bool { return c.s.CSRFEnabled }

// CSRFHeader is the request and response header name of the CSRF value.
func (c *Refresh) CSRFHeader() string { return c.s.CSRFHeader }

func (c *Refresh) sameSite() (http.SameSite, bool) {
	switch strings.ToLower(c.s.SameSite) {
	case "none":
		return http.SameSiteNoneMode, true
	case "lax":
		return http.SameSiteLaxMode, false
	}
	return http.SameSiteStrictMode, false
}

// make builds one cookie with every attribute set. SameSite=None is only
// honoured by browsers on Secure cookies, so it forces Secure.
func (c *Refresh) make(name, value, path string, expires time.Time, maxAge int, httpOnly bool) *http.Cookie {
	same, forceSecure := c.sameSite()
	return &http.Cookie{
		Name: name, Value: value, Path: path, Domain: c.s.Domain,
		Expires: expires, MaxAge: maxAge,
		Secure: forceSecure || c.s.Secure, HttpOnly: httpOnly, SameSite: same,
	}
}

// Attach returns the cookies of a successful issue and the CSRF value to send
// in the response header (empty when CSRF is off). Expires is the absolute
// refresh expiry, as PHP sends it.
func (c *Refresh) Attach(token string, expires, now time.Time) ([]*http.Cookie, string) {
	expires = expires.UTC()
	maxAge := max(int(expires.Sub(now).Seconds()), 1)
	cookies := []*http.Cookie{c.make(c.s.Name, token, c.s.Path, expires, maxAge, true)}
	if !c.s.CSRFEnabled {
		return cookies, ""
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("sp-jwt: no randomness: " + err.Error())
	}
	csrf := hex.EncodeToString(b[:])
	// The CSRF cookie lives at "/" (the refresh cookie at its own path) and is
	// readable by scripts.
	return append(cookies, c.make(c.s.CSRFCookie, csrf, "/", expires, maxAge, false)), csrf
}

// Forget returns both cookies expired (empty value, epoch 1) at their own paths.
func (c *Refresh) Forget() []*http.Cookie {
	epoch := time.Unix(1, 0).UTC()
	return []*http.Cookie{
		c.make(c.s.Name, "", c.s.Path, epoch, -1, true),
		c.make(c.s.CSRFCookie, "", "/", epoch, -1, false),
	}
}

// value returns the value of the cookie called name, or "" when it is absent,
// empty, repeated or longer than MaxValueBytes.
func value(cookies []*http.Cookie, name string) string {
	var found *http.Cookie
	for _, c := range cookies {
		if c.Name != name {
			continue
		}
		if found != nil {
			return ""
		}
		found = c
	}
	if found == nil || len(found.Value) > MaxValueBytes {
		return ""
	}
	return found.Value
}

// FromRequest returns the refresh token carried by the request cookies, or "".
func (c *Refresh) FromRequest(cookies []*http.Cookie) string { return value(cookies, c.s.Name) }

// HasRefreshCookie reports whether a cookie called the refresh name was sent
// at all (duplicates and oversize values included): the revoke route expires
// the cookies whenever the browser sent one.
func (c *Refresh) HasRefreshCookie(cookies []*http.Cookie) bool {
	for _, k := range cookies {
		if k.Name == c.s.Name {
			return true
		}
	}
	return false
}

// CSRFValid is the double-submit check: the header must be non-empty and equal
// the CSRF cookie, compared in constant time. It always passes when CSRF is off.
func (c *Refresh) CSRFValid(cookies []*http.Cookie, header string) bool {
	if !c.s.CSRFEnabled {
		return true
	}
	cookie := value(cookies, c.s.CSRFCookie)
	if header == "" || cookie == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cookie), []byte(header)) == 1
}

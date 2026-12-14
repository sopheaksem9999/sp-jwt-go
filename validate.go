package spjwt

import (
	"context"
	"errors"
	"strings"

	"github.com/sopheaksem9999/sp-jwt-go/commands"
)

// validateReport runs every strict startup check plus the ones that touch the
// key files and the hash key, and adds warnings for risky but legal settings.
// It reads the settings of the last Register and never prints a value.
func (p *Package) validateReport(context.Context) commands.Report {
	p.mu.Lock()
	cfg, st := p.cfg, p.state
	p.mu.Unlock()

	var rep commands.Report
	err := errors.Join(cfg.Validate(st.envelope, st.resolver != nil, st.otp != nil), cfg.validateFFOTP(st.ffResolver != nil))
	var multi interface{ Unwrap() []error }
	if errors.As(err, &multi) {
		for _, e := range multi.Unwrap() {
			rep.Errors = append(rep.Errors, e.Error())
		}
	} else if err != nil {
		rep.Errors = append(rep.Errors, err.Error())
	}

	haveKeys := cfg.PrivateKeyPath != "" || cfg.PublicKeyPath != "" || cfg.PrivateKey != "" || cfg.PublicKey != ""
	if haveKeys && cfg.ActiveKID != "" {
		if _, kerr := p.Keys(); kerr != nil {
			rep.Errors = append(rep.Errors, kerr.Error())
		}
	}
	if hashKeyLen(cfg.RefreshHashKey) >= 32 && !hasProblem(rep.Errors, "SP_JWT_REUSE_DETECTION") {
		if _, terr := buildHasher(cfg); terr != nil {
			rep.Errors = append(rep.Errors, terr.Error())
		}
	}

	if (cfg.DevicesEnabled || st.devices) && cfg.DevicesAttestationReq && st.attestation == nil {
		rep.Errors = append(rep.Errors, "sp-jwt: SP_JWT_DEVICES_ATTESTATION_REQUIRED is true but no attestation verifier is bound; every device registration would be refused (bind one with spjwt.WithDevices(spjwt.WithAttestation(...)))")
	}

	warn := func(key, why string) { rep.Warnings = append(rep.Warnings, "sp-jwt: "+key+" "+why) }
	if cfg.ClockSkewSecs > 300 {
		warn("SP_JWT_CLOCK_SKEW_SECONDS", "is above 300 seconds; a wide skew keeps expired access tokens usable for longer")
	}
	cookieMode := cfg.RefreshTransport == "cookie" || cfg.RefreshTransport == "both"
	if cookieMode && !cfg.CSRFEnabled {
		warn("SP_JWT_REFRESH_CSRF_ENABLED", "is false while the refresh token travels in a cookie; cookie-borne refresh is open to CSRF")
	}
	if cookieMode && cfg.RefreshCookieSameSite == "none" {
		warn("SP_JWT_REFRESH_COOKIE_SAME_SITE", "is none: the cookie is sent on cross-site requests (it is forced Secure); keep CSRF on")
	}
	if cookieMode && !cfg.RefreshCookieSecure && !IsLocalEnv(cfg.AppEnv) {
		warn("SP_JWT_REFRESH_COOKIE_SECURE", "is false outside local environments; the refresh cookie can travel over plain HTTP")
	}
	if cfg.Store == "memory" {
		warn("SP_JWT_STORE", "is memory: tokens live in this process only and vanish on restart")
	}
	if cfg.FFOTPTestMode {
		warn("SP_JWT_FFOTP_TEST_MODE", "is on: first-factor OTP accepts a fixed code")
	}
	if cfg.ReuseDetection == "none" {
		warn("SP_JWT_REUSE_DETECTION", "is none: a replayed refresh token is refused but the session is not revoked")
	}
	if cfg.TokenEndpointsEnabled && cfg.Issuer == "" {
		warn("SP_JWT_ISSUER", "is empty (and APP_URL too): access tokens carry an empty iss")
	}
	if (st.apiKeys || cfg.APIKeysEnabled) && !cfg.APIKeyAllowNeverExpires && cfg.APIKeyDefaultTTLDays <= 0 && cfg.APIKeyMaxTTLDays <= 0 {
		warn("SP_JWT_API_KEY_ALLOW_NEVER_EXPIRES", "is off while SP_JWT_API_KEY_MAX_TTL_DAYS and SP_JWT_API_KEY_DEFAULT_TTL_DAYS give no expiry: creating an API key is refused (PHP would create one that never expires; existing keys keep validating)")
	}
	if cfg.SchedulePrune && !sharedCacheStore(cfg.CacheStore) {
		warn("SP_JWT_SCHEDULE_PRUNE", "is on but CACHE_STORE="+cfg.CacheStore+" keeps its locks in one process: WithoutOverlapping and OnOneRunner cannot see other runners; set CACHE_STORE to a shared store (database or redis)")
	}
	return rep
}

// sharedCacheStore reports whether a CACHE_STORE value reaches every process (the schedule's locks live there).
func sharedCacheStore(store string) bool {
	switch store {
	case "memory", "array", "null", "discard", "file", "":
		return false
	}
	return true
}

func hasProblem(errs []string, key string) bool {
	for _, e := range errs {
		if strings.Contains(e, key) {
			return true
		}
	}
	return false
}

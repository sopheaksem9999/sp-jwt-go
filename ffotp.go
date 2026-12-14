package spjwt

import (
	"errors"
	"strings"
	"time"

	"go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/handlers"
	"github.com/sopheaksem9999/sp-jwt-go/modules/ffotp"
)

// ErrFFOTPDisabled means the first-factor OTP module is not enabled.
var ErrFFOTPDisabled = errors.New("sp-jwt: first-factor OTP is not enabled (SP_JWT_FFOTP_ENABLED=true with spjwt.WithFirstFactorOTP and spjwt.WithOTPSender)")

// WithFirstFactorOTP supplies the user resolver of the first-factor OTP module
// (PHP FirstFactorUserResolver). It does not turn the routes on: that is
// SP_JWT_FFOTP_ENABLED=true.
func WithFirstFactorOTP(r ffotp.UserResolver) Option { return func(s *settings) { s.ffResolver = r } }

// FirstFactorOTP returns the first-factor OTP broker, built on first use
// (Register stays free of database I/O). Its rate limits live in the
// application's cache: use a shared store (database or redis) when more than one
// process serves requests, a memory store limits per process.
func (p *Package) FirstFactorOTP() (*ffotp.Broker, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ffotp != nil {
		return p.ffotp, nil
	}
	cfg, st := p.cfg, p.state
	if !cfg.FFOTPEnabled || st.ffResolver == nil {
		return nil, ErrFFOTPDisabled
	}
	data, err := p.dataStoreLocked()
	if err != nil {
		return nil, err
	}
	hasher, err := buildHasher(cfg)
	if err != nil {
		return nil, err
	}
	limits, err := cfg.ffotpPolicies()
	if err != nil {
		return nil, err
	}
	limits.RequestPerDestination, limits.RequestPerIP, limits.VerifyPerIP = cfg.FFOTPLimitDest, cfg.FFOTPLimitIP, cfg.FFOTPLimitVerifyIP
	limits.Window = time.Duration(cfg.FFOTPLimitDecayMin) * time.Minute
	o := ffotp.Options{
		Store: data, Hasher: hasher, Resolver: st.ffResolver, AppEnv: cfg.AppEnv,
		Tokens: p.Tokens,
		Digits: cfg.FFOTPDigits, TTL: time.Duration(cfg.FFOTPTTLMin) * time.Minute, MaxAttempts: cfg.FFOTPMaxAttempts,
		Cooldown: time.Duration(cfg.FFOTPCooldownSecs) * time.Second, Purposes: cfg.FFOTPPurposes,
		RequestedTypes: cfg.FFOTPRequestedTypes, DefaultScopes: cfg.FFOTPDefaultScopes,
		TestMode: cfg.FFOTPTestMode, TestCode: cfg.FFOTPTestCode, TestCodes: parseTestCodes(cfg.FFOTPTestCodes),
		Limits: limits,
	}
	if cfg.FFOTPCooldownSecs == 0 {
		o.Cooldown = -1 // an explicit 0 means no cooldown
	}
	if st.otp != nil {
		o.Sender = st.otp
	}
	p.ffotp, err = ffotp.New(o)
	return p.ffotp, err
}

// ffotpPolicies parses the four optional policy settings (PHP limits.send_per_destination,
// send_per_ip, sms_per_project, verify_per_ip). The error names the key, never its value.
func (c Config) ffotpPolicies() (ffotp.Limits, error) {
	var l ffotp.Limits
	var errs []error
	for _, p := range []struct {
		key, raw string
		dst      **ffotp.Policy
	}{
		{"SP_JWT_FFOTP_POLICY_SEND_PER_DESTINATION", c.FFOTPPolicySendDest, &l.SendPerDestination},
		{"SP_JWT_FFOTP_POLICY_SEND_PER_IP", c.FFOTPPolicySendIP, &l.SendPerIP},
		{"SP_JWT_FFOTP_POLICY_SMS_PER_PROJECT", c.FFOTPPolicySMSProject, &l.SMSPerProject},
		{"SP_JWT_FFOTP_POLICY_VERIFY_PER_IP", c.FFOTPPolicyVerifyIP, &l.VerifyPerIPPolicy},
	} {
		policy, err := ffotp.ParsePolicy(p.raw)
		if err != nil {
			errs = append(errs, errors.New("sp-jwt: "+p.key+" "+err.Error()))
			continue
		}
		*p.dst = policy
	}
	return l, errors.Join(errs...)
}

// parseTestCodes reads "destination:code,destination:code" like PHP (split at the first colon).
func parseTestCodes(raw string) map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(raw, ",") {
		dest, code, ok := strings.Cut(pair, ":")
		if dest, code = strings.TrimSpace(dest), strings.TrimSpace(code); ok && dest != "" && code != "" {
			out[dest] = code
		}
	}
	return out
}

// mountFFOTPRoutes registers the four routes on app.Bare: no web-group
// middleware, JSON errors, Cache-Control: no-store, a bounded body.
func (p *Package) mountFFOTPRoutes(app *laravel.Registrar, cfg Config, st settings) {
	ep := &handlers.OTP{Broker: p.FirstFactorOTP, Tokens: p.endpoints(cfg, st), Mode: cfg.FFOTPResponseEnvelope, Registry: st.envelope}
	prefix := "/" + cfg.FFOTPPrefix
	app.Bare(func(route *routing.Router, _ *config.Config) {
		r := route.JSON().Middleware(handlers.NoStore()).Limits(web.Limits{Body: handlers.MaxBodyBytes})
		r.Post(prefix+"/request", ep.Request())
		r.Post(prefix+"/resend", ep.Resend())
		r.Post(prefix+"/resend-by-destination", ep.ResendByDestination())
		r.Post(prefix+"/verify", ep.Verify())
	})
}

// validateFFOTP checks the first-factor OTP settings (only when it is enabled).
func (c Config) validateFFOTP(hasResolver bool) error {
	if !c.FFOTPEnabled {
		return nil
	}
	var errs []error
	bad := func(key, why string) { errs = append(errs, errors.New("sp-jwt: "+key+" "+why)) }
	if !hasResolver {
		bad("SP_JWT_FFOTP_ENABLED", "needs a user resolver (spjwt.WithFirstFactorOTP)")
	}
	if c.FFOTPPrefix == "" {
		bad("SP_JWT_FFOTP_ROUTE_PREFIX", "must not be empty")
	}
	if c.FFOTPDigits < 1 || c.FFOTPDigits > 18 {
		bad("SP_JWT_FFOTP_DIGITS", "must be between 1 and 18")
	}
	if c.FFOTPTTLMin < 1 {
		bad("SP_JWT_FFOTP_TTL_MINUTES", "must be at least 1")
	}
	if c.FFOTPMaxAttempts < 1 || c.FFOTPMaxAttempts > 255 {
		bad("SP_JWT_FFOTP_MAX_ATTEMPTS", "must be between 1 and 255")
	}
	if c.FFOTPCooldownSecs < 0 {
		bad("SP_JWT_FFOTP_RESEND_COOLDOWN_SECONDS", "must not be negative")
	}
	for key, v := range map[string]int{
		"SP_JWT_FFOTP_LIMIT_REQUEST_DESTINATION": c.FFOTPLimitDest, "SP_JWT_FFOTP_LIMIT_REQUEST_IP": c.FFOTPLimitIP,
		"SP_JWT_FFOTP_LIMIT_VERIFY_IP": c.FFOTPLimitVerifyIP, "SP_JWT_FFOTP_LIMIT_DECAY_MINUTES": c.FFOTPLimitDecayMin,
	} {
		if v < 1 {
			bad(key, "must be at least 1")
		}
	}
	if _, err := c.ffotpPolicies(); err != nil {
		errs = append(errs, err)
	}
	// A fixed code without the test mode would be a silent backdoor in production: refuse it.
	if !c.FFOTPTestMode && c.FFOTPTestCode != "" {
		bad("SP_JWT_FFOTP_TEST_CODE", "needs SP_JWT_FFOTP_TEST_MODE=true (and APP_ENV local, testing, dev or development)")
	}
	if !c.FFOTPTestMode && c.FFOTPTestCodes != "" {
		bad("SP_JWT_FFOTP_TEST_CODES", "needs SP_JWT_FFOTP_TEST_MODE=true (and APP_ENV local, testing, dev or development)")
	}
	return errors.Join(errs...)
}

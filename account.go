package spjwt

import (
	"errors"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/modules/account"
	"github.com/sopheaksem9999/sp-jwt-go/modules/apikeys"
)

// ErrAccountDisabled means the account security module is not enabled.
var ErrAccountDisabled = errors.New("sp-jwt: the account security module is not enabled (spjwt.WithAccountSecurity, SP_JWT_PASSWORD_RESET_ENABLED or SP_JWT_EMAIL_VERIFICATION_ENABLED)")

// ErrAPIKeysDisabled means the API key module is not enabled.
var ErrAPIKeysDisabled = errors.New("sp-jwt: the API key module is not enabled (spjwt.WithAPIKeys or SP_JWT_API_KEYS_ENABLED=true)")

func (p *Package) resetOn() bool  { return p.state.account || p.cfg.PasswordResetEnabled }
func (p *Package) verifyOn() bool { return p.state.account || p.cfg.EmailVerifyEnabled }

// Account returns the e-mail verification and password reset brokers, built on first use
// (Register stays free of database I/O). The host owns the HTTP routes, like PHP. A broker
// whose module is off is nil: Service.Reset needs WithAccountSecurity or
// SP_JWT_PASSWORD_RESET_ENABLED, Service.Verification WithAccountSecurity or
// SP_JWT_EMAIL_VERIFICATION_ENABLED. Tokens are delivered through the senders of
// WithPasswordResetSender / WithEmailVerificationSender; without one nothing is sent.
func (p *Package) Account() (*account.Service, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.account != nil {
		return p.account, nil
	}
	if !p.resetOn() && !p.verifyOn() {
		return nil, ErrAccountDisabled
	}
	data, err := p.dataStoreLocked()
	if err != nil {
		return nil, err
	}
	hasher, err := buildHasher(p.cfg)
	if err != nil {
		return nil, err
	}
	svc, err := account.New(account.Options{
		Store: data, Hasher: hasher,
		VerificationTTL:    time.Duration(p.cfg.EmailVerifyTTLMin) * time.Minute,
		ResetTTL:           time.Duration(p.cfg.PasswordResetTTLMin) * time.Minute,
		ResetMaxAttempts:   p.cfg.PasswordResetMaxAttempts,
		VerificationSender: p.state.verifySender, ResetSender: p.state.resetSender,
	})
	if err != nil {
		return nil, err
	}
	if !p.resetOn() {
		svc.Reset = nil
	}
	if !p.verifyOn() {
		svc.Verification = nil
	}
	p.account = svc
	return svc, nil
}

// APIKeys returns the API key service, built on first use. Keys are created, rotated and
// revoked by the host; AuthenticateApiKey guards the routes they open.
func (p *Package) APIKeys() (*apikeys.Service, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.apiKeys != nil {
		return p.apiKeys, nil
	}
	if !p.state.apiKeys && !p.cfg.APIKeysEnabled {
		return nil, ErrAPIKeysDisabled
	}
	data, err := p.dataStoreLocked()
	if err != nil {
		return nil, err
	}
	hasher, err := buildHasher(p.cfg)
	if err != nil {
		return nil, err
	}
	cfg := p.cfg
	p.apiKeys, err = apikeys.New(apikeys.Options{
		Store: data, Hasher: hasher, Prefix: cfg.APIKeyPrefix, Environment: cfg.APIKeyEnvironment,
		DefaultTTLDays: cfg.APIKeyDefaultTTLDays, MaxTTLDays: cfg.APIKeyMaxTTLDays, AllowNeverExpires: cfg.APIKeyAllowNeverExpires,
		LastUsedInterval: time.Duration(cfg.LastUsedIntervalMin) * time.Minute,
	})
	return p.apiKeys, err
}

// validateAccount checks the account security and API key settings of the modules that are
// on. Errors name the key, never a value.
func (c Config) validateAccount(st settings) error {
	var errs []error
	bad := func(key, why string) { errs = append(errs, errors.New("sp-jwt: "+key+" "+why)) }
	if st.account || c.PasswordResetEnabled {
		if c.PasswordResetTTLMin < 1 {
			bad("SP_JWT_PASSWORD_RESET_TTL_MINUTES", "must be at least 1")
		}
		if c.PasswordResetMaxAttempts < 1 || c.PasswordResetMaxAttempts > 255 {
			bad("SP_JWT_PASSWORD_RESET_MAX_ATTEMPTS", "must be between 1 and 255")
		}
	}
	if (st.account || c.EmailVerifyEnabled) && c.EmailVerifyTTLMin < 1 {
		bad("SP_JWT_EMAIL_VERIFICATION_TTL_MINUTES", "must be at least 1")
	}
	if st.apiKeys || c.APIKeysEnabled {
		slug := func(s string) bool {
			for i := 0; i < len(s); i++ {
				if ch := s[i]; !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9') {
					return false
				}
			}
			return s != ""
		}
		if !slug(c.APIKeyPrefix) {
			bad("SP_JWT_API_KEY_PREFIX", "must be lowercase letters and digits")
		}
		if !slug(c.APIKeyEnvironment) {
			bad("SP_JWT_API_KEY_ENVIRONMENT", "must be lowercase letters and digits")
		}
		if c.APIKeyMaxTTLDays < 0 {
			bad("SP_JWT_API_KEY_MAX_TTL_DAYS", "must not be negative")
		}
		if c.APIKeyDefaultTTLDays < 0 {
			bad("SP_JWT_API_KEY_DEFAULT_TTL_DAYS", "must not be negative")
		}
		// No default, no cap and no opt-in is not a startup error (a PHP host that set
		// SP_JWT_API_KEY_MAX_TTL_DAYS=0 must still start): creating a key is refused and
		// sp-jwt:validate warns (see validateReport).
	}
	if (st.external || c.ExternalEnabled) && c.ExternalStoreTokens && c.ExternalEncryptTokens && !c.AppKeySet {
		bad("SP_JWT_EXTERNAL_ENCRYPT_PROVIDER_TOKENS", "is on and provider tokens are stored, so APP_KEY (and APP_CIPHER, as in PHP) must be set; or set SP_JWT_EXTERNAL_STORE_PROVIDER_TOKENS=false")
	}
	return errors.Join(errs...)
}

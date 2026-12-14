package spjwt

import (
	"errors"
	"time"

	"go.laravel.com/crypt"

	"github.com/sopheaksem9999/sp-jwt-go/modules/mfa"
)

// ErrMFADisabled means the MFA module is not enabled.
var ErrMFADisabled = errors.New("sp-jwt: the MFA module is not enabled (spjwt.WithMFA or SP_JWT_MFA_ENABLED=true)")

// MFA returns the MFA brokers, built on first use (Register stays free of
// database I/O). The host owns the HTTP routes. The TOTP broker is nil unless
// SP_JWT_TOTP_ENABLED is true; its secrets are encrypted with the framework's
// crypt in aes-256-gcm under SP_JWT_TOTP_ENCRYPTION_KEY, never APP_KEY, which is
// the PHP Encrypter's format. OTP codes are delivered through the OTPSender.
func (p *Package) MFA() (*mfa.Service, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mfa != nil {
		return p.mfa, nil
	}
	cfg := p.cfg
	if !p.state.mfa && !cfg.MFAEnabled {
		return nil, ErrMFADisabled
	}
	st, err := p.dataStoreLocked()
	if err != nil {
		return nil, err
	}
	hasher, err := buildHasher(cfg)
	if err != nil {
		return nil, err
	}
	o := mfa.Options{
		Store: st, Hasher: hasher,
		ChallengeTTL: time.Duration(cfg.MFAChallengeTTLMin) * time.Minute,
		OTP: mfa.OTPOptions{
			Digits: cfg.OTPDigits, TTL: time.Duration(cfg.OTPTTLMin) * time.Minute, MaxAttempts: cfg.OTPMaxAttempts,
		},
		TOTP: mfa.TOTPOptions{
			Issuer: cfg.TOTPIssuer, Digits: cfg.TOTPDigits, Period: cfg.TOTPPeriod, Window: cfg.TOTPWindow,
			MaxAttempts: cfg.TOTPMaxAttempts, Lockout: time.Duration(cfg.TOTPLockoutMin) * time.Minute,
			RecoveryCodes: cfg.TOTPRecoveryCodes,
		},
	}
	if cfg.TOTPWindow == 0 {
		o.TOTP.Window = -1 // an explicit 0 means the current step only
	}
	if p.state.otp != nil {
		o.Sender = p.state.otp
	}
	if cfg.TOTPEnabled {
		if o.Cipher, err = crypt.New(cfg.TOTPEncryptionKey, crypt.AES256GCM); err != nil {
			return nil, errors.New("sp-jwt: SP_JWT_TOTP_ENCRYPTION_KEY is not a valid aes-256-gcm key")
		}
	}
	p.mfa, err = mfa.New(o)
	return p.mfa, err
}

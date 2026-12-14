package spjwt

import (
	"errors"
	"strings"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/modules/sessions"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/store/memory"
	sqlstore "github.com/sopheaksem9999/sp-jwt-go/store/sql"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// Tokens returns the token service, building it on first use (Register stays
// free of file and database I/O). The store is the SQL store, or the in-process
// one for SP_JWT_STORE=memory (refused outside local|testing|dev|development).
// A build failure is cached until the next Register and never contains a key.
func (p *Package) Tokens() (*token.Service, error) {
	_, err := p.Keys()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tokensSet {
		return p.tokens, p.tokensErr
	}
	p.tokensSet = true
	if err != nil {
		p.tokensErr = err
		return nil, err
	}
	p.tokens, p.tokensErr = p.buildTokens()
	return p.tokens, p.tokensErr
}

func (p *Package) buildTokens() (*token.Service, error) {
	cfg := p.cfg
	st, err := p.dataStoreLocked()
	if err != nil {
		return nil, err
	}
	hasher, err := buildHasher(cfg)
	if err != nil {
		return nil, err
	}
	reuse, err := token.ParseReuseMode(cfg.ReuseDetection)
	if err != nil {
		return nil, err
	}
	opts := token.Options{
		Store: st, Keys: p.repo, Hasher: hasher, Issuer: cfg.Issuer, Audience: cfg.Audience,
		AccessTTL: time.Duration(cfg.AccessTTLMin) * time.Minute, RefreshTTL: time.Duration(cfg.RefreshTTLDays) * 24 * time.Hour,
		ClockSkewSeconds: cfg.ClockSkewSecs, Reuse: reuse, LastUsedInterval: time.Duration(cfg.LastUsedIntervalMin) * time.Minute,
	}
	if cfg.NewDeviceEvent {
		ss, ok := st.(store.SessionStore)
		if !ok {
			return nil, errors.New("sp-jwt: SP_JWT_NEW_DEVICE_EVENT needs a store with session history")
		}
		opts.NewDevice = sessions.NewDeviceCheck(ss)
	}
	svc, err := token.NewService(opts)
	if err != nil {
		return nil, err
	}
	p.sessionStore = st
	return svc, nil
}

// Sessions returns the session service, built with the token service. It
// serves the session routes and is available to hosts that list or revoke
// sessions themselves.
func (p *Package) Sessions() (*sessions.Service, error) {
	svc, err := p.Tokens()
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sessions != nil {
		return p.sessions, nil
	}
	ss, ok := p.sessionStore.(store.SessionStore)
	if !ok {
		return nil, errors.New("sp-jwt: the store does not support sessions")
	}
	p.sessions, err = sessions.New(sessions.Options{Store: ss, Tokens: svc})
	return p.sessions, err
}

// dataStoreLocked returns the one store (SQL, or the in-process one for
// SP_JWT_STORE=memory) the token, session and MFA services share. p.mu is held.
func (p *Package) dataStoreLocked() (interface {
	store.SessionStore
	store.MFAStore
	store.FFOTPStore
	store.AccountStore
	store.APIKeyStore
	store.DeviceStore
	store.OAuthStore
	store.ExternalIdentityStore
	store.TokenPruneStore
}, error) {
	type both interface {
		store.SessionStore
		store.MFAStore
		store.FFOTPStore
		store.AccountStore
		store.APIKeyStore
		store.DeviceStore
		store.OAuthStore
		store.ExternalIdentityStore
		store.TokenPruneStore
		store.TokenPruneStore
	}
	if p.data != nil {
		return p.data.(both), nil
	}
	var st both
	if p.cfg.Store == "memory" {
		m, err := memory.New(p.cfg.AppEnv)
		if err != nil {
			return nil, err
		}
		m.SetIDType(p.cfg.IDType)
		p.memory, st = m, m
	} else {
		st = sqlstore.New(p.cfg.IDType)
	}
	p.data = st
	return st, nil
}

// buildHasher builds the HMAC hasher from the hash-key settings.
func buildHasher(cfg Config) (*token.SecretHasher, error) {
	others := make([]token.HashKey, 0, len(cfg.LegacyHashKeys)+len(cfg.CompromisedHashKeyIDs))
	for _, item := range cfg.LegacyHashKeys {
		id, key, ok := strings.Cut(item, "=")
		if !ok || id == "" || key == "" {
			return nil, errors.New("sp-jwt: SP_JWT_LEGACY_HASH_KEYS entries must look like id=key")
		}
		others = append(others, token.HashKey{ID: id, Key: key, State: token.KeyLegacy})
	}
	for _, id := range cfg.CompromisedHashKeyIDs {
		others = append(others, token.HashKey{ID: id, State: token.KeyCompromised})
	}
	return token.NewSecretHasher(token.HashKey{ID: cfg.RefreshHashKeyID, Key: cfg.RefreshHashKey, State: token.KeyActive}, others...)
}

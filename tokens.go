package spjwt

import (
	"errors"
	"strings"
	"time"

	"github.com/sopheak/sp-jwt-go/store"
	"github.com/sopheak/sp-jwt-go/store/memory"
	sqlstore "github.com/sopheak/sp-jwt-go/store/sql"
	"github.com/sopheak/sp-jwt-go/token"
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
	var st store.TokenStore
	if cfg.Store == "memory" {
		m, err := memory.New(cfg.AppEnv)
		if err != nil {
			return nil, err
		}
		p.memory, st = m, m
	} else {
		st = sqlstore.New(cfg.IDType)
	}
	hasher, err := buildHasher(cfg)
	if err != nil {
		return nil, err
	}
	reuse, err := token.ParseReuseMode(cfg.ReuseDetection)
	if err != nil {
		return nil, err
	}
	return token.NewService(token.Options{
		Store: st, Keys: p.repo, Hasher: hasher, Issuer: cfg.Issuer, Audience: cfg.Audience,
		AccessTTL: time.Duration(cfg.AccessTTLMin) * time.Minute, RefreshTTL: time.Duration(cfg.RefreshTTLDays) * 24 * time.Hour,
		ClockSkewSeconds: cfg.ClockSkewSecs, Reuse: reuse, LastUsedInterval: time.Duration(cfg.LastUsedIntervalMin) * time.Minute,
	})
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

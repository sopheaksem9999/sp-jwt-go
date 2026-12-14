package spjwt

import (
	"errors"

	"github.com/sopheaksem9999/sp-jwt-go/modules/external"
	"github.com/sopheaksem9999/sp-jwt-go/store"
)

// ErrExternalDisabled means the external identities module is not enabled.
var ErrExternalDisabled = errors.New("sp-jwt: the external identities module is not enabled (spjwt.WithExternalIdentities or SP_JWT_EXTERNAL_IDENTITIES_ENABLED=true)")

// ExternalIdentities returns the external identity store (PHP ExternalIdentityStore), built on first use
// (Register stays free of database I/O). Provider tokens are kept only with
// SP_JWT_EXTERNAL_STORE_PROVIDER_TOKENS=true and are encrypted with APP_KEY / APP_CIPHER unless
// SP_JWT_EXTERNAL_ENCRYPT_PROVIDER_TOKENS=false, in PHP's {"enc": "<ciphertext>"} form.
func (p *Package) ExternalIdentities() (*external.Service, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.external != nil {
		return p.external, nil
	}
	cfg, st := p.cfg, p.state
	if !cfg.ExternalEnabled && !st.external {
		return nil, ErrExternalDisabled
	}
	data, err := p.dataStoreLocked()
	if err != nil {
		return nil, err
	}
	es, ok := any(data).(store.ExternalIdentityStore)
	if !ok {
		return nil, errors.New("sp-jwt: the store does not support external identities")
	}
	p.external, err = external.New(external.Options{
		Store: es, StoreProviderTokens: cfg.ExternalStoreTokens, EncryptProviderTokens: cfg.ExternalEncryptTokens,
	})
	return p.external, err
}

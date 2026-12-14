package spjwt

import (
	"context"

	"github.com/sopheaksem9999/sp-jwt-go/commands"
	"github.com/sopheaksem9999/sp-jwt-go/signing"
)

// mcpHandler feeds the MCP tools: the validate report, the public JWKS and the safe (non-secret)
// settings PHP's `config` tool returns. guard, driver and user_provider are PHP config keys Go does not
// have: they are null.
func (p *Package) mcpHandler() commands.MCPHandler {
	return commands.MCPHandler{
		Report: p.validateReport,
		JWKS: func(context.Context) ([]byte, error) {
			repo, err := p.Keys()
			if err != nil {
				return nil, err
			}
			return signing.FormatJWKS(repo.PublicKeys(false))
		},
		Config: func() map[string]any {
			p.mu.Lock()
			defer p.mu.Unlock()
			c := p.cfg
			return map[string]any{
				"guard": nil, "driver": nil, "user_provider": nil,
				"issuer": c.Issuer, "audience": c.Audience, "algorithm": c.Algorithm,
				"access_ttl_minutes": c.AccessTTLMin, "refresh_ttl_days": c.RefreshTTLDays,
				"active_kid": c.ActiveKID, "jwks_enabled": c.JWKSEnabled, "jwks_route": c.JWKSRoute,
				"mfa_enabled": c.MFAEnabled, "otp_enabled": c.OTPEnabled, "email_verification_enabled": c.EmailVerifyEnabled,
			}
		},
	}
}

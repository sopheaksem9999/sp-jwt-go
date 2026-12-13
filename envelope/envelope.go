// Package envelope wraps the success bodies of the token routes. It is pure: it
// does not import the framework. PHP wraps successes only; failures stay plain
// {"message"} in every mode, except in the opt-in sp-laravel-api mode.
package envelope

import (
	"fmt"
	"net/http"
	"strings"
)

// Built-in mode names.
const (
	Raw          = "raw"
	Laravel      = "laravel"
	SpLaravelAPI = "sp-laravel-api"
)

// Error codes of the sp-laravel-api mode (an extension, not PHP).
const (
	CodeInvalidAccess  = 10002
	CodePermissionDeny = 10008
	CodeInvalidRequest = 10004
	CodeInternalError  = 10010
)

// Envelope is a host-registered success wrapper (PHP ResponseEnvelope::wrap).
type Envelope interface {
	Wrap(payload map[string]any) map[string]any
}

// Registry maps a config value to a host envelope. The zero value is usable.
type Registry struct {
	named map[string]Envelope
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{named: map[string]Envelope{}} }

// Register adds env under name. The built-in names and "" cannot be replaced.
func (r *Registry) Register(name string, env Envelope) error {
	switch {
	case name == "" || IsBuiltin(name):
		return fmt.Errorf("envelope: %q is a built-in name", name)
	case env == nil:
		return fmt.Errorf("envelope: %q has no implementation", name)
	}
	if r.named == nil {
		r.named = map[string]Envelope{}
	}
	r.named[name] = env
	return nil
}

// Has reports whether mode resolves: built-in, empty, or registered.
func (r *Registry) Has(mode string) bool {
	if IsBuiltin(mode) || mode == "" {
		return true
	}
	if r == nil {
		return false
	}
	_, ok := r.named[mode]
	return ok
}

// IsBuiltin reports whether mode is raw, laravel or sp-laravel-api.
func IsBuiltin(mode string) bool {
	return mode == Raw || mode == Laravel || mode == SpLaravelAPI
}

// Wrap shapes a success payload for mode. "" and raw return payload unchanged.
// An unknown mode is an error (PHP raises a RuntimeException).
func Wrap(payload map[string]any, mode string, registry *Registry) (map[string]any, error) {
	switch mode {
	case "", Raw:
		return payload, nil
	case Laravel:
		return map[string]any{"data": payload}, nil
	case SpLaravelAPI:
		return map[string]any{"success": true, "error_code": 0, "data": payload}, nil
	}
	if registry != nil {
		if env, ok := registry.named[mode]; ok {
			return env.Wrap(payload), nil
		}
	}
	return nil, fmt.Errorf("envelope: %q is not registered", mode)
}

// ErrorBody shapes a failure. Every mode but sp-laravel-api returns the plain
// {"message"}; sp-laravel-api adds success=false and a code (401 -> 10002,
// 403 -> 10008, 400/413/422 -> 10004, 5xx -> 10010).
func ErrorBody(status int, message, mode string) map[string]any {
	if mode != SpLaravelAPI {
		return map[string]any{"message": message}
	}
	return map[string]any{"success": false, "error_code": ErrorCode(status), "message": message, "data": nil}
}

// ErrorCode maps an HTTP status to the sp-laravel-api error code.
func ErrorCode(status int) int {
	switch {
	case status == http.StatusUnauthorized:
		return CodeInvalidAccess
	case status == http.StatusForbidden:
		return CodePermissionDeny
	case status == http.StatusBadRequest, status == http.StatusRequestEntityTooLarge, status == http.StatusUnprocessableEntity:
		return CodeInvalidRequest
	case status >= 500:
		return CodeInternalError
	}
	return CodeInvalidRequest
}

// Normalize trims and lowercases built-in names; host names stay as written.
func Normalize(mode string) string {
	m := strings.TrimSpace(mode)
	if l := strings.ToLower(m); IsBuiltin(l) {
		return l
	}
	return m
}

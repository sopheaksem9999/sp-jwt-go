package oauth

import (
	"regexp"
	"slices"
)

// RFC 8707 resource indicators. Off until Options.Resources or RequireResource is set: the
// parameter is then ignored and nothing is bound.

var canonicalResource = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.\-]*://[^\s#/][^\s#]*$`)

const maxResourceLen = 2048

func invalidTarget(msg string) *Error { return oerr(400, "invalid_target", msg) }

func (s *Service) resourcesActive() bool { return len(s.o.Resources) > 0 || s.o.RequireResource }

// resolveResource is the resource a new code or token is bound to.
func (s *Service) resolveResource(requested string) (string, error) {
	if !s.resourcesActive() {
		return "", nil
	}
	if requested == "" {
		if s.o.RequireResource {
			return "", invalidTarget("The resource parameter is required.")
		}
		return "", nil
	}
	if len(requested) > maxResourceLen || !canonicalResource.MatchString(requested) ||
		(len(s.o.Resources) > 0 && !slices.Contains(s.o.Resources, requested)) {
		return "", invalidTarget("The requested resource is not allowed.")
	}
	return requested, nil
}

// inheritResource is the resource of a later step of a grant: it may repeat the one the grant
// started with, never change or add one.
func (s *Service) inheritResource(bound, requested string) (string, error) {
	if (bound != "" || s.resourcesActive()) && requested != "" && requested != bound {
		return "", invalidTarget("The resource does not match the one this grant was issued for.")
	}
	if bound == "" && s.o.RequireResource {
		return "", invalidTarget("This grant is not bound to a resource; authorize again.")
	}
	return bound, nil
}

package apikeys

import (
	"net/netip"
	"strings"
)

// MaxAllowedIPs is the most entries an allowlist may hold.
const MaxAllowedIPs = 64

// maxEntryBytes bounds one allowlist entry (an IPv6 CIDR is at most 43 bytes).
const maxEntryBytes = 64

// parseEntry reads a single IP address or a CIDR range, IPv4 or IPv6, without a zone.
func parseEntry(e string) (netip.Prefix, bool) {
	if e == "" || len(e) > maxEntryBytes {
		return netip.Prefix{}, false
	}
	if strings.Contains(e, "/") {
		p, err := netip.ParsePrefix(e)
		if err != nil || p.Addr().Zone() != "" {
			return netip.Prefix{}, false
		}
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(e)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

// ValidateAllowedIPs checks a new allowlist: at most MaxAllowedIPs entries, each a single
// IPv4/IPv6 address or a CIDR range. nil (any address) and empty (no address) are valid.
func ValidateAllowedIPs(entries []string) error {
	if len(entries) > MaxAllowedIPs {
		return ErrInvalidAllowedIPs
	}
	for _, e := range entries {
		if _, ok := parseEntry(e); !ok {
			return ErrInvalidAllowedIPs
		}
	}
	return nil
}

// unmapNet is the IPv4 network an IPv4-mapped IPv6 network (::ffff:a.b.c.d/n, n >= 96)
// stands for.
func unmapNet(p netip.Prefix) (netip.Prefix, bool) {
	if !p.Addr().Is4In6() || p.Bits() < 96 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96), true
}

// IPAllowed reports whether ip may use a key with the allowlist: nil allows any address
// (even an unknown one), a list needs a parsable address an entry covers, so an empty list
// allows nobody. An IPv4-mapped IPv6 address is matched as IPv4 as well, on both sides
// (a dual-stack listener reports one); an IPv4 address never matches an IPv6 range. A
// stored entry that does not parse matches nothing.
func IPAllowed(allowed []string, ip string) bool {
	if allowed == nil {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return false
	}
	candidates := []netip.Addr{addr, addr.Unmap()}
	for _, e := range allowed {
		p, ok := parseEntry(e)
		if !ok {
			continue
		}
		v4, mapped := unmapNet(p)
		for _, c := range candidates {
			if p.Contains(c) || mapped && v4.Contains(c) {
				return true
			}
		}
	}
	return false
}

package apikeys_test

import (
	"strings"
	"testing"

	"github.com/sopheaksem9999/sp-jwt-go/modules/apikeys"
)

func TestIPAllowedMatrix(t *testing.T) {
	cases := []struct {
		name    string
		allowed []string
		ip      string
		want    bool
	}{
		{"nil allows any", nil, "203.0.113.9", true},
		{"nil allows an unknown address", nil, "", true},
		{"nil allows junk", nil, "not-an-ip", true},
		{"empty allows nobody", []string{}, "203.0.113.9", false},
		{"empty allows nobody (v6)", []string{}, "2001:db8::1", false},
		{"a list refuses an unknown address", []string{"0.0.0.0/0"}, "", false},
		{"a list refuses junk", []string{"0.0.0.0/0", "::/0"}, "not-an-ip", false},
		{"v4 exact", []string{"203.0.113.9"}, "203.0.113.9", true},
		{"v4 exact other", []string{"203.0.113.9"}, "203.0.113.10", false},
		{"v4 cidr first", []string{"203.0.113.0/24"}, "203.0.113.0", true},
		{"v4 cidr last", []string{"203.0.113.0/24"}, "203.0.113.255", true},
		{"v4 cidr below", []string{"203.0.113.0/24"}, "203.0.112.255", false},
		{"v4 cidr above", []string{"203.0.113.0/24"}, "203.0.114.0", false},
		{"v4 /32", []string{"203.0.113.9/32"}, "203.0.113.9", true},
		{"v4 /32 other", []string{"203.0.113.9/32"}, "203.0.113.8", false},
		{"v4 /0", []string{"0.0.0.0/0"}, "198.51.100.1", true},
		{"v4 host bits set in the entry", []string{"203.0.113.77/24"}, "203.0.113.1", true},
		{"second entry matches", []string{"10.0.0.1", "192.168.0.0/16"}, "192.168.44.2", true},
		{"v6 exact", []string{"2001:db8::1"}, "2001:db8::1", true},
		{"v6 exact written long", []string{"2001:db8:0:0:0:0:0:1"}, "2001:db8::1", true},
		{"v6 exact other", []string{"2001:db8::1"}, "2001:db8::2", false},
		{"v6 /64 inside", []string{"2001:db8:1:2::/64"}, "2001:db8:1:2:ffff:ffff:ffff:ffff", true},
		{"v6 /64 outside", []string{"2001:db8:1:2::/64"}, "2001:db8:1:3::1", false},
		{"v6 /128", []string{"2001:db8::1/128"}, "2001:db8::1", true},
		{"v6 /0", []string{"::/0"}, "2001:db8::1", true},
		{"v4 request, v6 entry", []string{"2001:db8::/32"}, "203.0.113.9", false},
		{"v6 request, v4 entry", []string{"203.0.113.0/24"}, "2001:db8::1", false},
		{"v6 /0 does not take a v4 request", []string{"::/0"}, "203.0.113.9", false},
		{"v4-mapped request matches a v4 entry", []string{"203.0.113.9"}, "::ffff:203.0.113.9", true},
		{"v4-mapped request matches a v4 cidr", []string{"203.0.113.0/24"}, "::ffff:203.0.113.200", true},
		{"v4-mapped request outside the cidr", []string{"203.0.113.0/24"}, "::ffff:203.0.114.1", false},
		{"v4 request matches a v4-mapped entry", []string{"::ffff:203.0.113.9"}, "203.0.113.9", true},
		{"v4-mapped cidr entry", []string{"::ffff:203.0.113.0/120"}, "203.0.113.7", true},
		{"zoned request is refused", []string{"fe80::/10"}, "fe80::1%eth0", false},
		{"an unparsable stored entry matches nothing", []string{"garbage", "203.0.113.9"}, "198.51.100.1", false},
		{"an unparsable stored entry does not hide a good one", []string{"garbage", "203.0.113.9"}, "203.0.113.9", true},
		{"a request with a port is not an address", []string{"203.0.113.9"}, "203.0.113.9:443", false},
		{"surrounding space is not an address", []string{"203.0.113.9"}, " 203.0.113.9", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := apikeys.IPAllowed(c.allowed, c.ip); got != c.want {
				t.Fatalf("IPAllowed(%q, %q) = %v, want %v", c.allowed, c.ip, got, c.want)
			}
		})
	}
}

func TestValidateAllowedIPs(t *testing.T) {
	sixtyFour := make([]string, 64)
	for i := range sixtyFour {
		sixtyFour[i] = "10.0.0." + strings.Repeat("1", 1+i%3)
	}
	for name, list := range map[string][]string{
		"nil": nil, "empty": {}, "v4": {"203.0.113.9"}, "v4 cidr": {"203.0.113.0/24"}, "v6": {"2001:db8::1"},
		"v6 cidr": {"2001:db8::/32"}, "mapped": {"::ffff:10.0.0.1"}, "64 entries": sixtyFour, "host bits": {"203.0.113.77/24"},
	} {
		if err := apikeys.ValidateAllowedIPs(list); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, list := range map[string][]string{
		"65 entries": append(append([]string{}, sixtyFour...), "10.9.9.9"), "empty entry": {""}, "word": {"localhost"}, "bad prefix": {"10.0.0.0/33"},
		"v6 bad prefix": {"::/129"}, "no prefix digits": {"10.0.0.0/"}, "negative": {"10.0.0.0/-1"}, "zone": {"fe80::1%eth0"},
		"space": {" 10.0.0.1"}, "port": {"10.0.0.1:80"}, "range": {"10.0.0.1-10.0.0.9"}, "one bad of many": {"10.0.0.1", "nope"},
		"hostname cidr": {"example.com/24"}, "too long": {strings.Repeat("1", 80)},
	} {
		if err := apikeys.ValidateAllowedIPs(list); err == nil {
			t.Fatalf("%s: want an error", name)
		}
	}
}

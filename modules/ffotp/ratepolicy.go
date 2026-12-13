package ffotp

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"go.laravel.com/rate"
)

// Limits mirror first_factor_otp.limits.* of the PHP config. Zero values take the
// PHP defaults.
type Limits struct {
	RequestPerDestination int           // SP_JWT_FFOTP_LIMIT_REQUEST_DESTINATION, default 5
	RequestPerIP          int           // SP_JWT_FFOTP_LIMIT_REQUEST_IP, default 20
	VerifyPerIP           int           // SP_JWT_FFOTP_LIMIT_VERIFY_IP, default 30
	Window                time.Duration // SP_JWT_FFOTP_LIMIT_DECAY_MINUTES, default 60 min
}

func (l Limits) withDefaults() Limits {
	if l.RequestPerDestination <= 0 {
		l.RequestPerDestination = 5
	}
	if l.RequestPerIP <= 0 {
		l.RequestPerIP = 20
	}
	if l.VerifyPerIP <= 0 {
		l.VerifyPerIP = 30
	}
	if l.Window < time.Second {
		l.Window = time.Hour
	}
	return l
}

// RateLimitedError is the 429. RetryAfter is how long until the refused request
// could succeed. A refused request consumed nothing.
type RateLimitedError struct{ RetryAfter time.Duration }

func (e *RateLimitedError) Error() string { return "Too many requests." }

// IPKey is the rate-limit key of a client address: an IPv6 address by its /64
// (one subscriber owns a whole /64, so the host part is free to rotate), an IPv4
// address (also IPv4-mapped IPv6) as itself. Text that is no address is kept.
func IPKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.WithZone("").Unmap()
	if a.Is4() {
		return a.String()
	}
	return netip.PrefixFrom(a, 64).Masked().String()
}

// ratePolicy keeps the buckets request_per_destination, request_per_ip and
// verify_per_ip in the application's cache (rate.*): the cache store must be
// shared (database/redis) across processes, a memory store is per process.
type ratePolicy struct{ limits Limits }

type bucket struct {
	key   string
	limit rate.Limit
}

// reserveSend takes one attempt from every send bucket, or none. The framework's
// rate.Attempt is atomic across limits of one key only, so this is Check on every
// bucket, then Hit on all of them when none is full: a refused request consumes 0
// quota. The window between the Checks and the Hits is the documented race: N
// concurrent requests that all pass Check can overshoot a bucket by at most N-1.
func (p *ratePolicy) reserveSend(ctx context.Context, channel, destinationHash, ip string) error {
	l := p.limits
	buckets := []bucket{{"sp-jwt-ffotp:send:destination:" + channel + ":" + destinationHash, rate.Per(l.RequestPerDestination, l.Window)}}
	if ip != "" {
		buckets = append(buckets, bucket{"sp-jwt-ffotp:send:ip:" + IPKey(ip), rate.Per(l.RequestPerIP, l.Window)})
	}
	var wait time.Duration
	for _, b := range buckets {
		if _, err := rate.Check(ctx, b.key, b.limit); err != nil {
			over, ok := errors.AsType[*rate.TooManyAttemptsError](err)
			if !ok {
				return err
			}
			wait = max(wait, over.RetryAfter)
		}
	}
	if wait > 0 {
		return &RateLimitedError{RetryAfter: wait}
	}
	for _, b := range buckets {
		if err := rate.Hit(ctx, b.key, b.limit); err != nil {
			return err
		}
	}
	return nil
}

// hitVerify counts one verification against the client's bucket (one key, so
// rate.Attempt is atomic) and refuses before the code is touched when it is full.
func (p *ratePolicy) hitVerify(ctx context.Context, ip string) error {
	if ip == "" {
		return nil
	}
	_, err := rate.Attempt(ctx, "sp-jwt-ffotp:verify:ip:"+IPKey(ip), rate.Per(p.limits.VerifyPerIP, p.limits.Window))
	if over, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
		return &RateLimitedError{RetryAfter: over.RetryAfter}
	}
	return err
}

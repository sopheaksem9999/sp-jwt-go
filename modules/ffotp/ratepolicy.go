package ffotp

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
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

	// Optional policies (nil keeps the legacy count and Window above).
	SendPerDestination *Policy // SP_JWT_FFOTP_POLICY_SEND_PER_DESTINATION
	SendPerIP          *Policy // SP_JWT_FFOTP_POLICY_SEND_PER_IP
	SMSPerProject      *Policy // SP_JWT_FFOTP_POLICY_SMS_PER_PROJECT: every SMS, whoever asks (off unless set)
	VerifyPerIPPolicy  *Policy // SP_JWT_FFOTP_POLICY_VERIFY_PER_IP
}

// Policy is one independent limit (PHP limits.send_per_destination, send_per_ip,
// sms_per_project, verify_per_ip as ['max_attempts' => n, 'decay_seconds' => s]). When set
// it replaces the legacy count and the shared window for its bucket.
type Policy struct {
	MaxAttempts int
	Decay       time.Duration
}

// ParsePolicy reads "max_attempts:decay_seconds" (decay_seconds optional, default 60). Like
// PHP, both are at least 1. Empty text is no policy (nil).
func ParsePolicy(raw string) (*Policy, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	maxText, decayText, hasDecay := strings.Cut(raw, ":")
	n, err := strconv.Atoi(strings.TrimSpace(maxText))
	if err != nil {
		return nil, errors.New(`must be "max_attempts" or "max_attempts:decay_seconds"`)
	}
	decay := 60
	if hasDecay {
		if decay, err = strconv.Atoi(strings.TrimSpace(decayText)); err != nil {
			return nil, errors.New(`must be "max_attempts" or "max_attempts:decay_seconds"`)
		}
	}
	return &Policy{MaxAttempts: max(1, n), Decay: time.Duration(max(1, decay)) * time.Second}, nil
}

// limit is the bucket limit of the policy, or the legacy count over the shared window.
func (l Limits) limit(p *Policy, legacy int) rate.Limit {
	if p != nil {
		return rate.Per(max(1, p.MaxAttempts), max(time.Second, p.Decay))
	}
	return rate.Per(legacy, l.Window)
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
	buckets := []bucket{{"sp-jwt-ffotp:send:destination:" + channel + ":" + destinationHash, l.limit(l.SendPerDestination, l.RequestPerDestination)}}
	if ip != "" {
		buckets = append(buckets, bucket{"sp-jwt-ffotp:send:ip:" + IPKey(ip), l.limit(l.SendPerIP, l.RequestPerIP)})
	}
	if channel == "sms" && l.SMSPerProject != nil {
		buckets = append(buckets, bucket{"sp-jwt-ffotp:send:sms:project", l.limit(l.SMSPerProject, 0)})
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
	_, err := rate.Attempt(ctx, "sp-jwt-ffotp:verify:ip:"+IPKey(ip), p.limits.limit(p.limits.VerifyPerIPPolicy, p.limits.VerifyPerIP))
	if over, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
		return &RateLimitedError{RetryAfter: over.RetryAfter}
	}
	return err
}

package spjwt

import (
	"context"

	"go.laravel.com/date"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

// pruneTokens is sp-jwt:prune (PHP PruneCommand). Refresh rows go first, then the access rows
// that have no live refresh row, chunk rows at a time. A dry run counts both without deleting.
// Like PHP's command it needs neither a module switch nor a verifier: only the data store.
func (p *Package) pruneTokens(ctx context.Context, expiredDays, revokedDays, chunk int, dryRun bool) (int, error) {
	p.mu.Lock()
	st, err := p.dataStoreLocked()
	p.mu.Unlock()
	if err != nil {
		return 0, err
	}
	now := date.Now(ctx).UTC()
	expired, revoked := now.AddDate(0, 0, -expiredDays), now.AddDate(0, 0, -revokedDays)
	chunk = max(1, chunk)
	total := 0
	for _, kind := range []store.TokenKind{store.TokenRefresh, store.TokenAccess} {
		if dryRun {
			n, err := st.StaleTokens(ctx, kind, expired, revoked, now)
			if err != nil {
				return total, err
			}
			total += n
			continue
		}
		for {
			n, err := st.PruneTokens(ctx, kind, expired, revoked, now, chunk)
			total += n
			if err != nil {
				return total, err
			}
			if n < chunk {
				break
			}
		}
	}
	return total, nil
}

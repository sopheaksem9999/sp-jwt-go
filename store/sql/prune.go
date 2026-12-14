package sqlstore

import (
	"context"
	"slices"
	"strings"
	"time"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.TokenPruneStore = (*Store)(nil)

func staleTokenQuery(d db.Dialect, kind store.TokenKind, expiredCutoff, revokedCutoff, now time.Time) *db.Query {
	ts := tsExpr(d)
	e, r := expiredCutoff.UTC().Format(tsLayout), revokedCutoff.UTC().Format(tsLayout)
	table := refreshTable
	if kind == store.TokenAccess {
		table = accessTable
	}
	q := db.Table(table).WhereRaw("(expires_at < "+ts+" OR (revoked_at IS NOT NULL AND revoked_at < "+ts+"))", e, r)
	if kind == store.TokenAccess {
		q = q.WhereRaw("NOT EXISTS (SELECT 1 FROM "+refreshTable+" WHERE "+refreshTable+".access_token_id = "+accessTable+".id AND "+
			refreshTable+".revoked_at IS NULL AND "+refreshTable+".expires_at > "+ts+")", now.UTC().Format(tsLayout))
	}
	return q
}

// StaleTokens implements store.TokenPruneStore.
func (s *Store) StaleTokens(ctx context.Context, kind store.TokenKind, expiredCutoff, revokedCutoff, now time.Time) (int, error) {
	return staleTokenQuery(dialect(ctx), kind, expiredCutoff, revokedCutoff, now).Count(ctx)
}

// PruneTokens implements store.TokenPruneStore.
func (s *Store) PruneTokens(ctx context.Context, kind store.TokenKind, expiredCutoff, revokedCutoff, now time.Time, limit int) (int, error) {
	d := dialect(ctx)
	limit = max(1, limit)
	ids, err := staleTokenQuery(d, kind, expiredCutoff, revokedCutoff, now).OrderBy("id").Limit(limit).Pluck[string](ctx, "id")
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	table := refreshTable
	if kind == store.TokenAccess {
		table = accessTable
	}
	total := 0
	for chunk := range slices.Chunk(ids, maxIDList) {
		marks := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for i, id := range chunk {
			marks[i], args[i] = "?", id
			if d == db.Postgres {
				marks[i] = "CAST(? AS uuid)"
			}
		}
		n, err := db.Table(table).WhereRaw("id IN ("+strings.Join(marks, ", ")+")", args...).Delete(ctx)
		total += int(n)
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

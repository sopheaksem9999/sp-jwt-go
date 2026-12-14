package sqlstore

import (
	"context"
	"slices"
	"strings"
	"time"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.SessionStore = (*Store)(nil)

func tsExpr(d db.Dialect) string {
	if d == db.Postgres {
		return "CAST(? AS timestamp)"
	}
	return "?"
}

// sessionIn matches session_id against a list: typed uuid binds on PostgreSQL.
func sessionIn(d db.Dialect, q *db.Query, ids []string) *db.Query {
	marks := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		marks[i], args[i] = "?", id
		if d == db.Postgres {
			marks[i] = "CAST(? AS uuid)"
		}
	}
	return q.WhereRaw("session_id IN ("+strings.Join(marks, ", ")+")", args...)
}

// whereDevice matches device_id exactly (BINARY on MySQL/MariaDB).
func whereDevice(d db.Dialect, q *db.Query, deviceID string) *db.Query {
	if mysqlLike(d) {
		return q.WhereRaw("device_id = BINARY ?", deviceID)
	}
	return q.WhereEq("device_id", deviceID)
}

// ActiveSessions implements store.SessionStore.
func (s *Store) ActiveSessions(ctx context.Context, userType, userID string, now time.Time) ([]store.AccessRecord, error) {
	d := dialect(ctx)
	rows, err := s.whereSubject(d, db.Table(refreshTable), userType, userID).WhereNull("revoked_at").
		WhereRaw("expires_at > "+tsExpr(d), now.UTC().Format(tsLayout)).Get[refreshRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	newest := map[string]refreshRow{}
	for _, r := range rows {
		cur, ok := newest[r.SessionID]
		switch {
		case !ok:
			newest[r.SessionID] = r
		case r.CreatedAt != nil && (cur.CreatedAt == nil || r.CreatedAt.After(*cur.CreatedAt)):
			newest[r.SessionID] = r
		case r.CreatedAt != nil && cur.CreatedAt != nil && r.CreatedAt.Equal(*cur.CreatedAt) && r.ID > cur.ID:
			newest[r.SessionID] = r
		}
	}
	ids := make([]string, 0, len(newest))
	for _, r := range newest {
		ids = append(ids, r.AccessTokenID)
	}
	slices.Sort(ids)
	var out []store.AccessRecord
	for chunk := range slices.Chunk(ids, 500) {
		marks := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for i, id := range chunk {
			marks[i], args[i] = "?", id
			if d == db.Postgres {
				marks[i] = "CAST(? AS uuid)"
			}
		}
		got, err := db.Table(accessTable).WhereRaw("id IN ("+strings.Join(marks, ", ")+")", args...).Get[accessRow](ctx)
		if err != nil {
			return nil, err
		}
		for _, r := range got {
			out = append(out, *r.record())
		}
	}
	return out, nil
}

// DeviceSessions implements store.SessionStore.
func (s *Store) DeviceSessions(ctx context.Context, userType, userID, deviceID string) ([]string, error) {
	if deviceID == "" {
		return nil, nil
	}
	d := dialect(ctx)
	return whereDevice(d, s.whereSubject(d, db.Table(accessTable), userType, userID), deviceID).Distinct().Pluck[string](ctx, "session_id")
}

// OwnsSession implements store.SessionStore.
func (s *Store) OwnsSession(ctx context.Context, userType, userID, sessionID string) (bool, error) {
	if !isUUID(sessionID) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := sessionIn(d, s.whereSubject(d, db.Table(accessTable), userType, userID), []string{sessionID}).Count(ctx)
	return n > 0, err
}

// RevokeSessions implements store.SessionStore.
func (s *Store) RevokeSessions(ctx context.Context, userType, userID string, sessionIDs []string, at time.Time) ([]string, error) {
	ids := make([]string, 0, len(sessionIDs))
	for _, id := range sessionIDs {
		if isUUID(id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	d := dialect(ctx)
	scope := func(table string) *db.Query {
		return sessionIn(d, s.whereSubject(d, db.Table(table), userType, userID), ids)
	}
	if err := lockLive(ctx, scope(refreshTable)); err != nil {
		return nil, err
	}
	liveAccess, err := scope(accessTable).WhereNull("revoked_at").Distinct().Pluck[string](ctx, "session_id")
	if err != nil {
		return nil, err
	}
	liveRefresh, err := scope(refreshTable).WhereNull("revoked_at").Distinct().Pluck[string](ctx, "session_id")
	if err != nil {
		return nil, err
	}
	live := slices.Compact(slices.Sorted(slices.Values(append(liveAccess, liveRefresh...))))
	if len(live) == 0 {
		return nil, nil
	}
	if _, err := scope(accessTable).WhereNull("revoked_at").Update(ctx, revoked(d, at)); err != nil {
		return nil, err
	}
	if _, err := scope(refreshTable).WhereNull("revoked_at").Update(ctx, revoked(d, at)); err != nil {
		return nil, err
	}
	return live, nil
}

// DeviceHistory implements store.SessionStore.
func (s *Store) DeviceHistory(ctx context.Context, q store.DeviceQuery) (bool, bool, error) {
	d := dialect(ctx)
	base := func() *db.Query { return s.whereSubject(d, db.Table(accessTable), q.UserType, q.UserID) }
	hasAny, err := base().Exists(ctx)
	if err != nil || !hasAny {
		return false, false, err
	}
	var matched bool
	if q.DeviceID != "" {
		matched, err = whereDevice(d, base(), q.DeviceID).Exists(ctx)
	} else {
		m := base()
		for col, v := range map[string]string{"ip_address": q.IPAddress, "user_agent": q.UserAgent} {
			if v == "" {
				m = m.WhereNull(col)
			} else {
				m = m.WhereEq(col, v)
			}
		}
		matched, err = m.Exists(ctx)
	}
	return true, matched, err
}

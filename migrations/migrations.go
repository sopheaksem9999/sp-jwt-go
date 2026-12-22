package migrations

import (
	"slices"
	"strings"

	"go.laravel.com/db"
)

// All returns every sp-jwt migration: the 13 PHP migrations of sopheak/sp-jwt-auth under their PHP
// names, in PHP (name) order. idType is SP_JWT_ID_TYPE ("integer" or "uuid"). Each migration is
// guarded with schema.Has*, so on a database PHP migrated they record themselves and change nothing.
func All(idType string) []db.Migration {
	var all []db.Migration
	for _, part := range [][]db.Migration{
		AccessRefresh(idType), Account(idType), APIKeys(), External(idType), OAuth(idType), FFOTP(), Devices(idType), MFA(idType),
	} {
		all = append(all, part...)
	}
	slices.SortFunc(all, func(a, b db.Migration) int { return strings.Compare(a.Name, b.Name) })
	return all
}

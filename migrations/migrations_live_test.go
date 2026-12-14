package migrations_test

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
)

// The PHP-migrated snapshot tests run the contract owner's own migrations (projects/sp-jwt-auth, through
// testdata/php/migrate.php on Orchestra Testbench) against a real database of every engine, then run Go's
// `migrate` on top and compare the schema, or run Go's `migrate` alone and compare it with the PHP schema.
// SQLite always runs; PostgreSQL and MariaDB/MySQL run with SP_JWT_TEST_PG_URL / SP_JWT_TEST_MYSQL_URL
// (empty test databases). They need php and projects/sp-jwt-auth/vendor, else they are skipped.

func phpMigrate(t *testing.T, kind testapp.Kind, location, idType string, phpDriver ...string) {
	t.Helper()
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("php is not installed: the PHP-migrated snapshot was NOT checked")
	}
	if _, err := os.Stat("../../sp-jwt-auth/vendor/autoload.php"); err != nil {
		t.Skip("projects/sp-jwt-auth/vendor is not installed: the PHP-migrated snapshot was NOT checked")
	}
	cmd := exec.Command(php, filepath.Join("..", "testdata", "php", "migrate.php"))
	env := append(os.Environ(), "SPJWT_PHP_ID_TYPE="+idType)
	switch kind {
	case testapp.SQLite:
		env = append(env, "SPJWT_PHP_DB=sqlite", "SPJWT_PHP_SQLITE="+location)
	default:
		u, err := url.Parse(location)
		if err != nil {
			t.Fatal(err)
		}
		driver := map[testapp.Kind]string{testapp.Postgres: "pgsql", testapp.MySQL: "mysql"}[kind]
		env = append(env, "SPJWT_PHP_DB="+driver, "SPJWT_PHP_HOST="+u.Hostname(), "SPJWT_PHP_PORT="+u.Port(),
			"SPJWT_PHP_DATABASE="+strings.TrimPrefix(u.Path, "/"), "SPJWT_PHP_USER="+u.User.Username())
		if len(phpDriver) > 0 {
			env = append(env, "SPJWT_PHP_DRIVER="+phpDriver[0])
		}
	}
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("php migrate failed: %v\n%s", err, out)
	}
}

// schemaSnapshot lists tables, columns, indexes and foreign keys of the package tables, one line each.
func schemaSnapshot(t *testing.T, ctx context.Context, kind testapp.Kind) (names, types []string) {
	t.Helper()
	q := func(sql string) []string {
		rows, err := db.Select[string](ctx, sql)
		if err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
		return rows
	}
	switch kind {
	case testapp.SQLite:
		cols := q(`select m.name || '.' || p.name || ' ' || lower(p.type) || ' notnull=' || p."notnull" || ' dflt=' || coalesce(p.dflt_value, '') || ' pk=' || p.pk
			from sqlite_master m join pragma_table_info(m.name) p where m.type = 'table' and m.name like 'sp_%'`)
		idx := q(`select m.name || ' ' || il.name || ' unique=' || il."unique" || ' cols=' || (select group_concat(ii.name) from pragma_index_info(il.name) ii)
			from sqlite_master m join pragma_index_list(m.name) il where m.type = 'table' and m.name like 'sp_%' and il.origin <> 'pk'`)
		fks := q(`select m.name || ' ' || f."from" || ' -> ' || f."table" || '.' || f."to" || ' del=' || f.on_delete
			from sqlite_master m join pragma_foreign_key_list(m.name) f where m.type = 'table' and m.name like 'sp_%'`)
		return split(cols, idx, fks)
	case testapp.Postgres:
		cols := q(`select table_name || '.' || column_name || ' ' || data_type || '/' || udt_name || ' null=' || is_nullable || ' def=' || coalesce(column_default, '') ||
			' len=' || coalesce(CAST(character_maximum_length AS text), '') || ' prec=' || coalesce(CAST(numeric_precision AS text), '')
			from information_schema.columns where table_schema = 'public' and table_name like 'sp\_%'`)
		idx := q(`select tablename || ' ' || indexname || ' ' || indexdef from pg_indexes where schemaname = 'public' and tablename like 'sp\_%'`)
		fks := q(`select CAST(conrelid AS regclass) || ' ' || conname || ' ' || pg_get_constraintdef(oid) from pg_constraint
			where connamespace = CAST('public' AS regnamespace) and contype = 'f' and CAST(conrelid AS regclass) || '' like 'sp\_%'`)
		return split(cols, idx, fks)
	default:
		cols := q(`select concat(table_name, '.', column_name, ' ', column_type, ' null=', is_nullable, ' def=', coalesce(column_default, 'NULL'), ' extra=', extra)
			from information_schema.columns where table_schema = database() and table_name like 'sp\_%'`)
		idx := q(`select concat(table_name, ' ', index_name, ' nonunique=', non_unique, ' seq=', seq_in_index, ' col=', column_name)
			from information_schema.statistics where table_schema = database() and table_name like 'sp\_%'`)
		fks := q(`select concat(k.table_name, ' ', k.constraint_name, ' ', k.column_name, ' -> ', k.referenced_table_name, '.', k.referenced_column_name, ' del=', r.delete_rule)
			from information_schema.key_column_usage k join information_schema.referential_constraints r
			on r.constraint_schema = k.constraint_schema and r.constraint_name = k.constraint_name
			where k.table_schema = database() and k.referenced_table_name is not null`)
		return split(cols, idx, fks)
	}
}

// split returns the name-level view (table.column, index and foreign key names and columns) and the full view.
func split(cols, idx, fks []string) (names, full []string) {
	for _, c := range cols {
		names = append(names, "column "+strings.SplitN(c, " ", 2)[0])
		full = append(full, "column "+c)
	}
	for _, i := range idx {
		names = append(names, "index "+i)
		full = append(full, "index "+i)
	}
	for _, f := range fks {
		names = append(names, "fk "+f)
		full = append(full, "fk "+f)
	}
	slices.Sort(names)
	slices.Sort(full)
	return names, full
}

func migrationRows(t *testing.T, ctx context.Context) []string {
	t.Helper()
	rows, err := db.Table("migrations").OrderBy("id").Pluck[string](ctx, "migration")
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func diff(a, b []string) (onlyA, onlyB []string) {
	for _, x := range a {
		if !slices.Contains(b, x) {
			onlyA = append(onlyA, x)
		}
	}
	for _, x := range b {
		if !slices.Contains(a, x) {
			onlyB = append(onlyB, x)
		}
	}
	return
}

func forEachKind(t *testing.T, fn func(t *testing.T, kind testapp.Kind)) {
	for _, kind := range testapp.Kinds {
		t.Run(string(kind), func(t *testing.T) {
			testapp.RequireKind(t, kind)
			fn(t, kind)
		})
	}
}

// On a database PHP migrated, `migrate` records nothing new and changes no schema.
func TestGoMigrateIsANoOpOnAPHPMigratedDatabase(t *testing.T) {
	for _, idType := range []string{"integer", "uuid"} {
		t.Run(idType, func(t *testing.T) {
			forEachKind(t, func(t *testing.T, kind testapp.Kind) {
				if idType == "uuid" && kind == testapp.MySQL {
					t.Skip("uuid user ids are checked on SQLite and PostgreSQL")
				}
				a, location := testapp.NewBare(t, kind, map[string]string{"SP_JWT_ID_TYPE": idType})
				phpMigrate(t, kind, location, idType)
				ctx := a.Context()

				rowsBefore := migrationRows(t, ctx)
				if len(rowsBefore) != 12 {
					t.Fatalf("PHP recorded %d migrations, want 12: %v", len(rowsBefore), rowsBefore)
				}
				namesBefore, typesBefore := schemaSnapshot(t, ctx, kind)
				if len(namesBefore) < 100 {
					t.Fatalf("the PHP schema snapshot looks empty (%d lines)", len(namesBefore))
				}

				res := a.Command("migrate").AssertSuccessful()
				a.Command("migrate").AssertSuccessful() // and again
				if strings.Contains(res.Stdout+res.Stderr, "DONE") {
					t.Fatalf("migrate ran a migration on a PHP-migrated database:\n%s%s", res.Stdout, res.Stderr)
				}
				if rowsAfter := migrationRows(t, ctx); !slices.Equal(rowsBefore, rowsAfter) {
					t.Fatalf("migrate changed the migrations table\n before: %v\n after:  %v", rowsBefore, rowsAfter)
				}
				namesAfter, typesAfter := schemaSnapshot(t, ctx, kind)
				if gone, added := diff(typesBefore, typesAfter); len(gone)+len(added) > 0 {
					t.Fatalf("migrate changed the PHP schema\n removed: %v\n added:   %v", gone, added)
				}
				if !slices.Equal(namesBefore, namesAfter) {
					t.Fatal("name-level schema changed")
				}
				status := a.Command("migrate:status")
				if strings.Contains(status.Stdout+status.Stderr, "Pending") {
					t.Fatalf("migrate:status lists a pending migration:\n%s%s", status.Stdout, status.Stderr)
				}
			})
		})
	}
}

// A MariaDB host that runs Laravel's `mariadb` driver has native uuid columns; Go's migrate must leave that schema alone too.
func TestGoMigrateIsANoOpOnAPHPMigratedMariaDBNativeUUIDSchema(t *testing.T) {
	testapp.RequireKind(t, testapp.MySQL)
	a, location := testapp.NewBare(t, testapp.MySQL, nil)
	phpMigrate(t, testapp.MySQL, location, "integer", "mariadb")
	ctx := a.Context()
	rowsBefore := migrationRows(t, ctx)
	_, typesBefore := schemaSnapshot(t, ctx, testapp.MySQL)
	a.Command("migrate").AssertSuccessful()
	if rowsAfter := migrationRows(t, ctx); !slices.Equal(rowsBefore, rowsAfter) {
		t.Fatalf("migrations table changed: %v -> %v", rowsBefore, rowsAfter)
	}
	if _, typesAfter := schemaSnapshot(t, ctx, testapp.MySQL); !slices.Equal(typesBefore, typesAfter) {
		gone, added := diff(typesBefore, typesAfter)
		t.Fatalf("schema changed\n removed %v\n added %v", gone, added)
	}
}

// On an empty database `migrate` creates the schema PHP creates: the same tables, columns, indexes and foreign keys.
func TestGoMigrateOnAnEmptyDatabaseCreatesThePHPSchema(t *testing.T) {
	for _, idType := range []string{"integer", "uuid"} {
		t.Run(idType, func(t *testing.T) {
			forEachKind(t, func(t *testing.T, kind testapp.Kind) {
				if idType == "uuid" && kind == testapp.MySQL {
					t.Skip("uuid user ids are checked on SQLite and PostgreSQL")
				}
				env := map[string]string{"SP_JWT_ID_TYPE": idType}
				phpApp, location := testapp.NewBare(t, kind, env)
				phpMigrate(t, kind, location, idType)
				phpNames, phpTypes := schemaSnapshot(t, phpApp.Context(), kind)
				phpRows := migrationRows(t, phpApp.Context())

				goApp, _ := testapp.NewBare(t, kind, env) // empties the database (SQLite: a fresh file)
				goApp.Command("migrate").AssertSuccessful()
				goNames, goTypes := schemaSnapshot(t, goApp.Context(), kind)
				goRows := migrationRows(t, goApp.Context())

				if onlyPHP, onlyGo := diff(phpNames, goNames); len(onlyPHP)+len(onlyGo) > 0 {
					t.Errorf("table/column/index/foreign key names differ\n only PHP: %s\n only Go:  %s", strings.Join(onlyPHP, "\n           "), strings.Join(onlyGo, "\n           "))
				}
				slices.Sort(phpRows)
				slices.Sort(goRows)
				if !slices.Equal(phpRows, goRows) {
					t.Errorf("migration names differ\n PHP: %v\n Go:  %v", phpRows, goRows)
				}
				onlyPHP, onlyGo := diff(rewrite(phpTypes, knownTypeDifferences(kind)), goTypes)
				if len(onlyPHP)+len(onlyGo) > 0 {
					t.Errorf("column types/defaults/index definitions differ beyond the documented list\n only PHP: %s\n only Go:  %s", strings.Join(onlyPHP, "\n           "), strings.Join(onlyGo, "\n           "))
				}
				_ = fmt.Sprint
			})
		})
	}
}

type typeDifference struct{ php, golang string }

// rewrite applies the documented PHP-to-Go column type rewrites to the PHP-only lines.
func rewrite(lines []string, rules []typeDifference) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		for _, r := range rules {
			l = strings.ReplaceAll(l, r.php, r.golang)
		}
		out[i] = l
	}
	return out
}

// knownTypeDifferences lists, per engine, the column definitions that legitimately differ between the PHP-created and the
// Go-created schema (documented in docs/go/jwt-go/laravel-go-compat.md, "Known schema differences"). Each entry is a
// rewrite applied to the PHP line, and the rewritten line must then equal the Go line exactly; anything else fails.
//
//   - MySQL/MariaDB: PHP's timestamp()/nullableTimestamps() columns are `timestamp`; the framework schema builder
//     creates `datetime(6)`. Both hold the UTC text Go writes; datetime has no 2038 limit and no session-zone conversion.
//
// The first-factor OTP attempts columns (unsignedTinyInteger) now match exactly: the builder's TinyInteger().Unsigned() is
// `tinyint(3) unsigned` on MariaDB, so no rewrite is needed (SPAPI-162). `timestamp` stays the only documented difference
// because the v0.3.0 schema builder maps Timestamp and DateTime to `datetime` on MySQL/MariaDB and has no raw column type.
func knownTypeDifferences(kind testapp.Kind) []typeDifference {
	if kind != testapp.MySQL {
		return nil
	}
	return []typeDifference{
		{php: " timestamp null=", golang: " datetime(6) null="},
	}
}

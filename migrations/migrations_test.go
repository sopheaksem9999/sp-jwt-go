package migrations_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/schema"

	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/migrations"
)

// phpNames lists the migrations of the contract owner (projects/sp-jwt-auth), in name order.
func phpNames(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("../../sp-jwt-auth/database/migrations/*.php")
	if err != nil || len(files) == 0 {
		t.Skip("projects/sp-jwt-auth/database/migrations is not available")
	}
	var names []string
	for _, f := range files {
		names = append(names, strings.TrimSuffix(filepath.Base(f), ".php"))
	}
	slices.Sort(names)
	return names
}

func TestAllHasExactlyThePHPMigrationNamesInPHPOrder(t *testing.T) {
	want := phpNames(t)
	for _, idType := range []string{"integer", "uuid"} {
		var got []string
		for _, m := range migrations.All(idType) {
			got = append(got, m.Name)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("idType %s: migrations.All names differ from sp-jwt-auth/database/migrations\n got: %v\nwant: %v", idType, got, want)
		}
	}
	if len(want) != 12 {
		t.Fatalf("expected 12 PHP migrations, found %d: update the port", len(want))
	}
}

func TestEveryMigrationIsRegisteredOnceAndRecorded(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, nil)
	rows, err := db.Table("migrations").Pluck[string](a.Context(), "migration")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(rows)
	var ours []string
	for _, r := range rows {
		if strings.Contains(r, "_sp_jwt_") || strings.Contains(r, "_sp_oauth_") {
			ours = append(ours, r)
		}
	}
	var want []string
	for _, m := range migrations.All("integer") {
		want = append(want, m.Name)
	}
	slices.Sort(want)
	if !slices.Equal(ours, want) {
		t.Fatalf("recorded migrations\n got: %v\nwant: %v", ours, want)
	}
}

func TestExternalMigrationCreatesThePHPTableAndIndexNames(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, nil)
	ctx := a.Context()
	if ok, err := schema.HasTable(ctx, "sp_jwt_external_identities"); err != nil || !ok {
		t.Fatalf("sp_jwt_external_identities missing: %v %v", ok, err)
	}
	for _, col := range []string{"id", "provider", "provider_user_id", "user_type", "user_id", "email", "email_verified", "name", "avatar", "raw_profile", "provider_tokens", "last_resolved_at", "created_at", "updated_at"} {
		if ok, _ := schema.HasColumn(ctx, "sp_jwt_external_identities", col); !ok {
			t.Fatalf("column %s missing", col)
		}
	}
	for _, idx := range []string{"sp_jwt_external_identities_email_index", "sp_jwt_external_identities_resolved_index", "sp_jwt_external_identities_provider_unique", "sp_jwt_external_identities_user_index"} {
		if ok, err := schema.HasIndex(ctx, "sp_jwt_external_identities", idx); err != nil || !ok {
			t.Fatalf("index %s missing: %v %v", idx, ok, err)
		}
	}
}

func TestExternalMigrationKeepsRowsOfAPHPDatabase(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, nil)
	ctx := a.Context()
	if err := db.Table("sp_jwt_external_identities").Insert(ctx, db.Values{
		"id": "11111111-1111-4111-8111-111111111111", "provider": "github", "provider_user_id": "1", "created_at": "2025-12-10 03:00:00", "updated_at": "2025-12-10 03:00:00",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("migrations").WhereEq("migration", migrations.ExternalName).Delete(ctx); err != nil {
		t.Fatal(err)
	}
	a.Command("migrate").AssertSuccessful()
	if n, err := db.Table("sp_jwt_external_identities").Count(ctx); err != nil || n != 1 {
		t.Fatalf("rows after the re-run: %d %v", n, err)
	}
	if n, _ := db.Table("migrations").WhereEq("migration", migrations.ExternalName).Count(ctx); n != 1 {
		t.Fatalf("the migration must be recorded again: %d", n)
	}
	_ = os.Getenv
}

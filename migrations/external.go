package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// ExternalName is the PHP migration that created sp_jwt_external_identities.
const ExternalName = "2026_06_11_000005_create_sp_jwt_external_identities_table"

// External returns the external identities table migration under its PHP name, with the PHP
// column, index and constraint names. It is guarded with schema.HasTable: on a database PHP
// created it changes nothing. user_id follows idType (PHP UserIdColumn), nullable.
func External(idType string) []db.Migration {
	return []db.Migration{{Name: ExternalName, Run: func(ctx context.Context) error {
		return createIfMissing(ctx, "sp_jwt_external_identities", func(t *schema.Blueprint) {
			t.UUID("id").Primary()
			t.String("provider").Length(80)
			t.String("provider_user_id").Length(191)
			t.String("user_type").Nullable()
			userIDNullable(t, idType)
			t.String("email").Nullable()
			t.Boolean("email_verified").Default(false)
			t.String("name").Nullable()
			t.Text("avatar").Nullable()
			t.JSON("raw_profile").Nullable()
			t.JSON("provider_tokens").Nullable()
			t.Timestamp("last_resolved_at").Nullable()
			t.Timestamps()
			t.Index("email").Name("sp_jwt_external_identities_email_index")
			t.Index("last_resolved_at").Name("sp_jwt_external_identities_resolved_index")
			t.Unique("provider", "provider_user_id").Name("sp_jwt_external_identities_provider_unique")
			t.Index("user_type", "user_id").Name("sp_jwt_external_identities_user_index")
		})
	}}}
}

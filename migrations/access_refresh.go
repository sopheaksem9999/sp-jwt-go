// Package migrations holds the sp-jwt-go migrations. They reuse the PHP
// sopheak/sp-jwt-auth migration names verbatim and every one is guarded with
// schema.Has*, so running them against a database PHP created changes nothing.
package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// The PHP migration names (database/migrations in sp-jwt-auth).
const (
	AccessTokensName  = "2026_06_11_000001_create_sp_jwt_access_tokens_table"
	RefreshTokensName = "2026_06_11_000002_create_sp_jwt_refresh_tokens_table"
)

// userID mirrors the PHP UserIdColumn: unsignedBigInteger, or uuid when
// SP_JWT_ID_TYPE is uuid.
func userID(t *schema.Blueprint, idType string) {
	if idType == "uuid" {
		t.UUID("user_id")
		return
	}
	t.BigInteger("user_id").Unsigned()
}

// AccessRefresh returns the first two PHP migrations: sp_jwt_access_tokens and
// sp_jwt_refresh_tokens. idType is "integer" (default) or "uuid".
func AccessRefresh(idType string) []db.Migration {
	return []db.Migration{
		{Name: AccessTokensName, Run: func(ctx context.Context) error {
			if has, err := schema.HasTable(ctx, "sp_jwt_access_tokens"); err != nil || has {
				return err
			}
			return schema.Create(ctx, "sp_jwt_access_tokens", func(t *schema.Blueprint) {
				t.UUID("id").Primary()
				t.String("user_type")
				userID(t, idType)
				t.UUID("session_id")
				t.String("device_id").Nullable()
				t.String("device_name").Nullable()
				t.String("subject_type").Nullable()
				t.String("subject_id").Length(64).Nullable()
				t.JSON("scopes")
				t.JSON("claims")
				t.String("issuer")
				t.String("audience").Nullable()
				t.String("key_id").Length(100).Nullable()
				t.String("ip_address").Length(45).Nullable()
				t.Text("user_agent").Nullable()
				t.Timestamp("last_used_at").Nullable()
				t.Timestamp("revoked_at").Nullable()
				t.Timestamp("expires_at")
				t.Timestamps()

				t.Index("session_id").Name("sp_jwt_access_tokens_session_index")
				t.Index("device_id").Name("sp_jwt_access_tokens_device_index")
				t.Index("key_id").Name("sp_jwt_access_tokens_key_index")
				t.Index("last_used_at").Name("sp_jwt_access_tokens_last_used_index")
				t.Index("revoked_at").Name("sp_jwt_access_tokens_revoked_index")
				t.Index("expires_at").Name("sp_jwt_access_tokens_expiry_index")
				t.Index("user_type", "user_id").Name("sp_jwt_access_tokens_user_index")
				t.Index("subject_type", "subject_id").Name("sp_jwt_access_tokens_subject_index")
			})
		}},
		{Name: RefreshTokensName, Run: func(ctx context.Context) error {
			if has, err := schema.HasTable(ctx, "sp_jwt_refresh_tokens"); err != nil || has {
				return err
			}
			if err := schema.Create(ctx, "sp_jwt_refresh_tokens", func(t *schema.Blueprint) {
				t.UUID("id").Primary()
				t.UUID("access_token_id")
				t.String("user_type")
				userID(t, idType)
				t.UUID("session_id")
				t.String("secret_hash").Length(128)
				t.String("hash_key_id").Length(100).Nullable()
				t.JSON("scopes")
				t.JSON("claims")
				t.UUID("replaced_by_id").Nullable()
				t.Timestamp("revoked_at").Nullable()
				t.Timestamp("expires_at")
				t.Timestamps()

				t.Index("session_id").Name("sp_jwt_refresh_tokens_session_index")
				t.Index("hash_key_id").Name("sp_jwt_refresh_tokens_hash_key_index")
				t.Index("replaced_by_id").Name("sp_jwt_refresh_tokens_replaced_index")
				t.Index("revoked_at").Name("sp_jwt_refresh_tokens_revoked_index")
				t.Index("expires_at").Name("sp_jwt_refresh_tokens_expiry_index")
				t.Index("access_token_id").Name("sp_jwt_refresh_tokens_access_index")
				t.Index("user_type", "user_id").Name("sp_jwt_refresh_tokens_user_index")
				t.Foreign("access_token_id").References("sp_jwt_access_tokens", "id").CascadeOnDelete()
			}); err != nil {
				return err
			}
			// a second statement, like PHP: the self reference needs the primary key to exist
			return schema.Alter(ctx, "sp_jwt_refresh_tokens", func(t *schema.Blueprint) {
				t.Foreign("replaced_by_id").References("sp_jwt_refresh_tokens", "id").NullOnDelete()
			})
		}},
	}
}

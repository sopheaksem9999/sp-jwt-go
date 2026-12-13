package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// AccountName and APIKeysName are the PHP migrations of the account security and API key tables.
const (
	AccountName = "2026_06_11_000003_create_sp_jwt_account_security_tables"
	APIKeysName = "2026_06_11_000004_create_sp_jwt_api_keys_table"
)

// Account returns the account security migration under its PHP name. PHP creates four tables
// in it: sp_jwt_mfa_challenges, sp_jwt_mfa_otp_codes, sp_jwt_email_verification_tokens and
// sp_jwt_password_reset_tokens. Every table is guarded with schema.HasTable, so it is a no-op
// on a PHP database and on a Go database where the MFA migration (2026_11_30_000001) already
// created the two MFA tables, in either migration order.
func Account(idType string) []db.Migration {
	return []db.Migration{{Name: AccountName, Run: func(ctx context.Context) error {
		if err := mfaChallengeTables(ctx, idType); err != nil {
			return err
		}
		if err := createIfMissing(ctx, "sp_jwt_email_verification_tokens", func(t *schema.Blueprint) {
			t.UUID("id").Primary()
			t.String("user_type")
			userID(t, idType)
			t.String("email_hash").Length(128)
			t.String("email_masked")
			t.String("token_hash").Length(128)
			t.String("hash_key_id").Length(100).Nullable()
			t.JSON("metadata").Nullable()
			t.Timestamp("sent_at").Nullable()
			t.Timestamp("verified_at").Nullable()
			t.Timestamp("expires_at")
			t.Timestamps()
			t.Index("email_hash").Name("sp_jwt_email_verification_tokens_email_index")
			t.Index("hash_key_id").Name("sp_jwt_email_verification_tokens_hash_key_index")
			t.Index("sent_at").Name("sp_jwt_email_verification_tokens_sent_index")
			t.Index("verified_at").Name("sp_jwt_email_verification_tokens_verified_index")
			t.Index("expires_at").Name("sp_jwt_email_verification_tokens_expiry_index")
			t.Index("user_type", "user_id").Name("sp_jwt_email_verification_tokens_user_index")
		}); err != nil {
			return err
		}
		return createIfMissing(ctx, "sp_jwt_password_reset_tokens", func(t *schema.Blueprint) {
			t.UUID("id").Primary()
			t.String("user_type")
			userID(t, idType)
			t.String("email_hash").Length(128)
			t.String("email_masked")
			t.String("token_hash").Length(128)
			t.String("hash_key_id").Length(100).Nullable()
			t.SmallInteger("attempts").Unsigned().Default(0)
			t.SmallInteger("max_attempts").Unsigned().Default(5)
			t.JSON("metadata").Nullable()
			t.Timestamp("sent_at").Nullable()
			t.Timestamp("used_at").Nullable()
			t.Timestamp("expires_at")
			t.Timestamps()
			t.Index("email_hash").Name("sp_jwt_password_reset_tokens_email_index")
			t.Index("hash_key_id").Name("sp_jwt_password_reset_tokens_hash_key_index")
			t.Index("sent_at").Name("sp_jwt_password_reset_tokens_sent_index")
			t.Index("used_at").Name("sp_jwt_password_reset_tokens_used_index")
			t.Index("expires_at").Name("sp_jwt_password_reset_tokens_expiry_index")
			t.Index("user_type", "user_id").Name("sp_jwt_password_reset_tokens_user_index")
		})
	}}}
}

// APIKeys returns the API key migration under its PHP name, guarded with schema.HasTable.
func APIKeys() []db.Migration {
	return []db.Migration{{Name: APIKeysName, Run: func(ctx context.Context) error {
		return createIfMissing(ctx, "sp_jwt_api_keys", func(t *schema.Blueprint) {
			t.UUID("id").Primary()
			t.String("owner_type")
			t.String("owner_id").Length(64)
			t.String("created_by_type").Nullable()
			t.String("created_by_id").Length(64).Nullable()
			t.String("name")
			t.String("prefix").Length(30)
			t.String("environment").Length(30)
			t.String("public_id").Length(64)
			t.String("secret_hash").Length(128)
			t.String("hash_key_id").Length(100).Nullable()
			t.String("key_preview").Length(30)
			t.JSON("scopes")
			t.JSON("claims")
			t.JSON("allowed_ips").Nullable()
			t.Timestamp("last_used_at").Nullable()
			t.Timestamp("revoked_at").Nullable()
			t.Timestamp("expires_at").Nullable()
			t.Timestamps()
			t.Index("prefix").Name("sp_jwt_api_keys_prefix_index")
			t.Unique("public_id").Name("sp_jwt_api_keys_public_id_unique")
			t.Index("hash_key_id").Name("sp_jwt_api_keys_hash_key_index")
			t.Index("last_used_at").Name("sp_jwt_api_keys_last_used_index")
			t.Index("revoked_at").Name("sp_jwt_api_keys_revoked_index")
			t.Index("expires_at").Name("sp_jwt_api_keys_expiry_index")
			t.Index("owner_type", "owner_id").Name("sp_jwt_api_keys_owner_index")
			t.Index("created_by_type", "created_by_id").Name("sp_jwt_api_keys_creator_index")
		})
	}}}
}

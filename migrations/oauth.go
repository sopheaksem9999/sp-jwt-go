package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// The PHP migration names of the OAuth server tables (database/migrations in sp-jwt-auth).
const (
	OAuthTablesName          = "2026_06_11_000006_create_sp_oauth_tables"
	OAuthAuthCodesIndexName  = "2026_10_26_000001_add_sp_oauth_auth_codes_active_index"
	OAuthExchangeClientsName = "2026_11_30_000002_add_exchange_subject_clients_to_sp_oauth_clients"
	OAuthDeviceCodesName     = "2026_11_30_000003_create_sp_oauth_device_codes_table"
	OAuthResourceName        = "2026_12_22_000001_add_resource_to_sp_oauth_tables"
)

// oauthAuthCodesActiveIndex is the PHP index name, also created concurrently by hand on big tables.
const oauthAuthCodesActiveIndex = "sp_oauth_auth_codes_active_index"

// OAuth returns the five OAuth migrations under their PHP names. Each is guarded with
// schema.Has*: on a database PHP created they change nothing, whatever order they run in.
// idType is SP_JWT_ID_TYPE (the type of user_id).
func OAuth(idType string) []db.Migration {
	return []db.Migration{
		{Name: OAuthTablesName, Run: func(ctx context.Context) error { return oauthTables(ctx, idType) }},
		{Name: OAuthAuthCodesIndexName, Run: func(ctx context.Context) error {
			if has, err := schema.HasTable(ctx, "sp_oauth_auth_codes"); err != nil || !has {
				return err
			}
			if has, err := schema.HasIndex(ctx, "sp_oauth_auth_codes", oauthAuthCodesActiveIndex); err != nil || has {
				return err
			}
			return schema.Alter(ctx, "sp_oauth_auth_codes", func(t *schema.Blueprint) {
				t.Index("client_id", "revoked_at", "expires_at").Name(oauthAuthCodesActiveIndex)
			})
		}},
		{Name: OAuthExchangeClientsName, Run: func(ctx context.Context) error {
			if has, err := schema.HasTable(ctx, "sp_oauth_clients"); err != nil || !has {
				return err
			}
			if has, err := schema.HasColumn(ctx, "sp_oauth_clients", "exchange_subject_clients"); err != nil || has {
				return err
			}
			return schema.Alter(ctx, "sp_oauth_clients", func(t *schema.Blueprint) {
				t.JSON("exchange_subject_clients").Nullable()
			})
		}},
		{Name: OAuthDeviceCodesName, Run: func(ctx context.Context) error {
			return createIfMissing(ctx, "sp_oauth_device_codes", func(t *schema.Blueprint) {
				t.UUID("id").Primary()
				t.UUID("client_id")
				t.String("device_public_id").Length(80)
				t.String("device_secret_hash").Length(128)
				t.String("user_code_hash").Length(128)
				t.String("hash_key_id").Length(100).Nullable()
				t.JSON("scopes")
				t.String("status").Length(20).Default("pending")
				t.String("user_type").Nullable()
				userIDNullable(t, idType)
				t.SmallInteger("interval_seconds").Unsigned().Default(5)
				t.Timestamp("last_polled_at").Nullable()
				t.Timestamp("consumed_at").Nullable()
				t.Timestamp("expires_at")
				t.Timestamps()
				t.Index("client_id").Name("sp_oauth_device_codes_client_index")
				t.Unique("device_public_id").Name("sp_oauth_device_codes_public_unique")
				t.Index("user_code_hash").Name("sp_oauth_device_codes_user_code_index")
				t.Index("status").Name("sp_oauth_device_codes_status_index")
				t.Index("expires_at").Name("sp_oauth_device_codes_expiry_index")
			})
		}},
		{Name: OAuthResourceName, Run: addResourceColumns},
	}
}

// addResourceColumns adds the RFC 8707 resource a code or token was issued for.
func addResourceColumns(ctx context.Context) error {
	for _, table := range []string{"sp_oauth_auth_codes", "sp_oauth_access_tokens", "sp_oauth_refresh_tokens"} {
		if has, err := schema.HasTable(ctx, table); err != nil {
			return err
		} else if !has {
			continue
		}
		if has, err := schema.HasColumn(ctx, table, "resource"); err != nil {
			return err
		} else if has {
			continue
		}
		if err := schema.Alter(ctx, table, func(t *schema.Blueprint) {
			t.String("resource").Length(2048).Nullable()
		}); err != nil {
			return err
		}
	}
	return nil
}

func userIDNullable(t *schema.Blueprint, idType string) {
	if idType == "uuid" {
		t.UUID("user_id").Nullable()
		return
	}
	t.BigInteger("user_id").Unsigned().Nullable()
}

func oauthTables(ctx context.Context, idType string) error {
	if err := createIfMissing(ctx, "sp_oauth_clients", func(t *schema.Blueprint) {
		t.UUID("id").Primary()
		t.String("owner_type").Nullable()
		t.String("owner_id").Length(64).Nullable()
		t.String("name")
		t.Boolean("confidential").Default(true)
		t.Boolean("first_party").Default(false)
		t.JSON("redirect_uris")
		t.JSON("allowed_grants")
		t.JSON("allowed_scopes")
		t.String("secret_hash").Length(128).Nullable()
		t.String("hash_key_id").Length(100).Nullable()
		t.String("secret_preview").Length(30).Nullable()
		t.Timestamp("revoked_at").Nullable()
		t.Timestamps()
		t.Index("hash_key_id").Name("sp_oauth_clients_hash_key_index")
		t.Index("revoked_at").Name("sp_oauth_clients_revoked_index")
		t.Index("owner_type", "owner_id").Name("sp_oauth_clients_owner_index")
	}); err != nil {
		return err
	}
	if err := createIfMissing(ctx, "sp_oauth_consents", func(t *schema.Blueprint) {
		t.UUID("id").Primary()
		t.UUID("client_id")
		t.String("user_type")
		userID(t, idType)
		t.JSON("scopes")
		t.Timestamp("revoked_at").Nullable()
		t.Timestamps()
		t.Index("revoked_at").Name("sp_oauth_consents_revoked_index")
		t.Unique("client_id", "user_type", "user_id").Name("sp_oauth_consents_subject_unique")
	}); err != nil {
		return err
	}
	if err := createIfMissing(ctx, "sp_oauth_auth_codes", func(t *schema.Blueprint) {
		t.UUID("id").Primary()
		t.UUID("client_id")
		t.String("user_type")
		userID(t, idType)
		t.String("code_hash").Length(128)
		t.String("hash_key_id").Length(100).Nullable()
		t.String("redirect_uri").Length(2048)
		t.JSON("scopes")
		t.JSON("claims")
		t.String("code_challenge").Nullable()
		t.String("code_challenge_method").Length(20).Nullable()
		t.Timestamp("revoked_at").Nullable()
		t.Timestamp("expires_at")
		t.Timestamps()
		t.Index("client_id").Name("sp_oauth_auth_codes_client_index")
		t.Index("hash_key_id").Name("sp_oauth_auth_codes_hash_key_index")
		t.Index("revoked_at").Name("sp_oauth_auth_codes_revoked_index")
		t.Index("expires_at").Name("sp_oauth_auth_codes_expiry_index")
	}); err != nil {
		return err
	}
	if err := createIfMissing(ctx, "sp_oauth_access_tokens", func(t *schema.Blueprint) {
		t.UUID("id").Primary()
		t.UUID("client_id")
		t.String("user_type").Nullable()
		userIDNullable(t, idType)
		t.String("grant_type").Length(80)
		t.String("public_id").Length(80)
		t.String("secret_hash").Length(128)
		t.String("hash_key_id").Length(100).Nullable()
		t.JSON("scopes")
		t.JSON("claims")
		t.Timestamp("last_used_at").Nullable()
		t.Timestamp("revoked_at").Nullable()
		t.Timestamp("expires_at")
		t.Timestamps()
		t.Index("client_id").Name("sp_oauth_access_tokens_client_index")
		t.Unique("public_id").Name("sp_oauth_access_tokens_public_unique")
		t.Index("hash_key_id").Name("sp_oauth_access_tokens_hash_key_index")
		t.Index("last_used_at").Name("sp_oauth_access_tokens_last_used_index")
		t.Index("revoked_at").Name("sp_oauth_access_tokens_revoked_index")
		t.Index("expires_at").Name("sp_oauth_access_tokens_expiry_index")
		t.Index("user_type", "user_id").Name("sp_oauth_access_tokens_user_index")
	}); err != nil {
		return err
	}
	return createIfMissing(ctx, "sp_oauth_refresh_tokens", func(t *schema.Blueprint) {
		t.UUID("id").Primary()
		t.UUID("access_token_id")
		t.UUID("client_id")
		t.String("user_type").Nullable()
		userIDNullable(t, idType)
		t.String("public_id").Length(80)
		t.String("secret_hash").Length(128)
		t.String("hash_key_id").Length(100).Nullable()
		t.JSON("scopes")
		t.JSON("claims")
		t.Timestamp("revoked_at").Nullable()
		t.Timestamp("expires_at")
		t.Timestamps()
		t.Index("access_token_id").Name("sp_oauth_refresh_tokens_access_index")
		t.Index("client_id").Name("sp_oauth_refresh_tokens_client_index")
		t.Unique("public_id").Name("sp_oauth_refresh_tokens_public_unique")
		t.Index("hash_key_id").Name("sp_oauth_refresh_tokens_hash_key_index")
		t.Index("revoked_at").Name("sp_oauth_refresh_tokens_revoked_index")
		t.Index("expires_at").Name("sp_oauth_refresh_tokens_expiry_index")
		t.Index("user_type", "user_id").Name("sp_oauth_refresh_tokens_user_index")
	})
}

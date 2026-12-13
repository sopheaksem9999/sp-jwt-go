package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// DevicesName is the PHP migration that created sp_jwt_devices and sp_jwt_device_users.
const DevicesName = "2026_10_26_000002_create_sp_jwt_devices_tables"

// idColumn mirrors the PHP UserIdColumn for any column name.
func idColumn(t *schema.Blueprint, name, idType string) {
	if idType == "uuid" {
		t.UUID(name)
		return
	}
	t.BigInteger(name).Unsigned()
}

// Devices returns the device tables migration under its PHP name. PHP always creates the
// tables, empty unless the module is on; so do we. Both are guarded with
// schema.HasTable: on a database PHP created it changes nothing. The key of
// sp_jwt_devices follows idType because device tokens store it as user_id.
func Devices(idType string) []db.Migration {
	return []db.Migration{{Name: DevicesName, Run: func(ctx context.Context) error {
		if err := createIfMissing(ctx, "sp_jwt_devices", func(t *schema.Blueprint) {
			if idType == "uuid" {
				t.UUID("id").Primary()
			} else {
				t.BigIncrements("id")
			}
			t.UUID("public_id")
			t.String("platform").Length(30)
			t.String("name").Nullable()
			t.String("client_version").Length(50).Nullable()
			t.String("secret_hash").Length(128)
			t.String("hash_key_id").Length(100).Nullable()
			t.JSON("metadata").Nullable()
			t.Timestamp("attested_at").Nullable()
			t.Timestamp("last_seen_at").Nullable()
			t.Timestamp("revoked_at").Nullable()
			t.Timestamps()
			t.Unique("public_id").Name("sp_jwt_devices_public_unique")
			t.Index("platform").Name("sp_jwt_devices_platform_index")
			t.Index("last_seen_at").Name("sp_jwt_devices_last_seen_index")
			t.Index("revoked_at").Name("sp_jwt_devices_revoked_index")
		}); err != nil {
			return err
		}
		return createIfMissing(ctx, "sp_jwt_device_users", func(t *schema.Blueprint) {
			t.UUID("id").Primary()
			idColumn(t, "device_id", idType)
			t.String("user_type")
			idColumn(t, "user_id", idType)
			t.Timestamp("last_authenticated_at")
			t.Timestamp("revoked_at").Nullable()
			t.Timestamps()
			t.Unique("device_id", "user_type", "user_id").Name("sp_jwt_device_users_unique")
			t.Index("user_type", "user_id").Name("sp_jwt_device_users_user_index")
			t.Foreign("device_id").References("sp_jwt_devices", "id").CascadeOnDelete()
		})
	}}}
}

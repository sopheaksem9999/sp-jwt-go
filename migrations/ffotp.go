package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// FFOTPName is the PHP migration that created sp_jwt_first_factor_otp_codes.
const FFOTPName = "2026_08_10_000001_create_sp_jwt_first_factor_otp_codes_table"

// FFOTP returns the first-factor OTP migration under its PHP name. The table is
// guarded with schema.HasTable: on a database PHP created it changes nothing.
func FFOTP() []db.Migration {
	return []db.Migration{{Name: FFOTPName, Run: func(ctx context.Context) error {
		if has, err := schema.HasTable(ctx, "sp_jwt_first_factor_otp_codes"); err != nil || has {
			return err
		}
		return schema.Create(ctx, "sp_jwt_first_factor_otp_codes", func(t *schema.Blueprint) {
			t.UUID("id").Primary()
			t.String("channel").Length(30)
			t.String("destination_hash").Length(128)
			t.String("destination_masked")
			t.String("purpose").Length(50)
			t.String("requested_type").Length(50).Nullable()
			t.String("code_hash").Length(128)
			t.String("hash_key_id").Length(100)
			t.SmallInteger("attempts").Unsigned().Default(0)
			t.SmallInteger("max_attempts").Unsigned().Default(5)
			t.Timestamp("last_sent_at")
			t.Timestamp("expires_at")
			t.Timestamp("verified_at").Nullable()
			t.Timestamps()
			t.Index("channel").Name("sp_jwt_ffotp_channel_index")
			t.Index("destination_hash").Name("sp_jwt_ffotp_destination_index")
			t.Index("purpose").Name("sp_jwt_ffotp_purpose_index")
			t.Index("expires_at").Name("sp_jwt_ffotp_expiry_index")
			t.Index("verified_at").Name("sp_jwt_ffotp_verified_index")
			t.Index("destination_hash", "purpose", "expires_at").Name("sp_jwt_ffotp_active_index")
		})
	}}}
}

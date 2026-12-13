package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// TotpName is the PHP migration that created the TOTP tables.
const TotpName = "2026_11_30_000001_create_sp_jwt_totp_tables"

// MFA returns the MFA migration under the PHP TOTP migration name. It creates
// sp_jwt_totp_factors and sp_jwt_totp_recovery_codes, and also the two tables PHP
// made earlier in 2026_06_11_000003_create_sp_jwt_account_security_tables
// (sp_jwt_mfa_challenges, sp_jwt_mfa_otp_codes) when they are missing, so the MFA
// module works on a database Go creates from scratch. Every table is guarded with
// schema.HasTable: on a database PHP created it changes nothing.
func MFA(idType string) []db.Migration {
	return []db.Migration{{Name: TotpName, Run: func(ctx context.Context) error {
		create := func(table string, fn func(t *schema.Blueprint)) error { return createIfMissing(ctx, table, fn) }
		if err := mfaChallengeTables(ctx, idType); err != nil {
			return err
		}
		if err := create("sp_jwt_totp_factors", func(t *schema.Blueprint) {
			t.UUID("id").Primary()
			t.String("user_type")
			userID(t, idType)
			t.Text("secret_encrypted")
			t.Timestamp("confirmed_at").Nullable()
			t.BigInteger("last_used_step").Unsigned().Nullable()
			t.SmallInteger("failed_attempts").Unsigned().Default(0)
			t.Timestamp("locked_until").Nullable()
			t.Timestamps()
			t.Unique("user_type", "user_id").Name("sp_jwt_totp_factors_user_unique")
		}); err != nil {
			return err
		}
		return create("sp_jwt_totp_recovery_codes", func(t *schema.Blueprint) {
			t.UUID("id").Primary()
			t.UUID("factor_id")
			t.String("code_hash").Length(128)
			t.String("hash_key_id").Length(100).Nullable()
			t.Timestamp("used_at").Nullable()
			t.Timestamps()
			t.Index("factor_id").Name("sp_jwt_totp_recovery_codes_factor_index")
			t.Foreign("factor_id").References("sp_jwt_totp_factors", "id").CascadeOnDelete()
		})
	}}}
}

// createIfMissing creates a table unless it exists: on a database PHP created it changes nothing.
func createIfMissing(ctx context.Context, table string, fn func(t *schema.Blueprint)) error {
	if has, err := schema.HasTable(ctx, table); err != nil || has {
		return err
	}
	return schema.Create(ctx, table, fn)
}

// mfaChallengeTables creates sp_jwt_mfa_challenges and sp_jwt_mfa_otp_codes when missing. PHP
// creates them in 2026_06_11_000003_create_sp_jwt_account_security_tables and Go's MFA
// migration does too, so the MFA module works on a database Go creates from scratch;
// whichever migration runs first creates them and the other is a no-op.
func mfaChallengeTables(ctx context.Context, idType string) error {
	create := func(table string, fn func(t *schema.Blueprint)) error { return createIfMissing(ctx, table, fn) }
	if err := create("sp_jwt_mfa_challenges", func(t *schema.Blueprint) {
		t.UUID("id").Primary()
		t.String("user_type")
		userID(t, idType)
		t.UUID("session_id")
		t.JSON("context")
		t.JSON("methods")
		t.Timestamp("completed_at").Nullable()
		t.Timestamp("expires_at")
		t.Timestamps()
		t.Index("session_id").Name("sp_jwt_mfa_challenges_session_index")
		t.Index("completed_at").Name("sp_jwt_mfa_challenges_completed_index")
		t.Index("expires_at").Name("sp_jwt_mfa_challenges_expiry_index")
		t.Index("user_type", "user_id").Name("sp_jwt_mfa_challenges_user_index")
	}); err != nil {
		return err
	}
	if err := create("sp_jwt_mfa_otp_codes", func(t *schema.Blueprint) {
		t.UUID("id").Primary()
		t.UUID("challenge_id")
		t.String("channel").Length(30)
		t.String("destination_hash").Length(128)
		t.String("destination_masked")
		t.String("code_hash").Length(128)
		t.String("hash_key_id").Length(100).Nullable()
		t.SmallInteger("attempts").Unsigned().Default(0)
		t.SmallInteger("max_attempts").Unsigned().Default(5)
		t.SmallInteger("resend_count").Unsigned().Default(0)
		t.Timestamp("last_sent_at").Nullable()
		t.Timestamp("verified_at").Nullable()
		t.Timestamp("expires_at")
		t.Timestamps()
		t.Index("challenge_id").Name("sp_jwt_mfa_otp_codes_challenge_index")
		t.Index("channel").Name("sp_jwt_mfa_otp_codes_channel_index")
		t.Index("destination_hash").Name("sp_jwt_mfa_otp_codes_destination_index")
		t.Index("hash_key_id").Name("sp_jwt_mfa_otp_codes_hash_key_index")
		t.Index("last_sent_at").Name("sp_jwt_mfa_otp_codes_last_sent_index")
		t.Index("verified_at").Name("sp_jwt_mfa_otp_codes_verified_index")
		t.Index("expires_at").Name("sp_jwt_mfa_otp_codes_expiry_index")
		t.Foreign("challenge_id").References("sp_jwt_mfa_challenges", "id").CascadeOnDelete()
	}); err != nil {
		return err
	}
	return nil
}

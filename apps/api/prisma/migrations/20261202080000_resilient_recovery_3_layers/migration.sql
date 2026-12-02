-- Prisma Vault — Migration 20261202080000: 3-Layer Resilient Zero-Knowledge Recovery

ALTER TABLE "users"
    ADD COLUMN IF NOT EXISTS "recovery_kdf_salt" BYTEA,
    ADD COLUMN IF NOT EXISTS "recovery_auth_salt" BYTEA,
    ADD COLUMN IF NOT EXISTS "recovery_verifier_hash" TEXT,
    ADD COLUMN IF NOT EXISTS "recovery_encrypted_dek" BYTEA,
    ADD COLUMN IF NOT EXISTS "recovery_kek_nonce" BYTEA,
    ADD COLUMN IF NOT EXISTS "recovery_key_version" INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS "public_key_x25519" BYTEA,
    ADD COLUMN IF NOT EXISTS "encrypted_private_key_x25519" BYTEA,
    ADD COLUMN IF NOT EXISTS "private_key_nonce" BYTEA;

CREATE TABLE IF NOT EXISTS "trusted_emergency_grants" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "owner_user_id" UUID NOT NULL,
    "contact_user_id" UUID NOT NULL,
    "contact_email_snapshot" CITEXT NOT NULL,
    "pubkey_fingerprint_sha256" TEXT NOT NULL,
    "encrypted_grant_dek" BYTEA,
    "ephemeral_public_key" BYTEA,
    "grant_nonce" BYTEA,
    "wait_period_hours" SMALLINT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'ACTIVE',
    "requested_at" TIMESTAMPTZ(6),
    "unlock_at" TIMESTAMPTZ(6),
    "resolved_at" TIMESTAMPTZ(6),
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "trusted_emergency_grants_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "trusted_emergency_grants_owner_user_id_fkey" FOREIGN KEY ("owner_user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "trusted_emergency_grants_contact_user_id_fkey" FOREIGN KEY ("contact_user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "chk_trusted_grant_distinct_users" CHECK ("owner_user_id" <> "contact_user_id"),
    CONSTRAINT "chk_trusted_grant_wait_hours" CHECK ("wait_period_hours" IN (48, 168, 336)),
    CONSTRAINT "chk_trusted_grant_status" CHECK ("status" IN ('ACTIVE', 'WAITING', 'REJECTED', 'APPROVED_TIMEOUT', 'REVOKED'))
);

CREATE INDEX IF NOT EXISTS "idx_trusted_grants_owner"
    ON "trusted_emergency_grants" ("owner_user_id", "created_at" DESC);

CREATE INDEX IF NOT EXISTS "idx_trusted_grants_contact"
    ON "trusted_emergency_grants" ("contact_user_id", "status", "unlock_at");

ALTER TABLE "trusted_emergency_grants" ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rls_trusted_grants_participants ON "trusted_emergency_grants";
CREATE POLICY rls_trusted_grants_participants ON "trusted_emergency_grants"
    USING (
        owner_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
        OR contact_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
    )
    WITH CHECK (
        owner_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
        OR contact_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
    );

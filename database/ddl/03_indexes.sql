-- Prisma Vault (PostgreSQL 17) — Composite & Partial Indexes

CREATE INDEX IF NOT EXISTS idx_webauthn_user_active
    ON webauthn_credentials (user_id, created_at DESC)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_recovery_codes_user_unused
    ON recovery_codes (user_id, batch_version)
    WHERE used_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_sessions_user_active
    ON sessions (user_id, expires_at DESC)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_sessions_family_id
    ON sessions (family_id)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_vault_items_user_active
    ON vault_items (user_id, vault_id, updated_at DESC)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_encrypted_documents_user_active
    ON encrypted_documents (user_id, status, created_at DESC)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_audit_logs_user_created
    ON audit_logs (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_severity_created
    ON audit_logs (severity, created_at DESC)
    WHERE severity IN ('WARN', 'CRITICAL');

CREATE INDEX IF NOT EXISTS idx_trusted_grants_owner
    ON trusted_emergency_grants (owner_user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_trusted_grants_contact
    ON trusted_emergency_grants (contact_user_id, status, unlock_at);

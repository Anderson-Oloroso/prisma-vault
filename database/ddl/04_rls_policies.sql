-- Prisma Vault (PostgreSQL 17) — Row-Level Security Policies
-- Activated per transaction via: SET LOCAL app.current_user_id = '<uuid>';

ALTER TABLE webauthn_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE recovery_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE encrypted_documents ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rls_webauthn_owner ON webauthn_credentials;
CREATE POLICY rls_webauthn_owner ON webauthn_credentials
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

DROP POLICY IF EXISTS rls_recovery_codes_owner ON recovery_codes;
CREATE POLICY rls_recovery_codes_owner ON recovery_codes
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

DROP POLICY IF EXISTS rls_sessions_owner ON sessions;
CREATE POLICY rls_sessions_owner ON sessions
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

DROP POLICY IF EXISTS rls_vault_items_owner ON vault_items;
CREATE POLICY rls_vault_items_owner ON vault_items
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

DROP POLICY IF EXISTS rls_encrypted_documents_owner ON encrypted_documents;
CREATE POLICY rls_encrypted_documents_owner ON encrypted_documents
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

ALTER TABLE trusted_emergency_grants ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rls_trusted_grants_participants ON trusted_emergency_grants;
CREATE POLICY rls_trusted_grants_participants ON trusted_emergency_grants
    USING (
        owner_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
        OR contact_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
    )
    WITH CHECK (
        owner_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
        OR contact_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
    );

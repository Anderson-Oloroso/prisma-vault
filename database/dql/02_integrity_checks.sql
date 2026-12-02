-- Prisma Vault — Schema, RLS, Trigger and Zero-Knowledge Integrity Checks

-- 1. Verify RLS is enabled on all 5 user-scoped domain tables
SELECT
    relname AS table_name,
    relrowsecurity AS rls_enabled
FROM pg_class
WHERE relname IN (
    'webauthn_credentials',
    'recovery_codes',
    'sessions',
    'vault_items',
    'encrypted_documents',
    'trusted_emergency_grants'
)
ORDER BY relname;

-- 2. Verify append-only trigger exists on audit_logs
SELECT
    tgname AS trigger_name,
    tgenabled AS enabled
FROM pg_trigger
WHERE tgrelid = 'audit_logs'::regclass
  AND NOT tgisinternal;

-- 3. Verify no uploading documents have been orphaned > 24 hours
SELECT
    id,
    user_id,
    object_key,
    created_at
FROM encrypted_documents
WHERE status = 'UPLOADING'
  AND created_at < NOW() - INTERVAL '24 hours';

-- 4. Verify all encrypted nonces satisfy 24-byte length for XChaCha20-Poly1305
SELECT
    (SELECT COUNT(*) FROM users WHERE octet_length(kek_nonce) <> 24) AS bad_user_nonces,
    (SELECT COUNT(*) FROM vault_items WHERE octet_length(nonce) <> 24) AS bad_item_nonces,
    (SELECT COUNT(*) FROM encrypted_documents WHERE octet_length(file_key_nonce) <> 24 OR octet_length(metadata_nonce) <> 24) AS bad_doc_nonces;

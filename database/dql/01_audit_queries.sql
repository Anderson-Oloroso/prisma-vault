-- Prisma Vault — Parameterized Security & Operational Audit Queries

-- 1. Recent security events for a user (safe metadata only)
SELECT
    id,
    event_type,
    severity,
    outcome,
    ip_address,
    user_agent_summary,
    metadata_safe,
    created_at
FROM audit_logs
WHERE user_id = $1::uuid
ORDER BY created_at DESC
LIMIT 100;

-- 2. Active sessions and non-revoked FIDO2 credentials per user
SELECT
    u.id AS user_id,
    COUNT(DISTINCT s.id) FILTER (WHERE s.revoked_at IS NULL AND s.expires_at > NOW()) AS active_sessions,
    COUNT(DISTINCT w.id) FILTER (WHERE w.revoked_at IS NULL) AS active_webauthn_keys,
    COUNT(DISTINCT r.id) FILTER (WHERE r.used_at IS NULL) AS remaining_recovery_codes
FROM users u
LEFT JOIN sessions s ON s.user_id = u.id
LEFT JOIN webauthn_credentials w ON w.user_id = u.id
LEFT JOIN recovery_codes r ON r.user_id = u.id
WHERE u.id = $1::uuid
GROUP BY u.id;

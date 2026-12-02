-- Prisma Vault (PostgreSQL 17) — Core Relational Schema (Zero-Knowledge)
-- Source of truth: docs/ARCHITECTURE.md §5

CREATE TABLE IF NOT EXISTS users (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email                   CITEXT NOT NULL UNIQUE,
    auth_verifier_hash      TEXT NOT NULL,
    user_server_salt        BYTEA NOT NULL CHECK (octet_length(user_server_salt) = 32),
    auth_salt               BYTEA NOT NULL CHECK (octet_length(auth_salt) = 32),
    kdf_params              JSONB NOT NULL,
    encrypted_dek           BYTEA NOT NULL CHECK (octet_length(encrypted_dek) >= 32),
    kek_nonce               BYTEA NOT NULL CHECK (octet_length(kek_nonce) = 24),
    totp_secret_encrypted   TEXT,
    panic_locked            BOOLEAN NOT NULL DEFAULT FALSE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id   TEXT NOT NULL UNIQUE,
    public_key      BYTEA NOT NULL,
    counter         BIGINT NOT NULL DEFAULT 0 CHECK (counter >= 0),
    device_label    TEXT NOT NULL CHECK (char_length(device_label) BETWEEN 1 AND 80),
    transports      TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    last_used_at    TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS recovery_codes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash       TEXT NOT NULL,
    batch_version   SMALLINT NOT NULL DEFAULT 1 CHECK (batch_version >= 1),
    used_at         TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id           UUID NOT NULL,
    refresh_token_hash  TEXT NOT NULL UNIQUE,
    ip_address          INET,
    user_agent_summary  TEXT NOT NULL DEFAULT 'unknown',
    expires_at          TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS vault_items (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    vault_id            UUID NOT NULL,
    item_type           TEXT NOT NULL CHECK (item_type IN ('credential', 'totp', 'ssh_key', 'secure_note', 'document_ref')),
    encrypted_payload   BYTEA NOT NULL CHECK (octet_length(encrypted_payload) >= 16),
    nonce               BYTEA NOT NULL CHECK (octet_length(nonce) = 24),
    item_version        INTEGER NOT NULL DEFAULT 1 CHECK (item_version >= 1),
    schema_version      SMALLINT NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
    deleted_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS encrypted_documents (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                 UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    vault_item_id           UUID REFERENCES vault_items(id) ON DELETE SET NULL,
    object_key              TEXT NOT NULL UNIQUE,
    encrypted_file_key      BYTEA NOT NULL CHECK (octet_length(encrypted_file_key) >= 32),
    file_key_nonce          BYTEA NOT NULL CHECK (octet_length(file_key_nonce) = 24),
    encrypted_metadata      BYTEA NOT NULL CHECK (octet_length(encrypted_metadata) >= 16),
    metadata_nonce          BYTEA NOT NULL CHECK (octet_length(metadata_nonce) = 24),
    total_ciphertext_bytes  BIGINT NOT NULL CHECK (total_ciphertext_bytes > 0 AND total_ciphertext_bytes <= 52430800),
    chunk_count             INTEGER NOT NULL CHECK (chunk_count >= 1 AND chunk_count <= 50),
    chunk_size_bytes        INTEGER NOT NULL DEFAULT 1048576 CHECK (chunk_size_bytes = 1048576),
    status                  TEXT NOT NULL DEFAULT 'UPLOADING' CHECK (status IN ('UPLOADING', 'ACTIVE', 'DELETED')),
    checksum_sha256         TEXT NOT NULL CHECK (checksum_sha256 ~ '^[a-f0-9]{64}$'),
    deleted_at              TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id             UUID REFERENCES users(id) ON DELETE SET NULL,
    event_type          TEXT NOT NULL,
    severity            TEXT NOT NULL CHECK (severity IN ('INFO', 'WARN', 'CRITICAL')),
    outcome             TEXT NOT NULL CHECK (outcome IN ('SUCCESS', 'FAILURE', 'BLOCKED')),
    ip_address          INET,
    user_agent_summary  TEXT NOT NULL DEFAULT 'unknown',
    metadata_safe       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

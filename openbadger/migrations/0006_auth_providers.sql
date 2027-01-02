CREATE TABLE IF NOT EXISTS auth_providers (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    provider_type TEXT NOT NULL,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    issuer_url TEXT NOT NULL DEFAULT '',
    tenant_id TEXT NOT NULL DEFAULT '',
    client_id TEXT NOT NULL,
    secret_encrypted TEXT NOT NULL DEFAULT '',
    scopes TEXT NOT NULL DEFAULT '[]',
    groups_claim TEXT NOT NULL DEFAULT 'groups',
    allowed_domains TEXT NOT NULL DEFAULT '[]',
    allowed_emails TEXT NOT NULL DEFAULT '[]',
    allowed_groups TEXT NOT NULL DEFAULT '[]',
    admin_groups TEXT NOT NULL DEFAULT '[]',
    default_role TEXT NOT NULL DEFAULT 'admin',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_auth_providers_enabled
    ON auth_providers (enabled, name);

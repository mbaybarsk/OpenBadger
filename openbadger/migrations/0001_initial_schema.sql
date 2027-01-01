CREATE TABLE IF NOT EXISTS sites (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

INSERT OR IGNORE INTO sites (id, slug, name, description)
VALUES ('default', 'default', 'Default', 'Default local network group');

CREATE TABLE IF NOT EXISTS target_ranges (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL DEFAULT 'default' REFERENCES sites(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    cidr TEXT NOT NULL,
    exclusions TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_target_ranges_site_id
    ON target_ranges (site_id, name);

CREATE TABLE IF NOT EXISTS credential_profiles (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL DEFAULT 'default' REFERENCES sites(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_credential_profiles_site_id
    ON credential_profiles (site_id, protocol, name);

CREATE TABLE IF NOT EXISTS scan_profiles (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL DEFAULT 'default' REFERENCES sites(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    capability TEXT NOT NULL,
    timeout_ms INTEGER NOT NULL,
    retry_count INTEGER NOT NULL DEFAULT 0,
    concurrency INTEGER NOT NULL DEFAULT 1,
    rate_limit_per_minute INTEGER NOT NULL DEFAULT 0,
    credential_profile_id TEXT NULL REFERENCES credential_profiles(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_scan_profiles_site_id
    ON scan_profiles (site_id, capability, name);

CREATE TABLE IF NOT EXISTS schedules (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL DEFAULT 'default' REFERENCES sites(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    cron_expression TEXT NOT NULL,
    target_range_id TEXT NOT NULL REFERENCES target_ranges(id) ON DELETE CASCADE,
    scan_profile_id TEXT NOT NULL REFERENCES scan_profiles(id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run_at TEXT NOT NULL,
    last_run_at TEXT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_schedules_due
    ON schedules (enabled, next_run_at);

CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL DEFAULT 'default' REFERENCES sites(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    capability TEXT NOT NULL DEFAULT '',
    payload TEXT NULL,
    status TEXT NOT NULL,
    error_summary TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    started_at TEXT NULL,
    completed_at TEXT NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_jobs_queued
    ON jobs (status, created_at, id)
    WHERE status = 'queued';

CREATE TABLE IF NOT EXISTS observations (
    observation_id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL DEFAULT 'default' REFERENCES sites(id) ON DELETE CASCADE,
    job_id TEXT NULL REFERENCES jobs(id) ON DELETE SET NULL,
    type TEXT NOT NULL,
    scope TEXT NOT NULL CHECK (scope IN ('asset', 'sighting', 'relationship')),
    observed_at TEXT NOT NULL,
    payload TEXT NOT NULL CHECK (json_valid(payload) AND json_type(payload) = 'object'),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_observations_site_id ON observations (site_id);
CREATE INDEX IF NOT EXISTS idx_observations_job_id ON observations (job_id);
CREATE INDEX IF NOT EXISTS idx_observations_type ON observations (type);
CREATE INDEX IF NOT EXISTS idx_observations_scope ON observations (scope);
CREATE INDEX IF NOT EXISTS idx_observations_observed_at ON observations (observed_at);

CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL DEFAULT 'default' REFERENCES sites(id) ON DELETE CASCADE,
    provisional INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_assets_site_last_seen
    ON assets (site_id, last_seen DESC, created_at DESC);

CREATE TABLE IF NOT EXISTS asset_identifiers (
    asset_id TEXT NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,
    site_id TEXT NOT NULL DEFAULT 'default' REFERENCES sites(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    last_observation_id TEXT NULL REFERENCES observations(observation_id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (asset_id, kind, value)
);

CREATE INDEX IF NOT EXISTS idx_asset_identifiers_lookup
    ON asset_identifiers (site_id, kind, value);

CREATE INDEX IF NOT EXISTS idx_asset_identifiers_asset
    ON asset_identifiers (asset_id, kind, value);

CREATE UNIQUE INDEX IF NOT EXISTS idx_asset_identifiers_site_kind_value_strong
    ON asset_identifiers (site_id, kind, value)
    WHERE kind IN (
        'serial_number',
        'system_uuid',
        'bios_uuid',
        'snmp_engine_id',
        'ssh_host_key_fingerprint'
    );

CREATE TABLE IF NOT EXISTS asset_addresses (
    asset_id TEXT NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,
    site_id TEXT NOT NULL DEFAULT 'default' REFERENCES sites(id) ON DELETE CASCADE,
    address_type TEXT NOT NULL,
    value TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    last_observation_id TEXT NULL REFERENCES observations(observation_id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (asset_id, address_type, value)
);

CREATE INDEX IF NOT EXISTS idx_asset_addresses_lookup
    ON asset_addresses (site_id, address_type, value);

CREATE INDEX IF NOT EXISTS idx_asset_addresses_asset
    ON asset_addresses (asset_id, address_type, value);

CREATE TABLE IF NOT EXISTS sightings (
    sighting_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,
    site_id TEXT NOT NULL DEFAULT 'default' REFERENCES sites(id) ON DELETE CASCADE,
    observation_id TEXT NOT NULL REFERENCES observations(observation_id) ON DELETE CASCADE,
    job_id TEXT NULL REFERENCES jobs(id) ON DELETE SET NULL,
    observation_type TEXT NOT NULL,
    observation_scope TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    first_seen TEXT NULL,
    last_seen TEXT NULL,
    confidence REAL NOT NULL DEFAULT 0,
    source_protocol TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (observation_id, asset_id)
);

CREATE INDEX IF NOT EXISTS idx_sightings_asset_observed_at
    ON sightings (asset_id, observed_at DESC, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_sightings_site_observed_at
    ON sightings (site_id, observed_at DESC, created_at DESC);

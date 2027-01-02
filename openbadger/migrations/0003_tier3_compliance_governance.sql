ALTER TABLE assets ADD COLUMN lifecycle_status TEXT NOT NULL DEFAULT 'unreviewed';
ALTER TABLE assets ADD COLUMN criticality TEXT NOT NULL DEFAULT 'medium';
ALTER TABLE assets ADD COLUMN owner TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN department TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN location TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN tags TEXT NOT NULL DEFAULT '[]';
ALTER TABLE assets ADD COLUMN notes TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN archived_at TEXT NULL;

CREATE INDEX IF NOT EXISTS idx_assets_lifecycle_status
    ON assets (site_id, lifecycle_status, criticality);

CREATE TABLE IF NOT EXISTS asset_events (
    event_id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL DEFAULT 'default' REFERENCES sites(id) ON DELETE CASCADE,
    asset_id TEXT NULL REFERENCES assets(asset_id) ON DELETE SET NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(details)),
    acknowledged INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_asset_events_created_at
    ON asset_events (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_asset_events_asset_id
    ON asset_events (asset_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_asset_events_type_created
    ON asset_events (event_type, created_at DESC);

CREATE TABLE IF NOT EXISTS notification_channels (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL DEFAULT 'default' REFERENCES sites(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    channel_type TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    events TEXT NOT NULL DEFAULT '["new_device","mac_ip_drift","ssh_host_key_changed","critical_asset_offline"]',
    offline_threshold_hours INTEGER NOT NULL DEFAULT 24,
    config_encrypted TEXT NOT NULL,
    last_sent_at TEXT NULL,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_notification_channels_site
    ON notification_channels (site_id, enabled);

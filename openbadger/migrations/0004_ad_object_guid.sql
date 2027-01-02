CREATE UNIQUE INDEX IF NOT EXISTS idx_asset_identifiers_site_ad_object_guid
    ON asset_identifiers (site_id, kind, value)
    WHERE kind = 'ad_object_guid';

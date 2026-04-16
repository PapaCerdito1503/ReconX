ALTER TABLE discovered_urls ADD COLUMN kind TEXT;
CREATE INDEX IF NOT EXISTS idx_discovered_urls_kind ON discovered_urls(kind);

-- Backfill: promote URLs that already have associated forms/schemas/params
UPDATE discovered_urls SET kind = 'endpoint'
WHERE kind IS NULL AND id IN (
    SELECT DISTINCT du.id FROM discovered_urls du
    INNER JOIN html_forms hf ON du.workspace_id = hf.workspace_id AND du.url = hf.page_url
);
UPDATE discovered_urls SET kind = 'endpoint'
WHERE kind IS NULL AND id IN (
    SELECT DISTINCT du.id FROM discovered_urls du
    INNER JOIN endpoint_schemas es ON du.workspace_id = es.workspace_id AND du.url = es.url
);
UPDATE discovered_urls SET kind = 'endpoint'
WHERE kind IS NULL AND id IN (
    SELECT DISTINCT du.id FROM discovered_urls du
    INNER JOIN parameters p ON du.workspace_id = p.workspace_id AND du.url = p.url
);

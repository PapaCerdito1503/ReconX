CREATE TABLE IF NOT EXISTS endpoint_schemas (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    method TEXT,
    body_keys TEXT,
    query_params TEXT,
    headers TEXT,
    framework TEXT,
    operation_name TEXT,
    source_js_url TEXT,
    confidence INTEGER NOT NULL DEFAULT 50,
    scan_job_id TEXT REFERENCES scan_jobs(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE(workspace_id, url, method, body_keys, framework)
);

CREATE INDEX IF NOT EXISTS idx_endpoint_schemas_workspace ON endpoint_schemas(workspace_id);
CREATE INDEX IF NOT EXISTS idx_endpoint_schemas_url ON endpoint_schemas(url);
CREATE INDEX IF NOT EXISTS idx_endpoint_schemas_framework ON endpoint_schemas(framework);

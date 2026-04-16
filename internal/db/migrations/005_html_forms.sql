CREATE TABLE IF NOT EXISTS html_forms (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    page_url TEXT NOT NULL,
    action_url TEXT,
    method TEXT,
    enctype TEXT,
    fields_json TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'dynamic-browser',
    scan_job_id TEXT REFERENCES scan_jobs(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE(workspace_id, page_url, action_url, method, fields_json)
);

CREATE INDEX IF NOT EXISTS idx_html_forms_workspace ON html_forms(workspace_id);
CREATE INDEX IF NOT EXISTS idx_html_forms_page_url ON html_forms(page_url);

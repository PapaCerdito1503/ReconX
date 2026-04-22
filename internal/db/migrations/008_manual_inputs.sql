-- Human-in-the-loop inputs: raw HTTP requests the user captured from Burp /
-- cURL / HAR, plus injection points mined from those requests or marked by
-- the user on existing URLs/forms.
CREATE TABLE IF NOT EXISTS manual_requests (
    id                  TEXT PRIMARY KEY,
    workspace_id        TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    source              TEXT NOT NULL,            -- "manual" | "burp-paste" | "curl-paste" | "har-import"
    method              TEXT NOT NULL,
    url                 TEXT NOT NULL,
    headers_json        TEXT,                     -- {"Cookie": "...", "X-Api-Key": "..."}
    body                TEXT,
    body_type           TEXT,                     -- "form" | "json" | "multipart" | "raw"
    auth_credential_id  TEXT REFERENCES auth_credentials(id) ON DELETE SET NULL,
    notes               TEXT,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_manual_requests_workspace ON manual_requests(workspace_id);

-- Injection points: a specific parameter in a specific request location
-- that the user flagged as worth testing (or that auto-detection surfaced).
-- Consumed by sqlmap, dalfox, nuclei with custom templates, etc.
CREATE TABLE IF NOT EXISTS injection_points (
    id                  TEXT PRIMARY KEY,
    workspace_id        TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    request_id          TEXT REFERENCES manual_requests(id) ON DELETE CASCADE,
    url                 TEXT NOT NULL,
    method              TEXT NOT NULL,
    parameter           TEXT NOT NULL,            -- param name
    location            TEXT NOT NULL,            -- "query" | "body" | "header" | "cookie" | "path"
    suspected_vulns     TEXT,                     -- JSON array: ["sqli", "xss", "ssti"]
    origin              TEXT NOT NULL,            -- "manual" | "auto-detect"
    notes               TEXT,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_injection_points_workspace ON injection_points(workspace_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_injection_points_dedup
    ON injection_points(workspace_id, url, method, parameter, location);

-- Polymorphic annotations: tags, priority, or free-text notes attached to
-- any entity. entity_type is the string name of the target table
-- (subdomain, discovered_url, port, vulnerability, secret, ...).
CREATE TABLE IF NOT EXISTS annotations (
    id                  TEXT PRIMARY KEY,
    workspace_id        TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    entity_type         TEXT NOT NULL,
    entity_id           TEXT NOT NULL,
    tag                 TEXT,                     -- "login", "admin", "oos", "high-priority"
    note                TEXT,
    priority            INTEGER,                  -- 0..5 (5 = highest)
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_annotations_workspace ON annotations(workspace_id);
CREATE INDEX IF NOT EXISTS idx_annotations_entity ON annotations(workspace_id, entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_annotations_tag ON annotations(workspace_id, tag);

-- Scope rules define the engagement perimeter. Tools that run with
-- scope-aware mode skip anything that matches an exclude rule or fails
-- any include rule.
CREATE TABLE IF NOT EXISTS scope_rules (
    id                  TEXT PRIMARY KEY,
    workspace_id        TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    rule_type           TEXT NOT NULL,            -- "include" | "exclude"
    pattern_type        TEXT NOT NULL,            -- "domain-glob" | "url-regex" | "ip-cidr"
    pattern             TEXT NOT NULL,
    notes               TEXT,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_scope_rules_workspace ON scope_rules(workspace_id);

-- Workspace-scoped payload / wordlist collections. Separated by kind so the
-- UI can filter (e.g. pick a sqli-payload list when running sqlmap).
CREATE TABLE IF NOT EXISTS custom_payloads (
    id                  TEXT PRIMARY KEY,
    workspace_id        TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    kind                TEXT NOT NULL,            -- "wordlist" | "sqli-payload" | "xss-payload" | ...
    name                TEXT NOT NULL,
    content             TEXT NOT NULL,            -- newline-separated items
    notes               TEXT,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_custom_payloads_workspace ON custom_payloads(workspace_id, kind);
CREATE UNIQUE INDEX IF NOT EXISTS idx_custom_payloads_dedup
    ON custom_payloads(workspace_id, kind, name);

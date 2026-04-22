package models

// ManualRequest is an HTTP request captured by the pentester (from Burp,
// cURL, a HAR file, or typed directly). Persisted so it can be replayed
// by tools like sqlmap and referenced from injection_points.
type ManualRequest struct {
	ID                string  `json:"id" db:"id"`
	WorkspaceID       string  `json:"workspace_id" db:"workspace_id"`
	Source            string  `json:"source" db:"source"` // "manual" | "burp-paste" | "curl-paste" | "har-import"
	Method            string  `json:"method" db:"method"`
	URL               string  `json:"url" db:"url"`
	HeadersJSON       *string `json:"headers_json,omitempty" db:"headers_json"`
	Body              *string `json:"body,omitempty" db:"body"`
	BodyType          *string `json:"body_type,omitempty" db:"body_type"` // "form" | "json" | "multipart" | "raw"
	AuthCredentialID  *string `json:"auth_credential_id,omitempty" db:"auth_credential_id"`
	Notes             *string `json:"notes,omitempty" db:"notes"`
	CreatedAt         string  `json:"created_at" db:"created_at"`
}

// InjectionPoint is a specific parameter at a specific location in a
// request that the user wants to test for injection vulnerabilities.
// Consumed by sqlmap, dalfox, nuclei with custom templates, etc.
type InjectionPoint struct {
	ID              string  `json:"id" db:"id"`
	WorkspaceID     string  `json:"workspace_id" db:"workspace_id"`
	RequestID       *string `json:"request_id,omitempty" db:"request_id"`
	URL             string  `json:"url" db:"url"`
	Method          string  `json:"method" db:"method"`
	Parameter       string  `json:"parameter" db:"parameter"`
	Location        string  `json:"location" db:"location"` // "query" | "body" | "header" | "cookie" | "path"
	SuspectedVulns  *string `json:"suspected_vulns,omitempty" db:"suspected_vulns"` // JSON array
	Origin          string  `json:"origin" db:"origin"` // "manual" | "auto-detect"
	Notes           *string `json:"notes,omitempty" db:"notes"`
	CreatedAt       string  `json:"created_at" db:"created_at"`
}

// Annotation is a tag / priority / note attached to any entity. Polymorphic
// by design — EntityType is the name of the target table (discovered_url,
// subdomain, port, vulnerability, etc.).
type Annotation struct {
	ID          string  `json:"id" db:"id"`
	WorkspaceID string  `json:"workspace_id" db:"workspace_id"`
	EntityType  string  `json:"entity_type" db:"entity_type"`
	EntityID    string  `json:"entity_id" db:"entity_id"`
	Tag         *string `json:"tag,omitempty" db:"tag"`
	Note        *string `json:"note,omitempty" db:"note"`
	Priority    *int    `json:"priority,omitempty" db:"priority"`
	CreatedAt   string  `json:"created_at" db:"created_at"`
	UpdatedAt   string  `json:"updated_at" db:"updated_at"`
}

// ScopeRule defines a perimeter constraint for the workspace.
type ScopeRule struct {
	ID          string  `json:"id" db:"id"`
	WorkspaceID string  `json:"workspace_id" db:"workspace_id"`
	RuleType    string  `json:"rule_type" db:"rule_type"`       // "include" | "exclude"
	PatternType string  `json:"pattern_type" db:"pattern_type"` // "domain-glob" | "url-regex" | "ip-cidr"
	Pattern     string  `json:"pattern" db:"pattern"`
	Notes       *string `json:"notes,omitempty" db:"notes"`
	CreatedAt   string  `json:"created_at" db:"created_at"`
}

// CustomPayload is a workspace-scoped wordlist or payload collection.
type CustomPayload struct {
	ID          string  `json:"id" db:"id"`
	WorkspaceID string  `json:"workspace_id" db:"workspace_id"`
	Kind        string  `json:"kind" db:"kind"` // "wordlist" | "sqli-payload" | "xss-payload" | ...
	Name        string  `json:"name" db:"name"`
	Content     string  `json:"content" db:"content"`
	Notes       *string `json:"notes,omitempty" db:"notes"`
	CreatedAt   string  `json:"created_at" db:"created_at"`
	UpdatedAt   string  `json:"updated_at" db:"updated_at"`
}

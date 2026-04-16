package models

// HTMLForm captures a <form> as it exists in the live, hydrated DOM after a
// SPA finishes mounting. Complements EndpointSchema (which infers shape from
// fetch/axios calls) by recording the actual HTML inputs the user can fill,
// including client-side validation hints (required, pattern, min/max) that a
// pentester wants to see when crafting bypass payloads.
//
// Fields is stored as a JSON string in the DB column and unmarshalled on read.
type HTMLForm struct {
	ID          string      `json:"id" db:"id"`
	WorkspaceID string      `json:"workspace_id" db:"workspace_id"`
	PageURL     string      `json:"page_url" db:"page_url"`
	ActionURL   string      `json:"action_url" db:"action_url"`
	Method      string      `json:"method" db:"method"`
	Enctype     string      `json:"enctype" db:"enctype"`
	Fields      []FormField `json:"fields" db:"fields_json"`
	Source      string      `json:"source" db:"source"`
	ScanJobID   *string     `json:"scan_job_id,omitempty" db:"scan_job_id"`
	CreatedAt   string      `json:"created_at" db:"created_at"`
}

// FormField is one <input>/<select>/<textarea> inside an HTMLForm. Captures
// the attributes that matter for input enumeration and validation-bypass
// reasoning. Options is populated for <select>; nil otherwise.
type FormField struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"` // text, password, hidden, email, file, select, textarea, ...
	Required    bool     `json:"required"`
	Pattern     string   `json:"pattern,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Value       string   `json:"value,omitempty"` // default value if any
	MinLength   int      `json:"min_length,omitempty"`
	MaxLength   int      `json:"max_length,omitempty"`
	Options     []string `json:"options,omitempty"` // for <select>
}

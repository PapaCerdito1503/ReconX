package models

// EndpointSchema represents the expected shape of an API endpoint as inferred
// from the frontend JavaScript (fetch/axios calls, GraphQL operations, RTK
// Query definitions, etc.). Captures what the frontend *sends* so pentesters
// can feed method + body keys + headers into fuzzers and targeted tests.
//
// BodyKeys, QueryParams, Headers are stored as JSON strings in the DB column
// and unmarshalled on read. Using `any` on the struct keeps downstream code
// generic — scanners set []string / map[string]string, DB layer marshals.
type EndpointSchema struct {
	ID            string  `json:"id" db:"id"`
	WorkspaceID   string  `json:"workspace_id" db:"workspace_id"`
	URL           string  `json:"url" db:"url"`
	Method        string  `json:"method" db:"method"`
	BodyKeys      any     `json:"body_keys" db:"body_keys"`       // []string on write, json.RawMessage on read
	QueryParams   any     `json:"query_params" db:"query_params"` // []string
	Headers       any     `json:"headers" db:"headers"`           // map[string]string
	Framework     string  `json:"framework" db:"framework"`
	OperationName string  `json:"operation_name,omitempty" db:"operation_name"`
	SourceJSURL   string  `json:"source_js_url" db:"source_js_url"`
	Confidence    int     `json:"confidence" db:"confidence"`
	ScanJobID     *string `json:"scan_job_id,omitempty" db:"scan_job_id"`
	CreatedAt     string  `json:"created_at" db:"created_at"`
}

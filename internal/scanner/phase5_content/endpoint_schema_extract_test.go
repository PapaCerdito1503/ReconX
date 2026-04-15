package phase5

import (
	"reflect"
	"sort"
	"testing"
)

func TestExtractEndpointSchemas(t *testing.T) {
	tests := []struct {
		name       string
		js         string
		wantURL    string
		wantMethod string
		wantBody   []string
		wantFW     string
	}{
		{
			name:       "fetch_get_default",
			js:         `fetch("/api/users")`,
			wantURL:    "/api/users",
			wantMethod: "GET",
			wantBody:   nil,
			wantFW:     "fetch",
		},
		{
			name:       "fetch_post_with_body",
			js:         `fetch("/api/users", { method: "POST", body: JSON.stringify({ name, email, isAdmin }) })`,
			wantURL:    "/api/users",
			wantMethod: "POST",
			wantBody:   []string{"name", "email", "isAdmin"},
			wantFW:     "fetch",
		},
		{
			name:       "fetch_post_inline_object",
			js:         `fetch("/api/login", { method: "POST", body: { u, p } })`,
			wantURL:    "/api/login",
			wantMethod: "POST",
			wantBody:   []string{"u", "p"},
			wantFW:     "fetch",
		},
		{
			name:       "axios_post_explicit",
			js:         `axios.post("/api/orders", { productId, quantity, shippingAddress })`,
			wantURL:    "/api/orders",
			wantMethod: "POST",
			wantBody:   []string{"productId", "quantity", "shippingAddress"},
			wantFW:     "axios",
		},
		{
			name:       "axios_get_explicit",
			js:         `axios.get("/api/profile")`,
			wantURL:    "/api/profile",
			wantMethod: "GET",
			wantBody:   nil,
			wantFW:     "axios",
		},
		{
			name:       "axios_config_object",
			js:         `axios({ url: "/api/upload", method: "PUT", data: { file, checksum } })`,
			wantURL:    "/api/upload",
			wantMethod: "PUT",
			wantBody:   []string{"file", "checksum"},
			wantFW:     "axios",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractEndpointSchemas(tt.js, "https://example.com/app.js")
			if len(got) == 0 {
				t.Fatalf("no schemas extracted; want url=%s method=%s", tt.wantURL, tt.wantMethod)
			}
			s := got[0]
			if s.URL != tt.wantURL {
				t.Errorf("URL: got %q want %q", s.URL, tt.wantURL)
			}
			if s.Method != tt.wantMethod {
				t.Errorf("Method: got %q want %q", s.Method, tt.wantMethod)
			}
			if s.Framework != tt.wantFW {
				t.Errorf("Framework: got %q want %q", s.Framework, tt.wantFW)
			}
			gotBody, _ := s.BodyKeys.([]string)
			sort.Strings(gotBody)
			want := append([]string(nil), tt.wantBody...)
			sort.Strings(want)
			if !reflect.DeepEqual(gotBody, want) {
				t.Errorf("BodyKeys: got %v want %v", gotBody, want)
			}
		})
	}
}

func TestExtractEndpointSchemasWordBoundary(t *testing.T) {
	// Common Next.js / React Query patterns must NOT match — they share the
	// `fetch` substring but are different functions.
	cases := []string{
		`router.prefetch("/dashboard")`,
		`queryClient.refetch("/users")`,
		`if (hasFetched("/x")) { return }`,
		`myObj.fetch("/nope")`,
	}
	for _, js := range cases {
		got := extractEndpointSchemas(js, "")
		if len(got) != 0 {
			t.Errorf("expected no matches for %q, got %d: %+v", js, len(got), got)
		}
	}
}

func TestExtractEndpointSchemasOpaqueBody(t *testing.T) {
	// Variable-reference body must surface as <unknown> sentinel, not empty array,
	// so downstream can distinguish "no body" from "body shape not inferable".
	js := `fetch("/api/mutate", { method: "POST", body: payload })`
	got := extractEndpointSchemas(js, "")
	if len(got) != 1 {
		t.Fatalf("want 1 schema, got %d", len(got))
	}
	keys, _ := got[0].BodyKeys.([]string)
	if len(keys) != 1 || keys[0] != "<unknown>" {
		t.Errorf("expected [<unknown>] sentinel, got %v", keys)
	}
}

func TestExtractEndpointSchemasJSONStringifyVariable(t *testing.T) {
	js := `fetch("/api/submit", { method: "POST", body: JSON.stringify(formData) })`
	got := extractEndpointSchemas(js, "")
	if len(got) != 1 {
		t.Fatalf("want 1 schema, got %d", len(got))
	}
	keys, _ := got[0].BodyKeys.([]string)
	if len(keys) != 1 || keys[0] != "<unknown>" {
		t.Errorf("JSON.stringify(variable) should produce <unknown>, got %v", keys)
	}
}

func TestExtractEndpointSchemasTemplateURL(t *testing.T) {
	cases := []struct {
		name    string
		js      string
		wantURL string
	}{
		{"fetch_template", "fetch(`/api/users/${id}`)", "/api/users/{id}"},
		{"fetch_template_two_vars", "fetch(`/api/users/${uid}/posts/${pid}`)", "/api/users/{uid}/posts/{pid}"},
		{"axios_get_template", "axios.get(`/api/users/${userId}`)", "/api/users/{userId}"},
		{"axios_complex_interp", "axios.post(`/api/${user.id}/action`, body)", "/api/{user}/action"},
		{"axios_config_template", "axios({ url: `/api/items/${itemId}`, method: 'PUT', data: { x } })", "/api/items/{itemId}"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractEndpointSchemas(tc.js, "")
			if len(got) == 0 {
				t.Fatalf("no schemas extracted for %q", tc.js)
			}
			if got[0].URL != tc.wantURL {
				t.Errorf("URL: got %q want %q", got[0].URL, tc.wantURL)
			}
		})
	}
}

func TestExtractEndpointSchemasHeaders(t *testing.T) {
	js := `fetch("/api/x", { method: "POST", body: JSON.stringify({a}), headers: { "Content-Type": "application/json", Authorization: "Bearer xxx" } })`
	got := extractEndpointSchemas(js, "")
	if len(got) != 1 {
		t.Fatalf("want 1 schema, got %d", len(got))
	}
	hdrs, _ := got[0].Headers.(map[string]string)
	if hdrs == nil {
		t.Fatalf("expected headers map, got nil")
	}
	if _, ok := hdrs["Content-Type"]; !ok {
		t.Errorf("missing Content-Type in headers: %v", hdrs)
	}
	if _, ok := hdrs["Authorization"]; !ok {
		t.Errorf("missing Authorization in headers: %v", hdrs)
	}
}

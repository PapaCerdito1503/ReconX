package phase5

import (
	"sort"
	"strings"
	"testing"

	"reconx/internal/models"
)

// ────────────────────────── GraphQL ──────────────────────────

func TestExtractGraphQL_TaggedMutation(t *testing.T) {
	js := "gql`mutation UpdateUser($id: ID!, $name: String) { updateUser(id: $id, name: $name) { id } }`"
	got := extractEndpointSchemas(js, "")
	if len(got) == 0 {
		t.Fatalf("expected ≥1 schema, got 0")
	}
	s := got[0]
	if s.Framework != "graphql" {
		t.Errorf("framework: got %q want graphql", s.Framework)
	}
	if s.Method != "POST" {
		t.Errorf("method: got %q want POST", s.Method)
	}
	if !strings.Contains(s.OperationName, "UpdateUser") || !strings.Contains(s.OperationName, "mutation") {
		t.Errorf("operation_name: got %q want it to include mutation + UpdateUser", s.OperationName)
	}
	keys, _ := s.BodyKeys.([]string)
	sort.Strings(keys)
	want := []string{"query", "variables.id", "variables.name"}
	sort.Strings(want)
	if !stringSliceEqual(keys, want) {
		t.Errorf("body_keys: got %v want %v", keys, want)
	}
}

func TestExtractGraphQL_TaggedQuery(t *testing.T) {
	js := "const Q = gql`query GetProfile { me { id email } }`"
	got := extractEndpointSchemas(js, "")
	if len(got) == 0 {
		t.Fatalf("expected ≥1 schema, got 0")
	}
	s := got[0]
	if s.Method != "POST" {
		t.Errorf("method: got %q want POST", s.Method)
	}
	if !strings.Contains(s.OperationName, "query GetProfile") {
		t.Errorf("operation_name: got %q", s.OperationName)
	}
	keys, _ := s.BodyKeys.([]string)
	if len(keys) != 1 || keys[0] != "query" {
		t.Errorf("query-only op should have body_keys=[query], got %v", keys)
	}
}

func TestExtractGraphQL_InlineString(t *testing.T) {
	js := `fetch("/graphql", { method: "POST", body: JSON.stringify({ query: "mutation DeleteItem($id: ID!) { deleteItem(id: $id) }", variables: { id } }) })`
	got := extractEndpointSchemas(js, "")
	// Should get both the fetch schema AND a GraphQL schema from the inline `query:` string.
	var gqlSchemas []int
	for i, s := range got {
		if s.Framework == "graphql" {
			gqlSchemas = append(gqlSchemas, i)
		}
	}
	if len(gqlSchemas) == 0 {
		t.Fatalf("expected a graphql schema from inline query string; got %d total, none graphql", len(got))
	}
	s := got[gqlSchemas[0]]
	if !strings.Contains(s.OperationName, "DeleteItem") {
		t.Errorf("operation_name: got %q", s.OperationName)
	}
}

func TestExtractGraphQL_IgnoresFragmentLikeStrings(t *testing.T) {
	// Fragments start with `fragment`, not query/mutation/subscription → should not emit.
	js := "const F = gql`fragment UserFields on User { id email }`"
	got := extractEndpointSchemas(js, "")
	for _, s := range got {
		if s.Framework == "graphql" {
			t.Errorf("expected no graphql schema from fragment-only doc, got: %+v", s)
		}
	}
}

// ────────────────────────── RTK Query ──────────────────────────

func TestExtractRTKQuery_Mutation(t *testing.T) {
	js := `getOrders: builder.query({ query: () => '/api/orders' }),
		updateOrder: builder.mutation({ query: (arg) => ({ url: '/api/orders/42', method: 'PUT', body: arg }) })`
	got := extractEndpointSchemas(js, "")
	var rtk []int
	for i, s := range got {
		if s.Framework == "rtk-query" {
			rtk = append(rtk, i)
		}
	}
	if len(rtk) < 2 {
		t.Fatalf("expected ≥2 rtk-query schemas, got %d (total %d)", len(rtk), len(got))
	}
	// Verify one is GET and one is PUT/POST.
	var methods []string
	for _, i := range rtk {
		methods = append(methods, got[i].Method)
	}
	sort.Strings(methods)
	if !stringSliceEqual(methods, []string{"GET", "PUT"}) {
		t.Errorf("methods: got %v want [GET PUT]", methods)
	}
}

func TestExtractRTKQuery_TemplateURL(t *testing.T) {
	// Common RTK shape: query function returns a template literal URL.
	js := "getUser: builder.query({ query: (id) => `/api/users/${id}` })"
	got := extractEndpointSchemas(js, "")
	var rtk *models.EndpointSchema
	for i := range got {
		if got[i].Framework == "rtk-query" {
			rtk = &got[i]
			break
		}
	}
	if rtk == nil {
		t.Fatalf("expected an rtk-query schema")
	}
	if rtk.URL != "/api/users/{id}" {
		t.Errorf("URL: got %q want /api/users/{id}", rtk.URL)
	}
	if rtk.Method != "GET" {
		t.Errorf("method: got %q want GET", rtk.Method)
	}
}

func TestExtractRTKQuery_IgnoresSiblingNonURLStrings(t *testing.T) {
	// providesTags etc. contain quoted path-like strings that must NOT be
	// picked as the endpoint URL. Only the `query:` field's URL should count.
	js := `getFoo: builder.query({
		query: () => '/api/real-endpoint',
		providesTags: [{ type: 'User', id: '/LIST' }],
		transformErrorResponse: () => ({ url: '/errors/unknown' })
	})`
	got := extractEndpointSchemas(js, "")
	var rtk *models.EndpointSchema
	for i := range got {
		if got[i].Framework == "rtk-query" {
			rtk = &got[i]
			break
		}
	}
	if rtk == nil {
		t.Fatalf("expected an rtk-query schema")
	}
	if rtk.URL != "/api/real-endpoint" {
		t.Errorf("URL: got %q — false-positive picked sibling string; want /api/real-endpoint", rtk.URL)
	}
}

// ────────────────────────── tRPC ──────────────────────────

func TestExtractTRPC_Mutation(t *testing.T) {
	js := `updateUser: publicProcedure.input(z.object({ id: z.string(), name: z.string(), isAdmin: z.boolean() })).mutation(({ input }) => { return db.user.update(input) })`
	got := extractEndpointSchemas(js, "")
	var trpc []int
	for i, s := range got {
		if s.Framework == "trpc" {
			trpc = append(trpc, i)
		}
	}
	if len(trpc) == 0 {
		t.Fatalf("expected a trpc schema, got none. total=%d", len(got))
	}
	s := got[trpc[0]]
	if s.Method != "POST" {
		t.Errorf("method: got %q want POST", s.Method)
	}
	keys, _ := s.BodyKeys.([]string)
	sort.Strings(keys)
	want := []string{"id", "isAdmin", "name"}
	if !stringSliceEqual(keys, want) {
		t.Errorf("body_keys: got %v want %v", keys, want)
	}
	if s.OperationName != "updateUser" {
		t.Errorf("operation_name: got %q want updateUser", s.OperationName)
	}
}

func TestExtractTRPC_Query(t *testing.T) {
	js := `getUser: publicProcedure.input(z.object({ id: z.string() })).query(({ input }) => ctx.prisma.user.findUnique({ where: input }))`
	got := extractEndpointSchemas(js, "")
	var trpc []int
	for i, s := range got {
		if s.Framework == "trpc" {
			trpc = append(trpc, i)
		}
	}
	if len(trpc) == 0 {
		t.Fatalf("expected a trpc schema, got none")
	}
	if got[trpc[0]].Method != "GET" {
		t.Errorf("method: got %q want GET", got[trpc[0]].Method)
	}
}

// stringSliceEqual compares two []string ignoring order assumption (callers
// should sort both before calling).
func stringSliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

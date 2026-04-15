package phase5

import (
	"regexp"
	"strings"

	"reconx/internal/models"
)

// ────────────────────────────────────────────────────────────────────────────
// GraphQL — parses `gql` / `graphql` tagged template literals and Apollo/URQL
// inline { query: "..." } bodies. Extracts operation type + name + variable
// names. Body keys are stored as ["query", "variables.<var1>", ...] so
// downstream fuzzing knows what the POST payload envelope looks like.
// ────────────────────────────────────────────────────────────────────────────

// reGqlTemplate matches `gql\`...\`` or `graphql\`...\``. The tagged template
// identifier must not be preceded by an identifier char (manual word boundary
// same as the fetch/axios extractors) to avoid false positives on
// `graphqlsomething` or `myGql`.
var reGqlTemplate = regexp.MustCompile(
	"(?:^|[^A-Za-z0-9_$.])(gql|graphql)\\s*`([^`]{5,})`",
)

// reGqlInlineString matches `{ query: "query/mutation/subscription ..." }`
// passed inline — common in Apollo/URQL/fetch-based clients. Key can be
// quoted (`"query":`) or bare identifier (`query:`).
var reGqlInlineString = regexp.MustCompile(
	`(?:["']query["']|\bquery)\s*:\s*["'\x60]((?:query|mutation|subscription)[^"'\x60]{5,})["'\x60]`,
)

// reOpHeader pulls the operation kind and name out of a GraphQL document:
//   query Foo($id: ID!) { ... }   → ("query", "Foo")
//   mutation { ... }              → ("mutation", "")  (anonymous)
var reOpHeader = regexp.MustCompile(`(query|mutation|subscription)\s+(\w*)\s*(?:\(([^)]*)\))?`)

// reOpVariable extracts variable declarations like `$id: ID!` from the
// operation header's parameter list.
var reOpVariable = regexp.MustCompile(`\$(\w+)\s*:`)

func extractGraphQLSchemas(js, sourceJSURL string) []models.EndpointSchema {
	var out []models.EndpointSchema
	// First: tagged template literals (gql` ... `).
	for _, m := range reGqlTemplate.FindAllStringSubmatch(js, -1) {
		doc := m[2]
		if schema, ok := parseGraphQLDoc(doc, sourceJSURL); ok {
			out = append(out, schema)
		}
	}
	// Second: inline query strings `{ query: "..." }`.
	for _, m := range reGqlInlineString.FindAllStringSubmatch(js, -1) {
		doc := m[1]
		if schema, ok := parseGraphQLDoc(doc, sourceJSURL); ok {
			out = append(out, schema)
		}
	}
	return out
}

// parseGraphQLDoc inspects a GraphQL document string and builds an
// EndpointSchema from it. Returns ok=false if no operation header found
// (e.g. the document is a fragment definition).
func parseGraphQLDoc(doc, sourceJSURL string) (models.EndpointSchema, bool) {
	header := reOpHeader.FindStringSubmatch(doc)
	if header == nil {
		return models.EndpointSchema{}, false
	}
	opKind := strings.ToLower(header[1])
	opName := header[2]
	varList := ""
	if len(header) > 3 {
		varList = header[3]
	}

	bodyKeys := []string{"query"}
	for _, vm := range reOpVariable.FindAllStringSubmatch(varList, -1) {
		bodyKeys = append(bodyKeys, "variables."+vm[1])
	}
	// If the doc has no declared variables but the typical envelope still
	// includes a variables object, mark it so fuzzers know it's expected.
	if len(bodyKeys) == 1 && strings.Contains(doc, "$") {
		bodyKeys = append(bodyKeys, "variables")
	}

	// Method: all three operation kinds ride POST in HTTP transport. (GET is
	// possible for queries but we can't determine it from the doc alone.)
	schema := models.EndpointSchema{
		URL:           "/graphql", // best-guess default; most apps use this path
		Method:        "POST",
		BodyKeys:      bodyKeys,
		Framework:     "graphql",
		OperationName: opKind + " " + opName, // e.g. "mutation UpdateUser"
		SourceJSURL:   sourceJSURL,
		Confidence:    65,
	}
	if opName == "" {
		schema.OperationName = opKind + " (anonymous)"
	}
	return schema, true
}

// ────────────────────────────────────────────────────────────────────────────
// RTK Query — Redux Toolkit's `createApi` exposes endpoints as
//   getFoo: builder.query({ query: (id) => `/api/foo/${id}` })
//   updateFoo: builder.mutation({ query: (arg) => ({ url: '/api/foo', method: 'PUT', body: arg }) })
// We match the `builder.(query|mutation)(` call and scan its body for the
// nearest URL string literal and an optional method.
// ────────────────────────────────────────────────────────────────────────────

var reRTKBuilder = regexp.MustCompile(
	`builder\s*\.\s*(query|mutation)\s*\(\s*\{`,
)

// reMethodField matches `method: "PUT"` inside an object literal.
var reMethodField = regexp.MustCompile(
	`["']?method["']?\s*:\s*["'` + "`" + `](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)["'` + "`" + `]`,
)

func extractRTKQuerySchemas(js, sourceJSURL string) []models.EndpointSchema {
	var out []models.EndpointSchema
	for _, m := range reRTKBuilder.FindAllStringSubmatchIndex(js, -1) {
		kind := strings.ToLower(js[m[2]:m[3]]) // "query" or "mutation"
		_, bodyEnd, ok := findBalancedObject(js, m[1]-1) // m[1]-1 points at `{`
		if !ok {
			continue
		}
		body := js[m[1]-1 : bodyEnd]

		// Extract URL strictly from the `query:` field's value — not the whole
		// builder body, which can contain path-like strings in unrelated fields
		// (`providesTags: [{ id: '/LIST' }]`, `transformErrorResponse: () => ({ url: '/errors' })`).
		// The query field's value is either:
		//   - a function `(arg) => `/api/foo/${arg}`` (template literal URL)
		//   - a function `(arg) => ({ url: '/api/foo', method: 'PUT', body: arg })`
		//   - a direct string (rare)
		url := ""
		if qRaw := extractRawField(body, "query"); qRaw != "" {
			url = firstURLInRTKQueryExpr(qRaw)
		}

		// Method: from explicit `method:` field, else default by builder kind.
		method := "GET"
		if kind == "mutation" {
			method = "POST"
		}
		if mm := reMethodField.FindStringSubmatch(body); mm != nil {
			method = strings.ToUpper(mm[1])
		}

		if url == "" {
			// Without a URL this is less useful, but we still emit so users see
			// "an RTK endpoint exists but we couldn't resolve the path" rather
			// than missing the signal entirely.
			url = "/<rtk-unresolved>"
		}

		schema := models.EndpointSchema{
			URL:         url,
			Method:      method,
			Framework:   "rtk-query",
			SourceJSURL: sourceJSURL,
			Confidence:  60, // lower than direct fetch because of static-resolution limits
		}
		// Try to pull body keys from an explicit `body:` field in the options.
		if bodyRaw := extractRawField(body, "body"); bodyRaw != "" {
			schema.BodyKeys = parseBodyKeys(bodyRaw)
		}
		out = append(out, schema)
	}
	return out
}

// firstURLInRTKQueryExpr takes the raw expression on the right side of
// `query:` (a function body or a string literal) and returns the first
// path-like string found. Prefers template literals (RTK's typical shape)
// over plain strings to minimize false positives from inline comments.
func firstURLInRTKQueryExpr(expr string) string {
	// Template literal URLs like `/api/foo/${id}` — normalize `${...}` to
	// `{placeholder}` so the resulting URL is a stable template you can feed
	// to fuzzers. Most RTK code uses this shape.
	if m := reBacktickURL.FindStringSubmatch(expr); m != nil {
		return normalizeTemplatePath(m[1])
	}
	// Plain string URL: `'/api/foo'`.
	if m := rePlainURL.FindStringSubmatch(expr); m != nil {
		return m[1]
	}
	return ""
}

// reBacktickURL matches a template-literal path starting with `/`. Captures
// the inside (with `${...}` interpolations intact) for normalization.
var reBacktickURL = regexp.MustCompile("`(/[^`]+)`")

// rePlainURL matches a quoted path literal starting with `/`.
var rePlainURL = regexp.MustCompile(`["'](/[^"'\s]{1,200})["']`)

// normalizeTemplatePath replaces `${...}` interpolations with `{placeholder}`
// so the URL becomes a stable route template. `/api/users/${id}/posts/${pid}`
// becomes `/api/users/{id}/posts/{pid}`. For complex expressions
// `${user.id + '-' + x}`, captures the first identifier: `{user}`.
func normalizeTemplatePath(s string) string {
	return reTplInterp.ReplaceAllStringFunc(s, func(match string) string {
		// match is `${...}` — extract the first identifier-looking token.
		inner := match[2 : len(match)-1]
		if id := reFirstIdent.FindString(inner); id != "" {
			return "{" + id + "}"
		}
		return "{x}"
	})
}

var reTplInterp = regexp.MustCompile(`\$\{[^{}]*\}`)
var reFirstIdent = regexp.MustCompile(`[A-Za-z_]\w*`)

// ────────────────────────────────────────────────────────────────────────────
// tRPC — procedures are declared as
//   getUser: publicProcedure.input(z.object({ id: z.string() })).query(({ input }) => ...)
//   updateUser: publicProcedure.input(z.object({ id, name })).mutation(...)
// We detect the `.input(z.object({ ... })).(query|mutation|subscription)` chain
// and pull z.object's keys as body keys (input payload).
// ────────────────────────────────────────────────────────────────────────────

var reTRPCProcedure = regexp.MustCompile(
	`\.\s*input\s*\(\s*z\s*\.\s*object\s*\(\s*\{`,
)

var reTRPCTail = regexp.MustCompile(
	`\)\s*\)\s*\.\s*(query|mutation|subscription)`,
)

// reTRPCProcName best-effort captures the procedure name from the preceding
// `name: <chain>` declaration. Chain can be a simple ref (`publicProcedure`)
// or include property access (`t.procedure`) and method calls — tRPC code
// commonly has `.use(middleware)`, `.meta({...})`, `.query(z => ...)` etc.
// before `.input(z.object({...}))`.
//
// Accepts (all trailing the `$`):
//   name: publicProcedure
//   name: t.procedure.use(middleware)
//   name: protectedProcedure.meta({ auth: true }).use(mw)
//   name: publicProcedure.use(a).use(b).meta({x:1})
//
// The `(?:\.\w+(?:\([^)]*\))?)*` tail matches zero or more `.method(...)` or
// `.prop` segments, so chained middleware resolves the procName correctly.
var reTRPCProcName = regexp.MustCompile(
	`(\w+)\s*:\s*[a-zA-Z_]\w*(?:\.\w+(?:\([^)]*\))?)*\s*$`,
)

func extractTRPCSchemas(js, sourceJSURL string) []models.EndpointSchema {
	var out []models.EndpointSchema
	for _, m := range reTRPCProcedure.FindAllStringSubmatchIndex(js, -1) {
		// m[1] is the index right after the opening `{` of `z.object({`.
		objStart := m[1] - 1
		if objStart < 0 || js[objStart] != '{' {
			continue
		}
		_, objEnd, ok := findBalancedObject(js, objStart)
		if !ok {
			continue
		}
		zObj := js[objStart:objEnd]
		keys := extractObjectLiteralKeys(zObj)
		if keys == nil {
			keys = []string{"<unknown>"}
		}

		// Look ahead for `.query(` / `.mutation(` up to 300 chars after to
		// confirm this is really a tRPC procedure (filters out unrelated
		// z.object usage in zod schemas that aren't procedures).
		tail := js[objEnd:min(objEnd+300, len(js))]
		methodMatch := reTRPCTail.FindStringSubmatch(tail)
		if methodMatch == nil {
			continue
		}
		kind := strings.ToLower(methodMatch[1])
		method := "GET"
		if kind == "mutation" {
			method = "POST"
		}

		// Try to extract procedure name from text just before the match. Wider
		// window because chained middleware / meta calls can push the `name:`
		// declaration farther back (e.g. `foo: procedure.use(a).use(b).meta({...})`).
		preStart := m[0] - 400
		if preStart < 0 {
			preStart = 0
		}
		pre := js[preStart:m[0]]
		procName := ""
		if pm := reTRPCProcName.FindStringSubmatch(pre); pm != nil {
			procName = pm[1]
		}

		url := "/api/trpc"
		if procName != "" {
			url = "/api/trpc/" + procName
		}

		out = append(out, models.EndpointSchema{
			URL:           url,
			Method:        method,
			BodyKeys:      keys,
			Framework:     "trpc",
			OperationName: procName,
			SourceJSURL:   sourceJSURL,
			Confidence:    70,
		})
	}
	return out
}


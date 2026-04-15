// Shared components for rendering extracted endpoint schemas. Used by the
// dedicated EndpointSchemasPage and the inline expansion in URLsPage.
// Kept here (instead of inside GenericResultPage) so both views render
// schemas identically and the page file stays under ~600 lines.

// parseMaybeJSON best-effort decodes a string that may be a JSON array/object
// (columns like body_keys/query_params/headers arrive as TEXT from the DB).
// Returns the original value if not JSON.
export function parseMaybeJSON(v: any): any {
  if (typeof v !== 'string') return v
  const t = v.trim()
  if (!t.startsWith('[') && !t.startsWith('{')) return v
  try { return JSON.parse(t) } catch { return v }
}

export const FRAMEWORK_COLORS: Record<string, string> = {
  'fetch':     'bg-accent/10 text-accent border-accent/30',
  'axios':     'bg-medium/10 text-medium border-medium/30',
  'graphql':   'bg-low/10 text-low border-low/30',
  'rtk-query': 'bg-high/10 text-high border-high/30',
  'trpc':      'bg-critical/10 text-critical border-critical/30',
}

export function FrameworkPill({ name }: { name: string }) {
  const cls = FRAMEWORK_COLORS[name] ?? 'bg-muted/10 text-muted border-muted/30'
  return (
    <span className={`inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono font-semibold rounded border ${cls}`}>
      {name || 'unknown'}
    </span>
  )
}

export function MethodPill({ method }: { method: string }) {
  const m = (method || 'GET').toUpperCase()
  const color =
    m === 'GET'    ? 'text-completed bg-completed/10' :
    m === 'POST'   ? 'text-accent    bg-accent/10'    :
    m === 'PUT'    ? 'text-medium    bg-medium/10'    :
    m === 'DELETE' ? 'text-critical  bg-critical/10'  :
    m === 'PATCH'  ? 'text-low       bg-low/10'       :
                     'text-muted     bg-muted/10'
  return <span className={`inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono font-bold rounded ${color}`}>{m}</span>
}

export function FieldChips({ items, color }: { items: string[]; color: string }) {
  if (!items || items.length === 0) return <span className="text-muted/50 text-[10px] font-mono">—</span>
  return (
    <div className="flex flex-wrap gap-1">
      {items.map((k) => (
        <code key={k} className={`${color} px-1 rounded text-[10px] font-mono`}>{k}</code>
      ))}
    </div>
  )
}

// EndpointSchemaBox: inline card showing one or more schemas for a URL.
// Used in URLsPage's expandable row. Lays out method + framework +
// operation name, then body/query/headers keys as color-coded chips.
export function EndpointSchemaBox({ schemas }: { schemas: any[] }) {
  if (!schemas.length) {
    return (
      <div className="px-3 py-2 text-[11px] font-mono text-muted/70 italic">
        No schema extracted — URL was discovered but no fetch/axios call site was captured.
        Run static-analysis against pages that invoke this endpoint.
      </div>
    )
  }
  return (
    <div className="px-3 py-2 space-y-2">
      {schemas.map((s, i) => {
        const bodyKeys = parseMaybeJSON(s.body_keys) || []
        const queryParams = parseMaybeJSON(s.query_params) || []
        const headers = parseMaybeJSON(s.headers) || {}
        const hasBody = Array.isArray(bodyKeys) && bodyKeys.length > 0
        const hasQuery = Array.isArray(queryParams) && queryParams.length > 0
        const hdrNames = Object.keys(headers || {})
        return (
          <div key={s.id || i} className="bg-deep/40 border border-border/60 rounded p-2 text-[11px] font-mono">
            <div className="flex items-center gap-2 mb-1.5">
              <MethodPill method={s.method || 'GET'} />
              <FrameworkPill name={s.framework} />
              {s.operation_name && <span className="text-heading">{s.operation_name}</span>}
              <span className="text-muted/60 ml-auto text-[10px]">conf {s.confidence}</span>
            </div>
            {hasBody && (
              <div className="flex gap-2 items-start">
                <span className="text-muted shrink-0 w-14">body:</span>
                <FieldChips items={bodyKeys} color="bg-critical/10 text-critical" />
              </div>
            )}
            {hasQuery && (
              <div className="flex gap-2 items-start mt-1">
                <span className="text-muted shrink-0 w-14">query:</span>
                <FieldChips items={queryParams} color="bg-medium/10 text-medium" />
              </div>
            )}
            {hdrNames.length > 0 && (
              <div className="flex gap-2 items-start mt-1">
                <span className="text-muted shrink-0 w-14">headers:</span>
                <FieldChips items={hdrNames} color="bg-low/10 text-low" />
              </div>
            )}
            {s.source_js_url && (
              <div className="mt-1.5 text-[10px] text-muted/70 truncate">seen in: {s.source_js_url}</div>
            )}
          </div>
        )
      })}
    </div>
  )
}

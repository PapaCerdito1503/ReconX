import { useEffect, useMemo, useState } from 'react'
import { useParams } from 'react-router-dom'
import { api } from '../api/client'
import { DataTable } from '../components/DataTable'
import { clsx } from 'clsx'

interface GenericPageProps {
  title: string
  fetchFn: (wsId: string, qs?: string) => Promise<any>
  columns: { key: string; label: string; mono?: boolean; render?: (r: any) => React.ReactNode }[]
  emptyMessage?: string
}

export function GenericResultPage({ title, fetchFn, columns, emptyMessage }: GenericPageProps) {
  const { workspaceId } = useParams()
  const [data, setData] = useState<any[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    if (!workspaceId) return
    fetchAllPaginated((qs) => fetchFn(workspaceId, qs)).then((res) => {
      setData(res.data)
      setTotal(res.total)
      setLoading(false)
    }).catch(() => setLoading(false))
  }, [workspaceId])

  return (
    <div className="animate-fade-in">
      <div className="mb-6">
        <h1 className="text-xl font-bold text-heading">{title}</h1>
        <p className="text-xs font-mono text-muted mt-1">{total} total</p>
      </div>
      <DataTable loading={loading} data={data} columns={columns} emptyMessage={emptyMessage || 'No data yet'} />
    </div>
  )
}

import { EndpointSchemaBox, FrameworkPill, MethodPill, FieldChips, parseMaybeJSON, FRAMEWORK_COLORS } from '../components/EndpointSchema'

// fetchAllPaginated iterates through every page of a paginated list endpoint
// and returns the full rows. Default per_page=50 in the backend is too low
// for full-workspace views — users were seeing only the first 50 URLs/schemas.
// Uses per_page=500 (backend cap) to minimize roundtrips.
async function fetchAllPaginated(
  fetcher: (qs: string) => Promise<{ data: any[]; total: number }>,
): Promise<{ data: any[]; total: number }> {
  const all: any[] = []
  let page = 1
  let total = 0
  const perPage = 500
  for (;;) {
    const res = await fetcher(`?page=${page}&per_page=${perPage}`)
    const rows = Array.isArray(res?.data) ? res.data : []
    total = typeof res?.total === 'number' ? res.total : all.length + rows.length
    all.push(...rows)
    if (rows.length < perPage || all.length >= total) break
    page++
    if (page > 100) break // hard guard against runaway
  }
  return { data: all, total }
}

// ===== Endpoint Schemas =====
// Dedicated page listing every schema extracted from JS with filters by
// framework + HTTP method and JSON export for piping into nuclei / ffuf.
// Presentational components live in components/EndpointSchema.tsx.
export function EndpointSchemasPage() {
  const { workspaceId } = useParams()
  const [data, setData] = useState<any[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [frameworkFilter, setFrameworkFilter] = useState<string>('')
  const [methodFilter, setMethodFilter] = useState<string>('')

  useEffect(() => {
    if (!workspaceId) return
    fetchAllPaginated((qs) => api.listEndpointSchemas(workspaceId, qs))
      .then((res) => {
        setData(res.data || [])
        setTotal(res.total || 0)
        setLoading(false)
      })
      .catch(() => setLoading(false))
  }, [workspaceId])

  const frameworks = Array.from(new Set(data.map((r) => r.framework).filter(Boolean))).sort()
  const methods = Array.from(new Set(data.map((r) => (r.method || 'GET').toUpperCase()))).sort()

  const filtered = data.filter((r) => {
    if (frameworkFilter && r.framework !== frameworkFilter) return false
    if (methodFilter && (r.method || 'GET').toUpperCase() !== methodFilter) return false
    return true
  })

  // Normalize each row's JSON fields for export — so the file is directly
  // usable by tooling without having to parse-each-column-string.
  const normalizedForExport = filtered.map((r) => ({
    url: r.url,
    method: r.method,
    framework: r.framework,
    operation_name: r.operation_name,
    body_keys: parseMaybeJSON(r.body_keys),
    query_params: parseMaybeJSON(r.query_params),
    headers: parseMaybeJSON(r.headers),
    source_js_url: r.source_js_url,
    confidence: r.confidence,
  }))

  const exportJSON = () => {
    const blob = new Blob([JSON.stringify(normalizedForExport, null, 2)], { type: 'application/json' })
    const href = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = href
    a.download = `endpoint-schemas-${workspaceId}.json`
    a.click()
    URL.revokeObjectURL(href)
  }

  return (
    <div className="animate-fade-in">
      <div className="mb-4 flex items-end justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-xl font-bold text-heading">Endpoint Schemas</h1>
          <p className="text-xs font-mono text-muted mt-1">
            {filtered.length}
            {(frameworkFilter || methodFilter) && <span> of {total}</span>}
            {!(frameworkFilter || methodFilter) && <span> total</span>}
          </p>
        </div>
        <button
          onClick={exportJSON}
          disabled={filtered.length === 0}
          className="text-[10px] font-mono px-3 py-1.5 rounded border border-accent/40 text-accent hover:bg-accent/10 transition disabled:opacity-30 disabled:cursor-not-allowed"
          title="Download filtered schemas as JSON (feed to nuclei/ffuf/burp)"
        >
          ↓ export JSON ({filtered.length})
        </button>
      </div>

      {/* Framework filter */}
      {frameworks.length > 0 && (
        <div className="flex items-center gap-1.5 flex-wrap mb-2">
          <span className="text-[10px] font-mono text-muted uppercase mr-1">framework:</span>
          <button onClick={() => setFrameworkFilter('')} className={`text-[10px] font-mono px-2 py-1 rounded border transition ${frameworkFilter === '' ? 'bg-accent/10 text-accent border-accent/40' : 'border-border text-muted hover:text-heading'}`}>all</button>
          {frameworks.map((f) => (
            <button key={f} onClick={() => setFrameworkFilter(frameworkFilter === f ? '' : f)}
              className={`text-[10px] font-mono px-2 py-1 rounded border transition ${frameworkFilter === f ? FRAMEWORK_COLORS[f]?.replace('/10','/15').replace('/30','/50') ?? 'bg-accent/15 text-accent border-accent/50' : 'border-border text-muted hover:text-heading'}`}>
              {f} {data.filter((r) => r.framework === f).length}
            </button>
          ))}
        </div>
      )}

      {/* Method filter */}
      {methods.length > 1 && (
        <div className="flex items-center gap-1.5 flex-wrap mb-4">
          <span className="text-[10px] font-mono text-muted uppercase mr-1">method:</span>
          <button onClick={() => setMethodFilter('')} className={`text-[10px] font-mono px-2 py-1 rounded border transition ${methodFilter === '' ? 'bg-accent/10 text-accent border-accent/40' : 'border-border text-muted hover:text-heading'}`}>all</button>
          {methods.map((m) => (
            <button key={m} onClick={() => setMethodFilter(methodFilter === m ? '' : m)}
              className={`text-[10px] font-mono px-2 py-1 rounded border transition ${methodFilter === m ? 'bg-accent/15 text-accent border-accent/50' : 'border-border text-muted hover:text-heading'}`}>
              {m} {data.filter((r) => (r.method || 'GET').toUpperCase() === m).length}
            </button>
          ))}
        </div>
      )}

      {loading ? (
        <div className="bg-surface border border-border rounded-lg p-12 text-center">
          <span className="font-mono text-sm text-muted">Loading...</span>
        </div>
      ) : filtered.length === 0 ? (
        <div className="bg-surface border border-border rounded-lg p-12 text-center">
          <p className="text-muted font-mono text-sm">
            No endpoint schemas yet — run static-analysis on a SPA to extract them
          </p>
        </div>
      ) : (
        <div className="bg-surface border border-border rounded-lg overflow-hidden">
          <table className="w-full">
            <thead>
              <tr className="border-b border-border bg-raised/40">
                <th className="px-3 py-2.5 text-left text-[10px] font-mono font-semibold text-muted uppercase tracking-wider">Method</th>
                <th className="px-3 py-2.5 text-left text-[10px] font-mono font-semibold text-muted uppercase tracking-wider">URL</th>
                <th className="px-3 py-2.5 text-left text-[10px] font-mono font-semibold text-muted uppercase tracking-wider">Framework</th>
                <th className="px-3 py-2.5 text-left text-[10px] font-mono font-semibold text-muted uppercase tracking-wider">Operation</th>
                <th className="px-3 py-2.5 text-left text-[10px] font-mono font-semibold text-muted uppercase tracking-wider">Body keys</th>
                <th className="px-3 py-2.5 text-left text-[10px] font-mono font-semibold text-muted uppercase tracking-wider">Headers</th>
                <th className="px-3 py-2.5 text-left text-[10px] font-mono font-semibold text-muted uppercase tracking-wider">Conf</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((r) => {
                const bodyKeys = parseMaybeJSON(r.body_keys) || []
                const queryParams = parseMaybeJSON(r.query_params) || []
                const headers = parseMaybeJSON(r.headers) || {}
                const hdrNames = Object.keys(headers || {})
                const allBody = Array.isArray(bodyKeys) && Array.isArray(queryParams) && queryParams.length > 0
                  ? [...bodyKeys, ...queryParams.map((q: string) => `?${q}`)]
                  : bodyKeys
                return (
                  <tr key={r.id} className="border-b border-border/40 hover:bg-raised/30">
                    <td className="px-3 py-2"><MethodPill method={r.method} /></td>
                    <td className="px-3 py-2 font-mono text-xs">
                      {(() => {
                        const href = safeHref(r.url)
                        return href ? (
                          <a href={href} target="_blank" rel="noopener noreferrer"
                            className="text-accent truncate max-w-md block hover:underline" title={r.url}>
                            {r.url}
                          </a>
                        ) : (
                          <span className="text-accent truncate max-w-md block" title={r.url}>{r.url}</span>
                        )
                      })()}
                    </td>
                    <td className="px-3 py-2"><FrameworkPill name={r.framework} /></td>
                    <td className="px-3 py-2 font-mono text-[10px] text-muted">{r.operation_name || '—'}</td>
                    <td className="px-3 py-2"><FieldChips items={allBody} color="bg-critical/10 text-critical" /></td>
                    <td className="px-3 py-2"><FieldChips items={hdrNames} color="bg-low/10 text-low" /></td>
                    <td className="px-3 py-2 font-mono text-[10px] text-muted">{r.confidence}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

// ===== Discovered URLs =====
import { classifyURL, URL_KIND_STYLES, safeHref, type URLKind } from '../utils/urlClassify'
const kindStyle = URL_KIND_STYLES

function SourcePill({ row }: { row: any }) {
  const source = String(row.source || 'unknown')
  let label = source
  if (source.startsWith('ext:')) label = source.slice(4)
  else if (source.includes(':')) label = source.replace(':', ' · ')
  const kind = classifyURL(row)
  return (
    <span className={`inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono font-semibold rounded border ${kindStyle[kind]}`}>
      {label}
    </span>
  )
}

// ──────────────────────────────────────────────────────────────────────────
// Tree grouping: build a hierarchical view of URLs by hostname + path segments.
// Each URL ends up as a leaf under its path. Folders are synthetic nodes
// (no URLs themselves) that hold children. Helps see site structure for recon
// (e.g. all `/admin/*` or `/api/v1/*` paths grouped at a glance).
// ──────────────────────────────────────────────────────────────────────────
type URLTreeNode = {
  name: string          // segment label shown in UI (e.g. "admin/", "login", "main.abc.js")
  fullPath: string      // full path from root for unique keys
  totalCount: number    // URLs in this subtree (recursive)
  urls: any[]           // URLs that end exactly at this node
  children: Map<string, URLTreeNode>
}

function newTreeNode(name: string, fullPath: string): URLTreeNode {
  return { name, fullPath, totalCount: 0, urls: [], children: new Map() }
}

function buildURLTree(rows: any[]): URLTreeNode {
  const root = newTreeNode('(all)', '')
  for (const row of rows) {
    let host = '(unknown)'
    let segs: string[] = []
    try {
      const u = new URL(row.url)
      host = u.hostname || '(unknown)'
      segs = u.pathname.split('/').filter(Boolean)
    } catch {
      // Relative or malformed URL — bucket by full string as the leaf under (unknown)
      segs = [row.url]
    }
    // Host-level node.
    let node = root
    if (!node.children.has(host)) {
      node.children.set(host, newTreeNode(host, host))
    }
    node = node.children.get(host)!
    node.totalCount++

    // All segments except the last are folders; last is the leaf.
    let pathSoFar = host
    for (let i = 0; i < segs.length; i++) {
      const isLast = i === segs.length - 1
      const seg = segs[i]
      pathSoFar += '/' + seg
      const key = isLast ? seg : seg + '/'
      if (!node.children.has(key)) {
        node.children.set(key, newTreeNode(key, pathSoFar))
      }
      node = node.children.get(key)!
      node.totalCount++
      if (isLast) {
        node.urls.push(row)
      }
    }
    // Root path "/" → store URL directly on host node.
    if (segs.length === 0) {
      node.urls.push(row)
    }
  }
  return root
}

// TreeFolder / TreeLeaf: recursive render. Initially collapsed beyond depth 1
// to avoid wall-of-text on first render with big scans.
function TreeNodeView({
  node,
  depth,
  schemasByURL,
  defaultExpanded,
}: {
  node: URLTreeNode
  depth: number
  schemasByURL: Map<string, any[]>
  defaultExpanded: boolean
}) {
  const [open, setOpen] = useState(defaultExpanded)
  const hasChildren = node.children.size > 0
  const hasURLs = node.urls.length > 0

  // Sort: folders (with children) first, then leaves, each alphabetically.
  const sortedChildren = Array.from(node.children.values()).sort((a, b) => {
    const aFolder = a.children.size > 0 ? 0 : 1
    const bFolder = b.children.size > 0 ? 0 : 1
    if (aFolder !== bFolder) return aFolder - bFolder
    return a.name.localeCompare(b.name)
  })

  return (
    <div>
      <button
        onClick={() => setOpen((v) => !v)}
        className="flex items-center gap-1.5 w-full text-left hover:bg-raised/30 px-2 py-1 font-mono text-xs"
        style={{ paddingLeft: `${depth * 14 + 8}px` }}
      >
        <span className="text-muted w-3 shrink-0">{open ? '▾' : '▸'}</span>
        <span className={hasChildren ? 'text-accent' : 'text-heading'}>{node.name}</span>
        <span className="text-muted/60 text-[10px]">({node.totalCount})</span>
      </button>
      {open && (
        <div>
          {hasURLs && node.urls.map((row) => (
            <div key={row.id} style={{ paddingLeft: `${(depth + 1) * 14 + 8}px` }} className="border-b border-border/20">
              <URLRowInline row={row} schemasByURL={schemasByURL} />
            </div>
          ))}
          {sortedChildren.map((child) => (
            <TreeNodeView
              key={child.fullPath}
              node={child}
              depth={depth + 1}
              schemasByURL={schemasByURL}
              defaultExpanded={depth < 1}
            />
          ))}
        </div>
      )}
    </div>
  )
}

// URLRowInline — leaf URL rendered for tree view (no table cells; uses a flex
// row instead). Keeps the expandable-schema behavior from the flat URLRow.
function URLRowInline({ row, schemasByURL }: { row: any; schemasByURL: Map<string, any[]> }) {
  const [expanded, setExpanded] = useState(false)
  const kind = classifyURL(row)
  const matching = schemasByURL.get(String(row.url)) || []
  const canExpand = kind === 'endpoint' || matching.length > 0
  const href = safeHref(row.url)
  return (
    <div className="py-1">
      <div
        onClick={() => canExpand && setExpanded((v) => !v)}
        className={clsx('flex items-center gap-2 py-1 text-xs', canExpand && 'cursor-pointer hover:bg-raised/20')}
      >
        <span className="text-muted w-3 shrink-0">{canExpand ? (expanded ? '▾' : '▸') : ' '}</span>
        {href ? (
          <a href={href} target="_blank" rel="noopener noreferrer" onClick={(e) => e.stopPropagation()}
             className="text-accent font-mono truncate hover:underline flex-1">{row.url}</a>
        ) : (
          <span className="text-accent font-mono truncate flex-1" title="URL scheme not safe to navigate to">{row.url}</span>
        )}
        <span className={clsx('font-mono text-[11px] shrink-0',
          row.status_code === 200 ? 'text-completed' : row.status_code >= 400 ? 'text-failed' : 'text-muted')}>
          {row.status_code || '—'}
        </span>
        <SourcePill row={row} />
        {matching.length > 0 && (
          <span className="text-[9px] font-mono text-muted shrink-0">{matching.length}sch</span>
        )}
      </div>
      {expanded && (
        <div className="bg-surface/30 border-l-2 border-accent/30 ml-3 my-1">
          <EndpointSchemaBox schemas={matching} />
        </div>
      )}
    </div>
  )
}

function URLRow({ row, schemasByURL }: { row: any; schemasByURL: Map<string, any[]> }) {
  const [expanded, setExpanded] = useState(false)
  const kind = classifyURL(row)
  const matching = schemasByURL.get(String(row.url)) || []
  const canExpand = kind === 'endpoint' || matching.length > 0
  return (
    <>
      <tr
        onClick={() => canExpand && setExpanded((v) => !v)}
        className={clsx('border-b border-border/40 hover:bg-raised/30', canExpand && 'cursor-pointer')}
      >
        <td className="px-3 py-2 font-mono">
          <div className="flex items-center gap-1.5 max-w-md">
            {canExpand && <span className="text-muted w-3">{expanded ? '▾' : '▸'}</span>}
            {(() => {
              const href = safeHref(row.url)
              return href ? (
                <a href={href} target="_blank" rel="noopener noreferrer" onClick={(e) => e.stopPropagation()}
                  className="text-accent text-xs truncate hover:underline">
                  {row.url}
                </a>
              ) : (
                <span className="text-accent text-xs truncate" title="URL scheme not safe to navigate to">
                  {row.url}
                </span>
              )
            })()}
            {matching.length > 0 && (
              <span className="text-[9px] font-mono text-muted shrink-0">[{matching.length} schema{matching.length > 1 ? 's' : ''}]</span>
            )}
          </div>
        </td>
        <td className="px-3 py-2 font-mono">
          <span className={clsx('font-mono text-xs', row.status_code === 200 ? 'text-completed' : row.status_code >= 400 ? 'text-failed' : 'text-muted')}>
            {row.status_code || '—'}
          </span>
        </td>
        <td className="px-3 py-2"><SourcePill row={row} /></td>
        <td className="px-3 py-2 font-mono">
          <span className="text-muted text-xs truncate max-w-xs block">{row.content_type || '—'}</span>
        </td>
      </tr>
      {expanded && (
        <tr className="bg-surface/30 border-b border-border/40">
          <td colSpan={4}>
            <EndpointSchemaBox schemas={matching} />
          </td>
        </tr>
      )}
    </>
  )
}

export function URLsPage() {
  const { workspaceId } = useParams()
  const [data, setData] = useState<any[]>([])
  const [schemas, setSchemas] = useState<any[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [kindFilter, setKindFilter] = useState<URLKind | ''>('')
  const [viewMode, setViewMode] = useState<'flat' | 'tree'>('tree')

  useEffect(() => {
    if (!workspaceId) return
    Promise.all([
      fetchAllPaginated((qs) => api.listDiscoveredURLs(workspaceId, qs)),
      fetchAllPaginated((qs) => api.listEndpointSchemas(workspaceId, qs)).catch(() => ({ data: [], total: 0 })),
    ]).then(([urlsRes, schemasRes]) => {
      setData(urlsRes.data)
      setTotal(urlsRes.total)
      setSchemas(schemasRes.data || [])
      setLoading(false)
    })
  }, [workspaceId])

  // Classify once per row, cache by id. Without this we call `new URL(...)`
  // on every render for every row — prohibitive past a few thousand URLs.
  const kindById = useMemo(() => {
    const m = new Map<string, URLKind>()
    for (const r of data) m.set(r.id, classifyURL(r))
    return m
  }, [data])

  const counts = useMemo(() => {
    const acc = { page: 0, asset: 0, endpoint: 0, external: 0 } as Record<URLKind, number>
    for (const r of data) acc[kindById.get(r.id) || 'page']++
    return acc
  }, [data, kindById])

  const filtered = useMemo(
    () => (kindFilter ? data.filter((r) => kindById.get(r.id) === kindFilter) : data),
    [data, kindFilter, kindById],
  )

  // Pre-index schemas by URL so URLRow's per-row lookup is O(1) instead of
  // O(schemas) per row. Avoids the N·M blowup flagged in code review.
  const schemasByURL = useMemo(() => {
    const m = new Map<string, any[]>()
    for (const s of schemas) {
      const k = String(s.url)
      if (!m.has(k)) m.set(k, [])
      m.get(k)!.push(s)
    }
    return m
  }, [schemas])

  // The tree is expensive to build on a big workspace — memoize it so kind
  // filter toggles don't rebuild from scratch when `data` is unchanged.
  const tree = useMemo(() => buildURLTree(filtered), [filtered])

  const kinds: URLKind[] = ['page', 'asset', 'endpoint', 'external']

  return (
    <div className="animate-fade-in">
      <div className="mb-6 flex items-end justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-xl font-bold text-heading">Discovered URLs</h1>
          <p className="text-xs font-mono text-muted mt-1">
            {filtered.length}
            {kindFilter && <span> of {total}</span>}
            {!kindFilter && <span> total</span>}
          </p>
        </div>
        <div className="flex items-center gap-3 flex-wrap">
          <div className="flex items-center gap-1.5 flex-wrap">
            <button
              onClick={() => setKindFilter('')}
              className={`text-[10px] font-mono px-2 py-1 rounded border transition ${
                kindFilter === '' ? 'bg-accent/10 text-accent border-accent/40' : 'border-border text-muted hover:text-heading'
              }`}
            >
              all {total}
            </button>
            {kinds.map((k) => (
              <button
                key={k}
                onClick={() => setKindFilter(k)}
                disabled={counts[k] === 0}
                className={clsx(
                  'text-[10px] font-mono px-2 py-1 rounded border transition disabled:opacity-30 disabled:cursor-not-allowed',
                  kindFilter === k ? kindStyle[k].replace('/10', '/15').replace('/30', '/50') : 'border-border text-muted hover:text-heading',
                )}
              >
                {k}s {counts[k]}
              </button>
            ))}
          </div>
          {/* Flat/Tree toggle — tree groups by hostname + path folders. */}
          <div className="flex items-center gap-0.5 border border-border rounded overflow-hidden">
            <button
              onClick={() => setViewMode('flat')}
              className={clsx('text-[10px] font-mono px-2 py-1',
                viewMode === 'flat' ? 'bg-accent/15 text-accent' : 'text-muted hover:text-heading')}
            >
              flat
            </button>
            <button
              onClick={() => setViewMode('tree')}
              className={clsx('text-[10px] font-mono px-2 py-1',
                viewMode === 'tree' ? 'bg-accent/15 text-accent' : 'text-muted hover:text-heading')}
            >
              tree
            </button>
          </div>
        </div>
      </div>
      {loading ? (
        <div className="bg-surface border border-border rounded-lg p-12 text-center">
          <span className="font-mono text-sm text-muted">Loading...</span>
        </div>
      ) : filtered.length === 0 ? (
        <div className="bg-surface border border-border rounded-lg p-12 text-center">
          <p className="text-muted font-mono text-sm">No URLs discovered yet</p>
        </div>
      ) : viewMode === 'tree' ? (
        <div className="bg-surface border border-border rounded-lg overflow-hidden py-2">
          <TreeNodeView
            node={tree}
            depth={0}
            schemasByURL={schemasByURL}
            defaultExpanded
          />
        </div>
      ) : (
        <div className="bg-surface border border-border rounded-lg overflow-hidden">
          <table className="w-full">
            <thead>
              <tr className="border-b border-border bg-raised/40">
                <th className="px-3 py-2.5 text-left text-[10px] font-mono font-semibold text-muted uppercase tracking-wider">URL</th>
                <th className="px-3 py-2.5 text-left text-[10px] font-mono font-semibold text-muted uppercase tracking-wider">Status</th>
                <th className="px-3 py-2.5 text-left text-[10px] font-mono font-semibold text-muted uppercase tracking-wider">Source</th>
                <th className="px-3 py-2.5 text-left text-[10px] font-mono font-semibold text-muted uppercase tracking-wider">Content-Type</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((row) => (
                <URLRow key={row.id} row={row} schemasByURL={schemasByURL} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

// ===== Cloud Assets =====
export function CloudAssetsPage() {
  return (
    <GenericResultPage
      title="Cloud Assets"
      fetchFn={(id, qs) => api.listCloudAssets(id, qs)}
      columns={[
        { key: 'provider', label: 'Provider', mono: true, render: (r: any) => (
          <span className={clsx('text-xs font-mono font-semibold', r.provider === 'aws' ? 'text-high' : r.provider === 'gcp' ? 'text-low' : 'text-medium')}>
            {r.provider?.toUpperCase()}
          </span>
        )},
        { key: 'asset_type', label: 'Type', mono: true },
        { key: 'name', label: 'Name', mono: true, render: (r: any) => <span className="text-heading">{r.name}</span> },
        { key: 'url', label: 'URL', mono: true, render: (r: any) => <span className="text-accent text-xs truncate max-w-xs block">{r.url || '—'}</span> },
        { key: 'is_public', label: 'Public', render: (r: any) => (
          <span className={clsx('text-[11px] font-mono font-bold', r.is_public ? 'text-critical' : 'text-muted')}>
            {r.is_public ? 'PUBLIC' : 'private'}
          </span>
        )},
      ]}
      emptyMessage="No cloud assets found"
    />
  )
}

// ===== DNS Records =====
export function DNSPage() {
  return (
    <GenericResultPage
      title="DNS Records"
      fetchFn={(id, qs) => api.listDNS(id, qs)}
      columns={[
        { key: 'host', label: 'Host', mono: true, render: (r: any) => <span className="text-heading">{r.host}</span> },
        { key: 'record_type', label: 'Type', mono: true, render: (r: any) => (
          <span className="text-accent text-xs font-bold">{r.record_type}</span>
        )},
        { key: 'value', label: 'Value', mono: true, render: (r: any) => <span className="text-text text-xs">{r.value}</span> },
        { key: 'ttl', label: 'TTL', mono: true },
      ]}
      emptyMessage="No DNS records found"
    />
  )
}

// ===== WHOIS =====
export function WhoisPage() {
  return (
    <GenericResultPage
      title="WHOIS Records"
      fetchFn={(id, qs) => api.listWhois(id, qs)}
      columns={[
        { key: 'domain', label: 'Domain', mono: true, render: (r: any) => <span className="text-heading">{r.domain}</span> },
        { key: 'registrar', label: 'Registrar', mono: true },
        { key: 'org', label: 'Organization', mono: true },
        { key: 'country', label: 'Country', mono: true },
        { key: 'asn', label: 'ASN', mono: true, render: (r: any) => <span className="text-accent">{r.asn || '—'}</span> },
        { key: 'asn_org', label: 'ASN Org', mono: true },
        { key: 'creation_date', label: 'Created', mono: true },
        { key: 'expiry_date', label: 'Expires', mono: true },
      ]}
      emptyMessage="No WHOIS data"
    />
  )
}

// ===== Historical URLs =====
export function HistoricalURLsPage() {
  return (
    <GenericResultPage
      title="Historical URLs"
      fetchFn={(id, qs) => api.listHistoricalURLs(id, qs)}
      columns={[
        { key: 'url', label: 'URL', mono: true, render: (r: any) => <span className="text-accent text-xs truncate max-w-lg block">{r.url}</span> },
        { key: 'source', label: 'Source', mono: true, render: (r: any) => (
          <span className="text-muted text-xs">{r.source}</span>
        )},
      ]}
      emptyMessage="No historical URLs found — run waybackurls/gau"
    />
  )
}

// ===== Parameters =====
export function ParametersPage() {
  return (
    <GenericResultPage
      title="Parameters"
      fetchFn={(id, qs) => api.listParameters(id, qs)}
      columns={[
        { key: 'url', label: 'URL', mono: true, render: (r: any) => <span className="text-accent text-xs truncate max-w-sm block">{r.url}</span> },
        { key: 'name', label: 'Param Name', mono: true, render: (r: any) => <span className="text-heading font-semibold">{r.name}</span> },
        { key: 'param_type', label: 'Type', mono: true },
        { key: 'source', label: 'Source', mono: true },
      ]}
      emptyMessage="No parameters discovered — run paramspider"
    />
  )
}

// ===== Classifications =====
export function ClassificationsPage() {
  return (
    <GenericResultPage
      title="Site Classifications"
      fetchFn={(id, qs) => api.listClassifications(id, qs)}
      columns={[
        { key: 'url', label: 'URL', mono: true, render: (r: any) => <span className="text-accent text-xs">{r.url}</span> },
        { key: 'site_type', label: 'Type', render: (r: any) => (
          <span className={clsx('px-2 py-0.5 rounded text-[11px] font-mono font-bold uppercase border',
            r.site_type === 'spa' ? 'bg-low/15 text-low border-low/30' :
            r.site_type === 'ssr' ? 'bg-accent/15 text-accent border-accent/30' :
            r.site_type === 'api' ? 'bg-medium/15 text-medium border-medium/30' :
            'bg-muted/15 text-muted border-muted/30'
          )}>{r.site_type}</span>
        )},
        { key: 'infra_type', label: 'Infra', mono: true },
        { key: 'waf_detected', label: 'WAF', mono: true, render: (r: any) => <span className={r.waf_detected ? 'text-high' : 'text-muted'}>{r.waf_detected || '—'}</span> },
        { key: 'cdn_detected', label: 'CDN', mono: true, render: (r: any) => <span className={r.cdn_detected ? 'text-low' : 'text-muted'}>{r.cdn_detected || '—'}</span> },
        { key: 'ssl_grade', label: 'SSL', mono: true, render: (r: any) => (
          <span className={clsx('font-bold', r.ssl_grade === 'A+' || r.ssl_grade === 'A' ? 'text-completed' : r.ssl_grade === 'F' ? 'text-critical' : 'text-medium')}>
            {r.ssl_grade || '—'}
          </span>
        )},
      ]}
      emptyMessage="No classifications yet — run phase 4"
    />
  )
}

// ===== Screenshots =====
export function ScreenshotsPage() {
  const { workspaceId } = useParams()
  const [data, setData] = useState<any[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    if (!workspaceId) return
    api.listScreenshots(workspaceId).then((res) => { setData(res.data); setLoading(false) })
  }, [workspaceId])

  if (loading) return <div className="text-muted font-mono text-sm p-8">Loading...</div>

  return (
    <div className="animate-fade-in">
      <div className="mb-6">
        <h1 className="text-xl font-bold text-heading">Screenshots</h1>
        <p className="text-xs font-mono text-muted mt-1">{data.length} captured</p>
      </div>
      {data.length === 0 ? (
        <div className="bg-surface border border-dashed border-border rounded-lg p-12 text-center">
          <p className="text-muted font-mono text-sm">No screenshots captured yet</p>
        </div>
      ) : (
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-4 gap-3">
          {data.map((s: any) => (
            <div key={s.id} className="bg-surface border border-border rounded-lg overflow-hidden hover:border-border-bright transition-colors">
              <div className="aspect-video bg-deep flex items-center justify-center">
                <img
                  src={`/api/v1/workspaces/${workspaceId}/screenshots/${s.id}/image`}
                  alt={s.url}
                  className="w-full h-full object-cover"
                  onError={(e) => { (e.target as HTMLImageElement).style.display = 'none' }}
                />
              </div>
              <div className="p-3">
                <p className="font-mono text-xs text-accent truncate">{s.url}</p>
                {s.title && <p className="text-[10px] text-muted mt-1 truncate">{s.title}</p>}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

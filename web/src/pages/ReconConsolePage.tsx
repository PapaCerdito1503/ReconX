import { useState, useEffect, useCallback, useRef, useMemo } from 'react'
import { useParams } from 'react-router-dom'
import { api, type TargetFilter, type ToolRegistryEntry, type ToolDescriptor } from '../api/client'
import { useWebSocket } from '../hooks/useWebSocket'
import { useStore } from '../store'
import { useReconSession, type ReconStep, type ReconNode } from '../store/reconSession'
import { SelectableDataTable } from '../components/SelectableDataTable'
import { GroupedURLTable } from '../components/GroupedURLTable'
import { ToolResultView } from '../components/ToolResultView'
import { ActionPanel } from '../components/ActionPanel'
import { SessionTimeline } from '../components/SessionTimeline'
import { AuthModal } from '../components/AuthModal'
import { ChainBuilder } from '../components/ChainBuilder'
import { Crosshair, Zap, Square } from 'lucide-react'
import { ExportButton } from '../components/ExportButton'
import { classifyURL, URL_KIND_STYLES } from '../utils/urlClassify'
import { computeTagsForRow, hasFiltersFor } from '../utils/filterRegistry'
import { validateEdge, validateNode, workspaceTargetDescriptor, type EdgeStatus } from '../utils/chainValidator'

// WORKSPACE_NODE_TOOL is the synthetic toolName used for the Workspace
// Target root node. The ChainBuilder recognizes it and renders distinctly;
// the chain validator treats it as a source producing "domain".
export const WORKSPACE_NODE_TOOL = '__workspace__'

// URL kind classification + pill. Shared utility lives in utils/urlClassify —
// the pill is local here because styling is view-specific.
function URLSourcePill({ row }: { row: any }) {
  const source = String(row.source || 'unknown')
  let label = source
  if (source.startsWith('ext:')) label = source.slice(4)
  else if (source.includes(':')) label = source.replace(':', ' · ')
  const kind = classifyURL(row)
  return (
    <span className={`inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono font-semibold rounded border ${URL_KIND_STYLES[kind]}`}>
      {label}
    </span>
  )
}

// Full-value secret cell with copy button. Secrets are often JWTs / long tokens
// that were being cut at 40 chars, making them useless. Show the full value
// wrapped, with a copy-to-clipboard action for convenience.
function SecretValueCell({ value }: { value: string }) {
  const [copied, setCopied] = useState(false)
  if (!value) return <span className="text-muted text-xs">—</span>

  // Legacy data stored before the backend truncation fix ends in "..." literally.
  // Flag it so the user knows re-scanning is needed to see the full value.
  const isLegacyTruncated = value.endsWith('...') || value.endsWith('...[truncated]')

  const copy = async (e: React.MouseEvent) => {
    e.stopPropagation()
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      setTimeout(() => setCopied(false), 1200)
    } catch {}
  }

  return (
    <div className="flex items-start gap-1.5 max-w-md">
      <code
        onClick={copy}
        title={isLegacyTruncated ? 'Click to copy (value was truncated at scan time — re-run the tool for the full secret)' : 'Click to copy'}
        className="text-failed bg-failed/10 hover:bg-failed/20 px-1.5 py-0.5 rounded break-all whitespace-pre-wrap flex-1 text-xs leading-relaxed cursor-pointer transition"
      >
        {value}
        {isLegacyTruncated && <span className="ml-1 text-[10px] font-mono text-warning/80">[cut]</span>}
      </code>
      <button
        onClick={copy}
        title="Copy full value"
        className="shrink-0 text-[10px] font-mono px-1.5 py-0.5 rounded border border-border hover:bg-raised text-muted hover:text-heading transition"
      >
        {copied ? '✓ copied' : 'copy'}
      </button>
    </div>
  )
}

// Column definitions per result type
// Default sort column per result type (alphabetical grouping)
const defaultSortMap: Record<string, string> = {
  subdomains: 'hostname', urls: 'url', ports: 'ip_address', parameters: 'url',
  technologies: 'name', vulnerabilities: 'severity', secrets: 'secret_type',
  screenshots: 'url', cloud_assets: 'provider', historical_urls: 'url',
  classifications: 'url', dns: 'record_type', whois: 'domain',
  html_forms: 'page_url',
}

const columnDefs: Record<string, { columns: any[]; getId: (row: any) => string }> = {
  subdomains: {
    getId: (r) => r.id,
    columns: [
      { key: 'hostname', label: 'Hostname', mono: true },
      {
        key: 'ip_addresses', label: 'IPs', mono: true,
        render: (r: any) => {
          try { return JSON.parse(r.ip_addresses || '[]').join(', ') } catch { return r.ip_addresses || '—' }
        },
      },
      {
        key: 'is_alive', label: 'Alive',
        render: (r: any) => (
          <span className={r.is_alive ? 'text-completed' : 'text-muted'}>
            {r.is_alive ? 'alive' : 'unknown'}
          </span>
        ),
      },
      { key: 'source', label: 'Source', mono: true, className: 'text-muted' },
    ],
  },
  ports: {
    getId: (r) => r.id,
    columns: [
      { key: 'ip_address', label: 'IP', mono: true },
      {
        key: 'port', label: 'Port', mono: true,
        render: (r: any) => <span className="text-accent">{r.port}</span>,
      },
      { key: 'protocol', label: 'Proto', mono: true },
      { key: 'service', label: 'Service', mono: true },
      { key: 'version', label: 'Version', mono: true, className: 'text-muted' },
    ],
  },
  urls: {
    getId: (r) => r.id,
    columns: [
      { key: 'url', label: 'URL', mono: true },
      {
        key: 'status_code', label: 'Status', mono: true,
        render: (r: any) => {
          const code = r.status_code
          const color = code >= 200 && code < 300 ? 'text-completed' : code >= 300 && code < 400 ? 'text-medium' : code >= 400 ? 'text-failed' : 'text-muted'
          return <span className={color}>{code || '—'}</span>
        },
      },
      { key: 'source', label: 'Source', render: (r: any) => <URLSourcePill row={r} /> },
    ],
  },
  technologies: {
    getId: (r) => r.id,
    columns: [
      { key: 'name', label: 'Technology', mono: true },
      { key: 'version', label: 'Version', mono: true },
      { key: 'category', label: 'Category', mono: true, className: 'text-muted' },
      { key: 'url', label: 'URL', mono: true, className: 'text-muted' },
    ],
  },
  vulnerabilities: {
    getId: (r) => r.id,
    columns: [
      {
        key: 'severity', label: 'Severity',
        render: (r: any) => {
          const colors: Record<string, string> = { critical: 'text-critical', high: 'text-high', medium: 'text-medium', low: 'text-low', info: 'text-info' }
          return <span className={`font-mono text-xs uppercase ${colors[r.severity] || 'text-muted'}`}>{r.severity}</span>
        },
      },
      { key: 'name', label: 'Name', mono: true },
      { key: 'url', label: 'URL', mono: true, className: 'text-muted' },
    ],
  },
  secrets: {
    getId: (r) => r.id,
    columns: [
      { key: 'secret_type', label: 'Type', mono: true },
      { key: 'value', label: 'Value', mono: true, render: (r: any) => <SecretValueCell value={r.value || ''} /> },
      { key: 'source', label: 'Source', mono: true, className: 'text-muted' },
    ],
  },
  screenshots: {
    getId: (r) => r.id,
    columns: [
      { key: 'url', label: 'URL', mono: true },
      { key: 'title', label: 'Title' },
      { key: 'status_code', label: 'Status', mono: true },
    ],
  },
  cloud_assets: {
    getId: (r) => r.id,
    columns: [
      { key: 'provider', label: 'Provider', mono: true },
      { key: 'name', label: 'Name', mono: true },
      {
        key: 'is_public', label: 'Public',
        render: (r: any) => <span className={r.is_public ? 'text-critical' : 'text-muted'}>{r.is_public ? 'PUBLIC' : 'private'}</span>,
      },
    ],
  },
  historical_urls: {
    getId: (r) => r.id,
    columns: [
      { key: 'url', label: 'URL', mono: true },
      { key: 'source', label: 'Source', mono: true, className: 'text-muted' },
    ],
  },
  parameters: {
    getId: (r) => r.id,
    columns: [
      { key: 'url', label: 'URL', mono: true },
      { key: 'name', label: 'Param', mono: true, render: (r: any) => <span className="text-accent">{r.name}</span> },
      { key: 'param_type', label: 'Type', mono: true },
    ],
  },
  classifications: {
    getId: (r) => r.id,
    columns: [
      { key: 'url', label: 'URL', mono: true },
      { key: 'site_type', label: 'Type', mono: true },
      { key: 'waf_detected', label: 'WAF', mono: true },
      { key: 'ssl_grade', label: 'SSL', mono: true },
    ],
  },
  dns: {
    getId: (r) => r.id,
    columns: [
      { key: 'host', label: 'Host', mono: true },
      { key: 'record_type', label: 'Type', mono: true },
      { key: 'value', label: 'Value', mono: true },
    ],
  },
  whois: {
    getId: (r) => r.id,
    columns: [
      { key: 'domain', label: 'Domain', mono: true },
      { key: 'registrar', label: 'Registrar', mono: true },
      { key: 'org', label: 'Org', mono: true },
    ],
  },
  html_forms: {
    getId: (r) => r.id,
    columns: [
      { key: 'page_url', label: 'Page', mono: true },
      { key: 'method', label: 'Method', mono: true },
      { key: 'action_url', label: 'Action', mono: true, className: 'text-muted' },
      {
        key: 'fields_json', label: 'Fields', mono: true,
        render: (r: any) => {
          try {
            const arr = JSON.parse(r.fields_json || '[]')
            return <span className="text-accent">{Array.isArray(arr) ? arr.length : '?'}</span>
          } catch { return '?' }
        },
      },
    ],
  },
}

// Map result types to API fetch functions. Query string includes sort params.
const fetchMap: Record<string, (wsId: string, qs: string) => Promise<any>> = {
  subdomains: (id, qs) => api.listSubdomains(id, qs),
  ports: (id, qs) => api.listPorts(id, qs),
  urls: (id, qs) => api.listDiscoveredURLs(id, qs),
  technologies: (id, qs) => api.listTechnologies(id, qs),
  vulnerabilities: (id, qs) => api.listVulnerabilities(id, qs),
  secrets: (id, qs) => api.listSecrets(id, qs),
  screenshots: (id, qs) => api.listScreenshots(id, qs),
  cloud_assets: (id, qs) => api.listCloudAssets(id, qs),
  historical_urls: (id, qs) => api.listHistoricalURLs(id, qs),
  parameters: (id, qs) => api.listParameters(id, qs),
  classifications: (id, qs) => api.listClassifications(id, qs),
  dns: (id, qs) => api.listDNS(id, qs),
  whois: (id, qs) => api.listWhois(id, qs),
  html_forms: (id, qs) => api.listHTMLForms(id, qs),
}

const MAX_RESULTS_PER_PAGE = 500

function buildQueryString(
  type: string,
  sort?: string,
  order?: string,
  scanJobId?: string,
  page = 1,
  perPage = MAX_RESULTS_PER_PAGE
): string {
  const params = new URLSearchParams({
    page: String(page),
    per_page: String(perPage),
  })
  const sortCol = sort || defaultSortMap[type]
  if (sortCol) {
    params.set('sort', sortCol)
    params.set('order', order || 'ASC')
  }
  if (scanJobId) {
    params.set('scan_job_id', scanJobId)
  }
  return '?' + params.toString()
}

async function fetchAllResultPages(
  workspaceId: string,
  type: string,
  sort?: string,
  order?: string,
  scanJobId?: string
): Promise<any[]> {
  const fetcher = fetchMap[type]
  if (!fetcher) return []

  const allRows: any[] = []
  let page = 1

  for (;;) {
    const qs = buildQueryString(type, sort, order, scanJobId, page, MAX_RESULTS_PER_PAGE)
    const res = await fetcher(workspaceId, qs)

    if (Array.isArray(res)) {
      return res
    }

    const rows = Array.isArray(res?.data) ? res.data : []
    allRows.push(...rows)

    const total = typeof res?.total === 'number' ? res.total : null
    if ((total != null && allRows.length >= total) || rows.length < MAX_RESULTS_PER_PAGE) {
      break
    }
    page++
  }

  return allRows
}

// Map tool to the result types it produces (first = primary, shown by default)
const toolResultMap: Record<string, string[]> = {
  subfinder: ['subdomains'], crtsh: ['subdomains'], amass: ['subdomains'], puredns: ['subdomains'],
  nmap: ['ports'], shodan: ['ports'], censys: ['ports'],
  httpx: ['technologies'], waf_detect: ['classifications'], ssl_analyze: ['classifications'], classify: ['classifications'],
  katana: ['urls'], ffuf: ['urls'], feroxbuster: ['urls'], gowitness: ['screenshots'], cmseek: ['technologies'],
  paramspider: ['parameters'], jsluice: ['urls', 'secrets'], secretfinder: ['secrets'],
  'static-analysis': ['urls', 'secrets'],
  'dynamic-browser': ['html_forms', 'urls'],
  bucket_enum: ['cloud_assets'], gitdork: ['urls'], js_secrets: ['secrets'],
  nuclei: ['vulnerabilities'],
  whois: ['whois'], dns: ['dns'], waybackurls: ['historical_urls'], gau: ['historical_urls'],
}

const targetFilterKeyByType: Record<string, keyof TargetFilter> = {
  subdomains: 'subdomain_ids',
  ports: 'port_ids',
  urls: 'url_ids',
}

function primaryResultType(toolName: string): string {
  return (toolResultMap[toolName] || ['subdomains'])[0]
}

function deriveSessionState(steps: ReconStep[]): 'idle' | 'running' | 'reviewing' {
  if (steps.some((s) => s.status === 'running')) return 'running'
  if (steps.some((s) => s.status === 'completed' || s.status === 'failed')) return 'reviewing'
  return 'idle'
}

function mapBackendScanStatus(status: string): ReconStep['status'] {
  if (status === 'running') return 'running'
  if (status === 'completed') return 'completed'
  return 'failed'
}

function dedupe(items: string[]): string[] {
  return [...new Set(items.filter(Boolean))]
}

function idsForResultType(rows: any[], resultType: string): string[] {
  if (!Array.isArray(rows)) return []
  const def = columnDefs[resultType]
  if (!def) return []
  return dedupe(rows.map((r) => def.getId(r)))
}

function hostnameFromURL(raw?: string): string | null {
  if (!raw) return null
  try {
    return new URL(raw).hostname || null
  } catch {
    return null
  }
}

function hostnamesForResultType(rows: any[], resultType: string): string[] {
  if (!Array.isArray(rows)) return []
  if (resultType === 'subdomains') {
    return dedupe(rows.map((r) => String(r.hostname || '').trim()).filter(Boolean))
  }
  if (resultType === 'urls' || resultType === 'historical_urls') {
    return dedupe(rows.map((r) => hostnameFromURL(r.url)).filter(Boolean) as string[])
  }
  if (resultType === 'technologies' || resultType === 'screenshots' || resultType === 'classifications' || resultType === 'parameters' || resultType === 'vulnerabilities') {
    return dedupe(rows.map((r) => hostnameFromURL(r.url)).filter(Boolean) as string[])
  }
  if (resultType === 'secrets') {
    return dedupe(rows.map((r) => hostnameFromURL(r.source_url)).filter(Boolean) as string[])
  }
  if (resultType === 'cloud_assets') {
    return dedupe(rows.map((r) => hostnameFromURL(r.url)).filter(Boolean) as string[])
  }
  return []
}

// descriptorForTool returns the structured descriptor for a tool name.
// Falls back to a synthetic descriptor derived from the legacy accepts /
// produces arrays when the backend hasn't migrated the runner yet — lets
// older deployments keep working during a rolling upgrade.
function descriptorForTool(toolMap: Map<string, ToolRegistryEntry>, name: string): ToolDescriptor | null {
  if (name === WORKSPACE_NODE_TOOL) return workspaceTargetDescriptor()
  const entry = toolMap.get(name)
  if (!entry) return null
  if (entry.descriptor) return entry.descriptor
  return {
    name: entry.name,
    display_name: entry.name,
    phase: entry.phase,
    phase_name: entry.phase_name,
    risk: 'active',
    inputs: entry.accepts.map((t) => ({ type: t, required: t !== 'domain' })),
    outputs: entry.produces.map((t) => ({ type: t })),
    requirements: {},
    execution: 'batch',
  }
}

export function ReconConsolePage() {
  const { workspaceId } = useParams()
  const events = useStore((s) => s.events)
  const {
    state, steps, currentStepIndex, selectedIds, selectedDataType, graph,
    setState, addStep, loadSteps, updateStep, setCurrentStep,
    toggleSelected, selectAll, clearSelection,
    setSelectedDataType, reset,
    addNode, removeNode, connectNodes, disconnectNodes, moveNode, updateNode,
    setEdgeFilter, setNodeOptions,
    setChainRunState, startChain, pauseChain, resumeChain, resetChain,
  } = useReconSession()

  const [resultData, setResultData] = useState<any[]>([])
  const [loadingResults, setLoadingResults] = useState(false)
  const [showAuthModal, setShowAuthModal] = useState(false)
  const [sortKey, setSortKey] = useState<string | null>(null)
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc')
  const [scanLogs, setScanLogs] = useState<Array<{ stream: string; line: string; timestamp?: string }>>([])
  const [toolRegistry, setToolRegistry] = useState<Record<number, ToolRegistryEntry[]>>({})
  const [connectionHint, setConnectionHint] = useState<string | null>(null)
  // Active preset tool overrides — applied to every scan launched from this page.
  const [toolOverrides, setToolOverrides] = useState<Record<string, any>>({})
  const handlePresetChange = useCallback((overrides: Record<string, any>) => {
    setToolOverrides(overrides)
  }, [])
  const prevWorkspaceRef = useRef(workspaceId)
  const nodeStepRef = useRef<Record<string, string>>({})
  const stepNodeRef = useRef<Record<string, string>>({})
  // tagsById is populated for any result type that has filter options in
  // utils/filterRegistry. Edge filters apply as set-intersection between
  // edge.filter values and tagsById[id] for each row — zero-cost lookup at
  // resolve time. Types without registered filters leave it undefined (edge
  // filter badge hidden in the UI).
  const nodeOutputRef = useRef<Record<string, { resultType: string; ids: string[]; hostnames: string[]; tagsById?: Record<string, string[]> }>>({})
  const schedulingRef = useRef(false)
  const processedEventIndexRef = useRef(0)

  const loadResults = useCallback(async (type: string, sort?: string, order?: 'asc' | 'desc', scanJobId?: string) => {
    if (!workspaceId || !fetchMap[type]) return
    setLoadingResults(true)
    try {
      const data = await fetchAllResultPages(workspaceId, type, sort, (order || 'asc').toUpperCase(), scanJobId)
      setResultData(data)
      setSelectedDataType(type)
      if (sort) { setSortKey(sort); setSortDir(order || 'asc') }
      else { setSortKey(defaultSortMap[type] || null); setSortDir('asc') }
      clearSelection()
    } catch (e) {
      console.error('Failed to load results:', e)
      setResultData([])
    }
    setLoadingResults(false)
  }, [workspaceId, clearSelection, setSelectedDataType])

  const loadScanLogs = useCallback(async (scanJobId?: string) => {
    if (!workspaceId || !scanJobId) {
      setScanLogs([])
      return
    }
    try {
      const logs = await api.getScanLogs(workspaceId, scanJobId)
      setScanLogs(Array.isArray(logs) ? logs : [])
    } catch {
      setScanLogs([])
    }
  }, [workspaceId])

  useEffect(() => {
    api.getToolRegistry().then(setToolRegistry).catch(() => setToolRegistry({}))
  }, [])

  const allTools = Object.values(toolRegistry).flat()
  const toolMap = new Map(allTools.map((t) => [t.name, t]))

  // Strict compatibility. Returns 'valid' (edge/node can run), 'unrelated'
  // (edge is allowed but contributes nothing), or 'invalid' (would leave
  // a required input unsatisfied). There is no 'domain-fallback' anymore
  // — tools that need a domain must connect to the Workspace Target node.
  const compatibilityForTools = useCallback((sourceToolName: string, targetToolName: string): EdgeStatus => {
    const sourceDesc = descriptorForTool(toolMap, sourceToolName)
    const targetDesc = descriptorForTool(toolMap, targetToolName)
    if (!sourceDesc || !targetDesc) return 'invalid'
    return validateEdge(sourceDesc, targetDesc).status
  }, [toolMap])

  const getEdgeClass = useCallback((fromNodeId: string, toNodeId: string): EdgeStatus => {
    const fromNode = graph.nodes.find((n) => n.id === fromNodeId)
    const toNode = graph.nodes.find((n) => n.id === toNodeId)
    if (!fromNode || !toNode) return 'invalid'
    return compatibilityForTools(fromNode.toolName, toNode.toolName)
  }, [graph.nodes, compatibilityForTools])

  const getToolCompatibility = useCallback((fromNodeId: string, toToolName: string): EdgeStatus => {
    const fromNode = graph.nodes.find((n) => n.id === fromNodeId)
    if (!fromNode) return 'invalid'
    return compatibilityForTools(fromNode.toolName, toToolName)
  }, [graph.nodes, compatibilityForTools])

  // Aggregate validation per node: a node is runnable when every required
  // input type has at least one parent producing it. Used to disable the
  // Run button and to annotate nodes in the UI.
  const nodeValidations = useMemo(() => {
    const result: Record<string, ReturnType<typeof validateNode>> = {}
    for (const node of graph.nodes) {
      if (node.toolName === WORKSPACE_NODE_TOOL) continue
      const targetDesc = descriptorForTool(toolMap, node.toolName)
      if (!targetDesc) continue
      const parentDescs: ToolDescriptor[] = []
      for (const edge of graph.edges) {
        if (edge.to !== node.id) continue
        const parent = graph.nodes.find((n) => n.id === edge.from)
        if (!parent) continue
        const d = descriptorForTool(toolMap, parent.toolName)
        if (d) parentDescs.push(d)
      }
      result[node.id] = validateNode(targetDesc, parentDescs)
    }
    return result
  }, [graph.nodes, graph.edges, toolMap])

  const chainHasInvalidNodes = useMemo(() =>
    Object.values(nodeValidations).some((v) => v.status === 'invalid'),
    [nodeValidations])

  const incomingByNode = useCallback((nodeId: string) => graph.edges.filter((e) => e.to === nodeId), [graph.edges])
  const outgoingByNode = useCallback((nodeId: string) => graph.edges.filter((e) => e.from === nodeId), [graph.edges])

  const resolveTargetsForNode = useCallback((node: ReconNode): TargetFilter | undefined => {
    const tool = toolMap.get(node.toolName)
    if (!tool) return undefined

    const inboundEdges = incomingByNode(node.id)
    if (inboundEdges.length === 0) return undefined

    const merged: Record<string, string[]> = {}
    const mergedHosts: string[] = []
    for (const edge of inboundEdges) {
      const parentOutput = nodeOutputRef.current[edge.from]
      if (!parentOutput) continue
      const key = targetFilterKeyByType[parentOutput.resultType]
      if (!key || !tool.accepts.includes(parentOutput.resultType)) continue
      // If the edge has a filter set (e.g. ["endpoint"] for URLs or
      // ["critical"] for secrets), pass only IDs whose tags intersect the
      // filter values. tagsById is populated at scan-complete time for any
      // result type registered in utils/filterRegistry.
      let ids = parentOutput.ids
      if (edge.filter && edge.filter.length > 0 && parentOutput.tagsById) {
        const allow = new Set<string>(edge.filter)
        ids = ids.filter((id) => (parentOutput.tagsById![id] || []).some((t) => allow.has(t)))
      }
      if (!merged[key]) merged[key] = []
      merged[key].push(...ids)
      mergedHosts.push(...parentOutput.hostnames)
    }
    // Host bridge allows chaining outputs that carry host context into tools
    // that accept subdomains, even when result type is different.
    if (tool.accepts.includes('subdomains')) {
      for (const edge of inboundEdges) {
        const parentOutput = nodeOutputRef.current[edge.from]
        if (!parentOutput) continue
        mergedHosts.push(...parentOutput.hostnames)
      }
    }

    const cleaned: TargetFilter = {}
    for (const [key, values] of Object.entries(merged)) {
      const unique = dedupe(values)
      if (unique.length > 0) {
        ;(cleaned as any)[key] = unique
      }
    }
    const uniqueHosts = dedupe(mergedHosts)
    if (uniqueHosts.length > 0) {
      cleaned.hostnames = uniqueHosts
    }
    return Object.keys(cleaned).length > 0 ? cleaned : undefined
  }, [incomingByNode, toolMap])

  const launchNode = useCallback(async (node: ReconNode) => {
    if (!workspaceId || node.status === 'running' || node.status === 'completed' || node.status === 'failed') return
    if (steps.some((s) => s.status === 'running' && s.toolName === node.toolName)) return

    const targets = resolveTargetsForNode(node)
    const targetCount = targets
      ? dedupe([
        ...(targets.subdomain_ids || []),
        ...(targets.port_ids || []),
        ...(targets.url_ids || []),
        ...(targets.hostnames || []),
      ]).length
      : undefined
    const resultType = primaryResultType(node.toolName)

    const stepId = `step-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`
    addStep({
      id: stepId,
      toolName: node.toolName,
      phaseName: '',
      status: 'running',
      resultCount: 0,
      resultType,
      timestamp: new Date().toISOString(),
      targetCount,
    })
    nodeStepRef.current[node.id] = stepId
    stepNodeRef.current[stepId] = node.id
    updateNode(node.id, { status: 'running', resultType, targetCount })
    setState('running')

    // Merge preset-wide overrides with this node's own options. Node options
    // win on key collision — the user edited them explicitly for this node.
    const mergedOverrides: Record<string, any> = { ...toolOverrides }
    if (node.options && Object.keys(node.options).length > 0) {
      mergedOverrides[node.toolName] = {
        ...(mergedOverrides[node.toolName] || {}),
        ...node.options,
      }
    }

    try {
      await api.startScan(workspaceId, {
        tool: node.toolName,
        ...(targets ? { targets } : {}),
        ...(Object.keys(mergedOverrides).length > 0 ? { tool_overrides: mergedOverrides } : {}),
      })
    } catch {
      updateStep(stepId, { status: 'failed' })
      updateNode(node.id, { status: 'failed' })
    }
  }, [workspaceId, steps, resolveTargetsForNode, addStep, updateNode, setState, updateStep, toolOverrides])

  const scheduleGraph = useCallback(() => {
    if (graph.runState !== 'running' || schedulingRef.current) return
    schedulingRef.current = true
    try {
      for (const node of graph.nodes) {
        if (node.status !== 'pending') continue
        // Workspace Target is a virtual source — it doesn't launch a scan,
        // it just provides the workspace domain. Mark it completed so children
        // downstream stop seeing a "pending parent" and proceed.
        if (node.toolName === WORKSPACE_NODE_TOOL) {
          updateNode(node.id, { status: 'completed', resultCount: 1, resultType: 'domain' })
          continue
        }
        const inboundEdges = incomingByNode(node.id)
        if (inboundEdges.length === 0) {
          void launchNode(node)
          continue
        }

        const parents = inboundEdges
          .map((e) => graph.nodes.find((n) => n.id === e.from))
          .filter(Boolean) as ReconNode[]

        const hasRunningParent = parents.some((p) => p.status === 'running' || p.status === 'pending')
        if (hasRunningParent) continue

        const hasCompletedParent = parents.some((p) => p.status === 'completed')
        if (!hasCompletedParent) {
          updateNode(node.id, { status: 'blocked' })
          continue
        }
        void launchNode(node)
      }
    } finally {
      schedulingRef.current = false
    }
  }, [graph.runState, graph.nodes, incomingByNode, launchNode, updateNode])

  // Reset when switching workspaces
  useEffect(() => {
    if (prevWorkspaceRef.current !== workspaceId) {
      prevWorkspaceRef.current = workspaceId
      reset()
      setResultData([])
      setScanLogs([])
      nodeStepRef.current = {}
      stepNodeRef.current = {}
      nodeOutputRef.current = {}
      processedEventIndexRef.current = 0
    }
  }, [workspaceId, reset])

  // Reconstruct session timeline from backend (source of truth)
  useEffect(() => {
    if (!workspaceId) return
    let cancelled = false

    api.listScans(workspaceId).then((jobs: any[]) => {
      if (cancelled) return
      if (!jobs || jobs.length === 0) {
        reset()
        setResultData([])
        return
      }
      // Sort oldest first to build timeline in order
      const sorted = [...jobs].sort((a, b) => a.created_at.localeCompare(b.created_at))
      const rebuilt: ReconStep[] = sorted.map((j) => ({
        id: j.id,
        toolName: j.tool_name,
        phaseName: `Phase ${j.phase}`,
        status: j.status === 'completed' ? 'completed' : j.status === 'running' ? 'running' : 'failed',
        resultCount: j.result_count || 0,
        resultType: primaryResultType(j.tool_name),
        timestamp: j.started_at || j.created_at,
        scanJobId: j.id,
      }))
      // Replace all steps (backend is source of truth)
      loadSteps(rebuilt)
      setState(deriveSessionState(rebuilt))
      // Load results for the last completed step
      const lastCompleted = [...rebuilt].reverse().find((s) => s.status === 'completed')
      if (lastCompleted) {
        setLoadingResults(true)
        fetchAllResultPages(
          workspaceId,
          lastCompleted.resultType,
          defaultSortMap[lastCompleted.resultType],
          'ASC',
          lastCompleted.scanJobId
        ).then((rows) => {
          if (cancelled) return
          setResultData(rows)
          setSelectedDataType(lastCompleted.resultType)
          setSortKey(defaultSortMap[lastCompleted.resultType] || null)
          setSortDir('asc')
        }).catch(() => {}).finally(() => setLoadingResults(false))
      }
    }).catch(() => {})

    return () => { cancelled = true }
  }, [workspaceId])

  useWebSocket(workspaceId)

  // Load logs for selected step and poll while running.
  useEffect(() => {
    const selectedStep = currentStepIndex >= 0 ? steps[currentStepIndex] : null
    if (!workspaceId || !selectedStep?.scanJobId) {
      setScanLogs([])
      return
    }

    let cancelled = false
    const fetchLogs = async () => {
      try {
        const logs = await api.getScanLogs(workspaceId, selectedStep.scanJobId!)
        if (cancelled) return
        setScanLogs(Array.isArray(logs) ? logs : [])
      } catch {
        if (!cancelled) setScanLogs([])
      }
    }

    fetchLogs()

    if (selectedStep.status !== 'running') {
      return () => { cancelled = true }
    }

    const timer = setInterval(fetchLogs, 5000)
    return () => {
      cancelled = true
      clearInterval(timer)
    }
  }, [workspaceId, currentStepIndex, steps])

  // Fallback live stream: poll result rows while the selected step is running.
  // This keeps UI updating even when WS result events are unavailable.
  useEffect(() => {
    const selectedStep = currentStepIndex >= 0 ? steps[currentStepIndex] : null
    if (!workspaceId || !selectedStep?.scanJobId || selectedStep.status !== 'running') return

    let cancelled = false
    const pollResults = async () => {
      const type = selectedDataType || selectedStep.resultType
      if (!type || !fetchMap[type]) return
      try {
        const data = await fetchAllResultPages(
          workspaceId,
          type,
          sortKey || defaultSortMap[type],
          sortDir.toUpperCase(),
          selectedStep.scanJobId
        )
        if (!cancelled) {
          setResultData(data)
          setSelectedDataType(type)
        }
      } catch {
        // Keep previous data on transient poll errors.
      }
    }

    pollResults()
    const timer = setInterval(pollResults, 5000)
    return () => {
      cancelled = true
      clearInterval(timer)
    }
  }, [workspaceId, currentStepIndex, steps, selectedDataType, sortKey, sortDir, setSelectedDataType])

  // Keyboard shortcuts
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        clearSelection()
      }
      if ((e.ctrlKey || e.metaKey) && e.key === 'a' && resultData.length > 0) {
        e.preventDefault()
        const def = columnDefs[selectedDataType || 'subdomains']
        if (def) selectAll(resultData.map(def.getId))
      }
    }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [resultData, selectedDataType])

  useEffect(() => {
    scheduleGraph()
  }, [scheduleGraph])

  // Reconcile running steps with backend truth in case WS events are missed.
  useEffect(() => {
    if (!workspaceId) return

    const hasPendingWork =
      steps.some((s) => s.status === 'running') ||
      graph.nodes.some((n) => n.status === 'running' || n.status === 'pending')

    if (!hasPendingWork) return

    let cancelled = false
    const reconcile = async () => {
      try {
        const jobs = await api.listScans(workspaceId)
        if (cancelled || !Array.isArray(jobs)) return

        const jobById = new Map(jobs.map((j: any) => [j.id, j]))

        for (const step of steps) {
          if (step.status !== 'running') continue

          let job: any | undefined = step.scanJobId ? jobById.get(step.scanJobId) : undefined
          if (!job) {
            // Fallback matching when scan.started event was missed.
            job = jobs.find((j: any) => j.tool_name === step.toolName && j.status === 'running')
              || jobs.find((j: any) => j.tool_name === step.toolName)
          }
          if (!job) continue

          if (!step.scanJobId && job.id) {
            updateStep(step.id, { scanJobId: job.id })
            const nodeId = stepNodeRef.current[step.id]
            if (nodeId) updateNode(nodeId, { scanJobId: job.id })
          }

          const mapped = mapBackendScanStatus(job.status)
          if (mapped === 'running') continue

          updateStep(step.id, {
            status: mapped,
            resultCount: typeof job.result_count === 'number' ? job.result_count : step.resultCount,
            scanJobId: job.id || step.scanJobId,
          })

          const nodeId = stepNodeRef.current[step.id]
          if (nodeId) {
            updateNode(nodeId, {
              status: mapped,
              resultCount: typeof job.result_count === 'number' ? job.result_count : undefined,
              scanJobId: job.id || undefined,
            })
          }
        }

        const nextState = deriveSessionState(
          steps.map((s) => {
            if (s.status !== 'running') return s
            const j = (s.scanJobId && jobById.get(s.scanJobId))
              || jobs.find((x: any) => x.tool_name === s.toolName && (x.status === 'running' || x.status === 'completed' || x.status === 'failed' || x.status === 'cancelled'))
            if (!j) return s
            return { ...s, status: mapBackendScanStatus(j.status) }
          })
        )
        setState(nextState)
      } catch {
        // Ignore transient reconcile failures.
      }
    }

    void reconcile()
    const timer = setInterval(reconcile, 4000)
    return () => {
      cancelled = true
      clearInterval(timer)
    }
  }, [workspaceId, steps, graph.nodes, updateStep, updateNode, setState])

  useEffect(() => {
    if (graph.runState !== 'running') return
    const hasRunning = graph.nodes.some((n) => n.status === 'running' || n.status === 'pending')
    if (!hasRunning && graph.nodes.length > 0) {
      setChainRunState('completed')
      setState('reviewing')
    }
  }, [graph.runState, graph.nodes, setChainRunState, setState])

  // Watch for scan events to update timeline.
  // Process ALL new events since last render, not just the last one,
  // to avoid dropping events during WebSocket bursts.
  useEffect(() => {
    if (events.length === 0) {
      processedEventIndexRef.current = 0
      return
    }
    let startIdx = processedEventIndexRef.current
    // Events array is capped at ~201 items (store slices at -200).
    // If our index exceeds the array, reset to only process the newest event.
    if (startIdx >= events.length) {
      startIdx = Math.max(0, events.length - 1)
    }
    const newEvents = events.slice(startIdx)
    processedEventIndexRef.current = events.length

    for (const ev of newEvents) {

    if (ev.type === 'scan.log_line' && ev.scan_job_id) {
      const selectedStep = currentStepIndex >= 0 ? steps[currentStepIndex] : null
      if (selectedStep?.scanJobId === ev.scan_job_id) {
        const data = (ev.data || {}) as any
        if (typeof data.line === 'string' && data.line.length > 0) {
          setScanLogs((prev) => {
            const next = [...prev, {
              stream: data.stream || 'stdout',
              line: data.line,
              timestamp: String(ev.timestamp || ''),
            }]
            return next.length > 600 ? next.slice(next.length - 600) : next
          })
        }
      }
    }

    if (ev.type === 'result.new_url' && ev.scan_job_id) {
      const runningStep = steps.find((s) => s.status === 'running' && s.scanJobId === ev.scan_job_id)
      if (runningStep && (runningStep.resultType === 'urls' || runningStep.resultType === 'historical_urls')) {
        const incoming = ev.data as any
        if (incoming && typeof incoming.url === 'string') {
          setSelectedDataType(runningStep.resultType)
          setResultData((prev) => {
            const exists = prev.some((row: any) =>
              (incoming.id && row.id === incoming.id) || row.url === incoming.url
            )
            if (exists) return prev
            return [...prev, incoming]
          })
        }
      }
    }

    // Capture the real scan_job_id from engine's scan.started event
    if (ev.type === 'scan.started' && ev.tool_name && ev.scan_job_id) {
      const currentStep = steps.find((s) => s.status === 'running' && s.scanJobId === ev.scan_job_id)
        || steps.find((s) => s.status === 'running' && s.toolName === ev.tool_name && !s.scanJobId)
      if (currentStep && currentStep.scanJobId !== ev.scan_job_id) {
        updateStep(currentStep.id, { scanJobId: ev.scan_job_id })
        const nodeId = stepNodeRef.current[currentStep.id]
        if (nodeId) updateNode(nodeId, { scanJobId: ev.scan_job_id })
        loadScanLogs(ev.scan_job_id)
      }
    }

    if (ev.type === 'scan.completed' && ev.tool_name) {
      const currentStep = (ev.scan_job_id
        ? steps.find((s) => s.status === 'running' && s.scanJobId === ev.scan_job_id)
        : undefined) || steps.find((s) => s.status === 'running' && s.toolName === ev.tool_name)
      if (currentStep) {
        const scanJobId = ev.scan_job_id || currentStep.scanJobId
        const resultType = primaryResultType(ev.tool_name)
        updateStep(currentStep.id, {
          status: 'completed',
          resultCount: ev.data?.result_count || 0,
          scanJobId,
        })
        const nodeId = stepNodeRef.current[currentStep.id]
        if (nodeId) {
          // Keep node in 'running' state until we fetch its output data.
          // This prevents scheduleGraph from launching children before
          // nodeOutputRef is populated (race condition fix).
          updateNode(nodeId, {
            resultCount: ev.data?.result_count || 0,
            scanJobId,
            resultType,
          })
          if (workspaceId && scanJobId) {
            fetchAllResultPages(workspaceId, resultType, defaultSortMap[resultType], 'ASC', scanJobId)
              .then((rows) => {
                nodeOutputRef.current[nodeId] = {
                  resultType,
                  ids: idsForResultType(rows, resultType),
                  hostnames: hostnamesForResultType(rows, resultType),
                  tagsById: hasFiltersFor(resultType) ? Object.fromEntries(rows.map((r: any) => [r.id, computeTagsForRow(resultType, r)])) : undefined,
                }
              })
              .catch(() => {
                nodeOutputRef.current[nodeId] = { resultType, ids: [], hostnames: [] }
              })
              .finally(() => {
                // NOW mark node completed — scheduleGraph will find nodeOutputRef ready
                updateNode(nodeId, { status: 'completed' })
              })
          } else {
            nodeOutputRef.current[nodeId] = { resultType, ids: [], hostnames: [] }
            updateNode(nodeId, { status: 'completed' })
          }
        }
        const remaining = steps.filter((s) => s.status === 'running' && s.id !== currentStep.id)
        setState(remaining.length > 0 ? 'running' : 'reviewing')
        loadResults(primaryResultType(ev.tool_name), undefined, undefined, scanJobId)
        loadScanLogs(scanJobId)
      }
    }

    if (ev.type === 'scan.failed' && ev.tool_name) {
      const currentStep = (ev.scan_job_id
        ? steps.find((s) => s.status === 'running' && s.scanJobId === ev.scan_job_id)
        : undefined) || steps.find((s) => s.status === 'running' && s.toolName === ev.tool_name)
      if (currentStep) {
        const scanJobId = ev.scan_job_id || currentStep.scanJobId
        const resultCount = ev.data?.result_count || 0
        const resultType = primaryResultType(ev.tool_name)
        updateStep(currentStep.id, {
          status: 'failed',
          resultCount,
          scanJobId,
        })
        const nodeId = stepNodeRef.current[currentStep.id]
        if (nodeId) {
          updateNode(nodeId, {
            status: 'failed',
            resultCount,
            scanJobId,
            resultType,
          })

          // If the tool produced partial results despite failing (e.g. static-analysis
          // hit some 403s on JS fetches but still extracted endpoints from others),
          // fetch and expose them so downstream chain nodes can still use the output.
          const unblockChildren = () => {
            const children = outgoingByNode(nodeId).map((e) => e.to)
            for (const childId of children) {
              const parentIds = incomingByNode(childId).map((e) => e.from)
              const hasUsableParent = parentIds.some((pid) => {
                const parentNode = graph.nodes.find((n) => n.id === pid)
                if (!parentNode) return false
                if (parentNode.status === 'completed') return true
                // A failed parent with partial results is still "useful" for its children.
                if (parentNode.status === 'failed' && (parentNode.resultCount || 0) > 0) return true
                return false
              })
              if (!hasUsableParent) {
                updateNode(childId, { status: 'blocked' })
              }
            }
          }

          if (resultCount > 0 && workspaceId && scanJobId) {
            fetchAllResultPages(workspaceId, resultType, defaultSortMap[resultType], 'ASC', scanJobId)
              .then((rows) => {
                nodeOutputRef.current[nodeId] = {
                  resultType,
                  ids: idsForResultType(rows, resultType),
                  hostnames: hostnamesForResultType(rows, resultType),
                  tagsById: hasFiltersFor(resultType) ? Object.fromEntries(rows.map((r: any) => [r.id, computeTagsForRow(resultType, r)])) : undefined,
                }
              })
              .catch(() => {
                nodeOutputRef.current[nodeId] = { resultType, ids: [], hostnames: [] }
              })
              .finally(unblockChildren)
          } else {
            nodeOutputRef.current[nodeId] = { resultType, ids: [], hostnames: [] }
            unblockChildren()
          }
        }
        const remaining = steps.filter((s) => s.status === 'running' && s.id !== currentStep.id)
        setState(remaining.length > 0 ? 'running' : 'reviewing')
        loadResults(primaryResultType(ev.tool_name), undefined, undefined, scanJobId)
        loadScanLogs(scanJobId)
      }
    }

    } // end for (const ev of newEvents)
  }, [events, steps, currentStepIndex, loadResults, loadScanLogs, setSelectedDataType, updateStep, updateNode, outgoingByNode, incomingByNode, graph.nodes, workspaceId, setState])

  // Load results when clicking a timeline step — show all results of this type
  const handleSelectStep = useCallback((index: number) => {
    setCurrentStep(index)
    const step = steps[index]
    if (step) {
      loadResults(step.resultType, undefined, undefined, step.scanJobId)
      loadScanLogs(step.scanJobId)
    }
  }, [steps, loadResults, loadScanLogs])

  const handleRunTool = useCallback(async (toolName: string) => {
    if (!workspaceId) return
    // Allow parallel runs, but avoid launching the same tool twice at once.
    if (steps.some((s) => s.status === 'running' && s.toolName === toolName)) return

    const resultType = primaryResultType(toolName)

    // Build targets if we have selections
    let targets: TargetFilter | undefined
    if (selectedIds.size > 0 && selectedDataType) {
      targets = {}
      if (selectedDataType === 'subdomains') {
        targets.subdomain_ids = [...selectedIds]
        const selectedRows = resultData.filter((r: any) => selectedIds.has(r.id))
        targets.hostnames = dedupe(selectedRows.map((r: any) => String(r.hostname || '').trim()).filter(Boolean))
      } else if (selectedDataType === 'ports') {
        targets.port_ids = [...selectedIds]
      } else if (selectedDataType === 'urls') {
        targets.url_ids = [...selectedIds]
        const selectedRows = resultData.filter((r: any) => selectedIds.has(r.id))
        targets.hostnames = dedupe(selectedRows.map((r: any) => hostnameFromURL(r.url)).filter(Boolean) as string[])
      }
    }

    const stepId = `step-${Date.now()}`
    const step: ReconStep = {
      id: stepId,
      toolName,
      phaseName: '',
      status: 'running',
      resultCount: 0,
      resultType,
      timestamp: new Date().toISOString(),
      targetCount: selectedIds.size || undefined,
    }

    addStep(step)
    setState('running')
    if (!steps.some((s) => s.status === 'running')) {
      setResultData([])
      setScanLogs([])
    }

    try {
      await api.startScan(workspaceId, {
        tool: toolName,
        ...(targets ? { targets } : {}),
        ...(Object.keys(toolOverrides).length > 0 ? { tool_overrides: toolOverrides } : {}),
      })
      // scanJobId will be captured from the WebSocket scan.started event
    } catch {
      updateStep(stepId, { status: 'failed' })
      setState('reviewing')
    }
  }, [workspaceId, selectedIds, selectedDataType, steps, addStep, setState, updateStep, toolOverrides])

  const handleAddGraphNode = useCallback((toolName: string, x: number, y: number) => {
    // Workspace Target is a virtual source — only one makes sense per chain.
    // Adding a second would create ambiguous "which domain?" semantics even
    // though both would just produce the same workspace.domain.
    if (toolName === WORKSPACE_NODE_TOOL && graph.nodes.some((n) => n.toolName === WORKSPACE_NODE_TOOL)) {
      setConnectionHint('Ya hay un Workspace Target en el canvas. Solo puede haber uno.')
      return ''
    }
    const nodeId = `node-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`
    addNode({ id: nodeId, toolName, x, y })
    return nodeId
  }, [addNode, graph.nodes])

  const handleConnectGraphNodes = useCallback((from: string, to: string) => {
    if (from === to) return
    const edgeClass = getEdgeClass(from, to)
    if (edgeClass === 'invalid') {
      setConnectionHint('Conexión bloqueada: el destino requiere un input que la fuente no produce.')
      return
    }
    // If the parent is already completed, its outputs are sitting in
    // nodeOutputRef. Ask the user whether to use them as-is or re-run the
    // parent to refresh before the child launches.
    const parent = graph.nodes.find((n) => n.id === from)
    if (parent && parent.status === 'completed') {
      const useExisting = window.confirm(
        `"${parent.toolName}" already has results (${parent.resultCount || 0}).\n\n` +
        `Click OK to reuse them for the new connection.\n` +
        `Click Cancel to re-run "${parent.toolName}" and refresh before the child starts.`
      )
      if (!useExisting) {
        // Reset parent → scheduleGraph will re-launch it, and any child pending
        // will auto-run once the parent completes again.
        updateNode(from, { status: 'pending', resultCount: 0, scanJobId: undefined })
        delete nodeOutputRef.current[from]
      }
    }
    if (edgeClass === 'unrelated') {
      setConnectionHint('Conectado, pero la fuente no produce ningún tipo que el destino consuma — el edge es decorativo.')
    } else {
      setConnectionHint('Conectado: tipos compatibles.')
    }
    connectNodes(from, to)
  }, [connectNodes, getEdgeClass, graph.nodes, updateNode])

  // Re-run: reset the node (and its downstream subtree) back to pending so
  // scheduleGraph picks it up again. Does NOT cascade parents — re-run a
  // specific step without touching the rest of the chain.
  const handleRerunNode = useCallback((nodeId: string) => {
    const resetSubtree = new Set<string>([nodeId])
    // BFS downstream so all dependent children also re-run (otherwise they'd
    // stay "completed" with stale inputs).
    const queue = [nodeId]
    while (queue.length > 0) {
      const id = queue.shift()!
      for (const e of graph.edges) {
        if (e.from === id && !resetSubtree.has(e.to)) {
          resetSubtree.add(e.to)
          queue.push(e.to)
        }
      }
    }
    for (const id of resetSubtree) {
      updateNode(id, { status: 'pending', resultCount: 0, scanJobId: undefined })
      delete nodeOutputRef.current[id]
    }
    setState('running')
  }, [graph.edges, updateNode, setState])

  const handleAddToolAndLink = useCallback((fromNodeId: string, toToolName: string) => {
    const fromNode = graph.nodes.find((n) => n.id === fromNodeId)
    if (!fromNode) return
    const mode = getToolCompatibility(fromNodeId, toToolName)
    if (mode === 'invalid') {
      setConnectionHint('El tool sugerido no acepta el output de la fuente.')
      return
    }
    const nodeId = handleAddGraphNode(toToolName, fromNode.x + 220, fromNode.y + 20)
    handleConnectGraphNodes(fromNodeId, nodeId)
  }, [graph.nodes, getToolCompatibility, handleAddGraphNode, handleConnectGraphNodes])

  const handleStartChain = useCallback(() => {
    if (graph.nodes.length === 0) return
    nodeStepRef.current = {}
    stepNodeRef.current = {}
    nodeOutputRef.current = {}
    startChain()
    setChainRunState('running')
    setState('running')
    setResultData([])
    setScanLogs([])
  }, [graph.nodes.length, startChain, setChainRunState, setState])

  const handlePauseChain = useCallback(() => {
    pauseChain()
    setChainRunState('paused')
  }, [pauseChain, setChainRunState])

  const handleResumeChain = useCallback(() => {
    resumeChain()
    setChainRunState('running')
  }, [resumeChain, setChainRunState])

  const handleResetChain = useCallback(() => {
    nodeStepRef.current = {}
    stepNodeRef.current = {}
    nodeOutputRef.current = {}
    resetChain()
    setChainRunState('idle')
  }, [resetChain, setChainRunState])

  const handleStopRunningJobs = useCallback(async () => {
    if (!workspaceId) return
    pauseChain()
    setChainRunState('paused')

    const runningSteps = steps.filter((s) => s.status === 'running')
    await Promise.allSettled(runningSteps.map(async (step) => {
      if (step.scanJobId) {
        try {
          await api.cancelScan(workspaceId, step.scanJobId)
        } catch {
          // The backend reconcile loop will still correct final state if cancel raced.
        }
      }
      updateStep(step.id, { status: 'failed' })
      const nodeId = stepNodeRef.current[step.id]
      if (nodeId) {
        updateNode(nodeId, { status: 'failed' })
      }
    }))
    setState('reviewing')
  }, [workspaceId, steps, pauseChain, setChainRunState, updateStep, updateNode, setState])

  const colDef = columnDefs[selectedDataType || 'subdomains'] || columnDefs.subdomains
  const selectedStep = currentStepIndex >= 0 ? steps[currentStepIndex] : null
  const activeToolName = selectedStep?.toolName || null
  const runningCount = steps.filter((s) => s.status === 'running').length

  return (
    <div className="animate-fade-in h-[calc(100vh-2rem)] flex flex-col">
      {/* Header */}
      <div className="flex items-center gap-3 mb-4 shrink-0">
        <div className="w-8 h-8 rounded-lg bg-accent/10 border border-accent/20 flex items-center justify-center">
          <Crosshair size={16} className="text-accent" />
        </div>
        <div className="flex-1">
          <h1 className="text-lg font-bold text-heading tracking-tight">Interactive Recon</h1>
          <p className="text-[10px] font-mono text-muted">
            {state === 'idle' && 'Choose a tool to start'}
            {state === 'running' && (
              <span className="text-running">
                <Zap size={10} className="inline animate-pulse mr-1" />
                Running {runningCount} scan{runningCount === 1 ? '' : 's'}...
              </span>
            )}
            {state === 'reviewing' && `${resultData.length} results — select targets for next step`}
          </p>
        </div>
        {workspaceId && (
          <ExportButton workspaceId={workspaceId} />
        )}
        <button
          onClick={handleStopRunningJobs}
          disabled={runningCount === 0}
          className="px-3 py-1.5 rounded border border-failed/30 text-failed text-[10px] font-mono inline-flex items-center gap-1 disabled:opacity-35 disabled:cursor-not-allowed hover:bg-failed/10"
          title="Stop all running jobs"
        >
          <Square size={11} />
          Stop jobs
        </button>
      </div>

      <ChainBuilder
        nodes={graph.nodes}
        edges={graph.edges}
        runState={graph.runState}
        tools={allTools}
        onAddNode={handleAddGraphNode}
        onMoveNode={moveNode}
        onRemoveNode={removeNode}
        onConnectNodes={handleConnectGraphNodes}
        onDisconnectEdge={disconnectNodes}
        onSetEdgeFilter={setEdgeFilter}
        onRerunNode={handleRerunNode}
        parentResultType={(nodeId) => {
          // Prefer the actual runtime type (set when the parent finishes) —
          // that reflects reality. If the parent hasn't run yet, fall back to
          // the primary type declared by the tool registry so the filter badge
          // shows up immediately when the edge is created.
          const live = nodeOutputRef.current[nodeId]?.resultType
          if (live) return live
          const node = graph.nodes.find((n) => n.id === nodeId)
          return node ? primaryResultType(node.toolName) : undefined
        }}
        onStart={handleStartChain}
        onPause={handlePauseChain}
        onResume={handleResumeChain}
        onReset={handleResetChain}
        connectionHint={connectionHint}
        getEdgeClass={getEdgeClass}
        getToolCompatibility={getToolCompatibility}
        onAddToolAndLink={handleAddToolAndLink}
        onPresetChange={handlePresetChange}
        chainHasInvalidNodes={chainHasInvalidNodes}
        nodeValidationReasons={(nodeId) => nodeValidations[nodeId]?.reasons || []}
        descriptorForTool={(toolName) => descriptorForTool(toolMap, toolName)}
        onNodeOptionsChange={setNodeOptions}
      />

      {/* 3-Panel Layout */}
      <div className="flex-1 flex gap-3 min-h-0">
        {/* Left: Timeline */}
        <div className="w-44 shrink-0 bg-surface border border-border rounded-lg overflow-hidden">
          <SessionTimeline
            steps={steps}
            currentStepIndex={currentStepIndex}
            onSelectStep={handleSelectStep}
          />
        </div>

        {/* Center: Results */}
        <div className="flex-1 min-w-0 flex flex-col">
          {/* Result type pills for multi-output tools + Export button */}
          {(() => {
            const types = selectedStep ? (toolResultMap[selectedStep.toolName] || ['subdomains']) : []
            const activeType = selectedDataType || (types[0] ?? 'urls')
            const showPills = types.length > 1
            const showBar = showPills || resultData.length > 0
            if (!showBar) return null
            return (
              <div className="flex items-center gap-1 mb-2 px-1">
                {showPills && types.map((t) => (
                  <button
                    key={t}
                    onClick={() => loadResults(t, undefined, undefined, selectedStep?.scanJobId)}
                    className={`px-2.5 py-1 rounded text-[10px] font-mono transition-all border ${
                      selectedDataType === t
                        ? 'bg-accent/15 border-accent/30 text-accent'
                        : 'bg-surface border-border text-muted hover:text-text hover:border-border'
                    }`}
                  >
                    {t}
                  </button>
                ))}
                <div className="ml-auto">
                  {workspaceId && (
                    <ExportButton
                      workspaceId={workspaceId}
                      type={activeType}
                      scanJobId={selectedStep?.scanJobId}
                      selectedIds={selectedIds.size > 0 ? Array.from(selectedIds) : undefined}
                    />
                  )}
                </div>
              </div>
            )
          })()}
          {state === 'idle' && resultData.length === 0 ? (
            <div className="flex-1 flex items-center justify-center bg-surface border border-dashed border-border rounded-lg">
              <div className="text-center">
                <Crosshair size={40} className="mx-auto text-muted/15 mb-4" />
                <p className="text-sm font-mono text-muted">No results yet</p>
                <p className="text-xs text-muted/50 mt-1">Pick a tool from the right panel to begin</p>
              </div>
            </div>
          ) : (selectedStep?.status === 'running' || (!selectedStep && state === 'running')) && resultData.length === 0 ? (
            <div className="flex-1 flex items-center justify-center bg-surface border border-border rounded-lg">
              <div className="text-center">
                <div className="w-8 h-8 border-2 border-accent border-t-transparent rounded-full animate-spin mx-auto mb-4" />
                <p className="text-sm font-mono text-accent">
                  {selectedStep ? `Running ${selectedStep.toolName}...` : `Running ${runningCount} scan${runningCount === 1 ? '' : 's'}...`}
                </p>
                <p className="text-xs text-muted/50 mt-1">Results stream live as they are discovered</p>
              </div>
            </div>
          ) : (() => {
            // Tool-specific views for tools that need custom rendering
            const toolsWithCustomView = ['waf_detect', 'ssl_analyze', 'classify', 'whois', 'dns']
            if (activeToolName && toolsWithCustomView.includes(activeToolName)) {
              return (
                <ToolResultView
                  toolName={activeToolName}
                  data={resultData}
                  selectedIds={selectedIds}
                  onToggle={toggleSelected}
                />
              )
            }
            if (selectedDataType === 'urls' || selectedDataType === 'historical_urls') {
              return (
                <GroupedURLTable
                  data={resultData}
                  loading={loadingResults}
                  selectedIds={selectedIds}
                  onToggle={toggleSelected}
                  onSelectAll={(ids) => selectAll(ids)}
                  onClearSelection={clearSelection}
                />
              )
            }
            return (
              <SelectableDataTable
                columns={colDef.columns}
                data={resultData}
                loading={loadingResults}
                emptyMessage="No results found"
                selectedIds={selectedIds}
                onToggle={toggleSelected}
                onSelectAll={(ids) => selectAll(ids)}
                onClearSelection={clearSelection}
                getId={colDef.getId}
                sortKey={sortKey}
                sortDir={sortDir}
                onSort={(key, dir) => {
                  const step = currentStepIndex >= 0 ? steps[currentStepIndex] : null
                  if (selectedDataType) loadResults(selectedDataType, key, dir, step?.scanJobId)
                }}
              />
            )
          })()}

          {(scanLogs.length > 0 || state === 'running') && (
            <div className="mt-2 bg-deep border border-border rounded-lg overflow-hidden">
              <div className="px-3 py-1.5 border-b border-border bg-raised/40 flex items-center justify-between">
                <span className="text-[10px] font-mono uppercase tracking-wider text-muted">Logs</span>
                <span className="text-[10px] font-mono text-muted/70">{scanLogs.length} lines</span>
              </div>
              <div className="max-h-36 overflow-y-auto p-2 space-y-0.5">
                {scanLogs.length === 0 ? (
                  <p className="text-[11px] font-mono text-muted/60">Waiting for log lines...</p>
                ) : (
                  scanLogs.map((l, i) => (
                    <div
                      key={`${l.timestamp || 't'}-${i}`}
                      className={`text-[11px] font-mono leading-snug ${l.stream === 'stderr' ? 'text-failed/80' : 'text-text/75'}`}
                    >
                      <span className="text-muted/40 mr-1">{l.stream === 'stderr' ? 'ERR' : 'OUT'}</span>
                      {l.line}
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>

        {/* Right: Actions */}
        <div className="w-60 shrink-0 bg-surface border border-border rounded-lg overflow-hidden">
          <ActionPanel
            selectedDataType={selectedDataType}
            selectedCount={selectedIds.size}
            onRunTool={handleRunTool}
            onSetupAuth={() => setShowAuthModal(true)}
            runningCount={runningCount}
          />
        </div>
      </div>

      {/* Auth Modal */}
      {showAuthModal && workspaceId && (
        <AuthModal
          workspaceId={workspaceId}
          onClose={() => setShowAuthModal(false)}
        />
      )}
    </div>
  )
}

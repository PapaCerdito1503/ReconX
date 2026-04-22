const BASE = '/api/v1'

async function request<T>(path: string, opts?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
  })
  if (!res.ok) {
    const body = await res.json().catch(() => ({ error: res.statusText }))
    throw new Error(body.error || res.statusText)
  }
  if (res.status === 204) return undefined as T
  return res.json()
}

export interface PresetSummary {
  name: string
  display_name: string
  description: string
}

export interface Preset extends PresetSummary {
  tool_overrides: Record<string, any>
}

export const api = {
  // Presets
  listPresets: () => request<PresetSummary[]>('/presets'),
  getPreset: (name: string) => request<Preset>(`/presets/${name}`),

  // Workspaces
  listWorkspaces: () => request<any[]>('/workspaces'),
  createWorkspace: (data: { domain: string; name?: string; description?: string }) =>
    request<any>('/workspaces', { method: 'POST', body: JSON.stringify(data) }),
  getWorkspace: (id: string) => request<any>(`/workspaces/${id}`),
  deleteWorkspace: (id: string) => request<void>(`/workspaces/${id}`, { method: 'DELETE' }),
  getWorkspaceStats: (id: string) => request<any>(`/workspaces/${id}/stats`),

  // Scans
  startScan: (wsId: string, data: { workflow?: string; phases?: number[]; tool?: string; targets?: TargetFilter; tool_overrides?: Record<string, any> }) =>
    request<any>(`/workspaces/${wsId}/scans`, { method: 'POST', body: JSON.stringify(data) }),
  listScans: (wsId: string) => request<any[]>(`/workspaces/${wsId}/scans`),
  cancelScan: (wsId: string, jobId: string) =>
    request<any>(`/workspaces/${wsId}/scans/${jobId}/cancel`, { method: 'POST' }),
  getScanLogs: (wsId: string, jobId: string) => request<any[]>(`/workspaces/${wsId}/scans/${jobId}/logs`),

  // Results
  listSubdomains: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/subdomains${params}`),
  listPorts: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/ports${params}`),
  listTechnologies: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/technologies${params}`),
  listVulnerabilities: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/vulnerabilities${params}`),
  listDNS: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/dns${params}`),
  listWhois: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/whois${params}`),
  listHistoricalURLs: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/historical-urls${params}`),
  listDiscoveredURLs: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/urls${params}`),
  listParameters: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/parameters${params}`),
  listClassifications: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/classifications${params}`),
  listSecrets: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/secrets${params}`),
  listScreenshots: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/screenshots${params}`),
  listCloudAssets: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/cloud-assets${params}`),
  listEndpointSchemas: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/endpoint-schemas${params}`),
  listHTMLForms: (wsId: string, params = '') => request<any>(`/workspaces/${wsId}/html-forms${params}`),

  // Manual inputs — human-in-the-loop data: HTTP requests captured
  // from Burp/cURL, flagged injection points, free-form annotations.
  listManualRequests: (wsId: string) =>
    request<any[]>(`/workspaces/${wsId}/manual-requests`),
  createManualRequest: (wsId: string, data: any) =>
    request<{ id: string }>(`/workspaces/${wsId}/manual-requests`, { method: 'POST', body: JSON.stringify(data) }),
  deleteManualRequest: (wsId: string, reqId: string) =>
    request<void>(`/workspaces/${wsId}/manual-requests/${reqId}`, { method: 'DELETE' }),
  listInjectionPoints: (wsId: string) =>
    request<any[]>(`/workspaces/${wsId}/injection-points`),
  createInjectionPoint: (wsId: string, data: any) =>
    request<{ id: string }>(`/workspaces/${wsId}/injection-points`, { method: 'POST', body: JSON.stringify(data) }),
  deleteInjectionPoint: (wsId: string, ipId: string) =>
    request<void>(`/workspaces/${wsId}/injection-points/${ipId}`, { method: 'DELETE' }),
  listAnnotations: (wsId: string, params = '') =>
    request<any[]>(`/workspaces/${wsId}/annotations${params}`),
  createAnnotation: (wsId: string, data: any) =>
    request<{ id: string }>(`/workspaces/${wsId}/annotations`, { method: 'POST', body: JSON.stringify(data) }),
  deleteAnnotation: (wsId: string, annId: string) =>
    request<void>(`/workspaces/${wsId}/annotations/${annId}`, { method: 'DELETE' }),

  // Auth Credentials
  listAuth: (wsId: string) => request<any[]>(`/workspaces/${wsId}/auth`),
  createAuth: (wsId: string, data: any) =>
    request<any>(`/workspaces/${wsId}/auth`, { method: 'POST', body: JSON.stringify(data) }),
  updateAuth: (wsId: string, credId: string, data: any) =>
    request<any>(`/workspaces/${wsId}/auth/${credId}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteAuth: (wsId: string, credId: string) =>
    request<void>(`/workspaces/${wsId}/auth/${credId}`, { method: 'DELETE' }),
  testAuth: (wsId: string, credId: string) =>
    request<any>(`/workspaces/${wsId}/auth/${credId}/test`, { method: 'POST' }),

  // Workflows
  listWorkflows: () => request<any[]>('/workflows'),
  getWorkflow: (name: string) => request<any>(`/workflows/${name}`),
  duplicateWorkflow: (name: string) =>
    request<any>(`/workflows/${name}/duplicate`, { method: 'POST' }),

  // System
  getConfig: () => request<any>('/config'),
  updateConfig: (data: any) => request<any>('/config', { method: 'PUT', body: JSON.stringify(data) }),
  checkTools: () => request<any[]>('/tools/check'),
  getToolRegistry: () => request<Record<number, ToolRegistryEntry[]>>('/tools/registry'),

  // IP Info
  getIpInfo: () => request<{
    ip: string
    country: string
    country_code: string
    city?: string
    is_proxy: boolean
    is_tor: boolean
  }>('/ip-info'),

  // Mullvad status
  getMullvadStatus: () => request<{
    enabled: boolean
    connected: boolean
    status: string
    country?: string
    city?: string
    ip?: string
    hostname?: string
  }>('/mullvad-status'),

  rotateMullvad: (location: string) => request<{
    enabled: boolean
    connected: boolean
    status: string
    country?: string
    city?: string
    ip?: string
  }>('/mullvad-rotate', { method: 'POST', body: JSON.stringify({ location }) }),
}

export interface TargetFilter {
  subdomain_ids?: string[]
  hostnames?: string[]
  port_ids?: string[]
  url_ids?: string[]
}

export interface InputFilter {
  kinds?: string[]
  alive_only?: boolean
  min_severity?: string
  sources?: string[]
}

export interface InputContract {
  type: string
  required: boolean
  min_count?: number
  filter?: InputFilter
  notes?: string
}

export interface OutputContract {
  type: string
  notes?: string
}

export interface OptionField {
  key: string
  display_name: string
  type: string
  default?: unknown
  min?: number
  max?: number
  enum_values?: string[]
  description?: string
  advanced?: boolean
}

export interface ToolRequirements {
  binary?: string
  requires_internet?: boolean
  requires_auth?: boolean
  wordlists?: string[]
  api_keys?: string[]
}

export interface ToolDescriptor {
  name: string
  display_name: string
  phase: number
  phase_name: string
  risk: 'passive' | 'active' | 'intrusive' | 'offensive'
  inputs: InputContract[]
  outputs: OutputContract[]
  requirements: ToolRequirements
  execution: 'batch' | 'per-target' | 'interactive'
  options_schema?: OptionField[]
}

export interface ToolRegistryEntry {
  name: string
  phase: number
  phase_name: string
  available: boolean
  accepts: string[]
  produces: string[]
  descriptor?: ToolDescriptor
}

import { useState, useEffect, useCallback } from 'react'
import { Settings2, X, RotateCcw, ChevronDown } from 'lucide-react'
import { api, type Preset, type PresetSummary } from '../api/client'

interface Props {
  onPresetChange: (toolOverrides: Record<string, any>) => void
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/** Render a ToolConfig field value as a human-readable string for the editor. */
function fieldToString(value: any): string {
  if (value === null || value === undefined) return ''
  if (Array.isArray(value)) return value.join('\n')
  if (typeof value === 'object') {
    try { return JSON.stringify(value, null, 2) } catch { return String(value) }
  }
  return String(value)
}

/** Parse a textarea back into a value: arrays (one item per line) or a raw value. */
function parseFieldValue(raw: string, originalValue: any): any {
  const trimmed = raw.trim()
  if (trimmed === '') return undefined
  if (Array.isArray(originalValue)) {
    return trimmed.split('\n').map((s) => s.trim()).filter(Boolean)
  }
  if (typeof originalValue === 'number') {
    const n = Number(trimmed)
    return isNaN(n) ? trimmed : n
  }
  if (typeof originalValue === 'boolean') {
    return trimmed === 'true'
  }
  // Try JSON for objects
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try { return JSON.parse(trimmed) } catch {}
  }
  return trimmed
}

/** Top-level ToolConfig fields (non-options). */
const TOP_FIELDS: { key: keyof ToolConfigEdit; label: string; type: 'number' | 'text' }[] = [
  { key: 'threads', label: 'Threads', type: 'number' },
  { key: 'rate_limit', label: 'Rate Limit', type: 'number' },
  { key: 'timeout', label: 'Timeout', type: 'text' },
]

interface ToolConfigEdit {
  threads?: number
  rate_limit?: number
  timeout?: string
  options: Record<string, string> // raw textarea strings, keyed by option name
}

function toolConfigToEdit(tc: any): ToolConfigEdit {
  const opts: Record<string, string> = {}
  if (tc?.options) {
    for (const [k, v] of Object.entries(tc.options)) {
      opts[k] = fieldToString(v)
    }
  }
  return {
    threads: tc?.threads,
    rate_limit: tc?.rate_limit,
    timeout: tc?.timeout,
    options: opts,
  }
}

function editToToolConfig(edit: ToolConfigEdit, original: any): any {
  const result: any = {}
  if (edit.threads !== undefined && edit.threads !== null && String(edit.threads) !== '') {
    result.threads = Number(edit.threads)
  }
  if (edit.rate_limit !== undefined && edit.rate_limit !== null && String(edit.rate_limit) !== '') {
    result.rate_limit = Number(edit.rate_limit)
  }
  if (edit.timeout) result.timeout = edit.timeout

  // Re-parse options
  const parsedOpts: Record<string, any> = {}
  for (const [k, raw] of Object.entries(edit.options)) {
    if (raw.trim() === '') continue
    const originalOption = original?.options?.[k]
    parsedOpts[k] = parseFieldValue(raw, originalOption)
  }
  if (Object.keys(parsedOpts).length > 0) result.options = parsedOpts

  return result
}

// ── Component ─────────────────────────────────────────────────────────────────

export function PresetSelector({ onPresetChange }: Props) {
  const [presetList, setPresetList] = useState<PresetSummary[]>([])
  const [selectedName, setSelectedName] = useState<string>('balanced')
  const [currentPreset, setCurrentPreset] = useState<Preset | null>(null)
  const [modalOpen, setModalOpen] = useState(false)
  // edits: tool name → ToolConfigEdit (live form state inside the modal)
  const [edits, setEdits] = useState<Record<string, ToolConfigEdit>>({})
  // track whether a fetch is in progress
  const [loading, setLoading] = useState(false)

  // Load preset list on mount
  useEffect(() => {
    api.listPresets()
      .then(setPresetList)
      .catch(() => {})
  }, [])

  // Fetch full preset when selection changes
  const selectPreset = useCallback(async (name: string) => {
    setSelectedName(name)
    setLoading(true)
    try {
      const p = await api.getPreset(name)
      setCurrentPreset(p)
      // Initialise edit state from preset tool_overrides
      const initEdits: Record<string, ToolConfigEdit> = {}
      for (const [tool, tc] of Object.entries(p.tool_overrides)) {
        initEdits[tool] = toolConfigToEdit(tc)
      }
      setEdits(initEdits)
      // Immediately propagate to parent (balanced = empty overrides is fine)
      onPresetChange(p.tool_overrides)
    } catch {}
    setLoading(false)
  }, [onPresetChange])

  // Select "balanced" on first load once list arrives
  useEffect(() => {
    if (presetList.length > 0 && !currentPreset) {
      selectPreset('balanced')
    }
  }, [presetList, currentPreset, selectPreset])

  const openModal = () => setModalOpen(true)
  const closeModal = () => setModalOpen(false)

  const resetToDefaults = () => {
    if (!currentPreset) return
    const initEdits: Record<string, ToolConfigEdit> = {}
    for (const [tool, tc] of Object.entries(currentPreset.tool_overrides)) {
      initEdits[tool] = toolConfigToEdit(tc)
    }
    setEdits(initEdits)
  }

  const applyEdits = () => {
    if (!currentPreset) return
    // Build merged tool_overrides from edits
    const merged: Record<string, any> = {}
    for (const [tool, edit] of Object.entries(edits)) {
      const original = currentPreset.tool_overrides[tool]
      const tc = editToToolConfig(edit, original)
      if (Object.keys(tc).length > 0) merged[tool] = tc
    }
    onPresetChange(merged)
    closeModal()
  }

  const updateTopField = (tool: string, field: keyof ToolConfigEdit, value: any) => {
    setEdits((prev) => ({
      ...prev,
      [tool]: { ...prev[tool], [field]: value },
    }))
  }

  const updateOption = (tool: string, optKey: string, raw: string) => {
    setEdits((prev) => ({
      ...prev,
      [tool]: {
        ...prev[tool],
        options: { ...(prev[tool]?.options ?? {}), [optKey]: raw },
      },
    }))
  }

  const isBalanced = selectedName === 'balanced'
  const toolNames = currentPreset ? Object.keys(currentPreset.tool_overrides) : []

  return (
    <>
      {/* ── Inline selector row ───────────────────────────────────────────── */}
      <div className="flex items-center gap-1.5">
        <span className="text-[10px] font-mono text-muted uppercase tracking-wider">Preset</span>
        <div className="relative">
          <select
            value={selectedName}
            onChange={(e) => selectPreset(e.target.value)}
            disabled={loading}
            className="appearance-none pl-2 pr-6 py-0.5 rounded border border-border bg-surface text-[10px] font-mono text-heading hover:border-accent/40 focus:outline-none focus:border-accent/60 cursor-pointer disabled:opacity-50"
          >
            {presetList.map((p) => (
              <option key={p.name} value={p.name}>{p.display_name}</option>
            ))}
          </select>
          <ChevronDown size={10} className="absolute right-1.5 top-1/2 -translate-y-1/2 text-muted pointer-events-none" />
        </div>
        <button
          onClick={openModal}
          disabled={!currentPreset}
          title="Edit preset overrides"
          className="p-1 rounded border border-border hover:border-accent/40 text-muted hover:text-accent disabled:opacity-40 transition"
        >
          <Settings2 size={11} />
        </button>
      </div>

      {/* ── Edit modal ───────────────────────────────────────────────────── */}
      {modalOpen && currentPreset && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm">
          <div className="relative bg-base border border-border rounded-lg shadow-xl w-full max-w-2xl max-h-[85vh] flex flex-col">
            {/* Header */}
            <div className="flex items-center justify-between px-4 py-3 border-b border-border shrink-0">
              <div>
                <h2 className="text-[11px] font-mono font-semibold uppercase tracking-wider text-heading">
                  Edit Preset — {currentPreset.display_name}
                </h2>
                <p className="text-[10px] font-mono text-muted mt-0.5">{currentPreset.description}</p>
              </div>
              <button onClick={closeModal} className="p-1 text-muted hover:text-heading rounded">
                <X size={14} />
              </button>
            </div>

            {/* Body */}
            <div className="overflow-y-auto flex-1 px-4 py-3 space-y-4">
              {isBalanced ? (
                <p className="text-[11px] font-mono text-muted italic text-center py-6">
                  No overrides — runs with each tool's default config.
                  <br />
                  <span className="text-[10px]">Select another preset or add overrides below by switching presets first.</span>
                </p>
              ) : toolNames.length === 0 ? (
                <p className="text-[11px] font-mono text-muted italic text-center py-6">No tool overrides defined for this preset.</p>
              ) : (
                toolNames.map((tool) => {
                  const edit = edits[tool] ?? { options: {} }
                  const originalTC = currentPreset.tool_overrides[tool]
                  const optionKeys = Object.keys(originalTC?.options ?? {})
                  return (
                    <div key={tool} className="border border-border rounded-md overflow-hidden">
                      {/* Tool header */}
                      <div className="px-3 py-1.5 bg-elevated border-b border-border">
                        <span className="text-[10px] font-mono font-semibold text-accent">{tool}</span>
                      </div>
                      <div className="p-3 space-y-2">
                        {/* Top-level fields */}
                        <div className="grid grid-cols-3 gap-2">
                          {TOP_FIELDS.map(({ key, label, type }) => {
                            const hasValue = originalTC?.[key] !== undefined
                            if (!hasValue && key !== 'timeout') {
                              // Show field only if the original preset had it
                              const hasInEdit = edit[key] !== undefined
                              if (!hasInEdit) return null
                            }
                            const val = edit[key as 'threads' | 'rate_limit' | 'timeout']
                            return (
                              <div key={key} className="flex flex-col gap-0.5">
                                <label className="text-[9px] font-mono text-muted uppercase tracking-wider">{label}</label>
                                <input
                                  type={type}
                                  value={val !== undefined ? String(val) : ''}
                                  placeholder={type === 'number' ? '—' : 'default'}
                                  onChange={(e) => updateTopField(tool, key, type === 'number' ? (e.target.value === '' ? undefined : Number(e.target.value)) : e.target.value)}
                                  className="px-2 py-0.5 rounded border border-border bg-surface text-[10px] font-mono text-heading focus:outline-none focus:border-accent/50"
                                />
                              </div>
                            )
                          })}
                        </div>
                        {/* Options */}
                        {optionKeys.length > 0 && (
                          <div className="space-y-2 pt-1">
                            <div className="text-[9px] font-mono text-muted uppercase tracking-wider">Options</div>
                            <div className="grid grid-cols-2 gap-2">
                              {optionKeys.map((optKey) => {
                                const originalVal = originalTC.options[optKey]
                                const isArray = Array.isArray(originalVal)
                                const rawVal = edit.options?.[optKey] ?? fieldToString(originalVal)
                                return (
                                  <div key={optKey} className={`flex flex-col gap-0.5 ${isArray ? 'col-span-2' : ''}`}>
                                    <label className="text-[9px] font-mono text-muted">{optKey}</label>
                                    {isArray ? (
                                      <textarea
                                        rows={Math.min(6, Math.max(2, (rawVal.split('\n').length)))}
                                        value={rawVal}
                                        placeholder="one value per line"
                                        onChange={(e) => updateOption(tool, optKey, e.target.value)}
                                        className="px-2 py-1 rounded border border-border bg-surface text-[10px] font-mono text-heading focus:outline-none focus:border-accent/50 resize-y"
                                      />
                                    ) : (
                                      <input
                                        type={typeof originalVal === 'number' ? 'number' : 'text'}
                                        value={rawVal}
                                        onChange={(e) => updateOption(tool, optKey, e.target.value)}
                                        className="px-2 py-0.5 rounded border border-border bg-surface text-[10px] font-mono text-heading focus:outline-none focus:border-accent/50"
                                      />
                                    )}
                                  </div>
                                )
                              })}
                            </div>
                          </div>
                        )}
                      </div>
                    </div>
                  )
                })
              )}
            </div>

            {/* Footer */}
            <div className="flex items-center justify-between px-4 py-3 border-t border-border shrink-0">
              <button
                onClick={resetToDefaults}
                className="flex items-center gap-1 px-2.5 py-1 rounded border border-border text-muted hover:text-heading text-[10px] font-mono hover:border-medium/30 transition"
              >
                <RotateCcw size={10} /> Reset to preset defaults
              </button>
              <div className="flex items-center gap-2">
                <button
                  onClick={closeModal}
                  className="px-2.5 py-1 rounded border border-border text-muted text-[10px] font-mono hover:border-medium/30 transition"
                >
                  Cancel
                </button>
                <button
                  onClick={applyEdits}
                  className="px-2.5 py-1 rounded bg-accent/15 border border-accent/25 text-accent text-[10px] font-mono hover:bg-accent/25 transition"
                >
                  Apply
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  )
}

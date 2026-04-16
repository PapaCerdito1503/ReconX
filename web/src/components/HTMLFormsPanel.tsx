// Minimal panel for HTML forms captured by the dynamic-browser runner.
// Renders one row per form with page_url, method/action pill, and an
// expandable list of fields (name + type + key validation hints).

import { useState } from 'react'
import { MethodPill, parseMaybeJSON } from './EndpointSchema'

interface FormField {
  name: string
  type: string
  required?: boolean
  pattern?: string
  placeholder?: string
  value?: string
  min_length?: number
  max_length?: number
  options?: string[]
}

interface HTMLFormRow {
  id: string
  page_url: string
  action_url: string
  method: string
  enctype: string
  fields_json: string | FormField[]
  source: string
  created_at: string
}

export function HTMLFormsPanel({ rows }: { rows: HTMLFormRow[] }) {
  if (!rows || rows.length === 0) {
    return (
      <div className="px-3 py-4 text-[11px] font-mono text-muted/70 italic">
        No forms captured. Run dynamic-browser against a target with HTML forms
        (login pages, search bars, signup flows) to populate this view.
      </div>
    )
  }
  return (
    <div className="space-y-2">
      {rows.map((row) => (
        <FormCard key={row.id} row={row} />
      ))}
    </div>
  )
}

function FormCard({ row }: { row: HTMLFormRow }) {
  const [open, setOpen] = useState(false)
  const fields: FormField[] = Array.isArray(row.fields_json)
    ? row.fields_json
    : (parseMaybeJSON(row.fields_json) || [])

  return (
    <div className="bg-deep/40 border border-border/60 rounded text-[11px] font-mono">
      <button
        onClick={() => setOpen((v) => !v)}
        className="w-full px-3 py-2 flex items-center gap-2 hover:bg-raised/30 text-left"
      >
        <MethodPill method={row.method || 'GET'} />
        <span className="text-heading truncate flex-1">{row.action_url || '(empty action)'}</span>
        <span className="text-muted/60 text-[10px] shrink-0">{fields.length} fields</span>
        <span className="text-muted/40 text-[10px] shrink-0">{open ? '▾' : '▸'}</span>
      </button>
      <div className="px-3 pb-1 text-[10px] text-muted truncate">
        on <span className="text-muted/80">{row.page_url}</span>
        {row.enctype && <span className="ml-2 text-muted/60">enctype={row.enctype}</span>}
      </div>
      {open && (
        <div className="px-3 pb-2 pt-1 space-y-1 border-t border-border/40">
          {fields.length === 0 && (
            <div className="text-muted/60 italic">no fields captured</div>
          )}
          {fields.map((f, i) => (
            <FieldRow key={`${f.name}-${i}`} f={f} />
          ))}
        </div>
      )}
    </div>
  )
}

function FieldRow({ f }: { f: FormField }) {
  return (
    <div className="flex items-start gap-2 py-0.5">
      <code className="bg-accent/10 text-accent px-1 rounded shrink-0 min-w-[100px]">{f.name || '(unnamed)'}</code>
      <code className="bg-muted/10 text-muted px-1 rounded shrink-0">{f.type}</code>
      <div className="flex-1 flex flex-wrap gap-1 text-[10px]">
        {f.required && <span className="text-critical">required</span>}
        {f.pattern && <span className="text-medium" title={f.pattern}>pattern</span>}
        {f.min_length ? <span className="text-low">min={f.min_length}</span> : null}
        {f.max_length ? <span className="text-low">max={f.max_length}</span> : null}
        {f.placeholder && <span className="text-muted/60 italic truncate">"{f.placeholder}"</span>}
        {f.value && <span className="text-muted/80 truncate">= {f.value}</span>}
        {f.options && f.options.length > 0 && (
          <span className="text-muted/80">opts: {f.options.join(',')}</span>
        )}
      </div>
    </div>
  )
}

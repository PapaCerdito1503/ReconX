import { useMemo } from 'react'
import type { OptionField, ToolDescriptor } from '../api/client'
import { riskStyle } from '../utils/riskLevel'
import { clsx } from 'clsx'

interface Props {
  descriptor: ToolDescriptor
  values: Record<string, unknown> | undefined
  onChange: (values: Record<string, unknown>) => void
}

// NodeOptionsPanel renders an auto-generated form from a tool's
// OptionsSchema. The shape mirrors ToolDescriptor.options_schema — each
// field becomes one labeled input based on its declared type.
//
// Values are merged on top of the descriptor defaults at display time so
// the form always shows something sensible; the onChange callback fires
// only when the user actually changes a field, so unmodified defaults
// don't pollute the backend tool_overrides map.
export function NodeOptionsPanel({ descriptor, values, onChange }: Props) {
  const schema = descriptor.options_schema || []
  const risk = riskStyle(descriptor.risk)

  // Merge defaults + current values for display.
  const merged = useMemo(() => {
    const out: Record<string, unknown> = {}
    for (const f of schema) {
      if (f.default !== undefined) out[f.key] = f.default
    }
    return { ...out, ...(values || {}) }
  }, [schema, values])

  const setValue = (key: string, value: unknown) => {
    onChange({ ...(values || {}), [key]: value })
  }

  const resetField = (key: string) => {
    if (!values || !(key in values)) return
    const next = { ...values }
    delete next[key]
    onChange(next)
  }

  return (
    <div className="p-2 space-y-2">
      <div className="flex items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="text-[11px] font-mono text-heading truncate">{descriptor.display_name || descriptor.name}</div>
          <div className="text-[9px] font-mono text-muted truncate">{descriptor.phase_name}</div>
        </div>
        {risk && (
          <span
            className={clsx('text-[8px] font-mono uppercase px-1 rounded border', risk.badgeClass)}
            title={risk.tooltip}
          >
            {risk.label}
          </span>
        )}
      </div>

      {/* Required inputs summary — helps the user understand why a chain
          might be blocked without digging into the node ring. */}
      {descriptor.inputs.length > 0 && (
        <div className="text-[9px] font-mono text-muted border-t border-border pt-1">
          <div className="uppercase tracking-wider mb-0.5">Inputs</div>
          {descriptor.inputs.map((input) => (
            <div key={input.type} className="flex items-center gap-1">
              <span className={input.required ? 'text-text' : 'text-muted/70'}>
                {input.type}
              </span>
              {input.required && <span className="text-failed">*</span>}
              {input.filter?.alive_only && (
                <span className="text-medium/80 text-[8px]">[alive]</span>
              )}
            </div>
          ))}
        </div>
      )}

      {schema.length === 0 ? (
        <div className="text-[9px] font-mono text-muted/70 border-t border-border pt-1">
          Esta tool no expone opciones configurables.
        </div>
      ) : (
        <div className="space-y-1.5 border-t border-border pt-1">
          <div className="text-[9px] font-mono text-muted uppercase tracking-wider">Options</div>
          {schema.map((field) => (
            <OptionFieldInput
              key={field.key}
              field={field}
              value={merged[field.key]}
              overridden={!!values && field.key in values}
              onChange={(v) => setValue(field.key, v)}
              onReset={() => resetField(field.key)}
            />
          ))}
        </div>
      )}
    </div>
  )
}

interface FieldProps {
  field: OptionField
  value: unknown
  overridden: boolean
  onChange: (v: unknown) => void
  onReset: () => void
}

// OptionFieldInput renders a single field. The markup is basic on purpose —
// we want a working form now; fancy styling can come later.
function OptionFieldInput({ field, value, overridden, onChange, onReset }: FieldProps) {
  const label = (
    <label className="flex items-center justify-between text-[10px] font-mono text-text">
      <span title={field.description}>
        {field.display_name || field.key}
        {field.advanced && <span className="ml-1 text-muted/60">(advanced)</span>}
      </span>
      {overridden && (
        <button
          onClick={onReset}
          className="text-[9px] text-muted hover:text-accent"
          title="Reset to default"
        >
          reset
        </button>
      )}
    </label>
  )

  const base = 'w-full bg-deep/40 border border-border rounded px-1.5 py-0.5 text-[10px] font-mono text-text focus:outline-none focus:border-accent/50'

  if (field.type === 'bool') {
    return (
      <div>
        {label}
        <input
          type="checkbox"
          checked={!!value}
          onChange={(e) => onChange(e.target.checked)}
          className="accent-accent"
        />
      </div>
    )
  }

  if (field.type === 'enum' && field.enum_values) {
    return (
      <div>
        {label}
        <select className={base} value={String(value ?? '')} onChange={(e) => onChange(e.target.value)}>
          {field.enum_values.map((ev) => (
            <option key={ev} value={ev}>{ev}</option>
          ))}
        </select>
      </div>
    )
  }

  if (field.type === 'int') {
    return (
      <div>
        {label}
        <input
          type="number"
          className={base}
          value={typeof value === 'number' ? value : Number(value) || 0}
          min={field.min}
          max={field.max}
          onChange={(e) => onChange(Number(e.target.value))}
        />
      </div>
    )
  }

  // Fallback: text input for string / duration / anything else.
  return (
    <div>
      {label}
      <input
        type="text"
        className={base}
        value={String(value ?? '')}
        placeholder={field.description}
        onChange={(e) => onChange(e.target.value)}
      />
    </div>
  )
}

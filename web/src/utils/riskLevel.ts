// Risk badges for ToolDescriptor.risk. Colors follow the convention:
//   passive   = low-traffic information gathering → calm blue
//   active    = light probing / DNS / probes      → steady green
//   intrusive = heavy traffic, may trip WAFs      → amber warning
//   offensive = actively attacks the target       → red alarm
//
// Keep this single-source-of-truth so palette, node, and tooltip render
// the same color and label for each risk tier.

export type RiskLevel = 'passive' | 'active' | 'intrusive' | 'offensive'

export interface RiskStyle {
  label: string
  badgeClass: string
  tooltip: string
}

const RISK_STYLES: Record<RiskLevel, RiskStyle> = {
  passive: {
    label: 'passive',
    badgeClass: 'bg-info/15 text-info border-info/30',
    tooltip: 'No envía tráfico al target. Consulta fuentes públicas (WHOIS, CT logs, archivos).',
  },
  active: {
    label: 'active',
    badgeClass: 'bg-completed/15 text-completed border-completed/30',
    tooltip: 'Envía tráfico ligero al target (DNS probes, HTTP GETs). Normalmente no trippea WAFs.',
  },
  intrusive: {
    label: 'intrusive',
    badgeClass: 'bg-medium/15 text-medium border-medium/40',
    tooltip: 'Tráfico pesado: fuzzing, crawls profundos, brute-force. Puede ser detectado por defensas.',
  },
  offensive: {
    label: 'offensive',
    badgeClass: 'bg-failed/15 text-failed border-failed/40',
    tooltip: 'Explota vulnerabilidades o inyecta payloads. Solo en engagements con autorización explícita.',
  },
}

export function riskStyle(level: string | undefined): RiskStyle | null {
  if (!level) return null
  return RISK_STYLES[level as RiskLevel] || null
}

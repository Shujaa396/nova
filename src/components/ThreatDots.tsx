import type { ScanSeverity } from '../types'

const DOT_COLORS = {
  safe: '#1f9d63',
  suspicious: '#d99a00',
  threat: '#d92d20',
} as const

type DotKey = keyof typeof DOT_COLORS

const LABELS: Record<DotKey, string> = {
  safe: 'No indicators found',
  suspicious: 'Unverified or mixed signals',
  threat: 'Dangerous indicators',
}

interface ThreatDotsProps {
  severity: ScanSeverity | null
  loading?: boolean
  title: string
  className?: string
}

/**
 * The three dots are the website's identity: green when the scan found
 * nothing, yellow when the result is unverified or mixed, red when it is
 * dangerous. Only one dot lights at a time.
 */
export function ThreatDots({ severity, loading = false, title, className = '' }: ThreatDotsProps) {
  const active: DotKey | null = loading
    ? null
    : severity === 'safe'
      ? 'safe'
      : severity === 'suspicious' || severity === 'unknown'
        ? 'suspicious'
        : severity === 'threat'
          ? 'threat'
          : null

  const caption = loading ? 'Scanning' : active ? LABELS[active] : 'Not scanned'

  return (
    <div className={`flex flex-wrap items-center gap-x-3 gap-y-2 ${className}`}>
      <span className="nova-mono text-[10.5px] uppercase tracking-[0.08em] text-muted">{title}</span>
      <span className="flex items-center gap-[7px]" role="img" aria-label={`${title}: ${caption}`}>
        {(Object.keys(DOT_COLORS) as DotKey[]).map((key) => {
          const on = active === key
          const color = DOT_COLORS[key]
          return (
            <span
              key={key}
              aria-hidden="true"
              className="h-[9px] w-[9px] rounded-full transition-all duration-300"
              style={{
                border: `1.5px solid ${color}`,
                backgroundColor: on ? color : 'transparent',
                opacity: on ? 1 : active ? 0.2 : 0.4,
                boxShadow: on ? `0 0 0 3px ${color}1f, 0 0 12px ${color}66` : 'none',
              }}
            />
          )
        })}
      </span>
      <span className="nova-mono text-[10.5px] tracking-[0.02em] text-body/70">{caption}</span>
    </div>
  )
}

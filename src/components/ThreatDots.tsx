import type { CSSProperties } from 'react'
import type { ScanSeverity } from '../types'

const DOTS = [
  {
    key: 'safe',
    color: '#1f9d63',
    label: 'Clear',
    caption: 'No threats detected',
  },
  {
    key: 'suspicious',
    color: '#d99a00',
    label: 'Caution',
    caption: 'Suspicious or unverified signals',
  },
  {
    key: 'threat',
    color: '#d92d20',
    label: 'Danger',
    caption: 'High-confidence threat detected',
  },
] as const

type DotKey = (typeof DOTS)[number]['key']

const SIZES = {
  sm: 8,
  md: 13,
  lg: 20,
  xl: 34,
} as const

type DotSize = keyof typeof SIZES

interface ThreatDotsProps {
  severity: ScanSeverity | null
  loading?: boolean
  title?: string
  className?: string
  size?: DotSize
  labels?: boolean
  caption?: boolean
}

/**
 * The three dots are NOVA's whole language: one hollow row means nothing was
 * scanned, one lit dot is the verdict. Size it up for a result, keep it small
 * inside a form.
 */
export function ThreatDots({
  severity,
  loading = false,
  title,
  className = '',
  size = 'sm',
  labels = false,
  caption = true,
}: ThreatDotsProps) {
  const active: DotKey | null = loading
    ? null
    : severity === 'safe'
      ? 'safe'
      : severity === 'suspicious' || severity === 'unknown'
        ? 'suspicious'
        : severity === 'threat'
          ? 'threat'
          : null

  const activeMeta = DOTS.find((dot) => dot.key === active)
  const captionText = loading
    ? 'Scanning'
    : severity === 'unknown'
      ? 'Unverified — could not fully inspect'
      : activeMeta
        ? activeMeta.caption
        : 'Not scanned'
  const core = SIZES[size]
  const ariaLabel = `${title ? `${title}: ` : ''}${captionText}`

  return (
    <div className={`flex flex-wrap items-center gap-x-3 gap-y-2 ${className}`}>
      {title && (
        <span className="nova-mono text-[10px] uppercase tracking-[0.09em] text-muted">{title}</span>
      )}

      <span
        className="nova-dots"
        role="img"
        aria-label={ariaLabel}
        style={{ gap: `${Math.max(2, Math.round(core * 0.36))}px` }}
      >
        {DOTS.map((dot, index) => {
          const on = active === dot.key
          const style = {
            '--dot-color': dot.color,
            '--dot-ring': `${dot.color}4a`,
            '--dot-halo': `${dot.color}24`,
            '--dot-glow': `${dot.color}80`,
            '--dot-size': `${core}px`,
            animationDelay: `${index * 170}ms`,
          } as CSSProperties

          return (
            <span
              key={dot.key}
              className={`nova-dot ${on ? 'is-on' : ''} ${loading ? 'is-scanning' : ''}`}
              style={style}
            >
              <span className="nova-dot__mark">
                <span className="nova-dot__ring" aria-hidden="true" />
                <span className="nova-dot__core" aria-hidden="true" />
              </span>
              {labels && (
                <span className={`nova-dot__label ${on ? 'is-on' : ''}`} aria-hidden="true">
                  {dot.label}
                </span>
              )}
            </span>
          )
        })}
      </span>

      {caption && (
        <span className="nova-mono text-[10px] leading-4 tracking-[0.02em] text-body/70">
          {captionText}
        </span>
      )}
    </div>
  )
}

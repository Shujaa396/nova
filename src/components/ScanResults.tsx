import type { ScanCheckStatus, ScanResult, ScanSeverity } from '../types'
import { ThreatDots } from './ThreatDots'

interface ScanResultsProps {
  result: ScanResult
  onBack: () => void
}

const severityStyles: Record<ScanSeverity, { chip: string; rule: string; label: string }> = {
  safe: {
    chip: 'bg-[#e7f4ed] text-[#166b46]',
    rule: '#1f9d63',
    label: 'Clear',
  },
  suspicious: {
    chip: 'bg-[#fdf3d9] text-[#8a6100]',
    rule: '#d99a00',
    label: 'Caution',
  },
  threat: {
    chip: 'bg-[#fde8e6] text-[#a01f16]',
    rule: '#d92d20',
    label: 'Danger',
  },
  unknown: {
    chip: 'bg-ink/5 text-body/80',
    rule: '#8b9098',
    label: 'Unverified',
  },
}

const checkStyles: Record<ScanCheckStatus, { label: string; className: string }> = {
  ok: { label: 'done', className: 'text-[#1b7a4f]' },
  failed: { label: 'failed', className: 'text-[#c0261a]' },
  unavailable: { label: 'unavailable', className: 'text-[#8a6100]' },
  skipped: { label: 'skipped', className: 'text-muted' },
}

function formatTimestamp(value: string): string {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

export function ScanResults({ result, onBack }: ScanResultsProps) {
  const style = severityStyles[result.severity]
  const engine = result.engine
  const intelUnavailable = engine?.intel?.status === 'unavailable'
  const hash = engine?.hashes?.sha256
  const notable = result.findings.filter(
    (finding) => finding.severity === 'suspicious' || finding.severity === 'threat',
  )
  const notes = result.findings.filter(
    (finding) => finding.severity !== 'suspicious' && finding.severity !== 'threat',
  )

  return (
    <section className="nova-panel overflow-hidden rounded-[26px]">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 border-b border-ink/10 bg-white/50 px-6 py-3 nova-mono text-[10px] uppercase tracking-[0.08em] text-muted">
        <span className="text-hot">Live</span>
        <span aria-hidden="true">·</span>
        <span>{engine?.name ?? 'Nova scan engine'}{engine?.version ? ` v${engine.version}` : ''}</span>
        <span aria-hidden="true">·</span>
        <span>nothing was executed</span>
      </div>

      <div className="p-6 sm:p-8">
        <div className="flex flex-wrap items-center gap-4">
          <ThreatDots severity={result.severity} title="Identity" />
          <span className={`rounded-full px-2.5 py-1 nova-mono text-[10px] uppercase tracking-[0.08em] ${style.chip}`}>
            {style.label}
          </span>
        </div>

        <h2 className="nova-serif mt-5 text-[clamp(26px,3.2vw,38px)] leading-[1.12] tracking-[-0.02em] text-ink">
          {result.verdict}
        </h2>
        <p className="mt-3 max-w-3xl text-[14px] leading-[1.65] text-body/80">{result.summary}</p>

        {intelUnavailable && (
          <p className="mt-4 border-l-2 border-[#d99a00] pl-3 text-[12.5px] leading-5 text-body/70">
            No external reputation provider is configured. The result reflects local analysis only and is not a
            reputation-certified clean verdict.
          </p>
        )}

        {notable.length > 0 && (
          <div className="mt-7 space-y-3">
            {notable.map((finding, index) => (
              <article
                key={`${finding.title}-${index}`}
                className="rounded-2xl border border-ink/10 bg-white/60 p-4"
                style={{
                  borderLeft: `2px solid ${finding.severity === 'threat' ? '#d92d20' : '#d99a00'}`,
                }}
              >
                <h3 className="text-[13px] font-semibold text-ink">{finding.title}</h3>
                <p className="mt-1 text-[13px] leading-[1.6] text-body/75">{finding.explanation}</p>
              </article>
            ))}
          </div>
        )}

        {notes.length > 0 && (
          <div className="mt-6">
            <h3 className="nova-mono text-[10px] uppercase tracking-[0.08em] text-muted">
              Additional observations
            </h3>
            <ul className="mt-2 space-y-1.5">
              {notes.map((finding, index) => (
                <li key={`${finding.title}-${index}`} className="text-[12.5px] leading-[1.55] text-body/65">
                  <span className="text-ink/75">{finding.title}</span> — {finding.explanation}
                </li>
              ))}
            </ul>
          </div>
        )}

        <dl className="mt-7 grid gap-4 border-t border-ink/10 pt-5 text-[13px] sm:grid-cols-2">
          <div>
            <dt className="nova-mono text-[10px] uppercase tracking-[0.08em] text-muted">Source</dt>
            <dd className="mt-1 break-all text-ink">{result.source}</dd>
          </div>
          <div>
            <dt className="nova-mono text-[10px] uppercase tracking-[0.08em] text-muted">Scanned</dt>
            <dd className="mt-1 text-ink">{formatTimestamp(result.timestamp)}</dd>
          </div>
        </dl>

        {hash && (
          <div className="mt-5 rounded-2xl border border-ink/10 bg-white/60 p-4">
            <p className="nova-mono text-[10px] uppercase tracking-[0.08em] text-muted">SHA-256</p>
            <code className="mt-1 block break-all nova-mono text-[11px] leading-5 text-body">{String(hash)}</code>
          </div>
        )}

        {engine?.checks && engine.checks.length > 0 && (
          <div className="mt-7">
            <h3 className="nova-mono text-[10px] uppercase tracking-[0.08em] text-muted">Analysis coverage</h3>
            <ul className="mt-2">
              {engine.checks.map((check) => {
                const tone = checkStyles[check.status]
                return (
                  <li
                    key={check.name}
                    className="flex flex-col gap-1 border-t border-ink/5 py-2 text-[13px] leading-5 first:border-t-0 sm:flex-row sm:items-baseline sm:gap-3"
                  >
                    <span className={`nova-mono w-24 shrink-0 text-[9.5px] uppercase tracking-[0.08em] ${tone.className}`}>
                      {tone.label}
                    </span>
                    <span className="text-ink">
                      {check.name}
                      {check.detail ? <span className="text-body/60"> — {check.detail}</span> : null}
                    </span>
                  </li>
                )
              })}
            </ul>
          </div>
        )}

        <button
          type="button"
          onClick={onBack}
          className="nova-mono mt-8 rounded-full border border-ink/20 px-4 py-2 text-[11px] uppercase tracking-[0.06em] text-body transition hover:border-hot/60 hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-hot/40"
        >
          New scan
        </button>
      </div>
    </section>
  )
}

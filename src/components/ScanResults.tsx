import { useEffect, useRef } from 'react'
import type { ScanCheckStatus, ScanResult, ScanSeverity } from '../types'
import { ThreatDots } from './ThreatDots'

interface ScanResultsProps {
  result: ScanResult
  onBack: () => void
}

const severityStyles: Record<ScanSeverity, { chip: string; label: string }> = {
  safe: { chip: 'bg-[#e7f4ed] text-[#166b46]', label: 'Clear' },
  suspicious: { chip: 'bg-[#fdf3d9] text-[#8a6100]', label: 'Caution' },
  threat: { chip: 'bg-[#fde8e6] text-[#a01f16]', label: 'Danger' },
  unknown: { chip: 'bg-ink/5 text-body/80', label: 'Unverified' },
}

const checkStyles: Record<ScanCheckStatus, { label: string; color: string; className: string }> = {
  ok: { label: 'done', color: '#1f9d63', className: 'text-[#1b7a4f]' },
  failed: { label: 'failed', color: '#d92d20', className: 'text-[#c0261a]' },
  unavailable: { label: 'unavailable', color: '#d99a00', className: 'text-[#8a6100]' },
  skipped: { label: 'skipped', color: '#8b9098', className: 'text-muted' },
}

const layerDotColors: Record<ScanSeverity, { dot: string; label: string }> = {
  safe: { dot: '#1f9d63', label: 'Clear' },
  suspicious: { dot: '#d99a00', label: 'Caution' },
  threat: { dot: '#d92d20', label: 'Danger' },
  unknown: { dot: '#8b9098', label: 'Unverified' },
}

function formatTimestamp(value: string): string {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

function formatAge(ageDays: number): string {
  if (ageDays < 1) return 'Today (< 1 day)'
  if (ageDays < 30) return `${ageDays} day${ageDays === 1 ? '' : 's'}`
  if (ageDays < 365) {
    const months = Math.floor(ageDays / 30)
    return `${months} month${months === 1 ? '' : 's'}`
  }
  const years = Math.floor(ageDays / 365)
  return `${years} year${years === 1 ? '' : 's'}`
}

export function ScanResults({ result, onBack }: ScanResultsProps) {
  const resultHeadingRef = useRef<HTMLHeadingElement>(null)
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
  const checks = engine?.checks ?? []
  const publicAnalysis = engine?.publicAnalysis
  const checksPassed = checks.filter((check) => check.status === 'ok').length
  const layers = engine?.layers ?? []
  const categories = engine?.categories ?? []
  const riskScore = engine?.riskScore
  const domainInfo = engine?.domainInfo
  const unknowns = result.severity === 'unknown'
  const tone = unknowns ? '#8b9098' : result.severity === 'threat' ? '#d92d20' : result.severity === 'suspicious' ? '#d99a00' : '#1f9d63'

  useEffect(() => {
    resultHeadingRef.current?.focus()
  }, [result])

  return (
    <section className="nova-panel overflow-hidden rounded-[28px]" aria-label="Scan result">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 border-b border-ink/10 bg-white/55 px-5 py-3 nova-mono text-[9.5px] uppercase tracking-[0.09em] text-muted sm:px-7">
        <span className="flex items-center gap-1.5 text-hot">
          <span className="h-1.5 w-1.5 rounded-full bg-hot" aria-hidden="true" />
          Result
        </span>
        <span aria-hidden="true">·</span>
        <span>
          {engine?.name ?? 'Nova scan engine'}
          {engine?.version ? ` v${engine.version}` : ''}
        </span>
        <span aria-hidden="true">·</span>
        <span>NOVA never executes uploaded content</span>
        <span className="ml-auto hidden sm:block">made by NOVA</span>
      </div>

      {publicAnalysis && (
        <div className="border-b border-ink/10 bg-white/60 px-4 py-4 sm:px-7">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="nova-mono text-[10px] uppercase tracking-[0.1em] text-ink">
              {publicAnalysis.provider}
            </h3>
            <span className="nova-mono text-[9.5px] uppercase tracking-[0.08em] text-muted">
              {publicAnalysis.status === 'submitted'
                ? 'Submitted publicly'
                : publicAnalysis.status === 'static_only'
                  ? 'Static only'
                  : 'Unavailable'}
            </span>
          </div>
          <p className="mt-2 text-[12.5px] leading-5 text-body/75">{publicAnalysis.detail}</p>
          {publicAnalysis.reportUrl && (
            <a
              href={publicAnalysis.reportUrl}
              target="_blank"
              rel="noreferrer noopener"
              className="mt-3 inline-flex min-h-11 items-center text-[12px] font-medium text-hot underline underline-offset-4 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-hot/40"
            >
              Open public report (JSON)
            </a>
          )}
        </div>
      )}

      <div className="grid lg:grid-cols-[minmax(0,0.82fr)_minmax(0,1.18fr)]">
        <div className="relative border-b border-ink/10 bg-white/35 p-4 sm:p-8 lg:border-b-0 lg:border-r">
          <div
            className="absolute inset-x-0 top-0 h-1"
            style={{ backgroundColor: tone }}
            aria-hidden="true"
          />

          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="nova-mono text-[10px] uppercase tracking-[0.1em] text-muted">Verdict</p>
            <div className="flex items-center gap-2">
              {typeof riskScore === 'number' && (
                <span className="rounded-full bg-ink/[0.06] px-2.5 py-1 nova-mono text-[9.5px] uppercase tracking-[0.08em] text-body/80">
                  Risk {riskScore}/100
                </span>
              )}
              <span
                className={`rounded-full px-2.5 py-1 nova-mono text-[9.5px] uppercase tracking-[0.08em] ${style.chip}`}
              >
                {style.label}
              </span>
            </div>
          </div>

          <div className="mt-6">
            <ThreatDots severity={result.severity} size="xl" labels caption={false} />
          </div>

          <h2
            ref={resultHeadingRef}
            tabIndex={-1}
            className="nova-serif mt-6 scroll-mt-20 text-[clamp(26px,3.2vw,38px)] leading-[1.08] tracking-[-0.025em] text-ink focus:outline-none"
          >
            {result.verdict}
          </h2>
          <p className="mt-3 text-[14px] leading-[1.65] text-body/80">{result.summary}</p>

          {categories.length > 0 && (
            <div className="mt-4 flex flex-wrap gap-1.5">
              {categories.map((cat) => (
                <span
                  key={cat}
                  className="rounded-full border border-ink/10 bg-white/75 px-2.5 py-0.5 nova-mono text-[9.5px] uppercase tracking-[0.07em] text-body/80"
                >
                  {cat}
                </span>
              ))}
            </div>
          )}

          <dl className="mt-6 grid grid-cols-3 gap-3 border-t border-ink/10 pt-5">
            <div>
              <dt className="nova-mono text-[9px] uppercase tracking-[0.09em] text-muted">Indicators</dt>
              <dd className="mt-1 text-[22px] leading-none tracking-[-0.02em] text-ink">{notable.length}</dd>
            </div>
            <div>
              <dt className="nova-mono text-[9px] uppercase tracking-[0.09em] text-muted">Checks</dt>
              <dd className="mt-1 text-[22px] leading-none tracking-[-0.02em] text-ink">
                {checks.length > 0 ? `${checksPassed}/${checks.length}` : '—'}
              </dd>
            </div>
            <div>
              <dt className="nova-mono text-[9px] uppercase tracking-[0.09em] text-muted">
                {domainInfo?.ageDays != null ? 'Domain Age' : 'Mode'}
              </dt>
              <dd className="mt-1 text-[15px] leading-[22px] text-ink">
                {domainInfo?.ageDays != null ? formatAge(domainInfo.ageDays) : 'Static'}
              </dd>
            </div>
          </dl>

          {layers.length > 0 && (
            <div className="mt-6 border-t border-ink/10 pt-5">
              <p className="nova-mono text-[9.5px] uppercase tracking-[0.09em] text-muted">Signal layers</p>
              <ul className="mt-3 space-y-2">
                {layers.map((layer) => {
                  const meta = layerDotColors[layer.status] || layerDotColors.unknown
                  return (
                    <li
                      key={layer.name}
                      className="flex items-center justify-between gap-3 rounded-xl border border-ink/8 bg-white/60 px-3 py-2 text-[12px]"
                    >
                      <div className="flex min-w-0 items-center gap-2.5">
                        <span
                          className="h-2.5 w-2.5 shrink-0 rounded-full"
                          style={{
                            backgroundColor: meta.dot,
                            boxShadow: `0 0 8px ${meta.dot}66`,
                          }}
                          aria-hidden="true"
                        />
                        <span className="font-medium text-ink">{layer.name}</span>
                      </div>
                      <span className="truncate nova-mono text-[10px] text-body/70" title={layer.detail}>
                        {layer.detail || meta.label}
                      </span>
                    </li>
                  )
                })}
              </ul>
            </div>
          )}

          {intelUnavailable && (
            <p className="mt-5 rounded-xl bg-white/70 p-3 text-[12px] leading-5 text-body/80">
              External reputation did not verify this file. Configured reputation providers receive lookup indicators,
              such as file hashes; MalwareAnalyzer receives a sample only when you explicitly opted in above.
            </p>
          )}
        </div>

        <div className="p-4 sm:p-8">
          <div className="flex items-baseline justify-between gap-3">
            <h3 className="nova-mono text-[10px] uppercase tracking-[0.1em] text-muted">What we found</h3>
            <span className="nova-mono text-[9.5px] uppercase tracking-[0.08em] text-muted">
              {notable.length === 0
                ? 'No active indicators'
                : `${notable.length} active indicator${notable.length === 1 ? '' : 's'}`}
            </span>
          </div>

          {notable.length === 0 ? (
            <div className="mt-4 flex items-start gap-3 rounded-2xl border border-[#1f9d63]/20 bg-[#1f9d63]/[0.06] p-4">
              <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full bg-[#1f9d63]" aria-hidden="true" />
              <p className="text-[13px] leading-[1.6] text-body/75">
                Nothing dangerous surfaced in the checks that ran. Treat this as “no indicators found”, not as an
                absolute guarantee.
              </p>
            </div>
          ) : (
            <ol className="mt-4 space-y-2.5">
              {notable.map((finding, index) => {
                const findingTone = finding.severity === 'threat' ? '#d92d20' : '#d99a00'
                return (
                  <li
                    key={`${finding.title}-${index}`}
                    className="rounded-2xl border border-ink/10 bg-white/65 p-4"
                  >
                    <div className="flex items-start gap-3">
                      <span
                        className="mt-1.5 h-2 w-2 shrink-0 rounded-full"
                        style={{ backgroundColor: findingTone }}
                        aria-hidden="true"
                      />
                      <span className="nova-mono text-[9.5px] text-muted">
                        {String(index + 1).padStart(2, '0')}
                      </span>
                      <div className="min-w-0">
                        <h4 className="text-[13px] font-semibold leading-5 text-ink">{finding.title}</h4>
                        <p className="mt-1 text-[12.5px] leading-[1.6] text-body/75">{finding.explanation}</p>
                      </div>
                    </div>
                  </li>
                )
              })}
            </ol>
          )}

          {notes.length > 0 && (
            <details className="group mt-6 border-t border-ink/10">
              <summary className="flex min-h-11 cursor-pointer list-none items-center justify-between gap-3 py-2 nova-mono text-[10px] uppercase tracking-[0.1em] text-body">
                <span>Additional context</span>
                <span className="inline-flex items-center gap-2 text-muted">
                  {notes.length} {notes.length === 1 ? 'note' : 'notes'}
                  <svg className="h-3.5 w-3.5 transition-transform group-open:rotate-180" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                    <path d="m3.5 6 4.5 4 4.5-4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </span>
              </summary>
              <ul className="divide-y divide-ink/5">
                {notes.map((finding, index) => (
                  <li
                    key={`${finding.title}-${index}`}
                    className="py-2 text-[12.5px] leading-[1.55] text-body/65 first:pt-0"
                  >
                    <span className="text-ink/80">{finding.title}</span> — {finding.explanation}
                  </li>
                ))}
              </ul>
            </details>
          )}

          {checks.length > 0 && (
            <details className="group mt-6 border-t border-ink/10">
              <summary className="flex min-h-11 cursor-pointer list-none items-center justify-between gap-3 py-2 nova-mono text-[10px] uppercase tracking-[0.1em] text-body">
                <span>Analysis coverage</span>
                <span className="inline-flex items-center gap-2 text-muted">
                  {checksPassed} of {checks.length} complete
                  <svg className="h-3.5 w-3.5 transition-transform group-open:rotate-180" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                    <path d="m3.5 6 4.5 4 4.5-4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </span>
              </summary>
              <ul>
                {checks.map((check) => {
                  const checkTone = checkStyles[check.status]
                  return (
                    <li
                      key={check.name}
                      className="flex flex-col gap-0.5 border-t border-ink/5 py-2 text-[12.5px] leading-5 first:border-t-0 sm:flex-row sm:items-baseline sm:gap-3"
                    >
                      <span className="flex w-28 shrink-0 items-center gap-1.5 nova-mono text-[9px] uppercase tracking-[0.07em]">
                        <span
                          className="h-1.5 w-1.5 rounded-full"
                          style={{ backgroundColor: checkTone.color }}
                          aria-hidden="true"
                        />
                        <span className={checkTone.className}>{checkTone.label}</span>
                      </span>
                      <span className="text-ink">
                        {check.name}
                        {check.detail ? <span className="text-body/60"> — {check.detail}</span> : null}
                      </span>
                    </li>
                  )
                })}
              </ul>
            </details>
          )}

          <dl className="mt-7 grid gap-4 border-t border-ink/10 pt-5 text-[12.5px] sm:grid-cols-2">
            <div>
              <dt className="nova-mono text-[9px] uppercase tracking-[0.09em] text-muted">Source</dt>
              <dd className="mt-1 break-all text-ink">{result.source}</dd>
            </div>
            <div>
              <dt className="nova-mono text-[9px] uppercase tracking-[0.09em] text-muted">Scanned</dt>
              <dd className="mt-1 text-ink">{formatTimestamp(result.timestamp)}</dd>
            </div>
          </dl>

          {hash && (
            <div className="mt-4 rounded-2xl border border-ink/10 bg-white/60 p-4">
              <p className="nova-mono text-[9px] uppercase tracking-[0.09em] text-muted">SHA-256</p>
              <code className="mt-1 block break-all nova-mono text-[10.5px] leading-5 text-body">
                {String(hash)}
              </code>
            </div>
          )}

          <button
            type="button"
            onClick={onBack}
            className="nova-mono mt-7 inline-flex min-h-11 w-full items-center justify-center rounded-full border border-ink/20 px-4 text-[10.5px] uppercase tracking-[0.07em] text-body transition hover:border-hot/60 hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-hot/40 sm:w-auto"
          >
            Scan another
          </button>
        </div>
      </div>
    </section>
  )
}

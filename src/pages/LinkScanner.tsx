import { useState } from 'react'
import { LoadingState } from '../components/LoadingState'
import { ScanButton } from '../components/ScanButton'
import { ScanResults } from '../components/ScanResults'
import { ThreatDots } from '../components/ThreatDots'
import { errorMessage, scanLink, warmEngine } from '../lib/scanApi'
import type { ScanResult } from '../types'

/**
 * Accepts what people actually type: "google.com", "www.google.com" or a full
 * URL. The scheme is added only when it is missing.
 */
function normalizeLinkInput(value: string): string | null {
  const trimmed = value.trim()
  if (!trimmed) return null

  const withScheme = /^[a-z][a-z0-9+.-]*:/i.test(trimmed) ? trimmed : `https://${trimmed}`
  try {
    const parsed = new URL(withScheme)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null
    const host = parsed.hostname
    const isIpv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(host)
    if (!isIpv4 && !host.includes('.')) return null
    return parsed.href
  } catch {
    return null
  }
}

export function LinkScanner() {
  const [url, setUrl] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState<ScanResult | null>(null)

  async function handleScan(event: React.FormEvent) {
    event.preventDefault()

    if (!url.trim()) {
      setError('Paste a web address to check.')
      return
    }

    if (/\s/.test(url.trim()) || (url.match(/www\./gi) || []).length > 1) {
      setError('That looks like more than one link. Paste one address at a time.')
      return
    }

    const normalized = normalizeLinkInput(url)
    if (!normalized) {
      setError('That does not look like a web address. Try google.com or https://example.com.')
      return
    }

    setError('')
    setResult(null)
    setLoading(true)

    try {
      const report = await scanLink(normalized)
      setResult(report)
    } catch (scanError) {
      setError(errorMessage(scanError))
    } finally {
      setLoading(false)
    }
  }

  return (
    <section className="mx-auto w-full max-w-6xl px-5 pb-20 pt-12 sm:pt-16">
      <div className="grid items-start gap-10 md:grid-cols-[1.05fr_minmax(360px,0.95fr)]">
        <div>
          <p className="nova-mono text-[11px] uppercase tracking-[0.08em] text-body">Link analysis</p>
          <h1 className="nova-serif mt-3 text-[clamp(34px,4.8vw,60px)] leading-[1.04] tracking-[-0.025em] text-ink">
            Check a link.
            <br />
            <em className="text-[#4b5058]">Before you trust it.</em>
          </h1>
        </div>

        <div className="md:pt-1">
          <p className="max-w-md text-[15px] leading-[1.6] text-body">
            Paste any address. Nova retrieves the page, reads its structure and checks the domain — without opening
            it in your browser or running its scripts.
          </p>

          <form className="mt-6" onSubmit={handleScan} noValidate>
            <div className="nova-field flex items-center gap-2 rounded-full py-1.5 pl-5 pr-1.5">
              <input
                id="link-input"
                type="text"
                inputMode="url"
                value={url}
                onChange={(event) => {
                  setUrl(event.target.value)
                  // The previous verdict must never stay under a new address.
                  setResult(null)
                  if (error) setError('')
                }}
                className="h-9 min-w-0 flex-1 bg-transparent text-[15px] text-ink outline-none placeholder:text-muted"
                placeholder="google.com"
                onFocus={warmEngine}
                autoComplete="off"
                spellCheck={false}
                aria-label="Website address"
              />
              <ScanButton type="submit" label="Scan link" loadingLabel="Scanning..." loading={loading} />
            </div>
          </form>

          <ThreatDots
            className="mt-4"
            severity={result?.severity ?? null}
            loading={loading}
            title="Website identity"
          />

          {error && <p className="mt-3 text-[13px] text-[#c0261a]">{error}</p>}

          {loading && (
            <div className="mt-4">
              <LoadingState message="Retrieving the page and reading its signals..." />
            </div>
          )}
        </div>
      </div>

      {result ? (
        <div className="mt-12">
          <ScanResults result={result} onBack={() => setResult(null)} />
        </div>
      ) : (
        <div className="mt-14 grid gap-6 border-t border-ink/10 pt-6 sm:grid-cols-3">
          <div>
            <h2 className="nova-mono text-[10px] uppercase tracking-[0.08em] text-muted">Domain</h2>
            <p className="mt-2 text-[13.5px] leading-[1.6] text-body/75">DNS records, address, redirects and TLS.</p>
          </div>
          <div>
            <h2 className="nova-mono text-[10px] uppercase tracking-[0.08em] text-muted">Page</h2>
            <p className="mt-2 text-[13.5px] leading-[1.6] text-body/75">Forms, frames, links and scripts, read statically.</p>
          </div>
          <div>
            <h2 className="nova-mono text-[10px] uppercase tracking-[0.08em] text-muted">Nothing runs</h2>
            <p className="mt-2 text-[13.5px] leading-[1.6] text-body/75">No page script is executed on this machine.</p>
          </div>
        </div>
      )}
    </section>
  )
}

import type { ScanResult } from '../types'

export class ScanApiError extends Error {
  readonly code: string
  readonly status: number

  constructor(code: string, message: string, status = 0) {
    super(message)
    this.name = 'ScanApiError'
    this.code = code
    this.status = status
  }

  get unavailable(): boolean {
    return this.status === 0 || this.status === 502 || this.status === 503 || this.status === 504
  }

  get userMessage(): string {
    if (this.code === 'SERVICE_UNAVAILABLE') {
      return 'The NOVA scanner service is unreachable. Start it with "npm run server" (or "npm run dev:full"), then try again.'
    }
    if (this.code === 'TIMEOUT') {
      return 'The scan took too long and was stopped. Try again, or use a smaller input.'
    }
    if (this.status === 404 || this.status === 405) {
      return 'This public link is the static NOVA interface only — the analysis engine is not connected here. Run the Node API and set VITE_API_BASE_URL to enable scanning.'
    }
    if (this.code === 'SCANNER_BUSY') {
      return 'The scanner is handling other uploads right now. Please retry in a few seconds.'
    }
    return this.message
  }
}

// Empty by default (same-origin API). Set VITE_API_BASE_URL when the static
// frontend is hosted somewhere the Node scanner API does not run.
const API_BASE = ((import.meta.env.VITE_API_BASE_URL as string | undefined) || '').replace(/\/+$/, '')

const apiPath = (path: string) => `${API_BASE}${path}`

interface ApiErrorPayload {
  error?: { code?: string; message?: string }
}

async function postJson(
  path: string,
  body: BodyInit,
  headers: Record<string, string> | undefined,
  timeoutMs: number,
): Promise<ScanResult> {
  const controller = new AbortController()
  const timer = window.setTimeout(() => controller.abort(), timeoutMs)

  let response: Response
  try {
    response = await fetch(apiPath(path), {
      method: 'POST',
      body,
      headers,
      signal: controller.signal,
    })
  } catch {
    if (controller.signal.aborted) {
      throw new ScanApiError('TIMEOUT', 'The scan did not finish in time.', 0)
    }
    throw new ScanApiError('SERVICE_UNAVAILABLE', 'The scanner service could not be reached.', 0)
  } finally {
    window.clearTimeout(timer)
  }

  let payload: unknown = null
  try {
    payload = await response.json()
  } catch {
    payload = null
  }

  if (!response.ok) {
    const error = (payload as ApiErrorPayload | null)?.error
    throw new ScanApiError(
      error?.code || 'SCAN_FAILED',
      error?.message || `The scanner returned HTTP ${response.status}.`,
      response.status,
    )
  }

  if (!payload || typeof payload !== 'object' || !('severity' in payload)) {
    throw new ScanApiError('INVALID_RESPONSE', 'The scanner returned an unexpected response.', response.status)
  }

  return payload as ScanResult
}

// Managed hosts can idle a free instance down; waking it as soon as the page
// loads means the boot happens while the user is still typing.
let lastWarmAt = 0
let warming: Promise<void> | null = null

export function warmEngine(): void {
  if (warming || Date.now() - lastWarmAt < 4 * 60_000) return
  lastWarmAt = Date.now()
  warming = fetch(apiPath('/api/health'), { cache: 'no-store', keepalive: true })
    .then(() => undefined)
    .catch(() => undefined)
    .finally(() => {
      warming = null
    })
}

export function scanLink(url: string): Promise<ScanResult> {
  return postJson(
    '/api/scan/link',
    JSON.stringify({ url }),
    { 'content-type': 'application/json' },
    90_000,
  )
}

export function scanFile(file: File, publicAnalysisConsent = false): Promise<ScanResult> {
  const form = new FormData()
  form.append('file', file, file.name)
  if (publicAnalysisConsent) form.append('publicAnalysisConsent', 'true')
  return postJson('/api/scan/file', form, undefined, 480_000)
}

export function scanMessage(text: string, screenshot: File | null): Promise<ScanResult> {
  const form = new FormData()
  form.append('message', text)
  if (screenshot) form.append('screenshot', screenshot, screenshot.name)
  return postJson('/api/scan/message', form, undefined, 150_000)
}

export function errorMessage(error: unknown): string {
  if (error instanceof ScanApiError) return error.userMessage
  if (error instanceof Error) return error.message
  return 'The scan could not be completed.'
}

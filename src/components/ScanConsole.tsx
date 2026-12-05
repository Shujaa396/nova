import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { LoadingState } from './LoadingState'
import { ScanButton } from './ScanButton'
import { ScanResults } from './ScanResults'
import { ThreatDots } from './ThreatDots'
import { UploadArea } from './UploadArea'
import { errorMessage, scanFile, scanLink, scanMessage, warmEngine } from '../lib/scanApi'
import { decodeQrImage, QrImageError } from '../lib/qrCode.js'
import type { ScanResult } from '../types'

export type ScanMode = 'link' | 'file' | 'message'

const MAX_FILE_SIZE = 100 * 1024 * 1024
const MAX_PUBLIC_ANALYSIS_SIZE = 32 * 1024 * 1024
const MAX_IMAGE_SIZE = 10 * 1024 * 1024
const allowedExtensions = [
  '.pdf',
  '.doc',
  '.docx',
  '.txt',
  '.zip',
  '.apk',
  '.ipa',
  '.png',
  '.jpg',
  '.jpeg',
  '.exe',
  '.msi',
  '.js',
]

const MODE_LABELS: Record<ScanMode, string> = {
  link: 'URL',
  file: 'File',
  message: 'Message',
}

function TabIcon({ mode }: { mode: ScanMode }) {
  if (mode === 'file') {
    return (
      <svg viewBox="0 0 16 16" fill="none" className="h-3.5 w-3.5" aria-hidden="true">
        <path
          d="M4 1.75h5L12.5 5v9.25H4V1.75Z"
          stroke="currentColor"
          strokeWidth="1.2"
          strokeLinejoin="round"
        />
        <path d="M9 1.75V5h3.5" stroke="currentColor" strokeWidth="1.2" strokeLinejoin="round" />
      </svg>
    )
  }
  if (mode === 'message') {
    return (
      <svg viewBox="0 0 16 16" fill="none" className="h-3.5 w-3.5" aria-hidden="true">
        <path
          d="M2 3.25h12v7.5H7.5L4 13.5v-2.75H2v-7.5Z"
          stroke="currentColor"
          strokeWidth="1.2"
          strokeLinejoin="round"
        />
      </svg>
    )
  }
  return (
    <svg viewBox="0 0 16 16" fill="none" className="h-3.5 w-3.5" aria-hidden="true">
      <path
        d="M6.6 9.4a2.6 2.6 0 0 0 3.7 0l2.1-2.1a2.6 2.6 0 0 0-3.7-3.7L7.4 4.9m1.9 1.8a2.6 2.6 0 0 0-3.7 0L3.5 8.8a2.6 2.6 0 1 0 3.7 3.7l1.3-1.3"
        stroke="currentColor"
        strokeWidth="1.2"
        strokeLinecap="round"
      />
    </svg>
  )
}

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

function hasAllowedExtension(fileName: string): boolean {
  const lowered = fileName.toLowerCase()
  return allowedExtensions.some((ext) => lowered.endsWith(ext))
}

interface PanelProps {
  result: ScanResult | null
  onResult: (result: ScanResult | null) => void
}

function LinkPanel({ result, onResult }: PanelProps) {
  const [url, setUrl] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [qrImage, setQrImage] = useState<File | null>(null)
  const [qrPayload, setQrPayload] = useState<string | null>(null)
  const [decodingQr, setDecodingQr] = useState(false)

  async function handleQrImage(file: File) {
    setQrImage(file)
    setQrPayload(null)
    setError('')
    onResult(null)
    setDecodingQr(true)

    try {
      const payload = await decodeQrImage(file)
      setQrPayload(payload)
      setUrl(payload)
    } catch (decodeError) {
      setQrImage(null)
      setError(
        decodeError instanceof QrImageError
          ? decodeError.message
          : 'The QR image could not be decoded.',
      )
    } finally {
      setDecodingQr(false)
    }
  }

  async function handleScan(event: FormEvent) {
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
    onResult(null)
    setLoading(true)

    try {
      onResult(await scanLink(normalized))
    } catch (scanError) {
      setError(errorMessage(scanError))
    } finally {
      setLoading(false)
    }
  }

  return (
    <>
      <form onSubmit={handleScan} noValidate>
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="nova-field flex h-14 min-w-0 flex-1 items-center gap-3 rounded-2xl px-5 sm:rounded-full">
            <TabIcon mode="link" />
            <label className="sr-only" htmlFor="link-input">
              Website address
            </label>
            <input
              id="link-input"
              type="text"
              inputMode="url"
              disabled={loading || decodingQr}
              value={url}
              onChange={(event) => {
                setUrl(event.target.value)
                setQrImage(null)
                setQrPayload(null)
                onResult(null)
                if (error) setError('')
              }}
              className="h-10 min-w-0 flex-1 bg-transparent text-[16px] text-ink outline-none placeholder:text-muted disabled:opacity-70"
              placeholder="Paste a link or type a domain"
              onFocus={warmEngine}
              autoComplete="off"
              spellCheck={false}
              aria-invalid={Boolean(error)}
              aria-describedby={error ? 'link-error' : undefined}
            />
          </div>
          <ScanButton
            type="submit"
            label="Scan URL"
            loadingLabel="Scanning..."
            loading={loading}
            disabled={decodingQr}
            className="h-14 w-full px-7 sm:w-auto"
          />
        </div>
      </form>

      <div className="mt-4">
        <UploadArea
          id="qr-image-upload"
          label="QR-code image"
          accept=".png,.jpg,.jpeg,.gif,.webp,.bmp"
          hint="PNG, JPG, GIF, WebP or BMP · decoded locally · up to 10 MB"
          buttonLabel="Browse image"
          file={qrImage}
          disabled={loading || decodingQr}
          onFileSelect={handleQrImage}
          onRemove={() => {
            setQrImage(null)
            setQrPayload(null)
            onResult(null)
            setError('')
          }}
        />
      </div>

      {decodingQr && (
        <p className="mt-3 text-[12px] text-body/70" role="status" aria-live="polite">
          Decoding QR image locally…
        </p>
      )}

      {qrPayload !== null && (
        <div className="mt-4 rounded-2xl border border-ink/10 bg-white/55 p-4" role="status" aria-live="polite">
          <p className="nova-mono text-[10px] uppercase tracking-[0.08em] text-muted">
            Decoded QR payload · not opened
          </p>
          <p className="mt-2 break-all text-[14px] text-ink">{qrPayload || '(empty payload)'}</p>
          {!normalizeLinkInput(qrPayload) && (
            <p className="mt-2 text-[12px] leading-5 text-body/75">
              This payload is not a valid web address and cannot be scanned as a link.
            </p>
          )}
        </div>
      )}

      <ThreatDots
        className="mt-4"
        severity={result?.severity ?? null}
        loading={loading}
        title="Verdict"
        size="md"
      />

      {error && (
        <p id="link-error" className="mt-3 text-[13px] text-[#c0261a]" role="alert">
          {error}
        </p>
      )}

      {loading && (
        <div className="mt-4">
          <LoadingState message="Retrieving the page and reading its signals..." />
        </div>
      )}
    </>
  )
}

function FilePanel({ result, onResult }: PanelProps) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [publicAnalysisConsent, setPublicAnalysisConsent] = useState(false)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  function handleFilePick(file: File) {
    setPublicAnalysisConsent(false)
    if (!hasAllowedExtension(file.name)) {
      setError('Unsupported file type. Allowed: PDF, DOC/DOCX, TXT, ZIP, APK, IPA, JPG/PNG, EXE, MSI, JS')
      return
    }

    if (file.size > MAX_FILE_SIZE) {
      setError('File is too large. Maximum size is 100 MB.')
      return
    }

    setError('')
    onResult(null)
    setSelectedFile(file)
  }

  async function runScan() {
    if (!selectedFile) {
      setError('Please upload a file before scanning.')
      return
    }

    setError('')
    onResult(null)
    setLoading(true)

    try {
      onResult(await scanFile(selectedFile, publicAnalysisConsent))
    } catch (scanError) {
      setError(errorMessage(scanError))
    } finally {
      setLoading(false)
    }
  }

  return (
    <>
      <UploadArea
        id="file-upload"
        label="File upload"
        accept={allowedExtensions.join(',')}
        hint="PDF, Office, TXT, ZIP, APK, IPA, JPG/PNG, EXE, MSI, JS · up to 100 MB"
        buttonLabel="Browse files"
        file={selectedFile}
        error={error}
        disabled={loading}
        onFileSelect={handleFilePick}
        onRemove={() => {
          setSelectedFile(null)
          setPublicAnalysisConsent(false)
          onResult(null)
          setError('')
        }}
      />

      <div className="mt-4 rounded-2xl border border-ink/10 bg-white/55 p-4">
        <label className="flex min-h-11 cursor-pointer items-start gap-3 text-[13px] leading-5 text-ink">
          <input
            type="checkbox"
            className="mt-1 h-4 w-4 shrink-0 accent-hot"
            checked={publicAnalysisConsent}
            disabled={!selectedFile || selectedFile.size > MAX_PUBLIC_ANALYSIS_SIZE}
            onChange={(event) => setPublicAnalysisConsent(event.target.checked)}
          />
          <span>
            <span className="block font-medium">Also submit to MalwareAnalyzer for public analysis</span>
            <span className="mt-1 block text-body/75">
              This sends the file to a third party. The sample and report may be publicly visible; do not submit
              private or sensitive files.
            </span>
          </span>
        </label>
        {selectedFile && selectedFile.size > MAX_PUBLIC_ANALYSIS_SIZE ? (
          <p className="mt-2 text-[12px] leading-5 text-body/75" role="note">
            Public submissions without an account are limited to 32 MB. NOVA will scan this file locally only.
          </p>
        ) : selectedFile?.name.toLowerCase().endsWith('.ipa') ? (
          <p className="mt-2 text-[12px] leading-5 text-body/75" role="note">
            iOS apps are not executed by the provider; any external result is static analysis only.
          </p>
        ) : selectedFile?.name.toLowerCase().endsWith('.apk') ? (
          <p className="mt-2 text-[12px] leading-5 text-body/75" role="note">
            Android execution depends on the provider&apos;s available sandbox tier. NOVA never executes the app.
          </p>
        ) : null}
      </div>

      <div className="mt-6 flex flex-wrap items-center justify-between gap-4 border-t border-ink/10 pt-5">
        <ThreatDots
          severity={result?.severity ?? null}
          loading={loading}
          title="Verdict"
          size="md"
        />
        <ScanButton
          label="Scan file"
          loadingLabel="Scanning file..."
          loading={loading}
          onClick={runScan}
          className="w-full sm:w-auto"
        />
      </div>

      {loading && (
        <div className="mt-4">
          <LoadingState message="Hashing the file and inspecting its structure..." />
        </div>
      )}
    </>
  )
}

function MessagePanel({ result, onResult }: PanelProps) {
  const [image, setImage] = useState<File | null>(null)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [previewUrl, setPreviewUrl] = useState<string | null>(null)

  useEffect(() => {
    if (!image) {
      setPreviewUrl(null)
      return
    }

    const objectUrl = URL.createObjectURL(image)
    setPreviewUrl(objectUrl)

    return () => URL.revokeObjectURL(objectUrl)
  }, [image])

  function handleImagePick(file: File) {
    if (!file.type.startsWith('image/')) {
      setError('Please upload an image file for screenshot analysis.')
      return
    }

    if (file.size > MAX_IMAGE_SIZE) {
      setError('Image is too large. Maximum size is 10 MB.')
      return
    }

    setError('')
    onResult(null)
    setImage(file)
  }

  async function analyze() {
    if (!image && message.trim().length === 0) {
      setError('Upload a screenshot or paste a message before analysis.')
      return
    }

    setError('')
    onResult(null)
    setLoading(true)

    try {
      onResult(await scanMessage(message, image))
    } catch (scanError) {
      setError(errorMessage(scanError))
    } finally {
      setLoading(false)
    }
  }

  return (
    <>
      <div className="grid gap-5 md:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)]">
        <UploadArea
          id="screenshot-upload"
          label="Screenshot"
          accept="image/*"
          hint="PNG, JPG, GIF, WebP or BMP · up to 10 MB"
          buttonLabel="Browse screenshot"
          file={image}
          disabled={loading}
          previewUrl={previewUrl}
          onFileSelect={handleImagePick}
          onRemove={() => {
            setImage(null)
            onResult(null)
            setError('')
          }}
        />

        <div className="flex flex-col">
          <label
            htmlFor="message-input"
            className="nova-mono mb-2 block text-[10px] uppercase tracking-[0.09em] text-muted"
          >
            Message text
          </label>
          <textarea
            id="message-input"
            value={message}
            onChange={(event) => {
              setMessage(event.target.value)
              onResult(null)
              if (error) setError('')
            }}
            disabled={loading}
            rows={9}
            className="nova-field min-h-[220px] flex-1 resize-y rounded-2xl px-4 py-3 text-[16px] leading-6 text-ink outline-none placeholder:text-muted"
            placeholder="Paste the message you want to check"
            aria-invalid={Boolean(error)}
            aria-describedby={error ? 'message-error' : undefined}
          />
        </div>
      </div>

      {error && (
        <p id="message-error" className="mt-3 text-[13px] text-[#c0261a]" role="alert">
          {error}
        </p>
      )}

      <div className="mt-6 flex flex-wrap items-center justify-between gap-4 border-t border-ink/10 pt-5">
        <ThreatDots
          severity={result?.severity ?? null}
          loading={loading}
          title="Verdict"
          size="md"
        />
        <ScanButton
          label="Analyze message"
          loadingLabel="Analyzing..."
          loading={loading}
          onClick={analyze}
          className="w-full sm:w-auto"
        />
      </div>

      {loading && (
        <div className="mt-4">
          <LoadingState message="Reading the screenshot and checking the wording and links..." />
        </div>
      )}
    </>
  )
}

export function ScanConsole({ mode }: { mode: ScanMode }) {
  const [result, setResult] = useState<ScanResult | null>(null)

  return (
    <div>
      <div className="nova-panel overflow-hidden rounded-[26px]">
        <div className="flex min-h-12 items-center gap-3 border-b border-ink/10 bg-white/45 px-4 py-2.5 sm:px-5">
          <span className="inline-flex items-center gap-2 nova-mono text-[10px] uppercase tracking-[0.07em] text-body">
            <TabIcon mode={mode} />
            {MODE_LABELS[mode]}
          </span>
          <span className="nova-mono ml-auto inline-flex items-center gap-2 text-[9px] uppercase tracking-[0.08em] text-muted sm:text-[9.5px]">
            <span className="h-1.5 w-1.5 rounded-full bg-hot/70" aria-hidden="true" />
            Static · nothing runs
          </span>
        </div>

        <div className="p-5 sm:p-7">
          {mode === 'link' && <LinkPanel result={result} onResult={setResult} />}
          {mode === 'file' && <FilePanel result={result} onResult={setResult} />}
          {mode === 'message' && <MessagePanel result={result} onResult={setResult} />}
        </div>
      </div>

      {result && (
        <div className="mt-10">
          <ScanResults result={result} onBack={() => setResult(null)} />
        </div>
      )}
    </div>
  )
}

import { useEffect, useState } from 'react'
import { LoadingState } from '../components/LoadingState'
import { MessageAiReview } from '../components/MessageAiReview'
import { ScanButton } from '../components/ScanButton'
import { ScanResults } from '../components/ScanResults'
import { ThreatDots } from '../components/ThreatDots'
import { UploadArea } from '../components/UploadArea'
import { reviewMessageLocally } from '../lib/messageAi'
import { errorMessage, scanMessage } from '../lib/scanApi'
import type { MessageAiReview as MessageAiReviewResult } from '../lib/messageAi'
import type { ScanResult } from '../types'

const MAX_IMAGE_SIZE = 10 * 1024 * 1024

export function ScreenshotMessageScanner() {
  const [image, setImage] = useState<File | null>(null)
  const [previewUrl, setPreviewUrl] = useState<string | null>(null)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState<ScanResult | null>(null)
  const [aiReview, setAiReview] = useState<MessageAiReviewResult | null>(null)
  const [aiProgress, setAiProgress] = useState('')
  const [aiError, setAiError] = useState('')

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
    setResult(null)
    setAiReview(null)
    setAiProgress('')
    setAiError('')
    setImage(file)
  }

  async function analyze() {
    if (!image && message.trim().length === 0) {
      setError('Upload a screenshot or paste a message before analysis.')
      return
    }

    if (!image && message.trim().length > 0 && message.trim().length < 12) {
      setError('Please provide a longer message for meaningful analysis.')
      return
    }

    setError('')
    setResult(null)
    setAiReview(null)
    setAiProgress('')
    setAiError('')
    setLoading(true)

    try {
      const report = await scanMessage(message, image)
      const reviewText = report.engine?.extractedText?.trim() || message.trim()
      if (reviewText) {
        setAiProgress('Loading the public AI model locally...')
        try {
          const review = await reviewMessageLocally(reviewText, setAiProgress)
          setAiReview(review)
        } catch (reviewError) {
          setAiError(reviewError instanceof Error ? reviewError.message : String(reviewError))
        }
      } else {
        setAiError('No readable message text was available for AI review.')
      }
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
          <p className="nova-mono text-[11px] uppercase tracking-[0.08em] text-body">Message analysis</p>
          <h1 className="nova-serif mt-3 text-[clamp(34px,4.8vw,60px)] leading-[1.04] tracking-[-0.025em] text-ink">
            Read it for what it is.
            <br />
            <em className="text-[#4b5058]">Before you reply.</em>
          </h1>
        </div>
        <p className="max-w-md text-[15px] leading-[1.6] text-body md:pt-8">
          Paste a suspicious message or upload a screenshot. Nova reads the text, extracts the links and explains the
          scam signals it finds. The AI second opinion runs in your browser and needs no API key; first use downloads
          about 86 MB of public model files.
        </p>
      </div>

      <div className="nova-panel mt-10 rounded-[26px] p-5 sm:p-7">
        <UploadArea
          id="screenshot-upload"
          label="Screenshot upload"
          accept="image/*"
          hint="PNG, JPG, GIF, WebP or BMP · up to 10 MB"
          buttonLabel="Browse screenshot"
          file={image}
          disabled={loading}
          previewUrl={previewUrl}
          onFileSelect={handleImagePick}
          onRemove={() => {
            setImage(null)
            setResult(null)
            setAiReview(null)
            setAiProgress('')
            setAiError('')
            setError('')
          }}
        />

        <div className="my-6 flex items-center gap-3" aria-hidden="true">
          <span className="h-px flex-1 bg-ink/10" />
          <span className="nova-mono text-[10px] uppercase tracking-[0.1em] text-muted">or</span>
          <span className="h-px flex-1 bg-ink/10" />
        </div>

        <label htmlFor="message-input" className="nova-mono mb-2 block text-[10.5px] uppercase tracking-[0.08em] text-muted">
          Message text
        </label>
        <textarea
          id="message-input"
          value={message}
          onChange={(event) => {
            setMessage(event.target.value)
            setResult(null)
            setAiReview(null)
            setAiProgress('')
            setAiError('')
            if (error) setError('')
          }}
          disabled={loading}
          rows={6}
          className="nova-field w-full rounded-2xl px-4 py-3 text-[14px] leading-6 text-ink outline-none placeholder:text-muted"
          placeholder="Paste a suspicious message here..."
        />

        {error && <p className="mt-3 text-[13px] text-[#c0261a]">{error}</p>}

        <div className="mt-5 flex flex-wrap items-center justify-between gap-4 border-t border-ink/10 pt-5">
          <ThreatDots severity={result?.severity ?? null} loading={loading} title="Message identity" />
          <ScanButton label="Analyze" loadingLabel="Analyzing..." loading={loading} onClick={analyze} />
        </div>

        {loading && (
          <div className="mt-4">
            <LoadingState
              message={aiProgress || 'Reading the screenshot and checking the wording and links...'}
            />
          </div>
        )}
      </div>

      {result && (
        <div className="mt-12">
          <ScanResults
            result={result}
            onBack={() => {
              setResult(null)
              setAiReview(null)
              setAiProgress('')
              setAiError('')
            }}
          />
          <MessageAiReview review={aiReview} progress={aiProgress} error={aiError} />
        </div>
      )}
    </section>
  )
}

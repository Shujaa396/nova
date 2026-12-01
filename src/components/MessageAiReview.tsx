import type { MessageAiReview as MessageAiReviewResult } from '../lib/messageAi'

interface MessageAiReviewProps {
  review: MessageAiReviewResult | null
  progress: string
  error: string
}

export function MessageAiReview({ review, progress, error }: MessageAiReviewProps) {
  const flagged = review?.verdict === 'phishing'
  const score = review ? Math.round(review.phishingScore * 100) : null

  return (
    <section className="nova-panel mt-4 rounded-[22px] p-5 sm:p-6" aria-labelledby="message-ai-title">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="message-ai-title" className="nova-mono text-[11px] uppercase tracking-[0.08em] text-ink">
            AI second opinion
          </h2>
          <p className="mt-1 text-[12px] leading-5 text-body/70">
            Public model · runs in your browser · no AI API key
          </p>
        </div>
        {review && (
          <span
            className={`rounded-full px-3 py-1 nova-mono text-[10px] uppercase tracking-[0.06em] ${
              flagged ? 'bg-[#fdf3d9] text-[#8a6100]' : 'bg-[#e7f4ed] text-[#166b46]'
            }`}
          >
            {flagged ? 'Pattern flagged' : 'No pattern flagged'}
          </span>
        )}
      </div>

      {review && score !== null ? (
        <div className="mt-5">
          <div className="flex items-baseline justify-between gap-3 text-[13px]">
            <span className="text-body/80">Model phishing score</span>
            <span className="nova-mono tabular-nums text-ink">{score}%</span>
          </div>
          <div
            className="mt-2 h-2 overflow-hidden rounded-full bg-ink/10"
            role="meter"
            aria-label="Model phishing score"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={score}
          >
            <div
              className={`h-full rounded-full ${flagged ? 'bg-[#d99a00]' : 'bg-[#1f9d63]'}`}
              style={{ width: `${score}%` }}
            />
          </div>
        </div>
      ) : error ? (
        <p className="mt-4 text-[13px] leading-5 text-[#a01f16]" role="alert">
          AI review could not run: {error} The NOVA scan above is still available.
        </p>
      ) : (
        <p className="mt-4 text-[13px] leading-5 text-body/75" role="status" aria-live="polite">
          {progress || 'Preparing the local AI review...'}
        </p>
      )}

      <p className="mt-4 border-t border-ink/10 pt-3 text-[11.5px] leading-5 text-body/65">
        This English email model reviews only the first 256 tokens. Its score is a second opinion, not proof that a
        message is safe or malicious. Message text is not sent to an AI service; NOVA’s normal scan still uses this
        app’s scanner service.
      </p>
    </section>
  )
}

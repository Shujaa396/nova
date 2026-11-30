import { config } from '../config.js'
import { scanErrors } from './errors.js'

const buckets = new Map()

/**
 * Very small fixed-window limiter. The API is single-process and local, so this
 * is enough to stop accidental scan storms without adding infrastructure.
 */
export function enforceRateLimit(key, limit = config.rateLimit.maxScans) {
  const now = Date.now()
  const windowStart = now - config.rateLimit.windowMs
  const hits = (buckets.get(key) || []).filter((time) => time > windowStart)

  if (hits.length >= limit) {
    const retryAfter = Math.max(1, Math.ceil((hits[0] + config.rateLimit.windowMs - now) / 1000))
    const error = scanErrors.rateLimited(retryAfter)
    error.details = { retryAfter }
    throw error
  }

  hits.push(now)
  buckets.set(key, hits)

  if (buckets.size > 5000) {
    for (const [bucketKey, times] of buckets) {
      if (times.every((time) => time <= windowStart)) buckets.delete(bucketKey)
    }
  }
}

export function resetRateLimits() {
  buckets.clear()
}

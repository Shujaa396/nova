import { config } from '../config.js'

export const SEVERITY_ORDER = { safe: 0, unknown: 1, suspicious: 2, threat: 3 }

const VERDICTS = {
  safe: 'No known threat detected',
  suspicious: 'Suspicious indicators detected',
  threat: 'High-confidence threat detected',
  unknown: 'Unverified — no conclusion reached',
}

export function severityFromScore(score, { suspicious = 4, threat = 8 } = {}) {
  if (score >= threat) return 'threat'
  if (score >= suspicious) return 'suspicious'
  if (score > 0) return 'unknown'
  return 'safe'
}

export function highestSeverity(severities) {
  let highest = 'safe'
  for (const severity of severities) {
    if (!(severity in SEVERITY_ORDER)) continue
    if (SEVERITY_ORDER[severity] > SEVERITY_ORDER[highest]) highest = severity
  }
  return highest
}

export function makeCheck(name, status, detail) {
  return { name, status, detail }
}

export function makeFinding(title, explanation, severity = 'unknown') {
  return { title, explanation, severity }
}

/**
 * Builds the report shape the NOVA frontend renders. Only evidence gathered by
 * the backend is included; nothing here is generated for display purposes.
 */
export function buildReport({
  source,
  severity,
  summary,
  findings = [],
  checks = [],
  intel = null,
  hashes = undefined,
  extractedText = undefined,
  methodology = undefined,
}) {
  const ordered = [...findings].sort(
    (a, b) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0),
  )

  return {
    severity,
    verdict: VERDICTS[severity] || VERDICTS.unknown,
    summary,
    findings: ordered.slice(0, 12),
    timestamp: new Date().toISOString(),
    source,
    mode: 'live',
    engine: {
      name: 'NOVA static analysis engine',
      version: config.version,
      checks: checks.slice(0, 16),
      intel,
      hashes,
      extractedText,
      methodology,
      executedContent: false,
    },
  }
}

/**
 * Threat intelligence can only ever *add* certainty. When no provider is
 * configured the scan stays "unknown" instead of being reported as clean.
 */
export function resolveVerifiedSeverity({ baseSeverity, intel, cleanWhenNoIndicators }) {
  const intelStatus = intel?.status || 'unavailable'
  if (intelStatus === 'malicious') return 'threat'
  if (intelStatus === 'suspicious') {
    return baseSeverity === 'threat' ? 'threat' : 'suspicious'
  }
  if (baseSeverity === 'threat' || baseSeverity === 'suspicious') return baseSeverity

  if (intelStatus === 'clean' && cleanWhenNoIndicators) return 'safe'
  // A completed local inspection with zero indicators is reported as
  // "no known threat detected". It is never presented as reputation-verified.
  if (baseSeverity === 'safe' && cleanWhenNoIndicators) return 'safe'
  return 'unknown'
}

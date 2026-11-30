import { config } from '../config.js'

const VT_BASE = 'https://www.virustotal.com/api/v3'
const GSB_ENDPOINT = 'https://safebrowsing.googleapis.com/v4/threatMatches:find'

function vtUrlId(url) {
  return Buffer.from(url).toString('base64url')
}

function statsToStatus(stats) {
  if (!stats) return { status: 'unknown', detections: 0, total: 0 }
  const malicious = stats.malicious || 0
  const suspicious = stats.suspicious || 0
  const harmless = stats.harmless || 0
  const undetected = stats.undetected || 0
  const total = malicious + suspicious + harmless + undetected + (stats.timeout || 0)
  if (malicious > 0) return { status: 'malicious', detections: malicious + suspicious, total }
  if (suspicious > 0) return { status: 'suspicious', detections: suspicious, total }
  if (harmless > 0) return { status: 'clean', detections: 0, total }
  return { status: 'unknown', detections: 0, total }
}

async function vtRequest(pathname, apiKey) {
  const response = await fetch(`${VT_BASE}${pathname}`, {
    headers: { 'x-apikey': apiKey, accept: 'application/json' },
    signal: AbortSignal.timeout(config.timeouts.threatIntel),
  })
  if (response.status === 404) return { notFound: true }
  if (response.status === 429) return { rateLimited: true }
  if (response.status === 401 || response.status === 403) {
    return { authError: `VirusTotal rejected the API key (HTTP ${response.status}).` }
  }
  if (!response.ok) {
    return { error: `VirusTotal responded with HTTP ${response.status}.` }
  }
  const payload = await response.json()
  return { data: payload.data }
}

async function vtLookupUrl(url, apiKey) {
  const result = await vtRequest(`/urls/${vtUrlId(url)}`, apiKey)
  if (result.notFound) {
    return {
      provider: 'VirusTotal',
      target: 'url',
      status: 'unknown',
      detail: 'VirusTotal has no record of this exact URL.',
      detections: 0,
      total: 0,
    }
  }
  if (result.rateLimited) {
    return { provider: 'VirusTotal', target: 'url', status: 'unavailable', detail: 'VirusTotal rate limit reached (free keys allow 4 lookups/minute).' }
  }
  if (result.authError || result.error) {
    return { provider: 'VirusTotal', target: 'url', status: 'error', detail: result.authError || result.error }
  }
  const attributes = result.data?.attributes || {}
  const mapped = statsToStatus(attributes.last_analysis_stats)
  return {
    provider: 'VirusTotal',
    target: 'url',
    status: mapped.status,
    detections: mapped.detections,
    total: mapped.total,
    detail: `${mapped.detections} of ${mapped.total} engines flagged this URL.`,
    permalink: `https://www.virustotal.com/gui/url/${vtUrlId(url)}`,
    lastAnalysis: attributes.last_analysis_date
      ? new Date(attributes.last_analysis_date * 1000).toISOString()
      : null,
  }
}

async function vtLookupDomain(domain, apiKey) {
  const result = await vtRequest(`/domains/${encodeURIComponent(domain)}`, apiKey)
  if (result.notFound) {
    return { provider: 'VirusTotal', target: 'domain', status: 'unknown', detail: 'No VirusTotal record for this domain.' }
  }
  if (result.rateLimited) {
    return { provider: 'VirusTotal', target: 'domain', status: 'unavailable', detail: 'VirusTotal rate limit reached.' }
  }
  if (result.authError || result.error) {
    return { provider: 'VirusTotal', target: 'domain', status: 'error', detail: result.authError || result.error }
  }
  const attributes = result.data?.attributes || {}
  const mapped = statsToStatus(attributes.last_analysis_stats)
  return {
    provider: 'VirusTotal',
    target: 'domain',
    status: mapped.status,
    detections: mapped.detections,
    total: mapped.total,
    detail: `${mapped.detections} of ${mapped.total} engines flagged this domain.`,
    permalink: `https://www.virustotal.com/gui/domain/${encodeURIComponent(domain)}`,
    reputation: attributes.reputation ?? null,
    registrar: attributes.registrar ?? null,
    creationDate: attributes.creation_date
      ? new Date(attributes.creation_date * 1000).toISOString()
      : null,
  }
}

async function vtLookupHash(sha256, apiKey) {
  const result = await vtRequest(`/files/${sha256}`, apiKey)
  if (result.notFound) {
    return {
      provider: 'VirusTotal',
      target: 'file',
      status: 'unknown',
      detail: 'VirusTotal has no record of this file hash.',
    }
  }
  if (result.rateLimited) {
    return { provider: 'VirusTotal', target: 'file', status: 'unavailable', detail: 'VirusTotal rate limit reached.' }
  }
  if (result.authError || result.error) {
    return { provider: 'VirusTotal', target: 'file', status: 'error', detail: result.authError || result.error }
  }
  const attributes = result.data?.attributes || {}
  const mapped = statsToStatus(attributes.last_analysis_stats)
  return {
    provider: 'VirusTotal',
    target: 'file',
    status: mapped.status,
    detections: mapped.detections,
    total: mapped.total,
    detail: `${mapped.detections} of ${mapped.total} engines flagged this file.`,
    permalink: `https://www.virustotal.com/gui/file/${sha256}`,
    names: (attributes.names || []).slice(0, 5),
    typeDescription: attributes.type_description || null,
    firstSeen: attributes.first_submission_date
      ? new Date(attributes.first_submission_date * 1000).toISOString()
      : null,
  }
}

async function gsbLookup(url, apiKey) {
  const body = {
    client: { clientId: 'nova-scanner', clientVersion: config.version },
    threatInfo: {
      threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
      platformTypes: ['ANY_PLATFORM'],
      threatEntryTypes: ['URL'],
      threatEntries: [{ url }],
    },
  }
  const response = await fetch(`${GSB_ENDPOINT}?key=${encodeURIComponent(apiKey)}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(config.timeouts.threatIntel),
  })
  if (response.status === 400 || response.status === 403) {
    return { provider: 'Google Safe Browsing', target: 'url', status: 'error', detail: `Google Safe Browsing rejected the request (HTTP ${response.status}).` }
  }
  if (response.status === 429) {
    return { provider: 'Google Safe Browsing', target: 'url', status: 'unavailable', detail: 'Google Safe Browsing quota exceeded.' }
  }
  if (!response.ok) {
    return { provider: 'Google Safe Browsing', target: 'url', status: 'error', detail: `Google Safe Browsing responded with HTTP ${response.status}.` }
  }
  const payload = await response.json()
  const matches = payload.matches || []
  if (matches.length === 0) {
    return {
      provider: 'Google Safe Browsing',
      target: 'url',
      status: 'clean',
      detections: 0,
      total: 0,
      detail: 'No Safe Browsing threat list entries matched this URL.',
    }
  }
  const types = [...new Set(matches.map((match) => match.threatType))].join(', ')
  return {
    provider: 'Google Safe Browsing',
    target: 'url',
    status: 'malicious',
    detections: matches.length,
    total: matches.length,
    detail: `Matched Safe Browsing threat list(s): ${types}.`,
  }
}

export function getIntelProviders(overrides = {}) {
  const virusTotalKey = overrides.virusTotalKey ?? config.threatIntel.virusTotalKey
  const gsbKey = overrides.googleSafeBrowsingKey ?? config.threatIntel.googleSafeBrowsingKey

  const providers = []
  if (virusTotalKey) {
    providers.push({
      id: 'virustotal',
      label: 'VirusTotal',
      lookupUrl: (url) => vtLookupUrl(url, virusTotalKey),
      lookupDomain: (domain) => vtLookupDomain(domain, virusTotalKey),
      lookupHash: (hash) => vtLookupHash(hash, virusTotalKey),
    })
  }
  if (gsbKey) {
    providers.push({
      id: 'google-safe-browsing',
      label: 'Google Safe Browsing',
      lookupUrl: (url) => gsbLookup(url, gsbKey),
    })
  }
  return providers
}

export function intelAvailability(overrides = {}) {
  const providers = getIntelProviders(overrides)
  return {
    configured: providers.length > 0,
    providers: providers.map((provider) => provider.label),
    virusTotal: Boolean(overrides.virusTotalKey ?? config.threatIntel.virusTotalKey),
    googleSafeBrowsing: Boolean(overrides.googleSafeBrowsingKey ?? config.threatIntel.googleSafeBrowsingKey),
  }
}

/**
 * Queries every configured provider for the given targets and aggregates the
 * answers. "clean" is only returned when a provider positively cleared the
 * target; silence, rate limits and errors are reported as unavailable.
 */
export async function lookupReputation(targets, { providers = getIntelProviders() } = {}) {
  const results = []
  const sources = providers.map((provider) => ({ name: provider.label, status: 'queried' }))

  if (providers.length === 0) {
    return {
      status: 'unavailable',
      available: false,
      results: [],
      sources: [],
      detail: 'No threat-intelligence provider is configured. NOVA cannot verify this submission against external reputation data.',
    }
  }

  for (const provider of providers) {
    const tasks = []
    for (const url of targets.urls || []) {
      if (provider.lookupUrl) tasks.push(provider.lookupUrl(url))
    }
    for (const domain of targets.domains || []) {
      if (provider.lookupDomain) tasks.push(provider.lookupDomain(domain))
    }
    for (const hash of targets.hashes || []) {
      if (provider.lookupHash) tasks.push(provider.lookupHash(hash))
    }

    const settled = await Promise.allSettled(tasks.map((task) => task.catch((error) => ({
      provider: provider.label,
      target: 'unknown',
      status: 'error',
      detail: error.name === 'TimeoutError' ? `${provider.label} did not respond in time.` : `${provider.label} lookup failed (${error.message}).`,
    }))))

    let providerAnswered = false
    for (const entry of settled) {
      if (entry.status === 'fulfilled') {
        results.push(entry.value)
        if (['clean', 'malicious', 'suspicious'].includes(entry.value.status)) providerAnswered = true
      } else {
        results.push({
          provider: provider.label,
          target: 'unknown',
          status: 'error',
          detail: entry.reason?.message || 'Provider lookup failed.',
        })
      }
    }
    const source = sources.find((item) => item.name === provider.label)
    if (source) {
      source.status = providerAnswered ? 'answered' : 'no-definitive-answer'
    }
  }

  const malicious = results.filter((result) => result.status === 'malicious')
  const suspicious = results.filter((result) => result.status === 'suspicious')
  const clean = results.filter((result) => result.status === 'clean')

  let status = 'unavailable'
  if (malicious.length > 0) status = 'malicious'
  else if (suspicious.length > 0) status = 'suspicious'
  else if (clean.length > 0) status = 'clean'

  const detail =
    status === 'malicious'
      ? `Flagged by ${malicious.map((item) => item.provider).join(', ')}.`
      : status === 'suspicious'
        ? `Marked suspicious by ${suspicious.map((item) => item.provider).join(', ')}.`
        : status === 'clean'
          ? `Cleared by ${clean.map((item) => item.provider).join(', ')}.`
          : 'Configured providers returned no definitive reputation answer (no record, rate limit, or error).'

  return {
    status,
    available: status !== 'unavailable',
    results,
    sources,
    detail,
    configuredProviders: providers.map((provider) => provider.label),
  }
}

export const __testing = { vtUrlId, statsToStatus }

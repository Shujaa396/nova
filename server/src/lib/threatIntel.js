import { isIP } from 'node:net'
import { config } from '../config.js'
import { isReservedTestDomain } from './domain.js'

const VT_BASE = 'https://www.virustotal.com/api/v3'
const GSB_ENDPOINT = 'https://safebrowsing.googleapis.com/v4/threatMatches:find'
const URLHAUS_URL_ENDPOINT = 'https://urlhaus-api.abuse.ch/v1/url/'
const URLHAUS_HOST_ENDPOINT = 'https://urlhaus-api.abuse.ch/v1/host/'
const CF_DOH_STANDARD = 'https://cloudflare-dns.com/dns-query'
const CF_DOH_SECURITY = 'https://security.cloudflare-dns.com/dns-query'
const OPENPHISH_FEED_URL = 'https://openphish.com/feed.txt'
const PHISHING_DATABASE_DOMAIN_FEED_URL =
  'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt'
const RDAP_BASE = 'https://rdap.org/domain'

const OPENPHISH_TTL_MS = 6 * 3600 * 1000
const OPENPHISH_RETRY_BACKOFF_MS = 10 * 60 * 1000
const PHISHING_DATABASE_TTL_MS = 6 * 3600 * 1000
const PHISHING_DATABASE_RETRY_BACKOFF_MS = 10 * 60 * 1000
const PHISHING_DATABASE_MAX_BYTES = 16 * 1024 * 1024
const RDAP_CACHE_TTL_MS = 60 * 60 * 1000

const openPhishCache = {
  urls: new Set(),
  hostsWithPath: new Set(),
  fetchedAt: 0,
  failedAt: 0,
  inflight: null,
}

const phishingDatabaseCache = {
  domains: new Set(),
  fetchedAt: 0,
  failedAt: 0,
  inflight: null,
}

const rdapCache = new Map()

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
  // Require 2+ engines when a large panel scanned, to prevent single-engine VT false positives.
  if (malicious >= 2 || (malicious === 1 && total < 20)) {
    return { status: 'malicious', detections: malicious + suspicious, total }
  }
  if (malicious === 1 || suspicious > 0) {
    return { status: 'suspicious', detections: malicious + suspicious, total }
  }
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

async function urlHausLookupUrl(url, authKey) {
  const form = new URLSearchParams({ url })
  const response = await fetch(URLHAUS_URL_ENDPOINT, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      'Auth-Key': authKey,
    },
    body: form.toString(),
    signal: AbortSignal.timeout(config.timeouts.threatIntel),
  })
  if (!response.ok) {
    return { provider: 'URLhaus', target: 'url', status: 'error', detail: `URLhaus responded with HTTP ${response.status}.` }
  }
  const payload = await response.json()
  if (payload.query_status === 'ok' && payload.url_status) {
    return {
      provider: 'URLhaus',
      target: 'url',
      status: 'malicious',
      detections: 1,
      total: 1,
      detail: `URLhaus lists this URL (${payload.threat || 'malware'}, status: ${payload.url_status}).`,
      permalink: payload.urlhaus_reference || undefined,
    }
  }
  return {
    provider: 'URLhaus',
    target: 'url',
    status: 'unknown',
    detections: 0,
    total: 0,
    detail: 'URLhaus has no malware record for this URL.',
  }
}

async function urlHausLookupDomain(domain, authKey) {
  const form = new URLSearchParams({ host: domain })
  const response = await fetch(URLHAUS_HOST_ENDPOINT, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      'Auth-Key': authKey,
    },
    body: form.toString(),
    signal: AbortSignal.timeout(config.timeouts.threatIntel),
  })
  if (!response.ok) {
    return { provider: 'URLhaus', target: 'domain', status: 'error', detail: `URLhaus responded with HTTP ${response.status}.` }
  }
  const payload = await response.json()
  if (payload.query_status === 'ok' && Number(payload.url_count || 0) > 0) {
    const active = (payload.urls || []).filter((entry) => entry.url_status === 'online').length
    return {
      provider: 'URLhaus',
      target: 'domain',
      status: active > 0 ? 'malicious' : 'suspicious',
      detections: Number(payload.url_count),
      total: Number(payload.url_count),
      detail: `URLhaus recorded ${payload.url_count} malware URL(s) on this host (${active} online).`,
      permalink: payload.urlhaus_reference || undefined,
    }
  }
  return {
    provider: 'URLhaus',
    target: 'domain',
    status: 'unknown',
    detections: 0,
    total: 0,
    detail: 'No URLhaus malware host record.',
  }
}

function isPublicLookupDomain(domain) {
  const host = domain?.toLowerCase().replace(/\.$/, '')
  if (!host || isIP(host) || isReservedTestDomain(host)) return false
  if (host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.home.arpa')) return false
  return host.includes('.')
}

async function queryCloudflareDoh(endpoint, name, type = 'A') {
  const url = `${endpoint}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`
  const response = await fetch(url, {
    headers: { accept: 'application/dns-json' },
    signal: AbortSignal.timeout(3500),
  })
  if (!response.ok) return null
  return response.json()
}

function hasNullRouteAnswer(dohJson) {
  const answers = Array.isArray(dohJson?.Answer) ? dohJson.Answer : []
  return answers.some((record) => record.data === '0.0.0.0' || record.data === '::')
}

function hasRoutableAnswer(dohJson) {
  const answers = Array.isArray(dohJson?.Answer) ? dohJson.Answer : []
  return answers.some((record) => record.data && record.data !== '0.0.0.0' && record.data !== '::')
}

/**
 * Queries Cloudflare's malware-blocking DNS (1.1.1.2) vs standard 1.1.1.1 over HTTPS.
 * Blocked malware/phishing domains resolve on 1.1.1.1 and return 0.0.0.0 on 1.1.1.2.
 */
export async function checkCloudflareSecurityDns(domain) {
  if (!isPublicLookupDomain(domain)) {
    return { status: 'skipped', blocked: false, detail: 'Skipped for non-public/test host.' }
  }
  try {
    const [securityA, standardA] = await Promise.all([
      queryCloudflareDoh(CF_DOH_SECURITY, domain, 'A'),
      queryCloudflareDoh(CF_DOH_STANDARD, domain, 'A'),
    ])
    if (!securityA || !standardA) {
      return { status: 'unavailable', blocked: false, detail: 'Cloudflare Security DNS did not answer.' }
    }
    if (hasNullRouteAnswer(securityA) && hasRoutableAnswer(standardA)) {
      return {
        provider: 'Cloudflare Security DNS',
        target: 'domain',
        status: 'malicious',
        blocked: true,
        detections: 1,
        total: 1,
        detail: `Cloudflare Security DNS (1.1.1.2) actively blocks ${domain} as a malware or phishing domain.`,
      }
    }
    return {
      provider: 'Cloudflare Security DNS',
      target: 'domain',
      status: 'not-blocked',
      blocked: false,
      detail: `Cloudflare Security DNS (1.1.1.2) does not block ${domain}.`,
    }
  } catch (error) {
    return {
      status: 'unavailable',
      blocked: false,
      detail: `Cloudflare Security DNS unavailable (${error.message}).`,
    }
  }
}

async function ensureOpenPhishLoaded() {
  const now = Date.now()
  if (openPhishCache.urls.size > 0 && now - openPhishCache.fetchedAt < OPENPHISH_TTL_MS) {
    return true
  }
  if (openPhishCache.failedAt && now - openPhishCache.failedAt < OPENPHISH_RETRY_BACKOFF_MS) {
    return false
  }
  if (openPhishCache.inflight) return openPhishCache.inflight

  openPhishCache.inflight = (async () => {
    try {
      const response = await fetch(OPENPHISH_FEED_URL, {
        headers: { accept: 'text/plain', 'user-agent': config.threatIntel.userAgent },
        signal: AbortSignal.timeout(3500),
      })
      if (!response.ok) {
        openPhishCache.failedAt = Date.now()
        return false
      }
      const text = await response.text()
      const urls = new Set()
      const hostsWithPath = new Set()
      for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim()
        if (!trimmed || !trimmed.startsWith('http')) continue
        urls.add(trimmed)
        try {
          const parsed = new URL(trimmed)
          hostsWithPath.add(`${parsed.hostname.toLowerCase()}${parsed.pathname}`)
        } catch {
          /* ignore malformed feed line */
        }
      }
      if (urls.size > 0) {
        openPhishCache.urls = urls
        openPhishCache.hostsWithPath = hostsWithPath
        openPhishCache.fetchedAt = Date.now()
        openPhishCache.failedAt = 0
        return true
      }
      openPhishCache.failedAt = Date.now()
      return false
    } catch {
      openPhishCache.failedAt = Date.now()
      return false
    } finally {
      openPhishCache.inflight = null
    }
  })()

  return openPhishCache.inflight
}

export async function checkOpenPhish(urls = []) {
  const candidates = urls.filter((raw) => {
    try {
      return isPublicLookupDomain(new URL(raw).hostname)
    } catch {
      return false
    }
  })
  if (candidates.length === 0) return null
  const loaded = await ensureOpenPhishLoaded()
  if (!loaded) return { status: 'unavailable', matched: false, detail: 'OpenPhish community feed unavailable.' }

  for (const candidate of candidates) {
    const withoutSlash = candidate.replace(/\/+$/, '')
    let hostPath = null
    try {
      const parsed = new URL(candidate)
      hostPath = `${parsed.hostname.toLowerCase()}${parsed.pathname}`
    } catch {
      hostPath = null
    }
    if (
      openPhishCache.urls.has(candidate) ||
      openPhishCache.urls.has(withoutSlash) ||
      (hostPath && openPhishCache.hostsWithPath.has(hostPath))
    ) {
      return {
        provider: 'OpenPhish',
        target: 'url',
        status: 'malicious',
        matched: true,
        detections: 1,
        total: 1,
        detail: `Matched active phishing URL in the OpenPhish community feed (${openPhishCache.urls.size} active entries).`,
      }
    }
  }
  return {
    provider: 'OpenPhish',
    target: 'url',
    status: 'not-listed',
    matched: false,
    detail: `Not listed in OpenPhish community feed (${openPhishCache.urls.size} active entries checked).`,
  }
}

function addPhishingDatabaseDomain(domains, line) {
  const candidate = line.trim().replace(/^\uFEFF/, '').toLowerCase().replace(/\.$/, '')
  if (!candidate || candidate.startsWith('#')) return

  try {
    const parsed = new URL(`http://${candidate}`)
    if (
      parsed.hostname === candidate &&
      !parsed.username &&
      !parsed.password &&
      !parsed.port &&
      parsed.pathname === '/' &&
      !parsed.search &&
      !parsed.hash &&
      isPublicLookupDomain(parsed.hostname)
    ) {
      domains.add(parsed.hostname)
    }
  } catch {
    // Ignore malformed feed entries; they are not usable indicators.
  }
}

async function readPhishingDatabaseDomains(response) {
  const contentLength = Number(response.headers.get('content-length'))
  if (Number.isFinite(contentLength) && contentLength > PHISHING_DATABASE_MAX_BYTES) return null

  const domains = new Set()
  const reader = response.body?.getReader()
  if (!reader) {
    const text = await response.text()
    if (Buffer.byteLength(text, 'utf8') > PHISHING_DATABASE_MAX_BYTES) return null
    for (const line of text.split(/\r?\n/)) addPhishingDatabaseDomain(domains, line)
    return domains
  }

  const decoder = new TextDecoder()
  let bytesRead = 0
  let pending = ''
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    bytesRead += value.byteLength
    if (bytesRead > PHISHING_DATABASE_MAX_BYTES) {
      await reader.cancel()
      return null
    }

    pending += decoder.decode(value, { stream: true })
    const lines = pending.split(/\r?\n/)
    pending = lines.pop() || ''
    for (const line of lines) addPhishingDatabaseDomain(domains, line)
  }

  pending += decoder.decode()
  if (pending) addPhishingDatabaseDomain(domains, pending)
  return domains
}

async function ensurePhishingDatabaseLoaded() {
  const now = Date.now()
  if (
    phishingDatabaseCache.domains.size > 0 &&
    now - phishingDatabaseCache.fetchedAt < PHISHING_DATABASE_TTL_MS
  ) {
    return true
  }
  if (
    phishingDatabaseCache.failedAt &&
    now - phishingDatabaseCache.failedAt < PHISHING_DATABASE_RETRY_BACKOFF_MS
  ) {
    return false
  }
  if (phishingDatabaseCache.inflight) return phishingDatabaseCache.inflight

  phishingDatabaseCache.inflight = (async () => {
    try {
      const response = await fetch(PHISHING_DATABASE_DOMAIN_FEED_URL, {
        headers: { accept: 'text/plain', 'user-agent': config.threatIntel.userAgent },
        signal: AbortSignal.timeout(config.timeouts.threatIntel),
      })
      if (!response.ok) {
        phishingDatabaseCache.failedAt = Date.now()
        return false
      }

      const domains = await readPhishingDatabaseDomains(response)
      if (domains?.size > 0) {
        phishingDatabaseCache.domains = domains
        phishingDatabaseCache.fetchedAt = Date.now()
        phishingDatabaseCache.failedAt = 0
        return true
      }

      phishingDatabaseCache.failedAt = Date.now()
      return false
    } catch {
      phishingDatabaseCache.failedAt = Date.now()
      return false
    } finally {
      phishingDatabaseCache.inflight = null
    }
  })()

  return phishingDatabaseCache.inflight
}

export async function checkPhishingDatabase(urls = [], domains = []) {
  const candidates = [
    ...new Set([
      ...domains,
      ...urls.flatMap((raw) => {
        try {
          return [new URL(raw).hostname]
        } catch {
          return []
        }
      }),
    ]),
  ].filter(isPublicLookupDomain)
  if (candidates.length === 0) return null

  const loaded = await ensurePhishingDatabaseLoaded()
  if (!loaded) {
    return {
      provider: 'Phishing.Database',
      target: 'domain',
      status: 'unavailable',
      matched: false,
      detail: 'Phishing.Database community domain feed unavailable.',
    }
  }

  const matches = candidates.filter((domain) => phishingDatabaseCache.domains.has(domain))
  if (matches.length > 0) {
    return {
      provider: 'Phishing.Database',
      target: 'domain',
      status: 'suspicious',
      matched: true,
      detections: matches.length,
      total: matches.length,
      detail: `Matched ${matches.length} active phishing domain(s) in the Phishing.Database community feed.`,
      permalink: 'https://github.com/Phishing-Database/Phishing.Database',
    }
  }

  return {
    provider: 'Phishing.Database',
    target: 'domain',
    status: 'not-listed',
    matched: false,
    detail: `Not listed in Phishing.Database community feed (${phishingDatabaseCache.domains.size} active domains checked).`,
  }
}

/**
 * Fetches domain registration metadata via standard IETF RDAP (no API key).
 */
export async function lookupRdapDomain(domain) {
  if (!isPublicLookupDomain(domain)) return null
  const key = domain.toLowerCase()
  const cached = rdapCache.get(key)
  if (cached && Date.now() - cached.cachedAt < RDAP_CACHE_TTL_MS) {
    return cached.value
  }

  try {
    const response = await fetch(`${RDAP_BASE}/domain/${encodeURIComponent(key)}`, {
      headers: { accept: 'application/rdap+json, application/json' },
      signal: AbortSignal.timeout(4000),
    })
    if (!response.ok) return null
    const payload = await response.json()
    const events = Array.isArray(payload.events) ? payload.events : []
    const regEvent = events.find((ev) => ev.eventAction === 'registration')
    const expEvent = events.find((ev) => ev.eventAction === 'expiration')
    const changedEvent = events.find((ev) => ev.eventAction === 'last changed')

    let registrar = null
    for (const entity of payload.entities || []) {
      if (Array.isArray(entity.roles) && entity.roles.includes('registrar')) {
        const vcard = entity.vcardArray?.[1]
        if (Array.isArray(vcard)) {
          const fn = vcard.find((row) => Array.isArray(row) && row[0] === 'fn')
          if (fn && typeof fn[3] === 'string') registrar = fn[3]
        }
        if (!registrar && entity.handle) registrar = entity.handle
        break
      }
    }

    const creationDate = regEvent?.eventDate ? new Date(regEvent.eventDate).toISOString() : null
    const value = {
      domain: key,
      creationDate,
      expirationDate: expEvent?.eventDate || null,
      lastChangedDate: changedEvent?.eventDate || null,
      registrar,
    }
    rdapCache.set(key, { value, cachedAt: Date.now() })
    return value
  } catch {
    return null
  }
}

export function getIntelProviders(overrides = {}) {
  const virusTotalKey = overrides.virusTotalKey ?? config.threatIntel.virusTotalKey
  const gsbKey = overrides.googleSafeBrowsingKey ?? config.threatIntel.googleSafeBrowsingKey
  const urlHausKey = overrides.urlHausKey ?? config.threatIntel.urlHausKey

  const providers = []
  if (virusTotalKey) {
    providers.push({
      id: 'virustotal',
      label: 'VirusTotal',
      external: true,
      lookupUrl: (url) => vtLookupUrl(url, virusTotalKey),
      lookupDomain: (domain) => vtLookupDomain(domain, virusTotalKey),
      lookupHash: (hash) => vtLookupHash(hash, virusTotalKey),
    })
  }
  if (gsbKey) {
    providers.push({
      id: 'google-safe-browsing',
      label: 'Google Safe Browsing',
      external: true,
      lookupUrl: (url) => gsbLookup(url, gsbKey),
    })
  }
  if (urlHausKey) {
    providers.push({
      id: 'urlhaus',
      label: 'URLhaus',
      external: true,
      lookupUrl: (url) => urlHausLookupUrl(url, urlHausKey),
      lookupDomain: (domain) => urlHausLookupDomain(domain, urlHausKey),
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
    urlHaus: Boolean(overrides.urlHausKey ?? config.threatIntel.urlHausKey),
    publicFeeds: config.threatIntel.enablePublicIntel
      ? ['Cloudflare Security DNS', 'OpenPhish', 'Phishing.Database', 'RDAP']
      : [],
  }
}

/**
 * Queries every configured provider plus (for public URLs/domains) keyless
 * live security feeds (Cloudflare Security DNS, OpenPhish, Phishing.Database, RDAP).
 * "clean" is only returned when a full reputation provider positively cleared
 * the target; public feed hits immediately escalate to "malicious".
 */
export async function lookupReputation(
  targets,
  {
    providers = getIntelProviders(),
    publicIntel = config.threatIntel.enablePublicIntel,
  } = {},
) {
  const results = []
  const sources = providers.map((provider) => ({ name: provider.label, status: 'queried' }))
  const publicChecks = []

  const hasUrlOrDomainTargets = (targets.urls?.length || 0) > 0 || (targets.domains?.length || 0) > 0
  const publicDomains = (targets.domains || []).filter(isPublicLookupDomain)
  const publicUrls = (targets.urls || []).filter((raw) => {
    try {
      return isPublicLookupDomain(new URL(raw).hostname)
    } catch {
      return false
    }
  })

  // Run keyless live checks in parallel with configured API providers for real public targets.
  let publicPromise = Promise.resolve({
    cfChecks: [],
    openPhish: null,
    phishingDatabase: null,
    rdapRecords: [],
  })
  if (publicIntel && hasUrlOrDomainTargets && (publicDomains.length > 0 || publicUrls.length > 0)) {
    publicPromise = (async () => {
      const [cfChecks, openPhish, phishingDatabase, rdapRecords] = await Promise.all([
        Promise.all(publicDomains.slice(0, 2).map((domain) => checkCloudflareSecurityDns(domain))),
        checkOpenPhish(publicUrls),
        checkPhishingDatabase(publicUrls, publicDomains),
        Promise.all(publicDomains.slice(0, 2).map((domain) => lookupRdapDomain(domain))),
      ])
      return {
        cfChecks,
        openPhish,
        phishingDatabase,
        rdapRecords: rdapRecords.filter(Boolean),
      }
    })()
  }

  for (const provider of providers) {
    const tasks = []
    const urlsToLookup = provider.external ? publicUrls : targets.urls || []
    const domainsToLookup = provider.external ? publicDomains : targets.domains || []
    for (const url of urlsToLookup) {
      if (provider.lookupUrl) tasks.push(provider.lookupUrl(url))
    }
    for (const domain of domainsToLookup) {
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

  const publicData = await publicPromise
  for (const cf of publicData.cfChecks) {
    if (cf.provider) {
      publicChecks.push({ name: cf.provider, status: cf.status, detail: cf.detail })
      sources.push({ name: cf.provider, status: cf.status === 'malicious' ? 'flagged' : 'checked' })
      if (cf.status === 'malicious') results.push(cf)
    }
  }
  if (publicData.openPhish && publicData.openPhish.provider) {
    const op = publicData.openPhish
    publicChecks.push({ name: op.provider, status: op.status, detail: op.detail })
    sources.push({ name: op.provider, status: op.status === 'malicious' ? 'flagged' : 'checked' })
    if (op.status === 'malicious') results.push(op)
  }
  if (publicData.phishingDatabase?.provider) {
    const phishingDatabase = publicData.phishingDatabase
    publicChecks.push({
      name: phishingDatabase.provider,
      status: phishingDatabase.status,
      detail: phishingDatabase.detail,
    })
    sources.push({
      name: phishingDatabase.provider,
      status: phishingDatabase.status === 'suspicious' ? 'flagged' : 'checked',
    })
    if (phishingDatabase.status === 'suspicious') results.push(phishingDatabase)
  }

  const rdapDomain = publicData.rdapRecords[0] || null
  if (rdapDomain?.creationDate && !results.some((r) => r.target === 'domain' && r.creationDate)) {
    results.push({
      provider: 'RDAP',
      target: 'domain',
      status: 'info',
      detail: `Registered ${rdapDomain.creationDate}${rdapDomain.registrar ? ` via ${rdapDomain.registrar}` : ''}.`,
      creationDate: rdapDomain.creationDate,
      registrar: rdapDomain.registrar,
    })
  }

  if (providers.length === 0 && results.filter((r) => ['malicious', 'suspicious'].includes(r.status)).length === 0) {
    return {
      status: 'unavailable',
      available: false,
      results,
      sources,
      publicChecks,
      rdap: rdapDomain,
      detail: 'No full reputation API provider is configured; local heuristics and public live feeds ran where applicable.',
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
    publicChecks,
    rdap: rdapDomain,
    detail,
    configuredProviders: providers.map((provider) => provider.label),
  }
}

export const __testing = {
  vtUrlId,
  statsToStatus,
  hasNullRouteAnswer,
  hasRoutableAnswer,
  resetPhishingDatabaseCache() {
    phishingDatabaseCache.domains = new Set()
    phishingDatabaseCache.fetchedAt = 0
    phishingDatabaseCache.failedAt = 0
    phishingDatabaseCache.inflight = null
  },
}

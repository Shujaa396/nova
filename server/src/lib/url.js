import { isIP } from 'node:net'
import { scanErrors } from './errors.js'
import { getRegistrableDomain, inspectBrandUsage, describeUrlRisk } from './domain.js'

const ALLOWED_PORTS = new Map([
  ['http:', new Set(['', '80', '8080'])],
  ['https:', new Set(['', '443', '8443'])],
])

const MAX_URL_LENGTH = 2048

/**
 * Validates and normalises a user submitted link.
 * Returns a URL object plus derived domain context. Throws ScanError otherwise.
 */
export function normalizeUrl(input, options = {}) {
  if (typeof input !== 'string') throw scanErrors.invalidUrl('Provide the link as text.')
  let raw = input.trim()
  if (!raw) throw scanErrors.invalidUrl('Please enter a URL to scan.')
  if (raw.length > MAX_URL_LENGTH) {
    throw scanErrors.invalidUrl(`URL is too long (limit ${MAX_URL_LENGTH} characters).`)
  }
  if (/[\u0000-\u001f\u007f\s]/.test(raw)) {
    throw scanErrors.invalidUrl('Paste one address at a time (the input contains a space or line break).')
  }

  // Two links pasted together would otherwise become one nonsense hostname.
  const schemeCount = (raw.match(/https?:\/\//gi) || []).length
  const wwwCount = (raw.match(/www\./gi) || []).length
  if (schemeCount > 1 || wwwCount > 1 || /(^|\.)www\..*www\./i.test(raw)) {
    throw scanErrors.invalidUrl('That looks like more than one link. Paste one address at a time.')
  }

  // Be forgiving when the scheme is omitted, but never invent any other scheme.
  if (!/^[a-z][a-z0-9+.-]*:/i.test(raw)) {
    raw = `https://${raw}`
  }

  let parsed
  try {
    parsed = new URL(raw)
  } catch {
    throw scanErrors.invalidUrl('That does not look like a valid URL.')
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw scanErrors.unsupportedScheme()
  }
  if (parsed.username || parsed.password) {
    throw scanErrors.invalidUrl('URLs containing credentials are not scanned.')
  }

  const allowedPorts = ALLOWED_PORTS.get(parsed.protocol)
  if (!options.allowAnyPort && !allowedPorts.has(parsed.port)) {
    throw scanErrors.invalidUrl(`Port ${parsed.port} is not scanned. Use 80, 443, 8080 or 8443.`)
  }

  const hostname = parsed.hostname.toLowerCase()
  if (!hostname) throw scanErrors.invalidUrl('URL is missing a hostname.')
  if (!isIP(hostname) && !hostname.includes('.')) {
    throw scanErrors.invalidUrl('Use a fully qualified public domain name.')
  }
  if (hostname.startsWith('.') || hostname.includes('..')) {
    throw scanErrors.invalidUrl('URL hostname is malformed.')
  }

  parsed.hash = ''
  const normalized = parsed.href
  const registrableDomain = getRegistrableDomain(hostname)
  const urlRisk = describeUrlRisk(parsed)
  const brands = inspectBrandUsage(hostname, parsed.pathname, parsed.search)

  return {
    url: parsed,
    normalized,
    hostname,
    registrableDomain,
    isIpLiteral: isIP(hostname) !== 0,
    brands,
    urlRisk,
  }
}

export function sameRegistrableDomain(a, b) {
  if (!a || !b) return false
  return getRegistrableDomain(a) === getRegistrableDomain(b)
}

export function safeUrlString(value, fallback = '') {
  try {
    return new URL(value).href
  } catch {
    return fallback
  }
}

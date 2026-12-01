import http from 'node:http'
import https from 'node:https'
import zlib from 'node:zlib'
import { isIP } from 'node:net'
import { config } from '../config.js'
import { scanErrors } from './errors.js'
import { resolvePublicAddress } from './dns.js'

const USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
const TEXTUAL_TYPES = [
  'text/',
  'application/xhtml+xml',
  'application/xml',
  'application/json',
  'application/javascript',
  'application/x-javascript',
]

function isTextual(contentType = '') {
  const lowered = contentType.toLowerCase()
  return TEXTUAL_TYPES.some((type) => lowered.startsWith(type))
}

function normalizeHeaders(headers) {
  const result = {}
  for (const [key, value] of Object.entries(headers)) {
    result[key.toLowerCase()] = Array.isArray(value) ? value.join(', ') : String(value ?? '')
  }
  return result
}

function createDecompressor(contentEncoding = '') {
  const enc = contentEncoding.toLowerCase().trim()
  if (enc === 'gzip' || enc === 'x-gzip') return zlib.createGunzip()
  if (enc === 'deflate') return zlib.createInflate()
  if (enc === 'br') return zlib.createBrotliDecompress()
  return null
}

function requestOnce(url, address, family, { timeoutMs, maxBytes, signal }) {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === 'https:'
    const transport = isHttps ? https : http
    const hostname = url.hostname.replace(/^\[|\]$/g, '')
    const port = url.port || (isHttps ? 443 : 80)
    const startedAt = Date.now()
    let settled = false

    const options = {
      protocol: url.protocol,
      hostname,
      port,
      path: `${url.pathname}${url.search}` || '/',
      method: 'GET',
      headers: {
        'user-agent': USER_AGENT,
        accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
        'accept-language': 'en-US,en;q=0.9',
        'accept-encoding': 'gzip, deflate, br',
        'sec-fetch-dest': 'document',
        'sec-fetch-mode': 'navigate',
        'sec-fetch-site': 'none',
        'sec-fetch-user': '?1',
        'upgrade-insecure-requests': '1',
        connection: 'close',
      },
      // Pin the connection to the address that was validated a moment ago,
      // so a second DNS answer cannot rebind the request to an internal host.
      lookup: (host, lookupOptions, callback) => {
        if (lookupOptions && lookupOptions.all) {
          callback(null, [{ address, family }])
        } else {
          callback(null, address, family)
        }
      },
      timeout: timeoutMs,
    }
    if (isHttps && !isIP(hostname)) options.servername = hostname

    const finish = (fn, value) => {
      if (settled) return
      settled = true
      fn(value)
    }

    const request = transport.request(options, (response) => {
      const headers = normalizeHeaders(response.headers)
      const contentType = headers['content-type'] || ''
      const chunks = []
      let bytesRead = 0
      let truncated = false
      let skippedBinary = false

      if (contentType && !isTextual(contentType)) {
        // Do not download binaries into memory during link analysis.
        skippedBinary = true
        response.destroy()
        finish(resolve, {
          status: response.statusCode || 0,
          headers,
          body: Buffer.alloc(0),
          contentType,
          text: '',
          truncated: false,
          skippedBinary,
          bytesRead: 0,
          elapsedMs: Date.now() - startedAt,
          tls: readTlsInfo(response),
        })
        return
      }

      const decompressor = createDecompressor(headers['content-encoding'])
      const stream = decompressor ? response.pipe(decompressor) : response

      if (decompressor) {
        response.on('error', (error) => finish(reject, mapNetworkError(error)))
      }

      stream.on('data', (chunk) => {
        if (bytesRead + chunk.length > maxBytes) {
          const remaining = Math.max(0, maxBytes - bytesRead)
          if (remaining > 0) chunks.push(chunk.subarray(0, remaining))
          bytesRead += remaining
          truncated = true
          if (decompressor) decompressor.destroy()
          response.destroy()
          return
        }
        chunks.push(chunk)
        bytesRead += chunk.length
      })

      stream.on('end', () => {
        const body = Buffer.concat(chunks)
        finish(resolve, {
          status: response.statusCode || 0,
          headers,
          body,
          contentType,
          text: body.toString('utf8'),
          truncated,
          skippedBinary: false,
          bytesRead,
          elapsedMs: Date.now() - startedAt,
          tls: readTlsInfo(response),
        })
      })

      stream.on('error', (error) => {
        if (truncated) {
          const body = Buffer.concat(chunks)
          finish(resolve, {
            status: response.statusCode || 0,
            headers,
            body,
            contentType,
            text: body.toString('utf8'),
            truncated: true,
            skippedBinary: false,
            bytesRead,
            elapsedMs: Date.now() - startedAt,
            tls: readTlsInfo(response),
          })
          return
        }
        finish(reject, mapNetworkError(error))
      })

      stream.on('close', () => {
        if (settled) return
        const body = Buffer.concat(chunks)
        finish(resolve, {
          status: response.statusCode || 0,
          headers,
          body,
          contentType,
          text: body.toString('utf8'),
          truncated,
          skippedBinary: false,
          bytesRead,
          elapsedMs: Date.now() - startedAt,
          tls: readTlsInfo(response),
        })
      })
    })

    request.on('timeout', () => {
      request.destroy(scanErrors.fetchTimeout())
    })
    request.on('error', (error) => finish(reject, mapNetworkError(error)))

    if (signal) {
      if (signal.aborted) {
        request.destroy(scanErrors.fetchTimeout())
      } else {
        signal.addEventListener('abort', () => request.destroy(scanErrors.fetchTimeout()), { once: true })
      }
    }

    request.end()
  })
}

function readTlsInfo(response) {
  const socket = response.socket
  if (!socket || typeof socket.getPeerCertificate !== 'function') return null
  try {
    const cert = socket.getPeerCertificate()
    return {
      protocol: socket.getProtocol ? socket.getProtocol() : null,
      cipher: socket.getCipher ? socket.getCipher()?.name ?? null : null,
      authorized: socket.authorized !== false,
      authorizationError: socket.authorizationError || null,
      validFrom: cert?.valid_from || null,
      validTo: cert?.valid_to || null,
      subject: cert?.subject?.CN || null,
      issuer: cert?.issuer?.CN || cert?.issuer?.O || null,
    }
  } catch {
    return null
  }
}

function mapNetworkError(error) {
  if (error instanceof Error && error.name === 'ScanError') return error
  const code = error?.code || ''
  if (code === 'ETIMEDOUT' || code === 'ESOCKETTIMEDOUT') return scanErrors.fetchTimeout()
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
    return scanErrors.fetchFailed('The hostname could not be resolved at connection time.')
  }
  if (code === 'ECONNREFUSED') {
    return scanErrors.fetchFailed('The website refused the connection.')
  }
  if (code.startsWith('ERR_TLS') || code.includes('CERT')) {
    const mapped = scanErrors.fetchFailed(`The website presented an invalid TLS certificate (${code}), so NOVA did not trust it.`)
    mapped.tlsInvalid = true
    mapped.tlsCode = code
    return mapped
  }
  return scanErrors.fetchFailed(`The website could not be retrieved (${code || error?.message || 'network error'}).`)
}

function assertFetchable(url, allowAnyPort = false) {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw scanErrors.unsupportedScheme()
  }
  const allowed = url.protocol === 'https:' ? ['', '443', '8443'] : ['', '80', '8080']
  if (!allowAnyPort && !allowed.includes(url.port)) {
    throw scanErrors.invalidUrl(`Redirects to port ${url.port} are not followed.`)
  }
  if (url.username || url.password) {
    throw scanErrors.invalidUrl('Redirects containing credentials are not followed.')
  }
}

/**
 * Retrieves a URL with SSRF protection, manual redirect handling and strict
 * size/time limits. The body is never executed.
 */
export async function safeFetch(input, options = {}) {
  const timeoutMs = options.timeoutMs ?? config.timeouts.fetch
  const maxBytes = options.maxBytes ?? config.limits.maxHtmlBytes
  const maxRedirects = options.maxRedirects ?? config.limits.maxFetchRedirects
  const allowPrivate = options.allowPrivate ?? config.allowPrivateTargetsFromEnv()
  const deadline = Date.now() + (options.deadlineMs ?? config.timeouts.overallLink)

  let current = new URL(input)
  const chain = []

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    assertFetchable(current, allowPrivate)
    if (Date.now() > deadline) throw scanErrors.fetchTimeout()

    const { address, family } = await resolvePublicAddress(current.hostname, { allowPrivate })
    const remaining = Math.max(1000, Math.min(timeoutMs, deadline - Date.now()))

    const response = await requestOnce(current, address, family, {
      timeoutMs: remaining,
      maxBytes,
      signal: options.signal,
    })

    chain.push({
      url: current.href,
      host: current.hostname,
      status: response.status,
      location: response.headers.location || null,
      elapsedMs: response.elapsedMs,
    })

    const isRedirect = response.status >= 300 && response.status < 400
    if (isRedirect && response.headers.location) {
      let next
      try {
        next = new URL(response.headers.location, current)
      } catch {
        throw scanErrors.fetchFailed('The website returned an invalid redirect target.')
      }
      if (hop === maxRedirects) throw scanErrors.redirectLimit()
      current = next
      continue
    }

    return {
      ...response,
      address,
      finalUrl: current.href,
      finalHost: current.hostname,
      chain,
      redirects: chain.length - 1,
    }
  }

  throw scanErrors.redirectLimit()
}

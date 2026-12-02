import './loadEnv.js'
import http from 'node:http'
import crypto from 'node:crypto'
import path from 'node:path'
import { promises as fs, createReadStream } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { config } from './config.js'
import { ScanError, scanErrors } from './lib/errors.js'
import { scanLink } from './scanners/link.js'
import { scanFile } from './scanners/file.js'
import { scanMessage } from './scanners/message.js'
import { yaraStatus } from './scanners/yara.js'
import { ocrStatus, warmOcr } from './lib/ocr.js'
import { intelAvailability } from './lib/threatIntel.js'
import { enforceRateLimit } from './lib/limiter.js'
import { readMultipart, findUpload } from './lib/multipart.js'
import { createGate, withGate } from './lib/semaphore.js'
import {
  MAX_PUBLIC_ANALYSIS_BYTES,
  PublicAnalysisError,
  publicAnalysisErrorMessage,
  submitPublicAnalysis,
} from './lib/publicAnalysis.js'

const gates = {
  link: createGate(4),
  file: createGate(1),
  message: createGate(2),
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.map': 'application/json; charset=utf-8',
}

function applyHeaders(response) {
  response.setHeader('x-content-type-options', 'nosniff')
  response.setHeader('referrer-policy', 'no-referrer')
  response.setHeader('x-frame-options', 'DENY')
}

function applyCors(request, response) {
  const origin = request.headers.origin
  if (!origin) return
  const allowed = origin.startsWith('http://127.0.0.1:') || origin.startsWith('http://localhost:') ||
    config.corsOrigins.includes(origin)
  if (!allowed) return
  response.setHeader('access-control-allow-origin', origin)
  response.setHeader('vary', 'origin')
  response.setHeader('access-control-allow-methods', 'GET, POST, OPTIONS')
  response.setHeader('access-control-allow-headers', 'content-type')
  response.setHeader('access-control-max-age', '600')
}

function sendJson(response, status, payload) {
  const body = JSON.stringify(payload)
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
  })
  response.end(body)
}

function clientKey(request) {
  const forwarded = request.headers['x-forwarded-for']
  if (typeof forwarded === 'string' && forwarded.length > 0) return forwarded.split(',')[0].trim()
  return request.socket.remoteAddress || 'unknown'
}

async function readJson(request, maxBytes) {
  const contentType = String(request.headers['content-type'] || '')
  if (!contentType.includes('application/json')) {
    throw scanErrors.badRequest('Expected an application/json request body.')
  }
  const chunks = []
  let size = 0
  for await (const chunk of request) {
    size += chunk.length
    if (size > maxBytes) throw scanErrors.payloadTooLarge()
    chunks.push(chunk)
  }
  if (chunks.length === 0) throw scanErrors.badRequest('Request body is empty.')
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch {
    throw scanErrors.badRequest('Request body is not valid JSON.')
  }
}

function withDeadline(promise, timeoutMs, label) {
  let timer
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(new ScanError('SCAN_TIMEOUT', 504, `${label} exceeded its time budget and was stopped.`))
    }, timeoutMs)
  })
  return Promise.race([promise, deadline]).finally(() => clearTimeout(timer))
}

async function handleHealth(response) {
  const yara = await yaraStatus()
  const ocr = await ocrStatus()
  const intel = intelAvailability()
  sendJson(response, 200, {
    status: 'ok',
    version: config.version,
    uptimeSeconds: Math.round(process.uptime()),
    scanners: {
      link: { ready: true, methods: ['DNS', 'HTTP retrieval', 'HTML/DOM', 'static JavaScript', 'threat intelligence'] },
      file: { ready: yara.available, methods: ['SHA-256', 'type detection', 'PE/PDF/ZIP/OLE/image/script parsers', 'YARA-X', 'hash reputation'] },
      message: { ready: true, ocr: ocr.available, methods: ['Tesseract OCR', 'language indicators', 'URL analysis', 'threat intelligence'] },
    },
    engines: { yara, ocr },
    threatIntel: intel,
    limits: {
      fileBytes: config.limits.fileBytes,
      screenshotBytes: config.limits.screenshotBytes,
      maxRedirects: config.limits.maxFetchRedirects,
    },
    executionPolicy: 'Uploaded content is never executed by NOVA; file uploads are temporarily staged and removed after scanning.',
  })
}

async function handleLinkScan(request, response) {
  enforceRateLimit(`${clientKey(request)}:link`)
  const body = await readJson(request, config.limits.linkBodyBytes)
  const result = await withGate(
    gates.link,
    () => withDeadline(scanLink({ url: body.url }, {}), config.timeouts.overallLink, 'Link scan'),
    scanErrors.workerBusy,
  )
  sendJson(response, 200, result)
}

async function handleFileScan(request, response) {
  enforceRateLimit(`${clientKey(request)}:file`)
  if (!gates.file.tryEnter()) {
    request.resume()
    throw scanErrors.workerBusy()
  }

  let cleanupUpload = async () => {}
  try {
    const uploadResult = await readMultipart(request, {
      maxFileBytes: config.limits.fileBytes,
      maxFiles: 1,
      tempFiles: true,
    })
    cleanupUpload = uploadResult.cleanup

    const upload = findUpload(uploadResult.files, 'file') || uploadResult.files[0]
    if (!upload) throw scanErrors.missingFile()

    const publicConsent = uploadResult.fields.publicAnalysisConsent
    if (publicConsent && publicConsent !== 'true' && publicConsent !== 'false') {
      throw scanErrors.badRequest('The public-analysis consent value is invalid.')
    }

    let buffer
    try {
      buffer = upload.path ? await fs.readFile(upload.path) : upload.buffer
    } catch (error) {
      if (!upload.path) throw error
      console.warn('Temporary upload could not be read:', error.code || 'UNKNOWN')
      throw new ScanError(
        'UPLOAD_STORAGE_FAILED',
        500,
        'The upload could not be read from temporary storage; no scan result was produced.',
      )
    }
    const result = await withDeadline(
      scanFile({ buffer, fileName: upload.filename, mimeType: upload.mimeType }, {}),
      config.timeouts.overallFile,
      'File scan',
    )

    if (publicConsent === 'true') {
      if (buffer.length > MAX_PUBLIC_ANALYSIS_BYTES) {
        result.engine.publicAnalysis = {
          provider: 'MalwareAnalyzer by Cyble',
          status: 'static_only',
          detail:
            'The public service accepts files up to 32 MB without an account. NOVA completed its static scan; no external submission was made.',
        }
      } else {
        try {
          result.engine.publicAnalysis = await submitPublicAnalysis({
            buffer,
            fileName: upload.filename,
            sha256: result.engine.hashes.sha256,
          })
        } catch (error) {
          const code = error instanceof PublicAnalysisError ? error.code : 'UNEXPECTED'
          console.warn('MalwareAnalyzer public submission failed:', code)
          result.engine.publicAnalysis = {
            provider: 'MalwareAnalyzer by Cyble',
            status: 'unavailable',
            detail: publicAnalysisErrorMessage(error),
          }
        }
      }
    }

    await cleanupUpload()
    cleanupUpload = async () => {}
    sendJson(response, 200, result)
  } finally {
    try {
      await cleanupUpload()
    } finally {
      gates.file.leave()
    }
  }
}

async function handleMessageScan(request, response) {
  enforceRateLimit(`${clientKey(request)}:message`)
  const { fields, files } = await readMultipart(request, {
    maxFileBytes: config.limits.screenshotBytes,
    maxFiles: 1,
    maxFieldBytes: config.limits.maxMessageChars * 4,
  })
  const upload = findUpload(files, 'screenshot') || files[0]
  const text = fields.message || ''
  if (!upload && String(text).trim().length === 0) throw scanErrors.noInput()

  const result = await withGate(
    gates.message,
    () => withDeadline(
      scanMessage(
        {
          text,
          image: upload
            ? { buffer: upload.buffer, filename: upload.filename, mimeType: upload.mimeType }
            : null,
        },
        {},
      ),
      config.timeouts.overallMessage,
      'Message scan',
    ),
    scanErrors.workerBusy,
  )
  sendJson(response, 200, result)
}

async function serveStatic(request, response, url) {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    throw new ScanError('METHOD_NOT_ALLOWED', 405, 'Method not allowed.')
  }

  let pathname
  try {
    pathname = decodeURIComponent(url.pathname)
  } catch {
    throw new ScanError('NOT_FOUND', 404, 'Not found.')
  }
  if (pathname === '/') pathname = '/index.html'

  const root = path.resolve(config.publicDir)
  const candidate = path.resolve(root, `.${pathname}`)
  if (candidate !== root && !candidate.startsWith(`${root}${path.sep}`)) {
    throw new ScanError('NOT_FOUND', 404, 'Not found.')
  }

  try {
    const info = await fs.stat(candidate)
    if (info.isFile()) {
      const extension = path.extname(candidate).toLowerCase()
      response.writeHead(200, {
        'content-type': MIME_TYPES[extension] || 'application/octet-stream',
        'content-length': info.size,
        'cache-control': extension === '.html' ? 'no-cache' : 'public, max-age=3600',
      })
      if (request.method === 'HEAD') {
        response.end()
      } else {
        createReadStream(candidate).pipe(response)
      }
      return
    }
  } catch {
    /* fall through to SPA handling */
  }

  // Single-page app fallback: unknown paths render the frontend shell.
  const indexFile = path.join(root, 'index.html')
  try {
    const info = await fs.stat(indexFile)
    if (info.isFile() && (request.headers.accept || '').includes('text/html')) {
      response.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'content-length': info.size,
        'cache-control': 'no-cache',
      })
      createReadStream(indexFile).pipe(response)
      return
    }
  } catch {
    /* no build output */
  }

  throw new ScanError(
    'NOT_FOUND',
    404,
    'No built frontend found. Run "npm run build" first, or use "npm run dev" and open the Vite preview.',
  )
}

async function handleRequest(request, response) {
  const startedAt = Date.now()
  const requestId = crypto.randomUUID().slice(0, 8)
  applyHeaders(response)
  applyCors(request, response)

  let url
  try {
    url = new URL(request.url || '/', `http://${request.headers.host || 'localhost'}`)
  } catch {
    sendJson(response, 400, { error: { code: 'BAD_REQUEST', message: 'Malformed request URL.' } })
    return
  }

  if (request.method === 'OPTIONS') {
    response.writeHead(204)
    response.end()
    return
  }

  try {
    if (url.pathname === '/api/health' && request.method === 'GET') {
      await handleHealth(response)
    } else if (url.pathname === '/api/scan/link' && request.method === 'POST') {
      await handleLinkScan(request, response)
    } else if (url.pathname === '/api/scan/file' && request.method === 'POST') {
      await handleFileScan(request, response)
    } else if (url.pathname === '/api/scan/message' && request.method === 'POST') {
      await handleMessageScan(request, response)
    } else if (url.pathname.startsWith('/api/')) {
      if (['/api/scan/link', '/api/scan/file', '/api/scan/message', '/api/health'].includes(url.pathname)) {
        throw new ScanError('METHOD_NOT_ALLOWED', 405, `${request.method} is not supported for ${url.pathname}.`)
      }
      throw new ScanError('NOT_FOUND', 404, 'Unknown API endpoint.')
    } else {
      await serveStatic(request, response, url)
    }

    if (!response.headersSent) {
      sendJson(response, 500, { error: { code: 'INTERNAL_ERROR', message: 'The request produced no response.' } })
    }
  } catch (error) {
    if (response.headersSent) {
      response.destroy()
      return
    }
    if (error instanceof ScanError) {
      if (error.details?.retryAfter) response.setHeader('retry-after', String(error.details.retryAfter))
      sendJson(response, error.status, {
        error: { code: error.code, message: error.message, details: error.details ?? null, requestId },
      })
    } else {
      console.error(`[${requestId}] unhandled scan error:`, error)
      sendJson(response, 500, {
        error: {
          code: 'INTERNAL_ERROR',
          message: 'The scanner hit an unexpected error. No verdict was produced for this submission.',
          requestId,
        },
      })
    }
    request.resume()
  } finally {
    console.log(
      `${new Date().toISOString()} ${requestId} ${request.method} ${url.pathname} ${response.statusCode} ${Date.now() - startedAt}ms`,
    )
  }
}

export function createNovaServer() {
  const server = http.createServer((request, response) => {
    handleRequest(request, response).catch((error) => {
      console.error('request handler failure', error)
      if (!response.headersSent) {
        sendJson(response, 500, { error: { code: 'INTERNAL_ERROR', message: 'Request handling failed.' } })
      }
    })
  })
  server.headersTimeout = 30_000
  server.requestTimeout = 300_000
  server.keepAliveTimeout = 5_000
  return server
}

export async function startServer() {
  const server = createNovaServer()
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(config.port, config.host, resolve)
  })

  const yara = await yaraStatus()
  const intel = intelAvailability()
  console.log(`NOVA scanner API listening on http://${config.host}:${config.port}`)
  console.log(`  YARA-X: ${yara.available ? `${yara.rules} rules loaded` : `unavailable (${yara.error})`}`)
  console.log('  OCR: Tesseract (English model warming up in the background)')
  console.log(
    `  Threat intelligence: ${intel.configured ? intel.providers.join(', ') : 'not configured (results stay unverified, never "clean")'}`,
  )
  console.log('  Uploaded content is never executed.')

  warmOcr().then((ready) => {
    if (ready) console.log('  OCR: model ready')
    else console.log('  OCR: model unavailable at startup; it will be retried on the first screenshot')
  })

  const shutdown = (signal) => {
    console.log(`\n${signal} received, closing scanner API...`)
    server.close(() => process.exit(0))
    setTimeout(() => process.exit(0), 5000).unref()
  }
  process.on('SIGINT', () => shutdown('SIGINT'))
  process.on('SIGTERM', () => shutdown('SIGTERM'))

  return server
}

const isMainModule = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
if (isMainModule) {
  startServer().catch((error) => {
    console.error('Failed to start NOVA scanner API:', error)
    process.exit(1)
  })
}

import path from 'node:path'
import { fileURLToPath } from 'node:url'

const SERVER_DIR = path.dirname(path.dirname(fileURLToPath(import.meta.url)))

function numberFromEnv(name, fallback) {
  const raw = process.env[name]
  if (!raw) return fallback
  const parsed = Number(raw)
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback
}

function listFromEnv(name, fallback) {
  const raw = process.env[name]
  if (!raw) return fallback
  return raw
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean)
}

export const config = {
  serverDir: SERVER_DIR,
  publicDir: path.resolve(SERVER_DIR, '..', 'dist'),
  // Managed hosts (Render, Railway, Fly) inject PORT and require a 0.0.0.0 bind.
  host: process.env.NOVA_HOST || (process.env.PORT ? '0.0.0.0' : '127.0.0.1'),
  port: numberFromEnv('NOVA_PORT', numberFromEnv('PORT', 8787)),
  version: '1.0.0',

  limits: {
    linkBodyBytes: 16 * 1024,
    messageBodyBytes: 64 * 1024,
    fileBytes: 100 * 1024 * 1024,
    screenshotBytes: 10 * 1024 * 1024,
    maxMessageChars: 20000,
    maxHtmlBytes: 1.5 * 1024 * 1024,
    maxScriptBytes: 256 * 1024,
    maxScriptsToFetch: 6,
    maxFetchRedirects: 5,
  },

  timeouts: {
    dns: 5000,
    fetch: 15000,
    overallLink: 45000,
    overallFile: 120000,
    overallMessage: 90000,
    ocr: 60000,
    threatIntel: 12000,
    yaraScan: 5000,
  },

  // Scanners never execute uploaded content. This flag only ever affects outbound
  // URL fetching, and exists so the test-suite can scan a loopback fixture server.
  allowPrivateTargetsFromEnv: () => process.env.NOVA_ALLOW_PRIVATE_TARGETS === '1',

  corsOrigins: listFromEnv('NOVA_CORS_ORIGINS', [
    'http://127.0.0.1:5173',
    'http://localhost:5173',
  ]),

  rateLimit: {
    windowMs: 60_000,
    maxScans: numberFromEnv('NOVA_RATE_LIMIT', 30),
  },

  threatIntel: {
    virusTotalKey: process.env.VIRUSTOTAL_API_KEY || '',
    googleSafeBrowsingKey: process.env.GOOGLE_SAFE_BROWSING_API_KEY || '',
    urlHausKey: process.env.URLHAUS_AUTH_KEY || '',
    enablePublicIntel: process.env.NOVA_DISABLE_PUBLIC_INTEL !== '1',
    userAgent: 'NOVA-Scanner/1.0',
  },

  yaraRulesPath: path.join(SERVER_DIR, 'rules', 'nova.yar'),
}

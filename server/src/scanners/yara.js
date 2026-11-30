import { createRequire } from 'node:module'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { config } from '../config.js'

let state = {
  status: 'idle', // idle | ready | failed
  rules: null,
  error: null,
  ruleCount: 0,
  engine: null,
}
let initPromise = null

async function doInit() {
  try {
    const require = createRequire(import.meta.url)
    const packagePath = require.resolve('@virustotal/yara-x/package.json')
    const wasmPath = path.join(path.dirname(packagePath), 'pkg', 'yara_x_js_bg.wasm')

    const yaraModule = await import('@virustotal/yara-x')
    yaraModule.initSync({ module: readFileSync(wasmPath) })

    const compiler = new yaraModule.Compiler()
    try {
      const source = readFileSync(config.yaraRulesPath, 'utf8')
      compiler.addSource(source)
      if (compiler.errors && compiler.errors.length > 0) {
        throw new Error(compiler.errors.join('; '))
      }
      const rules = compiler.build()
      state = {
        status: 'ready',
        rules,
        error: null,
        ruleCount: (source.match(/^\s*rule\s+/gm) || []).length,
        engine: yaraModule,
      }
    } finally {
      compiler.free()
    }
  } catch (error) {
    state = { status: 'failed', rules: null, error: error.message, ruleCount: 0, engine: null }
  }
  return state
}

/**
 * Loads the YARA-X WebAssembly engine from disk. No native code, no network,
 * and the compiled ruleset is reused for the process lifetime.
 */
export async function initYara() {
  if (state.status === 'ready' || state.status === 'failed') return state
  if (!initPromise) initPromise = doInit()
  return initPromise
}

export async function yaraStatus() {
  const current = await initYara()
  return {
    available: current.status === 'ready',
    rules: current.ruleCount,
    error: current.error,
  }
}

/**
 * Scans a buffer in the YARA-X WASM sandbox with a hard timeout.
 * Returns matches with their metadata; never throws for a clean file.
 */
export async function scanWithYara(buffer) {
  const current = await initYara()
  if (current.status !== 'ready') {
    return { available: false, matches: [], error: current.error }
  }

  let scanner
  try {
    scanner = current.rules.scanner()
    scanner.setTimeoutMs(config.timeouts.yaraScan)
    scanner.setMaxMatchesPerPattern(3)
    const payload = new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.length)
    const result = scanner.scan(payload)
    if (!result || !result.valid) {
      return { available: true, matches: [], error: 'YARA engine reported an invalid scan result.' }
    }
    const matches = (result.matches || []).map((match) => {
      const metadata = {}
      for (const entry of match.metadata || []) metadata[entry.identifier] = entry.value
      return {
        rule: match.identifier,
        namespace: match.namespace || 'default',
        tags: match.tags || [],
        severity: String(metadata.severity || 'medium').toLowerCase(),
        description: metadata.description || '',
        category: metadata.category || 'generic',
        matchedPatterns: (match.patterns || []).length,
        strings: (match.patterns || []).reduce(
          (total, pattern) => total + (pattern.matches || []).length,
          0,
        ),
      }
    })
    return { available: true, matches, error: null }
  } catch (error) {
    return { available: true, matches: [], error: error.message }
  } finally {
    if (scanner) scanner.free()
  }
}

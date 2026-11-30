import { createWorker } from 'tesseract.js'
import { config } from '../config.js'
import { ScanError } from './errors.js'

let workerPromise = null
let queue = Promise.resolve()

function withTimeout(promise, timeoutMs) {
  let timer
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(new ScanError('OCR_TIMEOUT', 504, 'Reading the screenshot timed out. Try a smaller or clearer image.'))
    }, timeoutMs)
  })
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer))
}

async function getWorker() {
  if (!workerPromise) {
    // The English model is fetched once per process and kept inside the worker.
    // tesseract.js's on-disk cache is not used: its cached file is not reliably
    // reloadable in Node, and a corrupt cache would block every OCR request.
    workerPromise = createWorker('eng', 1, {
      // Never write model data to the working directory; keep it in memory.
      cacheMethod: 'none',
      logger: () => {},
      errorHandler: () => {},
    })
    workerPromise.catch(() => {
      workerPromise = null
    })
  }
  return workerPromise
}

/**
 * Starts the OCR worker ahead of the first request so the one-time language
 * model download happens at boot instead of during a user's scan.
 */
export async function warmOcr() {
  try {
    await getWorker()
    return true
  } catch {
    workerPromise = null
    return false
  }
}

export async function shutdownOcr() {
  const pending = workerPromise
  workerPromise = null
  if (!pending) return
  try {
    const worker = await pending
    await worker?.terminate()
  } catch {
    /* worker already gone */
  }
}

export async function ocrStatus() {
  return {
    available: true,
    engine: 'tesseract.js (eng)',
    note: 'The English model is downloaded on first use and reused for the lifetime of the server process.',
  }
}

/**
 * Extracts text from an uploaded screenshot. Processing happens in the local
 * Tesseract worker; the image is never sent to a third party.
 */
export async function ocrImage(buffer) {
  let worker
  try {
    worker = await getWorker()
  } catch (error) {
    workerPromise = null
    throw new ScanError('OCR_UNAVAILABLE', 503, `Text recognition is unavailable: ${error.message}`)
  }

  const task = queue.then(async () => {
    const { data } = await worker.recognize(buffer)
    return {
      text: String(data.text || '').replace(/[ \t]+\n/g, '\n').trim(),
      confidence: Math.round(Number(data.confidence) || 0),
      words: Array.isArray(data.words) ? data.words.length : undefined,
    }
  })

  queue = task.then(
    () => undefined,
    () => undefined,
  )

  try {
    return await withTimeout(task, config.timeouts.ocr)
  } catch (error) {
    // A failed or timed-out recognition can leave the worker wedged; rebuild it.
    const broken = workerPromise
    workerPromise = null
    try {
      const instance = await broken
      await instance?.terminate()
    } catch {
      /* ignore termination errors */
    }
    if (error instanceof ScanError) throw error
    throw new ScanError('OCR_UNAVAILABLE', 503, `Text recognition failed: ${error.message}`)
  }
}

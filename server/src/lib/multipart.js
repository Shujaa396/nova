import Busboy from 'busboy'
import { randomUUID } from 'node:crypto'
import { createWriteStream } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { pipeline } from 'node:stream/promises'
import { ScanError, scanErrors } from './errors.js'

/**
 * Streams a multipart body into bounded memory or private temporary files,
 * enforcing size limits while reading.
 */
export async function readMultipart(request, options = {}) {
  const maxFileBytes = options.maxFileBytes ?? 10 * 1024 * 1024
  const maxFiles = options.maxFiles ?? 1
  const maxFieldBytes = options.maxFieldBytes ?? 32 * 1024

  let busboy
  try {
    busboy = Busboy({
      headers: request.headers,
      limits: {
        fileSize: maxFileBytes,
        files: maxFiles,
        fields: 8,
        fieldSize: maxFieldBytes,
        parts: 12,
      },
    })
  } catch {
    throw scanErrors.badRequest('Expected a multipart/form-data upload.')
  }

  const tempDir = options.tempFiles ? await mkdtemp(path.join(os.tmpdir(), 'nova-upload-')) : null
  let cleaned = false
  const cleanup = async () => {
    if (!tempDir || cleaned) return
    cleaned = true
    await rm(tempDir, { recursive: true, force: true })
  }

  return new Promise((resolve, reject) => {
    const fields = {}
    const files = []
    const pendingFiles = []
    let failure = null
    let finished = false

    const fail = (error) => {
      if (!failure) failure = error
      request.unpipe(busboy)
      request.resume()
    }

    busboy.on('field', (name, value) => {
      fields[name] = value
    })

    busboy.on('file', (name, stream, info) => {
      const chunks = []
      const filePath = tempDir ? path.join(tempDir, randomUUID()) : null
      let size = 0
      let truncated = false

      stream.on('data', (chunk) => {
        size += chunk.length
        if (!filePath) chunks.push(chunk)
      })
      stream.on('limit', () => {
        truncated = true
      })

      const completed = filePath
        ? pipeline(stream, createWriteStream(filePath, { flags: 'wx', mode: 0o600 }))
        : new Promise((resolveFile, rejectFile) => {
            stream.on('end', resolveFile)
            stream.on('error', rejectFile)
          })

      pendingFiles.push(completed.then(() => {
        if (truncated) {
          fail(scanErrors.fileTooLarge(Math.round(maxFileBytes / (1024 * 1024))))
          return
        }
        const file = {
          field: name,
          filename: String(info.filename || 'upload')
            .replace(/[\\/\u0000-\u001f\u007f]/g, '_')
            .slice(0, 200),
          mimeType: String(info.mimeType || 'application/octet-stream'),
          size,
        }
        if (filePath) file.path = filePath
        else file.buffer = Buffer.concat(chunks)
        files.push(file)
      }).catch(() => {
        fail(
          filePath
            ? new ScanError('UPLOAD_STORAGE_FAILED', 500, 'The upload could not be staged safely.')
            : scanErrors.badRequest('The upload stream failed.'),
        )
      }))
    })

    busboy.on('filesLimit', () => {
      fail(scanErrors.badRequest('Only one file can be uploaded per scan.'))
    })
    busboy.on('fieldsLimit', () => {
      fail(scanErrors.badRequest('Too many form fields were submitted.'))
    })
    busboy.on('partsLimit', () => {
      fail(scanErrors.badRequest('Too many multipart sections were submitted.'))
    })
    busboy.on('error', () => {
      fail(scanErrors.badRequest('The upload could not be parsed.'))
    })
    busboy.on('close', () => {
      if (finished) return
      finished = true
      void Promise.all(pendingFiles).then(async () => {
        if (failure) {
          await cleanup()
          reject(failure)
          return
        }
        resolve({ fields, files, cleanup })
      }).catch(reject)
    })

    request.on('aborted', () => {
      if (finished) return
      fail(scanErrors.badRequest('The upload was interrupted.'))
      busboy.destroy()
    })

    request.pipe(busboy)
  })
}

export function findUpload(files, fieldName) {
  return files.find((file) => file.field === fieldName) || null
}

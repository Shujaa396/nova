import Busboy from 'busboy'
import { scanErrors } from './errors.js'

/**
 * Streams a multipart body and buffers only the parts we need, enforcing size
 * limits while reading so a huge upload cannot exhaust memory.
 */
export function readMultipart(request, options = {}) {
  const maxFileBytes = options.maxFileBytes ?? 10 * 1024 * 1024
  const maxFiles = options.maxFiles ?? 1
  const maxFieldBytes = options.maxFieldBytes ?? 32 * 1024

  return new Promise((resolve, reject) => {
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
      reject(scanErrors.badRequest('Expected a multipart/form-data upload.'))
      return
    }

    const fields = {}
    const files = []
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
      let size = 0
      let truncated = false

      stream.on('data', (chunk) => {
        size += chunk.length
        chunks.push(chunk)
      })
      stream.on('limit', () => {
        truncated = true
      })
      stream.on('error', () => {
        fail(scanErrors.badRequest('The upload stream failed.'))
      })
      stream.on('end', () => {
        if (truncated) {
          fail(scanErrors.fileTooLarge(Math.round(maxFileBytes / (1024 * 1024))))
          return
        }
        files.push({
          field: name,
          filename: String(info.filename || 'upload').replace(/[\\/]/g, '_').slice(0, 200),
          mimeType: String(info.mimeType || 'application/octet-stream'),
          buffer: Buffer.concat(chunks),
          size,
        })
      })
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
      if (failure) {
        reject(failure)
        return
      }
      resolve({ fields, files })
    })

    request.on('aborted', () => {
      if (finished) return
      finished = true
      reject(scanErrors.badRequest('The upload was interrupted.'))
    })

    request.pipe(busboy)
  })
}

export function findUpload(files, fieldName) {
  return files.find((file) => file.field === fieldName) || null
}

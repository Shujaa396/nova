import { countOccurrences } from '../bytes.js'

const EMBEDDED_SIGNATURES = [
  { label: 'Windows executable (MZ)', bytes: Buffer.from('MZ') },
  { label: 'ZIP archive', bytes: Buffer.from('PK\u0003\u0004', 'latin1') },
  { label: 'PDF document', bytes: Buffer.from('%PDF-') },
  { label: 'PHP code', bytes: Buffer.from('<?php') },
  { label: 'HTML document', bytes: Buffer.from('<html') },
  { label: 'shell script', bytes: Buffer.from('#!/bin/') },
]

function readPngSize(buffer) {
  if (buffer.length < 24) return null
  if (buffer.toString('latin1', 12, 16) !== 'IHDR') return null
  return { width: buffer.readUInt32BE(16), height: buffer.readUInt32BE(20) }
}

function readJpegSize(buffer) {
  let offset = 2
  while (offset + 9 < buffer.length) {
    if (buffer[offset] !== 0xff) {
      offset += 1
      continue
    }
    const marker = buffer[offset + 1]
    if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
      return { height: buffer.readUInt16BE(offset + 5), width: buffer.readUInt16BE(offset + 7) }
    }
    if (marker === 0xd8 || marker === 0xd9) {
      offset += 2
      continue
    }
    const length = buffer.readUInt16BE(offset + 2)
    if (length < 2) break
    offset += 2 + length
  }
  return null
}

function readGifSize(buffer) {
  if (buffer.length < 10) return null
  return { width: buffer.readUInt16LE(6), height: buffer.readUInt16LE(8) }
}

function readBmpSize(buffer) {
  if (buffer.length < 26) return null
  return { width: Math.abs(buffer.readInt32LE(18)), height: Math.abs(buffer.readInt32LE(22)) }
}

/**
 * Image inspection: dimensions, trailing data after the logical end of file,
 * and embedded executable/script signatures (polyglot files).
 */
export function analyzeImage(buffer, kind) {
  const result = {
    valid: false,
    width: null,
    height: null,
    trailingBytes: 0,
    trailingPreview: '',
    embeddedSignatures: [],
    commentMarkers: [],
  }

  try {
    if (kind === 'png') {
      result.valid = buffer.length > 8 && buffer.toString('latin1', 1, 4) === 'PNG'
      const size = readPngSize(buffer)
      if (size) Object.assign(result, size)
      const iend = buffer.lastIndexOf(Buffer.from('IEND', 'latin1'))
      if (iend !== -1 && iend + 8 < buffer.length) {
        result.trailingBytes = buffer.length - (iend + 8)
        result.trailingPreview = buffer.subarray(iend + 8, iend + 8 + 64).toString('latin1')
      }
      if (buffer.includes(Buffer.from('tEXt'))) result.commentMarkers.push('tEXt chunk')
      if (buffer.includes(Buffer.from('zTXt'))) result.commentMarkers.push('zTXt chunk')
    } else if (kind === 'jpeg') {
      result.valid = buffer.length > 3 && buffer[0] === 0xff && buffer[1] === 0xd8
      const size = readJpegSize(buffer)
      if (size) Object.assign(result, size)
      const eoi = buffer.lastIndexOf(Buffer.from([0xff, 0xd9]))
      if (eoi !== -1 && eoi + 2 < buffer.length) {
        result.trailingBytes = buffer.length - (eoi + 2)
        result.trailingPreview = buffer.subarray(eoi + 2, eoi + 2 + 64).toString('latin1')
      }
    } else if (kind === 'gif') {
      result.valid = buffer.toString('latin1', 0, 3) === 'GIF'
      const size = readGifSize(buffer)
      if (size) Object.assign(result, size)
      const trailer = buffer.lastIndexOf(0x3b)
      if (trailer !== -1 && trailer + 1 < buffer.length) {
        result.trailingBytes = buffer.length - (trailer + 1)
      }
      const php = countOccurrences(buffer.toString('latin1'), '<?php')
      if (php > 0) result.embeddedSignatures.push('PHP code')
    } else if (kind === 'bmp') {
      result.valid = buffer[0] === 0x42 && buffer[1] === 0x4d
      const size = readBmpSize(buffer)
      if (size) Object.assign(result, size)
    } else if (kind === 'webp') {
      result.valid = buffer.toString('latin1', 0, 4) === 'RIFF' && buffer.toString('latin1', 8, 12) === 'WEBP'
    }
  } catch {
    result.valid = false
  }

  // Look for embedded payload signatures outside the first few bytes.
  for (const signature of EMBEDDED_SIGNATURES) {
    let index = buffer.indexOf(signature.bytes, 16)
    while (index !== -1 && result.embeddedSignatures.length < 8) {
      if (!result.embeddedSignatures.includes(signature.label)) {
        result.embeddedSignatures.push(signature.label)
      }
      index = buffer.indexOf(signature.bytes, index + signature.bytes.length)
    }
  }

  return result
}

export function imageDimensionsText(image) {
  if (!image?.width || !image?.height) return null
  return `${image.width} × ${image.height} px`
}

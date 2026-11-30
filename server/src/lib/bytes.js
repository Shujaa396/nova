import crypto from 'node:crypto'

export function computeHashes(buffer) {
  return {
    sha256: crypto.createHash('sha256').update(buffer).digest('hex'),
    sha1: crypto.createHash('sha1').update(buffer).digest('hex'),
    md5: crypto.createHash('md5').update(buffer).digest('hex'),
    size: buffer.length,
  }
}

/** Shannon entropy in bits per byte (0..8). */
export function entropy(buffer) {
  if (!buffer || buffer.length === 0) return 0
  const counts = new Uint32Array(256)
  for (let index = 0; index < buffer.length; index += 1) counts[buffer[index]] += 1
  let value = 0
  for (let index = 0; index < 256; index += 1) {
    if (counts[index] === 0) continue
    const probability = counts[index] / buffer.length
    value -= probability * Math.log2(probability)
  }
  return Math.round(value * 100) / 100
}

export function countOccurrences(haystack, needle) {
  if (!needle) return 0
  let count = 0
  let index = haystack.indexOf(needle)
  while (index !== -1) {
    count += 1
    index = haystack.indexOf(needle, index + needle.length)
  }
  return count
}

/** Searches both ASCII and UTF-16LE encodings without decoding the whole file. */
export function countWideAndAscii(buffer, text) {
  const ascii = buffer.toString('latin1').toLowerCase()
  const lower = text.toLowerCase()
  let count = countOccurrences(ascii, lower)
  if (text.length > 4) {
    const wide = buffer.toString('utf16le').toLowerCase()
    count += countOccurrences(wide, lower)
  }
  return count
}

export function containsAny(buffer, needles) {
  for (const needle of needles) {
    if (buffer.includes(needle)) return true
  }
  return false
}

export function printableRatio(buffer) {
  if (buffer.length === 0) return 0
  const sample = buffer.subarray(0, Math.min(buffer.length, 4096))
  let printable = 0
  for (const byte of sample) {
    if (byte === 9 || byte === 10 || byte === 13 || (byte >= 32 && byte <= 126)) printable += 1
  }
  return printable / sample.length
}

export function toLatin1(buffer) {
  return buffer.toString('latin1')
}

export function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

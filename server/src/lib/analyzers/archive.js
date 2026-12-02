import zlib from 'node:zlib'
import { entropy } from '../bytes.js'

const EXECUTABLE_EXTENSIONS = /\.(exe|dll|scr|sys|com|pif|cpl|ocx|msi|jar|vbs|vbe|wsf|wsh|hta|bat|cmd|ps1|lnk|reg|iso|img)$/i
const SCRIPT_EXTENSIONS = /\.(vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|ps1|sh|py|pl|php|asp|aspx|jsp)$/i

function readUInt64Safe(buffer, offset) {
  if (offset + 8 > buffer.length) return null
  const value = buffer.readBigUInt64LE(offset)
  return value > BigInt(Number.MAX_SAFE_INTEGER) ? null : Number(value)
}

function findEndOfCentralDirectory(buffer) {
  const start = Math.max(0, buffer.length - 65557)
  for (let offset = buffer.length - 22; offset >= start; offset -= 1) {
    if (buffer.readUInt32LE(offset) === 0x06054b50) {
      return offset
    }
  }
  return null
}

function inflateSafely(buffer, method, compressedSize, maxOutput = 1024 * 1024) {
  try {
    if (method === 0) return buffer.subarray(0, Math.min(buffer.length, maxOutput))
    if (method === 8) {
      return zlib.inflateRawSync(buffer.subarray(0, compressedSize), {
        maxOutputLength: maxOutput,
      })
    }
  } catch {
    return null
  }
  return null
}

/**
 * Reads the ZIP central directory only. Entries are never extracted to disk;
 * small metadata files may be inflated in memory under a hard output cap.
 */
export function analyzeZip(buffer) {
  const result = {
    valid: false,
    entries: [],
    entryCount: 0,
    macroEntries: [],
    executableEntries: [],
    scriptEntries: [],
    encryptedEntries: 0,
    totalUncompressed: 0,
    compressionBomb: false,
    pathTraversal: [],
    contentTypes: null,
    hasMacroContentType: false,
    isOoxml: false,
    mobile: {
      androidManifest: false,
      dexFiles: 0,
      nativeLibraries: 0,
      androidSignerFiles: 0,
      iosInfoPlists: 0,
      iosCodeSignatureFiles: 0,
      iosProvisioningProfiles: 0,
    },
    comment: '',
  }

  const eocd = findEndOfCentralDirectory(buffer)
  if (eocd === null) return result

  try {
    const entryCount = buffer.readUInt16LE(eocd + 10)
    const centralSize = buffer.readUInt32LE(eocd + 12)
    const centralOffset = buffer.readUInt32LE(eocd + 16)
    const commentLength = buffer.readUInt16LE(eocd + 20)
    if (commentLength > 0 && eocd + 22 + commentLength <= buffer.length) {
      result.comment = buffer.toString('utf8', eocd + 22, eocd + 22 + commentLength).slice(0, 200)
    }
    if (entryCount === 0xffff || centralOffset === 0xffffffff) {
      // ZIP64: fall back to a bounded local-header listing below.
      return scanLocalHeaders(buffer, result)
    }
    if (centralOffset + centralSize > buffer.length) return result

    result.valid = true
    let cursor = centralOffset
    let count = 0

    for (let index = 0; index < Math.min(entryCount, 800); index += 1) {
      if (cursor + 46 > buffer.length) break
      if (buffer.readUInt32LE(cursor) !== 0x02014b50) break

      const flags = buffer.readUInt16LE(cursor + 8)
      const method = buffer.readUInt16LE(cursor + 10)
      const compressedSize = buffer.readUInt32LE(cursor + 20)
      const uncompressedSize = buffer.readUInt32LE(cursor + 24)
      const nameLength = buffer.readUInt16LE(cursor + 28)
      const extraLength = buffer.readUInt16LE(cursor + 30)
      const entryCommentLength = buffer.readUInt16LE(cursor + 32)
      const localOffset = buffer.readUInt32LE(cursor + 42)
      if (cursor + 46 + nameLength > buffer.length) break
      const name = buffer.toString(flags & 0x800 ? 'utf8' : 'latin1', cursor + 46, cursor + 46 + nameLength)
      trackMobileEntry(result, name)

      const entry = {
        name,
        compressedSize,
        uncompressedSize,
        method: method === 0 ? 'stored' : method === 8 ? 'deflate' : `method-${method}`,
        encrypted: Boolean(flags & 0x1),
        directory: name.endsWith('/'),
        ratio: compressedSize > 0 ? Math.round((uncompressedSize / compressedSize) * 10) / 10 : null,
      }

      result.entries.push(entry)
      result.entryCount += 1
      if (!entry.directory) result.totalUncompressed += uncompressedSize
      if (entry.encrypted) result.encryptedEntries += 1

      if (/vbaProject\.bin$/i.test(name) || /(^|\/)(vba|macros?)\//i.test(name)) {
        result.macroEntries.push(name)
      }
      if (EXECUTABLE_EXTENSIONS.test(name)) result.executableEntries.push(name)
      if (SCRIPT_EXTENSIONS.test(name)) result.scriptEntries.push(name)
      if (name.includes('../') || name.startsWith('/') || /^[a-z]:\\/i.test(name)) {
        result.pathTraversal.push(name)
      }
      if (uncompressedSize > 5 * 1024 * 1024 && compressedSize > 0 && uncompressedSize / compressedSize > 200) {
        result.compressionBomb = true
      }

      if (name === '[Content_Types].xml') {
        result.isOoxml = true
        const content = readEntryContent(buffer, localOffset, compressedSize, method)
        if (content) {
          result.contentTypes = content.subarray(0, 3000).toString('utf8')
          result.hasMacroContentType = /macroEnabled/i.test(result.contentTypes)
        }
      }

      cursor += 46 + nameLength + extraLength + entryCommentLength
      count += 1
    }

    if (count === 0) result.valid = false
    if (result.totalUncompressed > 500 * 1024 * 1024) result.compressionBomb = true
    result.entries = result.entries.slice(0, 100)
  } catch {
    result.valid = result.entryCount > 0
  }

  return result
}

function readEntryContent(buffer, localOffset, compressedSize, method) {
  try {
    if (localOffset + 30 > buffer.length) return null
    if (buffer.readUInt32LE(localOffset) !== 0x04034b50) return null
    const nameLength = buffer.readUInt16LE(localOffset + 26)
    const extraLength = buffer.readUInt16LE(localOffset + 28)
    const dataStart = localOffset + 30 + nameLength + extraLength
    const dataEnd = dataStart + compressedSize
    if (dataEnd > buffer.length) return null
    return inflateSafely(buffer.subarray(dataStart, dataEnd), method, compressedSize)
  } catch {
    return null
  }
}

function scanLocalHeaders(buffer, result) {
  let offset = 0
  let count = 0
  while (offset + 30 <= buffer.length && count < 400) {
    if (buffer.readUInt32LE(offset) !== 0x04034b50) break
    const flags = buffer.readUInt16LE(offset + 6)
    const method = buffer.readUInt16LE(offset + 8)
    const compressedSize = buffer.readUInt32LE(offset + 18)
    const uncompressedSize = buffer.readUInt32LE(offset + 22)
    const nameLength = buffer.readUInt16LE(offset + 26)
    const extraLength = buffer.readUInt16LE(offset + 28)
    const name = buffer.toString(flags & 0x800 ? 'utf8' : 'latin1', offset + 30, offset + 30 + nameLength)
    trackMobileEntry(result, name)
    result.entries.push({
      name,
      compressedSize,
      uncompressedSize,
      method: method === 0 ? 'stored' : method === 8 ? 'deflate' : `method-${method}`,
      encrypted: Boolean(flags & 0x1),
      directory: name.endsWith('/'),
      ratio: compressedSize > 0 ? Math.round((uncompressedSize / compressedSize) * 10) / 10 : null,
    })
    result.entryCount += 1
    if (/vbaProject\.bin$/i.test(name)) result.macroEntries.push(name)
    if (EXECUTABLE_EXTENSIONS.test(name)) result.executableEntries.push(name)
    if (SCRIPT_EXTENSIONS.test(name)) result.scriptEntries.push(name)
    if (name === '[Content_Types].xml') {
      result.isOoxml = true
      const content = readEntryContent(buffer, offset, compressedSize, method)
      if (content) {
        result.contentTypes = content.subarray(0, 3000).toString('utf8')
        result.hasMacroContentType = /macroEnabled/i.test(result.contentTypes)
      }
    }
    if (compressedSize === 0 || compressedSize > buffer.length) break
    offset += 30 + nameLength + extraLength + compressedSize
    count += 1
  }
  result.valid = count > 0
  return result
}

function trackMobileEntry(result, name) {
  const mobile = result.mobile
  if (name === 'AndroidManifest.xml') mobile.androidManifest = true
  if (/^classes\d*\.dex$/i.test(name)) mobile.dexFiles += 1
  if (/^lib\/[^/]+\/[^/]+\.so$/i.test(name)) mobile.nativeLibraries += 1
  if (/^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(name)) mobile.androidSignerFiles += 1
  if (/^Payload\/[^/]+\.app\/Info\.plist$/i.test(name)) mobile.iosInfoPlists += 1
  if (/^Payload\/[^/]+\.app\/_CodeSignature\/CodeResources$/i.test(name)) mobile.iosCodeSignatureFiles += 1
  if (/^Payload\/[^/]+\.app\/embedded\.mobileprovision$/i.test(name)) mobile.iosProvisioningProfiles += 1
}

export function analyzeRar(buffer) {
  return {
    valid: buffer.length >= 8,
    encrypted: buffer.includes(Buffer.from('*ENDARC')) ? false : null,
    entropy: entropy(buffer),
  }
}

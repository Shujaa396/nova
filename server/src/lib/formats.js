import { printableRatio } from './bytes.js'

const EXTENSION_KINDS = new Map([
  ['.pdf', 'pdf'],
  ['.doc', 'ole'],
  ['.docx', 'zip'],
  ['.docm', 'zip'],
  ['.xls', 'ole'],
  ['.xlsx', 'zip'],
  ['.xlsm', 'zip'],
  ['.ppt', 'ole'],
  ['.pptx', 'zip'],
  ['.zip', 'zip'],
  ['.apk', 'zip'],
  ['.ipa', 'zip'],
  ['.png', 'png'],
  ['.jpg', 'jpeg'],
  ['.jpeg', 'jpeg'],
  ['.gif', 'gif'],
  ['.webp', 'webp'],
  ['.bmp', 'bmp'],
  ['.exe', 'pe'],
  ['.dll', 'pe'],
  ['.scr', 'pe'],
  ['.msi', 'ole'],
  ['.js', 'script'],
  ['.mjs', 'script'],
  ['.vbs', 'script'],
  ['.ps1', 'script'],
  ['.bat', 'script'],
  ['.cmd', 'script'],
  ['.hta', 'script'],
  ['.txt', 'text'],
  ['.log', 'text'],
  ['.csv', 'text'],
  ['.html', 'html'],
  ['.htm', 'html'],
  ['.rtf', 'rtf'],
  ['.rar', 'rar'],
  ['.7z', '7z'],
  ['.elf', 'elf'],
])

/** Browsers and the file form accept these extensions. */
export const ALLOWED_EXTENSIONS = [
  '.pdf', '.doc', '.docx', '.docm', '.xls', '.xlsx', '.xlsm', '.ppt', '.pptx',
  '.txt', '.zip', '.apk', '.ipa', '.png', '.jpg', '.jpeg', '.gif', '.webp', '.exe', '.dll',
  '.msi', '.js', '.mjs', '.vbs', '.ps1', '.bat', '.cmd', '.hta', '.rtf',
]

export const IMAGE_KINDS = new Set(['png', 'jpeg', 'gif', 'webp', 'bmp'])

export function extensionOf(fileName) {
  const index = String(fileName || '').lastIndexOf('.')
  if (index <= 0) return ''
  return fileName.slice(index).toLowerCase()
}

export function expectedKindForExtension(fileName) {
  return EXTENSION_KINDS.get(extensionOf(fileName)) || 'unknown'
}

/**
 * Detects the real container type from magic bytes. The declared extension is
 * never trusted for analysis decisions.
 */
export function detectFileType(buffer, fileName = '') {
  const declaredKind = expectedKindForExtension(fileName)

  if (buffer.length >= 4 && buffer[0] === 0x7f && buffer[1] === 0x45 && buffer[2] === 0x4c && buffer[3] === 0x46) {
    return make('elf', 'ELF executable', declaredKind)
  }
  if (buffer.length >= 2 && buffer[0] === 0x4d && buffer[1] === 0x5a) {
    return make('pe', 'Windows PE executable', declaredKind)
  }
  if (buffer.length >= 5 && buffer.toString('latin1', 0, 5) === '%PDF-') {
    return make('pdf', 'PDF document', declaredKind)
  }
  if (buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b && (buffer[2] === 0x03 || buffer[2] === 0x05 || buffer[2] === 0x07)) {
    const hint = zipSubtype(buffer)
    return make('zip', hint, declaredKind)
  }
  if (buffer.length >= 8 && buffer.readUInt32BE(0) === 0xd0cf11e0 && buffer.readUInt32BE(4) === 0xa1b11ae1) {
    return make('ole', 'OLE compound document (legacy Office / MSI)', declaredKind)
  }
  if (buffer.length >= 8 && buffer.readUInt32BE(0) === 0x89504e47 && buffer.readUInt32BE(4) === 0x0d0a1a0a) {
    return make('png', 'PNG image', declaredKind)
  }
  if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return make('jpeg', 'JPEG image', declaredKind)
  }
  if (buffer.length >= 6) {
    const head = buffer.toString('latin1', 0, 6)
    if (head === 'GIF87a' || head === 'GIF89a') return make('gif', 'GIF image', declaredKind)
  }
  if (buffer.length >= 12) {
    const riff = buffer.toString('latin1', 0, 4)
    const webp = buffer.toString('latin1', 8, 12)
    if (riff === 'RIFF' && webp === 'WEBP') return make('webp', 'WebP image', declaredKind)
  }
  if (buffer.length >= 2 && buffer[0] === 0x42 && buffer[1] === 0x4d) {
    return make('bmp', 'Bitmap image', declaredKind)
  }
  if (buffer.length >= 5 && buffer.toString('latin1', 0, 5) === '{\\rtf') {
    return make('rtf', 'RTF document', declaredKind)
  }
  if (buffer.length >= 8 && buffer.toString('latin1', 0, 4) === 'Rar!') {
    return make('rar', 'RAR archive', declaredKind)
  }
  if (buffer.length >= 6 && buffer.readUInt32BE(0) === 0x377abcaf && buffer.readUInt16BE(4) === 0x271c) {
    return make('7z', '7-Zip archive', declaredKind)
  }

  const text = buffer.subarray(0, 4096).toString('utf8').trimStart().toLowerCase()
  if (text.startsWith('<!doctype html') || text.startsWith('<html')) {
    return make('html', 'HTML document', declaredKind)
  }
  if (text.startsWith('<?php') || text.startsWith('#!')) {
    return make('script', 'Script file', declaredKind)
  }

  if (declaredKind === 'script' || declaredKind === 'html' || declaredKind === 'text') {
    return make(declaredKind, declaredKind === 'text' ? 'Text file' : `${declaredKind} file`, declaredKind)
  }
  if (printableRatio(buffer) > 0.92 && buffer.length > 0) {
    return make('text', 'Plain text', declaredKind)
  }
  return make('unknown', 'Unrecognised binary data', declaredKind)
}

function make(kind, label, declaredKind) {
  const family =
    kind === 'pe' || kind === 'elf' ? 'executable'
      : kind === 'zip' || kind === 'rar' || kind === '7z' ? 'archive'
        : kind === 'pdf' || kind === 'ole' || kind === 'rtf' ? 'document'
          : IMAGE_KINDS.has(kind) ? 'image'
            : kind === 'script' || kind === 'html' ? 'script'
              : 'text'
  const mismatch = declaredKind !== 'unknown' && declaredKind !== kind
  return {
    kind,
    label,
    family,
    declaredKind,
    declaredMismatch: mismatch,
    isOffice: kind === 'ole' || kind === 'zip',
  }
}

function zipSubtype(buffer) {
  const text = buffer.toString('latin1')
  const macroHint = text.includes('vbaProject.bin') || text.includes('macroEnabled')
  if (text.includes('[Content_Types].xml')) {
    if (text.includes('word/')) return macroHint ? 'Office Word document with macros (OOXML)' : 'Office Word document (OOXML)'
    if (text.includes('xl/')) return macroHint ? 'Office Excel workbook with macros (OOXML)' : 'Office Excel workbook (OOXML)'
    if (text.includes('ppt/')) return 'Office PowerPoint presentation (OOXML)'
    return 'Office Open XML package'
  }
  return 'ZIP archive'
}

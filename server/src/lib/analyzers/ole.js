import { countWideAndAscii } from '../bytes.js'

const MACRO_MARKERS = ['VBA', 'Macros', 'ThisDocument', 'Module1', 'AutoOpen', 'Document_Open', 'Workbook_Open', 'Auto_Open']
const AUTORUN_MARKERS = ['AutoOpen', 'Document_Open', 'Workbook_Open', 'Auto_Open', 'DocumentBeforeClose']
const SHELL_MARKERS = ['WScript.Shell', 'Shell.Application', 'CreateObject', 'ShellExecute', 'powershell', 'cmd.exe']
const SUSPICIOUS_API = ['URLDownloadToFile', 'MSXML2.XMLHTTP', 'WinHttp.WinHttpRequest', 'ADODB.Stream', 'Environ(', 'GetObject(']

/**
 * Inspects legacy OLE/CFB containers (DOC, XLS, PPT, MSI) and RTF documents for
 * macro and embedded-object indicators. The container is never opened by an
 * Office application.
 */
export function analyzeOle(buffer) {
  const result = {
    valid: false,
    macroMarkers: {},
    autorunMarkers: {},
    shellMarkers: {},
    suspiciousApi: {},
    hasMacros: false,
    hasAutorun: false,
    hasShellAccess: false,
    encrypted: false,
    streams: 0,
  }

  if (buffer.length < 512) return result
  result.valid = true

  for (const marker of MACRO_MARKERS) {
    const count = countWideAndAscii(buffer, marker)
    if (count > 0) result.macroMarkers[marker] = count
  }
  for (const marker of AUTORUN_MARKERS) {
    const count = countWideAndAscii(buffer, marker)
    if (count > 0) result.autorunMarkers[marker] = count
  }
  for (const marker of SHELL_MARKERS) {
    const count = countWideAndAscii(buffer, marker)
    if (count > 0) result.shellMarkers[marker] = count
  }
  for (const marker of SUSPICIOUS_API) {
    const count = countWideAndAscii(buffer, marker)
    if (count > 0) result.suspiciousApi[marker] = count
  }

  result.hasMacros = Object.keys(result.macroMarkers).length >= 2
  result.hasAutorun = Object.keys(result.autorunMarkers).length > 0
  result.hasShellAccess = Object.keys(result.shellMarkers).length > 0
  result.encrypted = countWideAndAscii(buffer, 'EncryptedPackage') > 0 || buffer.includes(Buffer.from('EncryptionInfo', 'utf16le'))

  // Directory entries in the CFB stream are UTF-16LE names; count the macro stream.
  const wide = buffer.toString('utf16le')
  result.streams = (wide.match(/VBA\/|_VBA_PROJECT/g) || []).length

  return result
}

// JavaScript is common in legitimate interactive forms, so its presence is
// weak on its own. The combination with an automatic action is what raises it.
// AcroForm and object streams are normal PDF internals and are not reported.
const PDF_KEYWORDS = [
  { key: '/JavaScript', weight: 2, title: 'Embedded JavaScript' },
  { key: '/JS', weight: 1, title: 'JavaScript action' },
  { key: '/OpenAction', weight: 2, title: 'Automatic open action' },
  { key: '/AA', weight: 1, title: 'Additional automatic action' },
  { key: '/Launch', weight: 4, title: 'Launch action' },
  { key: '/EmbeddedFile', weight: 4, title: 'Embedded file attachment' },
  { key: '/RichMedia', weight: 2, title: 'Rich media object' },
  { key: '/XFA', weight: 1, title: 'XFA form data' },
  { key: '/SubmitForm', weight: 1, title: 'Form submission action' },
  { key: '/Encrypt', weight: 0, title: 'Encrypted PDF' },
]

/**
 * Scans PDF structure keywords without rendering or parsing embedded objects.
 */
export function analyzePdf(buffer) {
  const text = buffer.toString('latin1')
  const found = []
  const counts = {}

  for (const keyword of PDF_KEYWORDS) {
    let count = 0
    let index = text.indexOf(keyword.key)
    while (index !== -1 && count < 500) {
      // Require a delimiter after the keyword so "/JS" does not match inside
      // "/JavaScript" and double-count the same feature.
      const next = text[index + keyword.key.length] || ' '
      if (!/[A-Za-z0-9]/.test(next)) count += 1
      index = text.indexOf(keyword.key, index + keyword.key.length)
    }
    if (count > 0) {
      counts[keyword.key] = count
      found.push({ ...keyword, count })
    }
  }

  const objectCount = (text.match(/\b\d+\s+\d+\s+obj\b/g) || []).length
  const streamCount = (text.match(/\bstream\b/g) || []).length
  const hasJavascript = Boolean(counts['/JavaScript'] || counts['/JS'])
  const hasOpenAction = Boolean(counts['/OpenAction'] || counts['/AA'])
  const hasLaunch = Boolean(counts['/Launch'])
  const hasEmbedded = Boolean(counts['/EmbeddedFile'])

  return {
    valid: text.startsWith('%PDF-'),
    version: (text.match(/^%PDF-(\d\.\d)/) || [])[1] || null,
    keywords: found,
    objectCount,
    streamCount,
    hasJavascript,
    hasOpenAction,
    hasLaunch,
    hasEmbedded,
    encrypted: Boolean(counts['/Encrypt']),
  }
}

/**
 * Detects RTF object/package embedding, which is a common macro delivery route.
 */
export function analyzeRtf(buffer) {
  const text = buffer.toString('latin1').toLowerCase()
  return {
    oleObjects: (text.match(/\\object/g) || []).length,
    packages: (text.match(/\\objupdate|\\objclass|packager\.shell/i) || []).length,
    equations: (text.match(/\\objclass\s*equation/i) || []).length,
    embeddedExecutable: /\.(exe|dll|scr|js|vbs|ps1)\b/.test(text),
  }
}

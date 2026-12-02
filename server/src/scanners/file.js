import { config } from '../config.js'
import { scanErrors } from '../lib/errors.js'
import { computeHashes, entropy, formatBytes } from '../lib/bytes.js'
import {
  ALLOWED_EXTENSIONS,
  detectFileType,
  extensionOf,
  IMAGE_KINDS,
} from '../lib/formats.js'
import { analyzePe } from '../lib/analyzers/pe.js'
import { analyzeZip } from '../lib/analyzers/archive.js'
import { analyzePdf, analyzeOle, analyzeRtf } from '../lib/analyzers/ole.js'
import { analyzeImage, imageDimensionsText } from '../lib/analyzers/image.js'
import { analyzeCommandScript } from '../lib/jsStatic.js'
import { scanWithYara } from './yara.js'
import { lookupReputation } from '../lib/threatIntel.js'
import {
  buildReport,
  makeCheck,
  makeFinding,
  resolveVerifiedSeverity,
  severityFromScore,
} from '../lib/report.js'

const YARA_WEIGHTS = { high: 10, medium: 5, low: 2 }

export async function scanFile({ buffer, fileName, mimeType }, options = {}) {
  const checks = []
  const findings = []
  let score = 0

  const add = (title, explanation, weight) => {
    if (weight <= 0) {
      findings.push(makeFinding(title, explanation, 'unknown'))
      return
    }
    score += weight
    findings.push(makeFinding(title, explanation, weight >= 6 ? 'threat' : weight >= 3 ? 'suspicious' : 'unknown'))
  }

  const extension = extensionOf(fileName)
  if (!ALLOWED_EXTENSIONS.includes(extension)) {
    throw scanErrors.unsupportedFile(
      `Unsupported file type "${extension || 'unknown'}". Allowed: ${ALLOWED_EXTENSIONS.join(', ')}`,
    )
  }
  if (!buffer || buffer.length === 0) throw scanErrors.emptyFile()
  if (buffer.length > config.limits.fileBytes) {
    throw scanErrors.fileTooLarge(Math.round(config.limits.fileBytes / (1024 * 1024)))
  }
  checks.push(makeCheck('File validation', 'ok', `${formatBytes(buffer.length)} accepted for static inspection.`))

  const hashes = computeHashes(buffer)
  checks.push(makeCheck('Hashing', 'ok', `SHA-256 ${hashes.sha256}`))

  const detected = detectFileType(buffer, fileName)
  checks.push(
    makeCheck(
      'Type identification',
      'ok',
      `Content identified as ${detected.label}; declared extension ${extension}${detected.declaredMismatch ? ' (mismatch)' : ''}.`,
    ),
  )

  if (detected.declaredMismatch) {
    // A PNG named .jpg is common and harmless; an executable disguised as an
    // image is not. Only the executable case is strong evidence.
    const weight = detected.kind === 'pe' || detected.kind === 'elf' ? 6 : 2
    add(
      'File type does not match its extension',
      `The upload is named "${fileName}" (${extension}) but its content is ${detected.label}. Disguised file types are used to bypass user checks and mail filters.`,
      weight,
    )
  }

  const overallEntropy = entropy(buffer)
  const compressedKind = ['zip', 'rar', '7z', 'jpeg', 'png', 'gif', 'webp', 'pdf'].includes(detected.kind)
  if (!compressedKind && overallEntropy > 7.5 && buffer.length > 65536) {
    add(
      'Very high overall entropy',
      `Entropy of ${overallEntropy} bits/byte across ${formatBytes(buffer.length)} suggests encryption, compression or packing rather than plain content.`,
      2,
    )
  }

  let yaraResult = { available: false, matches: [], error: 'not run' }
  try {
    yaraResult = await scanWithYara(buffer)
  } catch (error) {
    yaraResult = { available: false, matches: [], error: error.message }
  }

  if (!yaraResult.available) {
    checks.push(makeCheck('YARA signature scan', 'unavailable', yaraResult.error || 'YARA engine unavailable.'))
    add(
      'YARA signatures were not applied',
      'The YARA engine could not be initialised, so signature matching was not part of this result.',
      0,
    )
  } else {
    checks.push(
      makeCheck(
        'YARA signature scan',
        'ok',
        yaraResult.matches.length > 0
          ? `${yaraResult.matches.length} rule match(es).`
          : 'No rule in the NOVA ruleset matched.',
      ),
    )
    for (const match of yaraResult.matches) {
      const weight = YARA_WEIGHTS[match.severity] ?? 5
      add(
        `YARA match: ${match.rule}`,
        `${match.description || 'Rule matched the file content.'} (${match.strings} string occurrence(s), category: ${match.category}).`,
        weight,
      )
    }
    if (yaraResult.error) {
      checks.push(makeCheck('YARA engine note', 'failed', yaraResult.error))
    }
  }

  const staticCheckIndex = checks.length
  checks.push(makeCheck('Static content analysis', 'skipped', 'No type-specific analyser ran.'))

  try {
    if (detected.kind === 'pe') {
      analyzePeFile(buffer, add)
      checks[staticCheckIndex] = makeCheck('Static content analysis', 'ok', 'PE headers, sections and imports parsed statically.')
    } else if (detected.kind === 'pdf') {
      analyzePdfFile(buffer, add)
      checks[staticCheckIndex] = makeCheck('Static content analysis', 'ok', 'PDF structural keywords inspected.')
    } else if (detected.kind === 'zip') {
      const archive = analyzeZipFile(buffer, detected, add)
      if (extension === '.apk') analyzeAndroidPackage(archive, add)
      if (extension === '.ipa') analyzeIpaPackage(archive, add)
      checks[staticCheckIndex] = makeCheck('Static content analysis', 'ok', 'ZIP/OOXML central directory inspected without extraction to disk.')
    } else if (detected.kind === 'ole') {
      analyzeOleFile(buffer, add)
      checks[staticCheckIndex] = makeCheck('Static content analysis', 'ok', 'OLE container and macro markers inspected.')
    } else if (detected.kind === 'rtf') {
      analyzeRtfFile(buffer, add)
      checks[staticCheckIndex] = makeCheck('Static content analysis', 'ok', 'RTF object and package markers inspected.')
    } else if (IMAGE_KINDS.has(detected.kind)) {
      analyzeImageFile(buffer, detected.kind, add)
      checks[staticCheckIndex] = makeCheck('Static content analysis', 'ok', 'Image structure and trailing data inspected.')
    } else if (detected.kind === 'script' || detected.kind === 'html') {
      analyzeScriptFile(buffer, add)
      checks[staticCheckIndex] = makeCheck('Static content analysis', 'ok', 'Script source inspected statically (not executed).')
    } else if (detected.kind === 'text') {
      analyzeTextFile(buffer, add)
      checks[staticCheckIndex] = makeCheck('Static content analysis', 'ok', 'Text content inspected for URLs and risky instructions.')
    } else if (detected.kind === 'rar' || detected.kind === '7z') {
      checks[staticCheckIndex] = makeCheck(
        'Static content analysis',
        'ok',
        `${detected.label} recognised; entry-level inspection is limited for this format.`,
      )
      add(
        `${detected.label} contents were not unpacked`,
        'This archive format is not opened by NOVA, so individual entries could not be inspected.',
        1,
      )
    } else {
      add(
        'Unrecognised file format',
        'The content does not match any supported signature, so only hashing and YARA matching were possible.',
        0,
      )
      checks[staticCheckIndex] = makeCheck('Static content analysis', 'failed', 'No analyser available for this content type.')
    }
  } catch (error) {
    checks[staticCheckIndex] = makeCheck('Static content analysis', 'failed', `Analyser error: ${error.message}`)
    add('Static analysis could not complete', 'An unexpected error stopped type-specific inspection; the file has not been cleared.', 0)
  }

  let intel = null
  try {
    intel = await lookupReputation({ hashes: [hashes.sha256], urls: [], domains: [] }, { providers: options.providers })
  } catch (error) {
    intel = { status: 'unavailable', available: false, results: [], sources: [], detail: error.message }
  }

  if (intel.status === 'malicious' || intel.status === 'suspicious') {
    const positive = intel.results.filter((result) => ['malicious', 'suspicious'].includes(result.status))
    for (const result of positive) {
      add(
        `${result.provider} reputation: ${result.status}`,
        `${result.detail}${result.permalink ? ` Report: ${result.permalink}` : ''}`,
        result.status === 'malicious' ? 12 : 6,
      )
    }
    checks.push(makeCheck('Threat intelligence', 'ok', intel.detail))
  } else if (intel.status === 'clean') {
    checks.push(makeCheck('Threat intelligence', 'ok', intel.detail))
    add('No reputation hits on record', `${intel.detail} This only reflects the queried provider's current data.`, 0)
  } else {
    checks.push(makeCheck('Threat intelligence', 'unavailable', intel.detail))
    if (!intel.available) {
      add(
        'External reputation not verified',
        `${intel.detail} The file therefore cannot be marked clean; only local static checks ran.`,
        0,
      )
    }
  }

  const baseSeverity = severityFromScore(score, { suspicious: 4, threat: 10 })
  const severity = resolveVerifiedSeverity({ baseSeverity, intel, cleanWhenNoIndicators: true })

  const summaryParts = [
    `"${fileName}" was identified as ${detected.label} (${formatBytes(buffer.length)}) and inspected statically without being executed.`,
  ]
  if (findings.length === 0) {
    summaryParts.push('No local indicators matched.')
  } else {
    summaryParts.push(`${findings.length} finding(s) were recorded from file structure, signatures and content.`)
  }
  if (intel.status === 'clean') summaryParts.push('The SHA-256 hash was cleared by external threat intelligence.')
  else if (intel.status === 'malicious' || intel.status === 'suspicious') summaryParts.push(intel.detail)
  else summaryParts.push('No external reputation source confirmed this file, so it is not reported as clean.')

  return buildReport({
    source: fileName,
    severity,
    summary: summaryParts.join(' '),
    findings,
    checks,
    intel: {
      status: intel.status,
      detail: intel.detail,
      sources: intel.sources || [],
      results: intel.results || [],
    },
    hashes: {
      sha256: hashes.sha256,
      sha1: hashes.sha1,
      md5: hashes.md5,
      size: hashes.size,
      entropy: overallEntropy,
      declaredMime: mimeType || null,
    },
    methodology:
      'Hashes, magic-byte type detection, bounded header/structure parsing, static content patterns, YARA-X signatures and optional hash reputation lookups. NOVA never executes uploaded files; large uploads are temporarily spooled during transfer and removed after scanning.',
  })
}

function analyzePeFile(buffer, add) {
  const pe = analyzePe(buffer)
  if (!pe.valid) {
    add('PE header could not be parsed', 'The file starts with an MZ marker but its PE headers are malformed or truncated.', 2)
    return
  }
  add(
    'Portable Executable structure',
    `Windows ${pe.isDll ? 'DLL' : 'executable'} for ${pe.machine}, subsystem ${pe.subsystem}, ${pe.sections.length} section(s).${
      pe.compileTimestamp ? ` Compile timestamp ${pe.compileTimestamp}.` : ''
    }`,
    0,
  )

  if (pe.writableExecutableSections.length > 0) {
    add(
      'Writable and executable memory section',
      `Section(s) ${pe.writableExecutableSections.join(', ')} are both writable and executable, a common self-modifying/packed code layout.`,
      6,
    )
  }
  if (pe.highEntropySections.length > 0) {
    add(
      'High-entropy code section',
      `Section(s) ${pe.highEntropySections.join(', ')} exceed 7.2 bits/byte, indicating packed or encrypted content.`,
      pe.packerHints.length > 0 || pe.writableExecutableSections.length > 0 ? 4 : 2,
    )
  }
  if (pe.packerHints.length > 0) {
    add('Packer section names', `Section names typical of packers/protectors: ${pe.packerHints.join(', ')}.`, 4)
  }
  if (pe.overlayBytes > 1024 * 1024) {
    add(
      'Data appended after the last section',
      `${formatBytes(pe.overlayBytes)} of overlay data sits outside the declared sections; installers use this, but so do droppers.`,
      1,
    )
  }
  if (pe.imports.suspicious.length > 0) {
    add(
      'Security-sensitive imported functions',
      `Imports include ${pe.imports.suspicious.join(', ')}. These APIs are legitimate in some software but are also used for injection and process manipulation.`,
      5,
    )
  }
  if (pe.timestampAnomaly) add('Anomalous compile timestamp', pe.timestampAnomaly, 3)
  if (!pe.signed) {
    add(
      'No Authenticode signature',
      'The PE security directory is empty, so the binary is not digitally signed and its publisher cannot be verified.',
      0,
    )
  }
  if (pe.imports.dlls.length > 0) {
    add('Imported libraries', `The import table references: ${pe.imports.dlls.slice(0, 12).join(', ')}.`, 0)
  }
}

function analyzePdfFile(buffer, add) {
  const pdf = analyzePdf(buffer)
  if (!pdf.valid) {
    add('PDF header missing', 'The %PDF header could not be found at the start of the file.', 2)
  }
  add(
    'PDF structure',
    `PDF version ${pdf.version || 'unknown'} with ${pdf.objectCount} object(s) and ${pdf.streamCount} stream(s).`,
    0,
  )
  for (const keyword of pdf.keywords) {
    if (keyword.key === '/Encrypt') {
      add('Encrypted PDF', 'The document is encrypted, which limits content inspection.', 1)
      continue
    }
    add(`PDF feature: ${keyword.title}`, `The document contains ${keyword.count} occurrence(s) of ${keyword.key}.`, keyword.weight)
  }
  if (pdf.hasJavascript && pdf.hasOpenAction) {
    add('Automatic script execution on open', 'JavaScript combined with an automatic open action means code can run as soon as the PDF is opened.', 4)
  }
}

function analyzeZipFile(buffer, detected, add) {
  const zip = analyzeZip(buffer)
  if (!zip.valid) {
    add('ZIP central directory unreadable', 'Archive entries could not be enumerated, so its contents were not verified.', 2)
    return zip
  }
  add(
    'Archive contents',
    `${zip.entryCount} entries were listed without extracting them to disk; ${formatBytes(zip.totalUncompressed)} uncompressed in total.`,
    0,
  )
  if (zip.hasMacroContentType || zip.macroEntries.length > 0) {
    add(
      'VBA macros present',
      `Macro project content was found (${zip.macroEntries.slice(0, 4).join(', ') || 'macroEnabled content type'}). Office macros can run code when enabled.`,
      4,
    )
  }
  if (zip.executableEntries.length > 0) {
    add(
      'Executable files inside the archive',
      `The archive contains ${zip.executableEntries.slice(0, 6).join(', ')}. Archives are a common way to deliver executables past filters, but installers are also ordinary archives.`,
      3,
    )
  }
  if (zip.scriptEntries.length > 0) {
    const droppers = zip.scriptEntries.filter((name) => /\.(vbs|vbe|wsf|wsh|hta|bat|cmd|ps1)$/i.test(name))
    add(
      'Script files inside the archive',
      `The archive contains scripts: ${zip.scriptEntries.slice(0, 6).join(', ')}.`,
      droppers.length > 0 ? 3 : 1,
    )
  }
  if (zip.encryptedEntries > 0) {
    add('Encrypted archive entries', `${zip.encryptedEntries} entry/entries are password protected, preventing content inspection.`, 1)
  }
  if (zip.pathTraversal.length > 0) {
    add('Unsafe archive paths', `Entries use absolute or parent-directory paths: ${zip.pathTraversal.slice(0, 4).join(', ')}.`, 4)
  }
  if (zip.compressionBomb) {
    add('Extreme compression ratio', 'One or more entries expand to an unusually large size, a possible decompression bomb.', 3)
  }
  if (detected.label.includes('macros')) {
    add('Macro-enabled document format', `The package identifies itself as ${detected.label}.`, 3)
  }
  return zip
}

function analyzeAndroidPackage(zip, add) {
  if (!zip.valid) return
  if (!zip.mobile.androidManifest) {
    add(
      'Android package manifest missing',
      'No AndroidManifest.xml entry was found. The APK package structure could not be verified.',
      2,
    )
    return
  }

  add(
    'Android package manifest present',
    'The manifest entry was found but not decoded; permissions and exported components were not inspected.',
    0,
  )
  if (zip.mobile.dexFiles > 0) {
    add(
      'Android bytecode present',
      `${zip.mobile.dexFiles} DEX file(s) were found. NOVA does not decompile or execute this bytecode.`,
      0,
    )
  }
  if (zip.mobile.nativeLibraries > 0) {
    add(
      'Android native libraries present',
      `${zip.mobile.nativeLibraries} native library file(s) were found but not disassembled.`,
      0,
    )
  }
  if (zip.mobile.androidSignerFiles > 0) {
    add(
      'APK signing metadata present',
      'Signature metadata was found; NOVA does not verify its certificate or package signature.',
      0,
    )
  }
}

function analyzeIpaPackage(zip, add) {
  if (!zip.valid) return
  if (zip.mobile.iosInfoPlists === 0) {
    add(
      'iOS app metadata missing',
      'No Payload/*.app/Info.plist entry was found. The IPA bundle structure could not be verified.',
      2,
    )
    return
  }

  add(
    'iOS app bundle metadata present',
    `${zip.mobile.iosInfoPlists} app metadata file(s) were found but not decoded; NOVA does not execute or disassemble iOS apps.`,
    0,
  )
  if (zip.mobile.iosCodeSignatureFiles > 0) {
    add(
      'iOS signature metadata present',
      'A code-signature resource file was found; NOVA does not verify the app signature or publisher.',
      0,
    )
  }
  if (zip.mobile.iosProvisioningProfiles > 0) {
    add(
      'iOS provisioning profile present',
      'An embedded provisioning profile was found but not validated.',
      0,
    )
  }
}

function analyzeOleFile(buffer, add) {
  const ole = analyzeOle(buffer)
  if (!ole.valid) {
    add('OLE container unreadable', 'The compound file header is malformed or truncated.', 2)
    return
  }
  if (ole.hasMacros) {
    add('VBA macro code present', 'Macro storage markers were found in the OLE container.', 5)
  }
  if (ole.hasAutorun) {
    add(
      'Auto-executing macro entry point',
      `Auto-run markers found: ${Object.keys(ole.autorunMarkers).join(', ')}. These run when the document opens.`,
      5,
    )
  }
  if (ole.hasShellAccess) {
    add(
      'Shell/process execution references',
      `Macro code references ${Object.keys(ole.shellMarkers).join(', ')}, which can start external programs.`,
      6,
    )
  }
  if (Object.keys(ole.suspiciousApi).length > 0) {
    add('Download/stream API references', `Found ${Object.keys(ole.suspiciousApi).join(', ')}.`, 5)
  }
  if (ole.encrypted) {
    add('Encrypted OLE document', 'The document is encrypted, which limits static inspection.', 1)
  }
  if (!ole.hasMacros && !ole.hasAutorun && !ole.hasShellAccess) {
    add('No macro indicators found', 'Macro storage and auto-run markers were not found by this static pass.', 0)
  }
}

function analyzeRtfFile(buffer, add) {
  const rtf = analyzeRtf(buffer)
  add(
    'RTF object structure',
    `${rtf.oleObjects} object group(s), ${rtf.packages} package/update marker(s).`,
    0,
  )
  if (rtf.oleObjects > 0) {
    add('Embedded OLE objects in RTF', 'RTF can embed OLE packages that drop or execute payloads.', 4)
  }
  if (rtf.embeddedExecutable) {
    add('Executable filename inside RTF', 'The document references an executable or script filename.', 5)
  }
}

function analyzeImageFile(buffer, kind, add) {
  const image = analyzeImage(buffer, kind)
  const dimensions = imageDimensionsText(image)
  if (!image.valid) {
    add('Image header invalid', 'The file does not match a valid image header for its declared type.', 3)
  }
  if (dimensions) add('Image dimensions', dimensions, 0)
  // Cameras and editors often append a few bytes after the terminator. Only
  // large appended blobs, or ones carrying a payload signature, are evidence.
  if (image.trailingBytes > 4096) {
    add(
      'Data appended after the image end marker',
      `${formatBytes(image.trailingBytes)} of extra data follows the image terminator, a technique used to hide payloads.`,
      3,
    )
  }
  if (image.embeddedSignatures.length > 0) {
    add(
      'Embedded payload signature inside image',
      `Signatures found inside the image data: ${image.embeddedSignatures.join(', ')}.`,
      6,
    )
  }
  if (image.commentMarkers.length > 0) {
    add('Image metadata chunks', `Contains ${image.commentMarkers.join(', ')}, which can carry hidden text.`, 0)
  }
}

function analyzeScriptFile(buffer, add) {
  const text = buffer.toString('utf8')
  const script = analyzeCommandScript(text)
  const seen = new Set()
  for (const indicator of script.indicators) {
    if (seen.has(indicator.id)) continue
    seen.add(indicator.id)
    add(indicator.title, indicator.explanation, indicator.weight)
  }
  if (script.urls.length > 0) {
    add(
      'URLs embedded in script',
      `The script references ${script.urls.slice(0, 8).join(', ')}${script.urls.length > 8 ? ' and more' : ''}.`,
      script.urls.length > 5 ? 2 : 0,
    )
  }
  if (script.indicators.length === 0) {
    add('No risky script primitives found', 'Static patterns for dynamic code execution, decoding and shells did not match.', 0)
  }
}

function analyzeTextFile(buffer, add) {
  const text = buffer.toString('utf8')
  const urls = text.match(/\bhttps?:\/\/[^\s'"<>]+/gi) || []
  const credentialWords = /(password|one-time code|otp|seed phrase|gift card|wire transfer)/i.test(text)
  if (urls.length > 0) {
    add('Links embedded in text', `The file references: ${[...new Set(urls)].slice(0, 8).join(', ')}.`, 0)
  }
  if (credentialWords) {
    add(
      'Credential or payment wording in text',
      'The text mentions passwords, one-time codes, seed phrases or payment methods; context matters, so review the document before acting.',
      urls.length > 0 ? 1 : 0,
    )
  }
}



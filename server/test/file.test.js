import test from 'node:test'
import assert from 'node:assert/strict'
import { scanFile } from '../src/scanners/file.js'
import { yaraStatus } from '../src/scanners/yara.js'
import {
  EICAR,
  EICAR_SHA256,
  buildMinimalPe,
  buildPdfWithJavascript,
  createZip,
  mockProvider,
} from '../test-support/fixtures.js'

async function scan(buffer, fileName) {
  return scanFile({ buffer, fileName, mimeType: 'application/octet-stream' })
}

test('YARA engine loads the bundled ruleset', async () => {
  const status = await yaraStatus()
  assert.equal(status.available, true, status.error || 'YARA unavailable')
  assert.ok(status.rules >= 5)
})

test('EICAR test file is detected by the YARA signature', async () => {
  const report = await scan(Buffer.from(EICAR, 'utf8'), 'eicar.txt')

  assert.equal(report.severity, 'threat')
  assert.equal(report.engine.hashes.sha256, EICAR_SHA256)
  assert.ok(report.findings.some((finding) => finding.title.includes('Nova_EICAR_Test_File')))
})

test('PE files are parsed statically and RWX sections are reported', async () => {
  const report = await scan(buildMinimalPe(), 'sample.exe')

  const titles = report.findings.map((finding) => finding.title)
  assert.ok(titles.includes('Writable and executable memory section'), titles.join(' | '))
  assert.ok(titles.includes('No Authenticode signature'))
  assert.ok(['suspicious', 'threat'].includes(report.severity))
  assert.ok(report.engine.checks.some((check) => check.name === 'Static content analysis' && check.status === 'ok'))
})

test('PDF JavaScript and automatic actions are reported', async () => {
  const report = await scan(buildPdfWithJavascript(), 'invoice.pdf')

  const titles = report.findings.map((finding) => finding.title)
  assert.ok(titles.some((title) => title.includes('Embedded JavaScript')), titles.join(' | '))
  assert.ok(titles.includes('Automatic script execution on open'), titles.join(' | '))
  assert.ok(['suspicious', 'threat'].includes(report.severity))
})

test('macro-enabled OOXML packages are detected from their structure', async () => {
  const zip = createZip([
    { name: '[Content_Types].xml', data: '<Types><Override ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>' },
    { name: 'word/document.xml', data: '<w:document/>' },
    { name: 'word/vbaProject.bin', data: Buffer.from('VBA project binary placeholder') },
  ])
  const report = await scan(zip, 'statement.docx')

  const titles = report.findings.map((finding) => finding.title)
  assert.ok(titles.includes('VBA macros present'), titles.join(' | '))
  assert.ok(['suspicious', 'threat'].includes(report.severity))
})

test('archives containing executables are flagged', async () => {
  const zip = createZip([
    { name: 'readme.txt', data: 'hello' },
    { name: 'setup.exe', data: Buffer.from('MZ fake') },
  ])
  const report = await scan(zip, 'bundle.zip')

  assert.ok(report.findings.some((finding) => finding.title === 'Executable files inside the archive'))
})

test('APK package markers are reported without decoding or executing the app', async () => {
  const zip = createZip([
    { name: 'AndroidManifest.xml', data: 'binary manifest placeholder' },
    { name: 'classes.dex', data: 'dex placeholder' },
    { name: 'lib/arm64-v8a/libsample.so', data: 'native library placeholder' },
    { name: 'META-INF/CERT.RSA', data: 'signature placeholder' },
  ])
  const report = await scan(zip, 'sample.apk')
  const findings = report.findings.map((finding) => `${finding.title} ${finding.explanation}`)

  assert.ok(findings.some((finding) => finding.includes('Android package manifest present')))
  assert.ok(findings.some((finding) => finding.includes('Android bytecode present')))
  assert.ok(findings.some((finding) => finding.includes('APK signing metadata present')))
  assert.ok(findings.some((finding) => finding.includes('not decoded')))
})

test('IPA bundle markers are reported without executing or disassembling the app', async () => {
  const zip = createZip([
    { name: 'Payload/Nova.app/Info.plist', data: 'plist placeholder' },
    { name: 'Payload/Nova.app/_CodeSignature/CodeResources', data: 'signature placeholder' },
    { name: 'Payload/Nova.app/embedded.mobileprovision', data: 'profile placeholder' },
  ])
  const report = await scan(zip, 'sample.ipa')

  assert.ok(report.findings.some((finding) => finding.title === 'iOS app bundle metadata present'))
  assert.ok(report.findings.some((finding) => finding.explanation.includes('does not execute or disassemble')))
})

test('file type mismatches are reported', async () => {
  const report = await scan(buildMinimalPe(), 'photo.jpg')

  assert.ok(report.findings.some((finding) => finding.title === 'File type does not match its extension'))
  assert.ok(['suspicious', 'threat'].includes(report.severity))
})

test('obfuscated JavaScript files are analysed without execution', async () => {
  const script = 'var a = unescape("%61%6c%65%72%74"); eval(a); document.write(atob("QUJDREVGR0g="));'
  const report = await scan(Buffer.from(script, 'utf8'), 'loader.js')

  const titles = report.findings.map((finding) => finding.title)
  assert.ok(titles.includes('Dynamic code evaluation (eval/new Function)'), titles.join(' | '))
  assert.ok(titles.includes('String de-obfuscation routines'), titles.join(' | '))
  assert.equal(report.engine.executedContent, false)
})

test('a plain file with no indicators reports no known threat, without reputation verification', async () => {
  const report = await scan(Buffer.from('Quarterly meeting notes. Nothing unusual.', 'utf8'), 'notes.txt')

  assert.equal(report.severity, 'safe')
  assert.equal(report.verdict, 'No known threat detected')
  assert.ok(report.findings.some((finding) => finding.title === 'External reputation not verified'))
  assert.ok(report.summary.includes('not reported as clean'))
})

test('a clean reputation result only applies when a provider answers', async () => {
  const report = await scanFile(
    { buffer: Buffer.from('meeting notes', 'utf8'), fileName: 'notes.txt', mimeType: 'text/plain' },
    { providers: [mockProvider('clean')] },
  )

  assert.equal(report.severity, 'safe')
  assert.equal(report.engine.intel.status, 'clean')
})

test('an ordinary installer archive is not called suspicious from its executable alone', async () => {
  const zip = createZip([
    { name: 'README.txt', data: 'Thanks for installing.' },
    { name: 'setup.exe', data: Buffer.from('MZ fake') },
  ])
  const report = await scan(zip, 'installer.zip')

  assert.ok(report.findings.some((finding) => finding.title === 'Executable files inside the archive'))
  assert.notEqual(report.severity, 'suspicious')
  assert.notEqual(report.severity, 'threat')
})

test('a document that only mentions wallet recovery words is not called suspicious', async () => {
  const report = await scan(
    Buffer.from('Security guide: store your seed phrase offline and never share a private key.', 'utf8'),
    'wallet-safety.txt',
  )

  assert.notEqual(report.severity, 'suspicious')
  assert.notEqual(report.severity, 'threat')
})

test('a harmless extension mismatch is reported but stays below suspicious', async () => {
  const report = await scan(Buffer.from('holiday photo notes', 'utf8'), 'photo.jpg')

  assert.ok(report.findings.some((finding) => finding.title === 'File type does not match its extension'))
  assert.notEqual(report.severity, 'suspicious')
  assert.notEqual(report.severity, 'threat')
})

test('a zip of ordinary JavaScript source is not a dropper', async () => {
  const zip = createZip([
    { name: 'README.txt', data: 'Example project' },
    { name: 'app.js', data: 'export const answer = 42' },
  ])
  const report = await scan(zip, 'source.zip')

  assert.notEqual(report.severity, 'suspicious')
  assert.notEqual(report.severity, 'threat')
})

test('tiny trailing bytes in an image are not treated as a hidden payload', async () => {
  const jpeg = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xd9]), Buffer.from('12345678')])
  const report = await scan(jpeg, 'photo.jpg')

  assert.ok(!report.findings.some((finding) => finding.title === 'Data appended after the image end marker'))
  assert.notEqual(report.severity, 'suspicious')
  assert.notEqual(report.severity, 'threat')
})

test('unsupported extensions and empty files are rejected', async () => {
  await assert.rejects(() => scan(Buffer.from('x'), 'payload.php'), (error) => error.code === 'UNSUPPORTED_FILE')
  await assert.rejects(() => scan(Buffer.alloc(0), 'empty.txt'), (error) => error.code === 'EMPTY_FILE')
})

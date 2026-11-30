import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { scanMessage, __testing } from '../src/scanners/message.js'
import { shutdownOcr } from '../src/lib/ocr.js'
import { mockProvider } from '../test-support/fixtures.js'

const fixturesDir = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures')
const screenshot = readFileSync(path.join(fixturesDir, 'phishing-screenshot.png'))

const PHISHING_TEXT =
  'URGENT: Your account has been suspended. Verify now within 24 hours at http://secure-login-verify.example/account and send the one-time code.'

test('message scanner finds urgency, account threats and credential requests', async () => {
  const report = await scanMessage({ text: PHISHING_TEXT, image: null })

  const titles = report.findings.map((finding) => finding.title)
  assert.ok(titles.includes('Urgency and time pressure'), titles.join(' | '))
  assert.ok(titles.includes('Account suspension or compromise claim'), titles.join(' | '))
  assert.ok(titles.includes('Request for credentials or security codes'), titles.join(' | '))
  assert.ok(titles.includes('Urgency combined with a credential request'), titles.join(' | '))
  assert.ok(['suspicious', 'threat'].includes(report.severity))
  assert.equal(report.source, 'Message')
})

test('benign text with no indicators reports no known threat, without reputation verification', async () => {
  const report = await scanMessage({ text: 'See you at the team lunch tomorrow at noon.', image: null })

  assert.equal(report.severity, 'safe')
  assert.equal(report.verdict, 'No known threat detected')
  assert.ok(report.findings.some((finding) => finding.title === 'External link reputation not verified'))
})

test('links in messages are analysed even when defanged', async () => {
  const extracted = __testing.extractUrls('Go to hxxp://evil[.]example/login now')
  assert.ok(extracted.includes('http://evil.example/login'), extracted.join(','))

  const report = await scanMessage({ text: 'Open hxxp://evil[.]example/login and confirm your password.', image: null })
  assert.ok(report.findings.some((finding) => finding.title === 'Deliberately broken (defanged) link'))
  assert.ok(report.engine.checks.some((check) => check.name === 'Link extraction' && check.status === 'ok'))
})

test('a provider-cleared link can produce a safe message verdict', async () => {
  const report = await scanMessage(
    { text: 'Reminder: the meeting notes are at https://example.com/notes', image: null },
    { providers: [mockProvider('clean')] },
  )

  assert.equal(report.severity, 'safe')
  assert.equal(report.engine.intel.status, 'clean')
})

test('screenshots are read with OCR and the extracted text is analysed', async () => {
  const report = await scanMessage({ text: '', image: { buffer: screenshot, filename: 'shot.png' } })

  const ocrCheck = report.engine.checks.find((check) => check.name === 'Screenshot OCR')
  assert.equal(ocrCheck.status, 'ok')
  assert.ok((report.engine.extractedText || '').length > 20)
  assert.match(report.engine.extractedText, /account has been suspended/i)
  assert.match(report.engine.extractedText, /secure-login-verify/i)
  assert.ok(['suspicious', 'threat'].includes(report.severity))
  assert.equal(report.source, 'Screenshot')
})

test.after(async () => {
  // The Tesseract worker runs in a thread; release it so the test process exits.
  await shutdownOcr()
})

test('empty submissions and non-image uploads are rejected', async () => {
  await assert.rejects(
    () => scanMessage({ text: '   ', image: null }),
    (error) => error.code === 'NO_INPUT',
  )
  await assert.rejects(
    () => scanMessage({ text: '', image: { buffer: Buffer.from('plain text'), filename: 'note.txt' } }),
    (error) => error.code === 'UNSUPPORTED_FILE',
  )
})

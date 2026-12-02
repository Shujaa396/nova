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
    { providers: [mockProvider('clean')], publicIntel: false, inspectLinks: false },
  )

  assert.equal(report.severity, 'safe')
  assert.equal(report.engine.intel.status, 'clean')
})

test('a real one-time code delivery is not treated as a credential request', async () => {
  const report = await scanMessage({ text: 'Your verification code is 482913. Do not share it with anyone.', image: null })

  assert.equal(report.severity, 'safe')
  assert.ok(!report.findings.some((finding) => finding.title === 'Request for credentials or security codes'))
})

test('ordinary account notices and invoices stay below the suspicious threshold', async () => {
  const passwordReset = await scanMessage({ text: 'Your password has been reset. If you did not request this, contact support.', image: null })
  assert.notEqual(passwordReset.severity, 'suspicious')
  assert.notEqual(passwordReset.severity, 'threat')

  const invoice = await scanMessage({ text: 'Invoice attached for March. Payment due Friday.', image: null })
  assert.equal(invoice.severity, 'safe')
})

test('a short family-emergency message with a money request is flagged', async () => {
  const report = await scanMessage({ text: "Hi Mum, this is my new number. Send me $500 when you can.", image: null })

  assert.ok(['suspicious', 'threat'].includes(report.severity), report.severity)
  assert.ok(report.findings.some((finding) => finding.title === 'New-number story combined with a money request'))
})

test('a prize claim asking for bank account details is a high-confidence threat', async () => {
  const report = await scanMessage(
    {
      text: 'Congratulations, you won $10,000. Send your bank account details to claim your prize.',
      image: null,
    },
    { publicIntel: false, inspectLinks: false },
  )

  assert.equal(report.severity, 'threat')
  assert.ok(report.findings.some((finding) => finding.title === 'Request for credentials or security codes'))
  assert.ok(report.findings.some((finding) => finding.title === 'Prize claim combined with a request for financial details'))
})

test('ordinary bank notifications are not escalated as credential requests', async () => {
  const report = await scanMessage(
    { text: 'Your bank account was credited. Contact your bank using the number on your card.', image: null },
    { publicIntel: false, inspectLinks: false },
  )

  assert.equal(report.severity, 'safe')
})

test('a short delivery-fee smishing message is flagged with its link', async () => {
  const report = await scanMessage({
    text: 'USPS: your parcel is on hold. Pay the $1.99 fee: http://usps-redelivery.xyz/pay',
    image: null,
  }, { providers: [], publicIntel: false, inspectLinks: false })

  assert.equal(report.severity, 'threat')
  assert.ok(report.findings.some((finding) => finding.title === 'Held parcel, delivery or customs fee'))
  assert.ok(report.findings.some((finding) => finding.title.includes('Impersonation: usps')))
})

test('leetspeak and spaced-letter obfuscation do not evade detection', async () => {
  const report = await scanMessage(
    { text: 'V3rify your acc0unt at http://paypa1.com/login', image: null },
    { providers: [], publicIntel: false, inspectLinks: false },
  )

  assert.ok(['suspicious', 'threat'].includes(report.severity), report.severity)
  assert.ok(report.findings.some((finding) => finding.title.includes('paypal')))
  assert.equal(__testing.normalizeForMatching('v e r i f y'), 'verify')
})

test('merely mentioning wallet safety or a remote-support product is not enough', async () => {
  const wallet = await scanMessage({ text: 'Security tip: never share your seed phrase with anyone.', image: null })
  assert.notEqual(wallet.severity, 'suspicious')
  assert.notEqual(wallet.severity, 'threat')

  const support = await scanMessage({ text: 'Our IT team uses TeamViewer for scheduled support sessions.', image: null })
  assert.notEqual(support.severity, 'suspicious')
  assert.notEqual(support.severity, 'threat')
})

test('a casual brand word is not treated as impersonation', async () => {
  const report = await scanMessage({ text: 'I have an apple with lunch today.', image: null })

  assert.equal(report.severity, 'safe')
})

test('a casual brand word next to an ordinary link is not impersonation', async () => {
  const report = await scanMessage({
    text: 'Lunch at noon, notes are at https://example.com/notes. I have an apple.',
    image: null,
  }, { providers: [], publicIntel: false, inspectLinks: false })

  assert.equal(report.severity, 'safe')
  assert.ok(!report.findings.some((finding) => finding.title.startsWith('Impersonation:')))
})

test('a routine bank sign-in notice is not flagged', async () => {
  const report = await scanMessage({ text: 'We noticed a sign-in from a new device. If this was you, no action is needed.', image: null })

  assert.equal(report.severity, 'safe')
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

test('callback refund scams, sextortion, task scams and subtle billing phishes are caught', async () => {
  const callback = await scanMessage(
    {
      text: "PayPal: You sent $499.00 to Coinbase. If you didn't make this transaction, call +1-888-555-0192 to cancel.",
      image: null,
    },
    { providers: [], publicIntel: false, inspectLinks: false },
  )
  assert.equal(callback.severity, 'threat', `expected threat, got ${callback.severity}`)

  const sextortion = await scanMessage(
    {
      text: 'I hacked your phone and recorded your webcam. Transfer 0.05 BTC to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh0 within 24 hours or I leak the video to all your contacts.',
      image: null,
    },
    { providers: [], publicIntel: false, inspectLinks: false },
  )
  assert.equal(sextortion.severity, 'threat', `expected threat, got ${sextortion.severity}`)

  const taskScam = await scanMessage(
    {
      text: 'Part-time remote job! Earn $300-$500 daily liking videos. Message me on WhatsApp +1-555-234-5678.',
      image: null,
    },
    { publicIntel: false, inspectLinks: false },
  )
  assert.equal(taskScam.severity, 'threat', `expected threat, got ${taskScam.severity}`)

  const deliveryIncomplete = await scanMessage(
    {
      text: 'Your parcel could not be delivered due to an incomplete address. Update your address here: https://track-parcel-info.xyz/dhl',
      image: null,
    },
    { providers: [], publicIntel: false, inspectLinks: false },
  )
  assert.ok(['suspicious', 'threat'].includes(deliveryIncomplete.severity), deliveryIncomplete.severity)

  const billingPhish = await scanMessage(
    {
      text: 'Your Netflix membership has a billing issue. Update payment at https://billing-support-desk.com/renew',
      image: null,
    },
    { providers: [], publicIntel: false, inspectLinks: false },
  )
  assert.ok(['suspicious', 'threat'].includes(billingPhish.severity), billingPhish.severity)

  const normalWhatsapp = await scanMessage(
    { text: 'Hey, message me on WhatsApp when you land at the airport.', image: null },
    { publicIntel: false, inspectLinks: false },
  )
  assert.equal(normalWhatsapp.severity, 'safe')
})

import test from 'node:test'
import assert from 'node:assert/strict'
import { scanLink, __testing } from '../src/scanners/link.js'
import {
  CLEAN_HTML,
  PHISHING_HTML,
  mockProvider,
  startFixtureServer,
} from '../test-support/fixtures.js'

let fixture

test.before(async () => {
  fixture = await startFixtureServer({
    '/phish': { body: PHISHING_HTML },
    '/clean': { body: CLEAN_HTML },
    '/binary': { headers: { 'content-type': 'application/pdf' }, body: '%PDF-1.7\n%%EOF' },
    '/go': { status: 302, headers: { location: '/clean' }, body: '' },
  })
})

test.after(async () => {
  await fixture?.close()
})

test('generic JavaScript patterns do not add risk without another page indicator', () => {
  assert.equal(__testing.shouldScoreJsIndicator({ weight: 2 }, false), false)
  assert.equal(__testing.shouldScoreJsIndicator({ weight: 2 }, true), true)
  assert.equal(__testing.shouldScoreJsIndicator({ weight: 3 }, false), true)
})

test('a certificate nearing renewal is informational but an expired one adds risk', () => {
  const now = Date.now()
  const hour = 60 * 60 * 1000
  assert.equal(__testing.certificateExpiryRiskWeight(new Date(now + 24 * hour), now), 0)
  assert.equal(__testing.certificateExpiryRiskWeight(new Date(now - 1), now), 3)
})

test('link scanner retrieves a phishing page and reports real evidence', async () => {
  const report = await scanLink({ url: `${fixture.origin}/phish` }, { allowPrivate: true })

  assert.equal(report.mode, 'live')
  assert.equal(report.severity, 'threat')
  const titles = report.findings.map((finding) => finding.title)
  assert.ok(titles.includes('Credential form submits to another domain'), titles.join(' | '))
  assert.ok(titles.includes('Hidden iframe on the page'), titles.join(' | '))
  assert.ok(report.engine.checks.some((check) => check.name === 'HTML and form inspection' && check.status === 'ok'))
  assert.ok(report.engine.checks.some((check) => check.name === 'Static JavaScript analysis' && check.status === 'ok'))
  assert.equal(report.engine.executedContent, false)
})

test('link scanner never marks an unverified page clean', async () => {
  const report = await scanLink({ url: `${fixture.origin}/clean` }, { allowPrivate: true })

  assert.notEqual(report.severity, 'safe')
  assert.notEqual(report.verdict, 'No known threat detected')
  const intelCheck = report.engine.checks.find((check) => check.name === 'Threat intelligence')
  assert.equal(intelCheck.status, 'unavailable')
  assert.ok(report.findings.some((finding) => finding.title === 'External reputation not verified'))
})

test('a clean reputation result cannot erase local URL indicators', async () => {
  const report = await scanLink(
    { url: `${fixture.origin}/clean` },
    { allowPrivate: true, providers: [mockProvider('clean')] },
  )

  // The loopback address and plain-HTTP transport remain real evidence.
  assert.equal(report.severity, 'suspicious')
  assert.equal(report.engine.intel.status, 'clean')
  assert.ok(report.findings.some((finding) => finding.title === 'IP address used instead of a domain name'))
  const intelCheck = report.engine.checks.find((check) => check.name === 'Threat intelligence')
  assert.equal(intelCheck.status, 'ok')
})

test('malicious reputation escalates a clean-looking page to a threat', async () => {
  const report = await scanLink(
    { url: `${fixture.origin}/clean` },
    { allowPrivate: true, providers: [mockProvider('malicious')] },
  )

  assert.equal(report.severity, 'threat')
  assert.ok(report.findings.some((finding) => finding.title.includes('reputation: malicious')))
})

test('SSRF protection blocks private destinations unless explicitly allowed', async () => {
  await assert.rejects(
    () => scanLink({ url: 'http://10.0.0.1/admin' }, { allowPrivate: false, providers: [] }),
    (error) => error.code === 'BLOCKED_TARGET',
  )
})

test('link scanner rejects unsupported schemes', async () => {
  await assert.rejects(
    () => scanLink({ url: 'ftp://example.com/file' }, { allowPrivate: true }),
    (error) => error.code === 'UNSUPPORTED_SCHEME',
  )
})

test('redirect chains are followed and reported', async () => {
  const report = await scanLink({ url: `${fixture.origin}/go` }, { allowPrivate: true })

  const redirectCheck = report.engine.checks.find((check) => check.name === 'Redirect analysis')
  assert.equal(redirectCheck.status, 'ok')
  assert.match(redirectCheck.detail, /1 hop/)
  assert.ok(report.findings.some((finding) => finding.title === 'Redirect chain'))
  assert.equal(report.source, `${fixture.origin}/go`)
})

test('binary destinations are not downloaded during link analysis', async () => {
  const report = await scanLink({ url: `${fixture.origin}/binary` }, { allowPrivate: true })

  const htmlCheck = report.engine.checks.find((check) => check.name === 'HTML and form inspection')
  assert.equal(htmlCheck.status, 'skipped')
  assert.ok(report.findings.some((finding) => finding.title === 'Destination is not an HTML page'))
  assert.notEqual(report.severity, 'safe')
})

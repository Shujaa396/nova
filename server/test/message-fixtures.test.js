import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { scanMessage } from '../src/scanners/message.js'
import { shutdownOcr } from '../src/lib/ocr.js'

// Synthetic, fictional messages only. Reputation lookups and link inspection are off, so the results
// are deterministic and need no API keys or network. `expected` is the severity NOVA returns today.
// `expectedGap: true` marks a known language gap, and `targetSeverity` records the intended result.
const fixturesDir = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures')
const fixtures = JSON.parse(readFileSync(path.join(fixturesDir, 'messages-ar.json'), 'utf8'))
const offline = { providers: [], publicIntel: false, inspectLinks: false }

test('fixture file is well formed', () => {
  assert.ok(fixtures.length > 0)
  const ids = new Set()
  for (const fixture of fixtures) {
    assert.ok(!ids.has(fixture.id), `duplicate id ${fixture.id}`)
    ids.add(fixture.id)
    assert.ok(fixture.text && fixture.why, `${fixture.id} needs text and why`)
    assert.ok(['safe', 'suspicious', 'threat', 'unknown'].includes(fixture.expected), fixture.id)
    if (fixture.expectedGap) {
      assert.ok(['suspicious', 'threat'].includes(fixture.targetSeverity), `${fixture.id} needs a targetSeverity`)
    }
    // Reserved domains only: no real links in fixtures.
    for (const url of fixture.text.match(/https?:\/\/[^\s]+/g) ?? []) {
      assert.match(new URL(url).hostname, /\.example$/, `${fixture.id} uses a real domain`)
    }
  }
})

for (const fixture of fixtures) {
  test(`message fixture ${fixture.id} (${fixture.lang}): ${fixture.expectedGap ? 'known gap, ' : ''}reports ${fixture.expected}`, async () => {
    const report = await scanMessage({ text: fixture.text, image: null }, offline)

    assert.equal(report.severity, fixture.expected, fixture.why)
    for (const finding of report.findings) {
      assert.ok(typeof finding.explanation === 'string' && finding.explanation.length > 0, `${fixture.id}: finding without explanation: ${finding.title}`)
    }
    if (fixture.expectedGap) {
      // A gap fixture must keep describing a real gap: once NOVA reaches the target, update `expected` and drop the flag.
      assert.notEqual(report.severity, fixture.targetSeverity, `${fixture.id} now reaches its target: remove expectedGap`)
    }
  })
}

test.after(async () => {
  await shutdownOcr()
})

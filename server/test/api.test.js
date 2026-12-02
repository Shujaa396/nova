import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createNovaServer } from '../src/index.js'

let server
let base

test.before(async () => {
  server = createNovaServer()
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  base = `http://127.0.0.1:${server.address().port}`
})

test.after(async () => {
  await new Promise((resolve) => server.close(resolve))
})

test('health endpoint reports engine capabilities', async () => {
  const response = await fetch(`${base}/api/health`)
  assert.equal(response.status, 200)
  const body = await response.json()
  assert.equal(body.status, 'ok')
  assert.equal(body.engines.yara.available, true)
  assert.equal(body.scanners.message.ocr, true)
  assert.ok(Array.isArray(body.threatIntel.providers))
  assert.match(body.executionPolicy, /never executed/i)
  assert.match(body.executionPolicy, /temporarily staged/i)
})

test('invalid link returns a structured 400 error', async () => {
  const response = await fetch(`${base}/api/scan/link`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ url: 'ftp://example.com' }),
  })
  assert.equal(response.status, 400)
  const body = await response.json()
  assert.equal(body.error.code, 'UNSUPPORTED_SCHEME')
})

test('private destinations are refused with 422', async () => {
  const response = await fetch(`${base}/api/scan/link`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ url: 'http://10.0.0.1/' }),
  })
  assert.equal(response.status, 422)
  const body = await response.json()
  assert.equal(body.error.code, 'BLOCKED_TARGET')
})

test('file uploads are scanned through the multipart endpoint', async () => {
  const content = 'Quarterly release notes for the internal project.'
  const form = new FormData()
  form.append('file', new Blob([content], { type: 'text/plain' }), 'notes.txt')

  const response = await fetch(`${base}/api/scan/file`, { method: 'POST', body: form })
  assert.equal(response.status, 200)
  const report = await response.json()
  assert.equal(report.engine.executedContent, false)
  assert.equal(report.engine.hashes.sha256, createHash('sha256').update(content).digest('hex'))
})

test('message text is analysed through the multipart endpoint', async () => {
  const form = new FormData()
  form.append('message', 'Urgent: your account is suspended, send the one-time code now.')

  const response = await fetch(`${base}/api/scan/message`, { method: 'POST', body: form })
  assert.equal(response.status, 200)
  const report = await response.json()
  assert.ok(['suspicious', 'threat'].includes(report.severity))
})

test('empty message submissions are rejected', async () => {
  const form = new FormData()
  form.append('message', '   ')
  const response = await fetch(`${base}/api/scan/message`, { method: 'POST', body: form })
  assert.equal(response.status, 400)
  const body = await response.json()
  assert.equal(body.error.code, 'NO_INPUT')
})

test('unknown API routes and wrong methods are handled', async () => {
  const missing = await fetch(`${base}/api/nope`)
  assert.equal(missing.status, 404)

  const wrongMethod = await fetch(`${base}/api/scan/link`)
  assert.equal(wrongMethod.status, 405)
})

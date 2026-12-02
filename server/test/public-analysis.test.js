import test from 'node:test'
import assert from 'node:assert/strict'
import {
  MAX_PUBLIC_ANALYSIS_BYTES,
  PublicAnalysisError,
  publicAnalysisErrorMessage,
  submitPublicAnalysis,
} from '../src/lib/publicAnalysis.js'

const sha256 = 'a'.repeat(64)

test('public submission sends a sanitized filename and returns the fixed provider report URL', async () => {
  let requestUrl
  let requestOptions
  const result = await submitPublicAnalysis(
    { buffer: Buffer.from('sample'), fileName: '../../private sample.ipa', sha256 },
    async (url, options) => {
      requestUrl = url
      requestOptions = options
      return new Response(null, { status: 202 })
    },
  )

  assert.equal(requestUrl, 'https://malwareanalyzer.com/v1/submit')
  assert.equal(requestOptions.method, 'POST')
  assert.equal(requestOptions.headers['content-type'], 'application/json')
  assert.deepEqual(JSON.parse(requestOptions.body), {
    fileName: 'nova-sample.ipa',
    fileBase64: Buffer.from('sample').toString('base64'),
  })
  assert.equal(result.status, 'submitted')
  assert.equal(result.reportUrl, `https://malwareanalyzer.com/v1/files/${sha256}`)
})

test('files above the public limit are not sent', async () => {
  let called = false
  await assert.rejects(
    submitPublicAnalysis(
      { buffer: Buffer.alloc(MAX_PUBLIC_ANALYSIS_BYTES + 1), fileName: 'sample.apk', sha256 },
      async () => {
        called = true
        return new Response(null, { status: 202 })
      },
    ),
    (error) => error instanceof PublicAnalysisError && error.code === 'FILE_TOO_LARGE',
  )
  assert.equal(called, false)
})

test('provider rate limits surface as an explicit user-facing status', async () => {
  await assert.rejects(
    submitPublicAnalysis(
      { buffer: Buffer.from('sample'), fileName: 'sample.apk', sha256 },
      async () => new Response('rate limited', { status: 429 }),
    ),
    (error) => error instanceof PublicAnalysisError && error.code === 'HTTP_429',
  )
  assert.match(publicAnalysisErrorMessage(new PublicAnalysisError('HTTP_429')), /rate-limited/i)
})

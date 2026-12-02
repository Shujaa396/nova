import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { Readable } from 'node:stream'
import { readMultipart } from '../src/lib/multipart.js'

function multipartRequest(content, filename = 'sample.txt') {
  const boundary = 'nova-test-boundary'
  const body = Buffer.concat([
    Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\nContent-Type: text/plain\r\n\r\n`,
    ),
    Buffer.from(content),
    Buffer.from(`\r\n--${boundary}--\r\n`),
  ])
  const request = Readable.from([body])
  request.headers = { 'content-type': `multipart/form-data; boundary=${boundary}` }
  return request
}

test('file uploads spool to a temporary file and cleanup removes it', async () => {
  const parsed = await readMultipart(multipartRequest('safe content', '../../sample.txt'), {
    maxFileBytes: 1024,
    tempFiles: true,
  })

  try {
    assert.equal(parsed.files.length, 1)
    const [file] = parsed.files
    assert.equal(file.buffer, undefined)
    assert.equal(await readFile(file.path, 'utf8'), 'safe content')
    assert.ok(!file.filename.includes('/') && !file.filename.includes('\\'))
  } finally {
    const filePath = parsed.files[0]?.path
    await parsed.cleanup()
    if (filePath) await assert.rejects(readFile(filePath), { code: 'ENOENT' })
  }
})

test('multipart file limits reject oversized streams', async () => {
  await assert.rejects(
    readMultipart(multipartRequest(Buffer.alloc(2048, 0x61)), { maxFileBytes: 1024 }),
    (error) => error.code === 'FILE_TOO_LARGE',
  )
})

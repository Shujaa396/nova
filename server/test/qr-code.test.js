import test from 'node:test'
import assert from 'node:assert/strict'
import {
  decodeQrImage,
  decodeQrPixels,
  MAX_QR_IMAGE_BYTES,
  validateQrImage,
} from '../../src/lib/qrCode.js'

const URL_QR = [
  '0000000000000000000000000000000000000',
  '0000000000000000000000000000000000000',
  '0000000000000000000000000000000000000',
  '0000000000000000000000000000000000000',
  '0000111111101001100001101011111110000',
  '0000100000100111000010011010000010000',
  '0000101110100111110111110010111010000',
  '0000101110101011001110101010111010000',
  '0000101110101100011010100010111010000',
  '0000100000101111011101110010000010000',
  '0000111111101010101010101011111110000',
  '0000000000001111101001100000000000000',
  '0000100010111100111111010111110010000',
  '0000101000000100000001100111111110000',
  '0000010011101111111101001110000010000',
  '0000110011010001110111011110110110000',
  '0000000101110000010001001100000100000',
  '0000101001010101111010101011111110000',
  '0000011101101110100011101000011010000',
  '0000100111001100101001101111000110000',
  '0000111101101011011111001100000100000',
  '0000101011010101100000100011110110000',
  '0000000101110011111100001011001010000',
  '0000000010010010110111111011100110000',
  '0000110000110001110001001111110010000',
  '0000000000001110011011111000100010000',
  '0000111111101111000010011010111010000',
  '0000100000100110101001111000100110000',
  '0000101110101011011110111111110110000',
  '0000101110100110000001100001000100000',
  '0000101110100110000100100100011110000',
  '0000100000100100011110001000010110000',
  '0000111111101100010000001011110100000',
  '0000000000000000000000000000000000000',
  '0000000000000000000000000000000000000',
  '0000000000000000000000000000000000000',
  '0000000000000000000000000000000000000',
]

const TEXT_QR = [
  '00000000000000000000000000000',
  '00000000000000000000000000000',
  '00000000000000000000000000000',
  '00000000000000000000000000000',
  '00001111111011011011111110000',
  '00001000001001001010000010000',
  '00001011101011010010111010000',
  '00001011101001001010111010000',
  '00001011101000111010111010000',
  '00001000001010111010000010000',
  '00001111111010101011111110000',
  '00000000000001101000000000000',
  '00001010001101000001001010000',
  '00001101010000010001011010000',
  '00001110001111111100100010000',
  '00000001000111010101010010000',
  '00000101001100011110100000000',
  '00000000000010000111010010000',
  '00001111111010100110111010000',
  '00001000001001101000000100000',
  '00001011101001100111110100000',
  '00001011101000010110100000000',
  '00001011101011011101111110000',
  '00001000001001010111010000000',
  '00001111111010111111110010000',
  '00000000000000000000000000000',
  '00000000000000000000000000000',
  '00000000000000000000000000000',
  '00000000000000000000000000000',
]

function pixelsForQr(rows, scale = 4) {
  const width = rows.length * scale
  const height = width
  const pixels = new Uint8ClampedArray(width * height * 4)
  for (let i = 0; i < pixels.length; i += 4) {
    pixels[i] = 255
    pixels[i + 1] = 255
    pixels[i + 2] = 255
    pixels[i + 3] = 255
  }
  rows.forEach((row, y) => {
    for (let x = 0; x < row.length; x += 1) {
      if (row[x] !== '1') continue
      for (let dy = 0; dy < scale; dy += 1) {
        for (let dx = 0; dx < scale; dx += 1) {
          const offset = ((y * scale + dy) * width + x * scale + dx) * 4
          pixels[offset] = 0
          pixels[offset + 1] = 0
          pixels[offset + 2] = 0
        }
      }
    }
  })
  return { pixels, width, height }
}

test('decodes a URL QR code without opening its destination', () => {
  const { pixels, width, height } = pixelsForQr(URL_QR)
  assert.equal(decodeQrPixels(pixels, width, height), 'https://example.com/qr-check')
})

test('returns a non-URL QR payload without treating it as a destination', () => {
  const { pixels, width, height } = pixelsForQr(TEXT_QR, 1)
  assert.equal(decodeQrPixels(pixels, width, height), 'not a URL')
})

test('reports malformed images instead of failing the scan', async () => {
  await assert.rejects(
    decodeQrImage({ type: 'image/png', size: 12 }, {
      createBitmap: async () => {
        throw new Error('invalid image')
      },
    }),
    (error) => error.code === 'IMAGE_INVALID',
  )
})

test('reports an image without a QR code', async () => {
  const whitePixels = new Uint8ClampedArray(16 * 16 * 4).fill(255)
  await assert.rejects(
    decodeQrImage({ type: 'image/png', size: 12 }, {
      createBitmap: async () => ({ width: 16, height: 16 }),
      createCanvas: () => ({
        getContext: () => ({
          drawImage() {},
          getImageData: () => ({ data: whitePixels }),
        }),
      }),
    }),
    (error) => error.code === 'QR_NOT_FOUND',
  )
})

test('enforces the QR image size limit', () => {
  assert.doesNotThrow(() => validateQrImage({ type: 'image/png', size: MAX_QR_IMAGE_BYTES }))
  assert.throws(
    () => validateQrImage({ type: 'image/png', size: MAX_QR_IMAGE_BYTES + 1 }),
    (error) => error.code === 'IMAGE_TOO_LARGE',
  )
  assert.throws(
    () => validateQrImage({ type: 'image/svg+xml', size: 12 }),
    (error) => error.code === 'UNSUPPORTED_IMAGE',
  )
})

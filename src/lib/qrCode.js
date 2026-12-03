import jsQR from 'jsqr'

export const MAX_QR_IMAGE_BYTES = 10 * 1024 * 1024
const MAX_QR_IMAGE_PIXELS = 12_000_000
const QR_IMAGE_TYPES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/bmp'])

export class QrImageError extends Error {
  constructor(code, message) {
    super(message)
    this.name = 'QrImageError'
    this.code = code
  }
}

export function validateQrImage(file) {
  if (!QR_IMAGE_TYPES.has(file?.type?.toLowerCase())) {
    throw new QrImageError('UNSUPPORTED_IMAGE', 'Upload a PNG, JPG, GIF, WebP or BMP image containing a QR code.')
  }
  if (file.size > MAX_QR_IMAGE_BYTES) {
    throw new QrImageError('IMAGE_TOO_LARGE', 'Image is too large. Maximum size is 10 MB.')
  }
  if (file.size === 0) {
    throw new QrImageError('IMAGE_INVALID', 'The image is empty or could not be read.')
  }
}

export function decodeQrPixels(data, width, height) {
  if (
    !Number.isInteger(width) ||
    !Number.isInteger(height) ||
    width <= 0 ||
    height <= 0 ||
    width * height > MAX_QR_IMAGE_PIXELS ||
    data.length !== width * height * 4
  ) {
    throw new QrImageError('IMAGE_INVALID', 'The image dimensions are invalid or too large to decode safely.')
  }

  const options = { inversionAttempts: 'attemptBoth' }
  const decoded = jsQR(data, width, height, options)
  if (decoded) return decoded.data
  if (width >= 256 || height >= 256) return null

  const scaledWidth = width * 2
  const scaledHeight = height * 2
  const scaledData = new Uint8ClampedArray(data.length * 4)
  for (let y = 0; y < scaledHeight; y += 1) {
    for (let x = 0; x < scaledWidth; x += 1) {
      const source = (Math.floor(y / 2) * width + Math.floor(x / 2)) * 4
      const destination = (y * scaledWidth + x) * 4
      scaledData.set(data.subarray(source, source + 4), destination)
    }
  }
  return jsQR(scaledData, scaledWidth, scaledHeight, options)?.data ?? null
}

export async function decodeQrImage(
  file,
  {
    createBitmap = globalThis.createImageBitmap,
    createCanvas = () => document.createElement('canvas'),
  } = {},
) {
  validateQrImage(file)

  let bitmap
  try {
    bitmap = await createBitmap(file)
    if (
      !Number.isInteger(bitmap.width) ||
      !Number.isInteger(bitmap.height) ||
      bitmap.width <= 0 ||
      bitmap.height <= 0 ||
      bitmap.width * bitmap.height > MAX_QR_IMAGE_PIXELS
    ) {
      throw new QrImageError('IMAGE_INVALID', 'The image dimensions are invalid or too large to decode safely.')
    }

    const canvas = createCanvas()
    canvas.width = bitmap.width
    canvas.height = bitmap.height
    const context = canvas.getContext('2d', { willReadFrequently: true })
    if (!context) throw new QrImageError('IMAGE_INVALID', 'The image could not be read.')

    context.drawImage(bitmap, 0, 0)
    const image = context.getImageData(0, 0, bitmap.width, bitmap.height)
    const payload = decodeQrPixels(image.data, bitmap.width, bitmap.height)
    if (payload === null) {
      throw new QrImageError('QR_NOT_FOUND', 'No QR code was found in this image.')
    }
    return payload
  } catch (error) {
    if (error instanceof QrImageError) throw error
    throw new QrImageError('IMAGE_INVALID', 'The image is malformed or could not be decoded.')
  } finally {
    bitmap?.close?.()
  }
}

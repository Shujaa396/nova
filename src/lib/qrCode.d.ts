export declare const MAX_QR_IMAGE_BYTES: number

export declare class QrImageError extends Error {
  readonly code: 'UNSUPPORTED_IMAGE' | 'IMAGE_TOO_LARGE' | 'IMAGE_INVALID' | 'QR_NOT_FOUND'
}

export declare function validateQrImage(file: Pick<File, 'size' | 'type'>): void

export declare function decodeQrPixels(
  data: Uint8ClampedArray,
  width: number,
  height: number,
): string | null

export declare function decodeQrImage(
  file: File,
  options?: {
    createBitmap?: typeof createImageBitmap
    createCanvas?: () => HTMLCanvasElement
  },
): Promise<string>

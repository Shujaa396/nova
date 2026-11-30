/**
 * A ScanError carries a stable machine code and a message that is safe to show
 * to the browser. Anything else thrown by a scanner is reported as a generic
 * 500 without leaking internals.
 */
export class ScanError extends Error {
  constructor(code, status, message, details) {
    super(message)
    this.name = 'ScanError'
    this.code = code
    this.status = status
    this.details = details
  }
}

export const scanErrors = {
  invalidUrl: (message = 'Enter a valid public http:// or https:// URL.') =>
    new ScanError('INVALID_URL', 400, message),
  unsupportedScheme: (message = 'Only http:// and https:// links can be scanned.') =>
    new ScanError('UNSUPPORTED_SCHEME', 400, message),
  blockedTarget: (message = 'The destination resolves to a private, loopback or reserved address, so NOVA refused to connect.') =>
    new ScanError('BLOCKED_TARGET', 422, message),
  fetchFailed: (message = 'NOVA could not retrieve the website. The host may be offline or blocking automated requests.') =>
    new ScanError('FETCH_FAILED', 502, message),
  fetchTimeout: () => new ScanError('FETCH_TIMEOUT', 504, 'The website did not respond in time.'),
  redirectLimit: () => new ScanError('REDIRECT_LIMIT', 422, 'The link redirected too many times and was not followed further.'),
  dnsFailure: (message = 'DNS resolution failed for this host.') =>
    new ScanError('DNS_FAILURE', 422, message),
  unsupportedFile: (message) => new ScanError('UNSUPPORTED_FILE', 415, message),
  fileTooLarge: (maxMb) => new ScanError('FILE_TOO_LARGE', 413, `File is too large. Maximum size is ${maxMb} MB.`),
  emptyFile: () => new ScanError('EMPTY_FILE', 400, 'The uploaded file is empty.'),
  missingFile: () => new ScanError('MISSING_FILE', 400, 'No file was uploaded.'),
  badRequest: (message = 'The request could not be understood.') =>
    new ScanError('BAD_REQUEST', 400, message),
  payloadTooLarge: (message = 'The request body is too large.') =>
    new ScanError('PAYLOAD_TOO_LARGE', 413, message),
  rateLimited: (retryAfterSeconds = 60) =>
    new ScanError('RATE_LIMITED', 429, `Too many scans in a short period. Try again in ${retryAfterSeconds} seconds.`),
  noInput: (message = 'Provide a screenshot, message text, or both.') =>
    new ScanError('NO_INPUT', 400, message),
  workerBusy: () => new ScanError('SCANNER_BUSY', 503, 'The scanner is busy. Please retry in a moment.'),
}

const PROVIDER_ORIGIN = 'https://malwareanalyzer.com'
export const MAX_PUBLIC_ANALYSIS_BYTES = 32 * 1024 * 1024

export class PublicAnalysisError extends Error {
  constructor(code) {
    super(code)
    this.name = 'PublicAnalysisError'
    this.code = code
  }
}

export async function submitPublicAnalysis({ buffer, fileName, sha256 }, fetchImpl = fetch) {
  if (buffer.length > MAX_PUBLIC_ANALYSIS_BYTES) {
    throw new PublicAnalysisError('FILE_TOO_LARGE')
  }
  if (!/^[a-f0-9]{64}$/i.test(sha256)) {
    throw new PublicAnalysisError('INVALID_HASH')
  }

  const extension = String(fileName).match(/\.[a-z0-9]{1,10}$/i)?.[0]?.toLowerCase() || '.bin'
  const safeName = `nova-sample${extension}`
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), 30_000)

  let response
  try {
    response = await fetchImpl(`${PROVIDER_ORIGIN}/v1/submit`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        fileName: safeName,
        fileBase64: buffer.toString('base64'),
      }),
      signal: controller.signal,
    })
  } catch (error) {
    throw new PublicAnalysisError(controller.signal.aborted ? 'TIMEOUT' : 'UNAVAILABLE')
  } finally {
    clearTimeout(timeout)
  }

  if (!response.ok) {
    await response.body?.cancel()
    throw new PublicAnalysisError(`HTTP_${response.status}`)
  }

  await response.body?.cancel()
  return {
    provider: 'MalwareAnalyzer by Cyble',
    status: 'submitted',
    reportUrl: `${PROVIDER_ORIGIN}/v1/files/${sha256}`,
    detail:
      'Submitted for public analysis. The sample and report may be publicly visible; dynamic execution depends on the provider’s support for this file type.',
  }
}

export function publicAnalysisErrorMessage(error) {
  if (!(error instanceof PublicAnalysisError)) {
    return 'The public analysis service could not be reached. NOVA’s static scan is still complete.'
  }
  if (error.code === 'FILE_TOO_LARGE') {
    return 'The public service accepts files up to 32 MB without an account. NOVA’s static scan is still complete.'
  }
  if (error.code === 'TIMEOUT') {
    return 'The public service did not respond in time. NOVA’s static scan is still complete.'
  }
  if (error.code === 'INVALID_HASH') {
    return 'A valid local file hash was unavailable, so public analysis was not submitted.'
  }
  if (error.code === 'HTTP_429') {
    return 'The public service rate-limited this request. NOVA’s static scan is still complete.'
  }
  return 'The public service rejected this request. NOVA’s static scan is still complete.'
}

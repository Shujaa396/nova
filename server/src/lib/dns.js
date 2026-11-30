import { promises as dns } from 'node:dns'
import { isIP } from 'node:net'
import { config } from '../config.js'
import { scanErrors } from './errors.js'
import { isPublicAddress, describeAddressClass } from './ip.js'

function withTimeout(promise, timeoutMs, label) {
  let timer
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(scanErrors.dnsFailure(`${label} lookup timed out.`)), timeoutMs)
  })
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer))
}

/**
 * Resolves a hostname to its addresses. IP literals are returned unchanged.
 */
export async function resolveAddresses(hostname, { timeoutMs = config.timeouts.dns } = {}) {
  if (isIP(hostname)) return [{ address: hostname, family: isIP(hostname) }]
  try {
    const records = await withTimeout(
      dns.lookup(hostname, { all: true, verbatim: true }),
      timeoutMs,
      'DNS',
    )
    return records.map((record) => ({ address: record.address, family: record.family }))
  } catch (error) {
    if (error?.code === 'DNS_FAILURE') throw error
    throw scanErrors.dnsFailure(`DNS resolution failed for ${hostname} (${error?.code || 'unknown error'}).`)
  }
}

/**
 * Picks the first address that is safe to connect to. SSRF protection for
 * every outbound scanner request except explicit test opt-in.
 */
export async function resolvePublicAddress(hostname, options = {}) {
  const allowPrivate = options.allowPrivate ?? config.allowPrivateTargetsFromEnv()
  const addresses = await resolveAddresses(hostname, options)
  const usable = addresses.filter((entry) => allowPrivate || isPublicAddress(entry.address))
  if (usable.length === 0) {
    if (addresses.length === 0) throw scanErrors.dnsFailure()
    const sample = addresses[0]
    throw scanErrors.blockedTarget(
      `${hostname} resolves to a ${describeAddressClass(sample.address)} address (${sample.address}), which NOVA will not connect to.`,
    )
  }
  // Prefer IPv4 for maximum compatibility, then keep the validated address pinned.
  return usable.find((entry) => entry.family === 4) || usable[0]
}

/**
 * Collects the DNS intelligence shown in the link report. Each record type is
 * independent: one failure must not hide the others.
 */
export async function collectDnsRecords(hostname, { timeoutMs = config.timeouts.dns } = {}) {
  if (isIP(hostname)) {
    return {
      isIpLiteral: true,
      records: { A: [hostname] },
      errors: {},
      spf: null,
      dmarc: null,
    }
  }

  const tasks = {
    A: dns.resolve4(hostname),
    AAAA: dns.resolve6(hostname),
    MX: dns.resolveMx(hostname),
    NS: dns.resolveNs(hostname),
    TXT: dns.resolveTxt(hostname),
    CNAME: dns.resolveCname(hostname),
  }

  const entries = await Promise.all(
    Object.entries(tasks).map(async ([type, promise]) => {
      try {
        return [type, await withTimeout(promise, timeoutMs, `DNS ${type}`), null]
      } catch (error) {
        const code = error?.code || 'ERROR'
        return [type, null, code === 'ENOTFOUND' || code === 'ENODATA' ? 'none' : code]
      }
    }),
  )

  const records = {}
  const errors = {}
  for (const [type, value, error] of entries) {
    if (value === null) {
      if (error && error !== 'none') errors[type] = error
      continue
    }
    if (type === 'TXT') {
      records.TXT = value.map((chunks) => chunks.join(''))
    } else if (type === 'MX') {
      records.MX = value.map((item) => `${item.priority} ${item.exchange}`)
    } else {
      records[type] = value
    }
  }

  const txt = records.TXT || []
  const spf = txt.find((value) => /^v=spf1/i.test(value)) || null

  let dmarc = null
  try {
    const dmarcHost = `_dmarc.${hostname}`
    const dmarcRecords = await withTimeout(dns.resolveTxt(dmarcHost), timeoutMs, 'DNS DMARC')
    dmarc = dmarcRecords.map((chunks) => chunks.join('')).find((value) => /^v=DMARC1/i.test(value)) || null
  } catch {
    dmarc = null
  }

  return { isIpLiteral: false, records, errors, spf, dmarc }
}

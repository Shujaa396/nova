import test from 'node:test'
import assert from 'node:assert/strict'
import { normalizeUrl } from '../src/lib/url.js'
import { isPublicAddress } from '../src/lib/ip.js'
import {
  getRegistrableDomain,
  inspectBrandUsage,
  isShortenerHost,
  describeUrlRisk,
  describeUrlPathRisk,
  isTrustedDomain,
} from '../src/lib/domain.js'
import { resolveVerifiedSeverity, severityFromScore } from '../src/lib/report.js'
import {
  checkPhishingDatabase,
  getIntelProviders,
  __testing as intelTesting,
  lookupReputation,
} from '../src/lib/threatIntel.js'

test('URL normalisation accepts public http(s) links', () => {
  assert.equal(normalizeUrl('example.com').normalized, 'https://example.com/')
  assert.equal(normalizeUrl('https://example.com/path').normalized, 'https://example.com/path')
  assert.equal(normalizeUrl('http://example.com:8080/a').hostname, 'example.com')
})

test('URL normalisation rejects unsupported or unsafe forms', () => {
  assert.throws(() => normalizeUrl('ftp://example.com'), /Only http/i)
  assert.throws(() => normalizeUrl('javascript:alert(1)'), /Only http/i)
  assert.throws(() => normalizeUrl('file:///etc/passwd'), /Only http/i)
  assert.throws(() => normalizeUrl('https://user:pass@example.com'), /credentials/i)
  assert.throws(() => normalizeUrl('http://localhost/admin'), /fully qualified/i)
  assert.throws(() => normalizeUrl('https://example.com:9999/'), /not scanned/i)
  assert.throws(() => normalizeUrl(''), /enter a URL/i)
  assert.throws(() => normalizeUrl('www.youtube.comwww.kicke.com'), /more than one link/i)
  assert.throws(() => normalizeUrl('example.com https://example.org'), /one address at a time/i)
})

test('URL normalisation can allow test-only ports', () => {
  assert.equal(normalizeUrl('http://127.0.0.1:51234/x', { allowAnyPort: true }).url.port, '51234')
})

test('SSRF address classification blocks internal ranges', () => {
  for (const address of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1']) {
    assert.equal(isPublicAddress(address), false, `${address} must be blocked`)
  }
  for (const address of ['::1', 'fc00::1', 'fe80::1', '::ffff:127.0.0.1', '2001:db8::1']) {
    assert.equal(isPublicAddress(address), false, `${address} must be blocked`)
  }
  for (const address of ['8.8.8.8', '1.1.1.1', '2606:4700:4700::1111']) {
    assert.equal(isPublicAddress(address), true, `${address} must be allowed`)
  }
})

test('registrable domains handle multi-part suffixes', () => {
  assert.equal(getRegistrableDomain('login.bank.co.uk'), 'bank.co.uk')
  assert.equal(getRegistrableDomain('a.b.example.com'), 'example.com')
  assert.equal(getRegistrableDomain('example.com'), 'example.com')
})

test('brand impersonation detects look-alike domains', () => {
  const hits = inspectBrandUsage('paypa1.com', '/login')
  const paypal = hits.find((hit) => hit.brand === 'paypal')
  assert.ok(paypal)
  assert.equal(paypal.owned, false)
  assert.equal(paypal.typosquat, true)

  const official = inspectBrandUsage('www.paypal.com', '/signin')
  assert.equal(official.find((hit) => hit.brand === 'paypal')?.owned, true)
})

test('common first-party brand hosts are not mistaken for impersonation', () => {
  for (const hostname of [
    'www.instagram.com',
    'l.instagram.com',
    'www.facebook.com',
    'www.google.com',
    'www.microsoft.com',
    'www.paypal.com',
  ]) {
    const hits = inspectBrandUsage(hostname, '/')
    assert.ok(hits.length > 0, `${hostname} should match its brand`)
    assert.ok(hits.every((hit) => hit.owned), `${hostname} should not be flagged as impersonation`)
  }
})

test('brand matching uses whole tokens and careful look-alike distance', () => {
  assert.equal(inspectBrandUsage('pineapple.com', '/').length, 0)
  assert.equal(inspectBrandUsage('notpaypal.com', '/').length, 0)
  assert.equal(inspectBrandUsage('love.com', '/').some((hit) => hit.typosquat), false)

  const goggle = inspectBrandUsage('goggle.com', '/').find((hit) => hit.brand === 'google')
  assert.equal(goggle?.typosquat, true)

  const appleHost = inspectBrandUsage('apple.evil.com', '/').find((hit) => hit.brand === 'apple')
  assert.equal(appleHost?.inHostname, true)

  const pathOnly = inspectBrandUsage('example.com', '/news/apple-event').find((hit) => hit.brand === 'apple')
  assert.equal(Boolean(pathOnly?.inPath), false)
  assert.equal(Boolean(pathOnly), false)
})

test('URL risk describes shorteners and raw addresses', () => {
  assert.equal(isShortenerHost('bit.ly'), true)
  const risky = describeUrlRisk(new URL('http://45.33.32.156/verify'))
  assert.ok(risky.indicators.some((indicator) => indicator.id === 'ip-literal'))
  assert.ok(risky.indicators.some((indicator) => indicator.id === 'no-https'))
})

test('weak URL traits alone cannot cross the suspicious threshold', () => {
  for (const value of ['https://example.xyz/', 'https://mysite.github.io/']) {
    const risk = describeUrlRisk(new URL(value))
    const score = risk.indicators.reduce((total, indicator) => total + indicator.weight, 0)
    assert.equal(score, 0, `${value} (${risk.indicators.map((indicator) => indicator.id).join(', ')})`)
    assert.equal(severityFromScore(score, { suspicious: 5, threat: 10 }), 'safe')
  }

  const plainHttp = describeUrlRisk(new URL('http://example.com/'))
  const httpScore = plainHttp.indicators.reduce((total, indicator) => total + indicator.weight, 0)
  assert.equal(severityFromScore(httpScore, { suspicious: 5, threat: 10 }), 'unknown')

  const raw = describeUrlRisk(new URL('http://45.33.32.156/verify'))
  const rawScore = raw.indicators.reduce((total, indicator) => total + indicator.weight, 0)
  assert.equal(severityFromScore(rawScore, { suspicious: 5, threat: 10 }), 'suspicious')
})

test('verdict resolution keeps indicators and only clears completed scans', () => {
  assert.equal(resolveVerifiedSeverity({ baseSeverity: 'unknown', intel: { status: 'unavailable' }, cleanWhenNoIndicators: true }), 'unknown')
  assert.equal(resolveVerifiedSeverity({ baseSeverity: 'unknown', intel: { status: 'unknown' }, cleanWhenNoIndicators: true }), 'unknown')
  assert.equal(resolveVerifiedSeverity({ baseSeverity: 'unknown', intel: { status: 'clean' }, cleanWhenNoIndicators: true }), 'safe')
  assert.equal(resolveVerifiedSeverity({ baseSeverity: 'unknown', intel: { status: 'clean' }, cleanWhenNoIndicators: false }), 'unknown')
  assert.equal(resolveVerifiedSeverity({ baseSeverity: 'unknown', intel: { status: 'malicious' }, cleanWhenNoIndicators: false }), 'threat')
  assert.equal(resolveVerifiedSeverity({ baseSeverity: 'suspicious', intel: { status: 'clean' }, cleanWhenNoIndicators: true }), 'suspicious')
  // A completed inspection with zero indicators is "no known threat detected",
  // and still says reputation was not verified.
  assert.equal(resolveVerifiedSeverity({ baseSeverity: 'safe', intel: { status: 'unavailable' }, cleanWhenNoIndicators: true }), 'safe')
  assert.equal(resolveVerifiedSeverity({ baseSeverity: 'safe', intel: { status: 'unavailable' }, cleanWhenNoIndicators: false }), 'unknown')
})

test('local indicator scores map to severities', () => {
  assert.equal(severityFromScore(0), 'safe')
  assert.equal(severityFromScore(2, { suspicious: 4, threat: 10 }), 'unknown')
  assert.equal(severityFromScore(5, { suspicious: 4, threat: 10 }), 'suspicious')
  assert.equal(severityFromScore(12, { suspicious: 4, threat: 10 }), 'threat')
})

test('threat intelligence statistics are interpreted correctly', () => {
  assert.equal(intelTesting.statsToStatus({ malicious: 0, suspicious: 0, harmless: 60, undetected: 10 }).status, 'clean')
  assert.equal(intelTesting.statsToStatus({ malicious: 4, suspicious: 2, harmless: 50, undetected: 14 }).status, 'malicious')
  assert.equal(intelTesting.statsToStatus({ malicious: 1, suspicious: 0, harmless: 60, undetected: 9 }).status, 'suspicious')
  assert.equal(intelTesting.statsToStatus({ malicious: 0, suspicious: 2, harmless: 50, undetected: 18 }).status, 'suspicious')
  assert.equal(intelTesting.statsToStatus({ malicious: 0, suspicious: 0, harmless: 0, undetected: 0 }).status, 'unknown')
  assert.equal(intelTesting.vtUrlId('https://example.com/'), Buffer.from('https://example.com/').toString('base64url'))
  assert.equal(intelTesting.hasNullRouteAnswer({ Answer: [{ data: '0.0.0.0' }] }), true)
  assert.equal(intelTesting.hasRoutableAnswer({ Answer: [{ data: '93.184.216.34' }] }), true)
})

test('URLhaus exact URL records are threats even when the listed URL is now offline', async () => {
  const originalFetch = globalThis.fetch
  const sampleUrl = 'http://malware-example.net/payload.exe'
  globalThis.fetch = async (input, options) => {
    assert.equal(String(input), 'https://urlhaus-api.abuse.ch/v1/url/')
    assert.equal(options.headers['Auth-Key'], 'test-auth-key')
    assert.equal(new URLSearchParams(options.body).get('url'), sampleUrl)
    return new Response(
      JSON.stringify({
        query_status: 'ok',
        url_status: 'offline',
        threat: 'malware_download',
        urlhaus_reference: 'https://urlhaus.abuse.ch/url/123/',
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    )
  }

  try {
    const urlHaus = getIntelProviders({ urlHausKey: 'test-auth-key' }).find((provider) => provider.id === 'urlhaus')
    const intel = await lookupReputation(
      { urls: [sampleUrl], domains: [], hashes: [] },
      { providers: [urlHaus], publicIntel: false },
    )

    assert.equal(intel.status, 'malicious')
    assert.equal(intel.results[0].status, 'malicious')
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('Phishing.Database active-domain matches raise a caution and never clear an unlisted domain', async () => {
  const originalFetch = globalThis.fetch
  let feedRequests = 0
  intelTesting.resetPhishingDatabaseCache()
  globalThis.fetch = async (input) => {
    const url = String(input)
    if (url === 'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt') {
      feedRequests += 1
      return new Response('# active phishing domains\nphish-example.com\nsub.phish-example.com\n')
    }
    if (url === 'https://openphish.com/feed.txt') {
      return new Response('https://unrelated-phish.invalid/path\n')
    }
    if (url.startsWith('https://security.cloudflare-dns.com/') || url.startsWith('https://cloudflare-dns.com/')) {
      return new Response(JSON.stringify({ Answer: [{ data: '93.184.216.34' }] }))
    }
    if (url.startsWith('https://rdap.org/')) return new Response('', { status: 404 })
    throw new Error(`Unexpected fetch: ${url}`)
  }

  try {
    const intel = await lookupReputation(
      {
        urls: ['https://login.phish-example.com/account'],
        domains: ['phish-example.com'],
        hashes: [],
      },
      { providers: [], publicIntel: true },
    )
    assert.equal(intel.status, 'suspicious')
    assert.ok(
      intel.results.some(
        (result) => result.provider === 'Phishing.Database' && result.status === 'suspicious',
      ),
    )

    const subdomain = await checkPhishingDatabase([], ['other.phish-example.com'])
    assert.equal(subdomain.status, 'not-listed')
    assert.equal(feedRequests, 1)
  } finally {
    globalThis.fetch = originalFetch
    intelTesting.resetPhishingDatabaseCache()
  }
})

test('Phishing.Database feed failures and oversized feeds are reported as unavailable', async () => {
  const originalFetch = globalThis.fetch
  intelTesting.resetPhishingDatabaseCache()
  globalThis.fetch = async () => new Response('temporarily unavailable', { status: 503 })

  try {
    const result = await checkPhishingDatabase([], ['phish-example.com'])
    assert.equal(result.status, 'unavailable')
    assert.match(result.detail, /feed unavailable/i)

    intelTesting.resetPhishingDatabaseCache()
    globalThis.fetch = async () =>
      new Response('feed', {
        headers: { 'content-length': String(16 * 1024 * 1024 + 1) },
      })
    const oversized = await checkPhishingDatabase([], ['phish-example.com'])
    assert.equal(oversized.status, 'unavailable')
  } finally {
    globalThis.fetch = originalFetch
    intelTesting.resetPhishingDatabaseCache()
  }
})

test('private and reserved URLs are never sent to configured reputation providers', async () => {
  let lookups = 0
  const provider = {
    id: 'test',
    label: 'Test',
    external: true,
    lookupUrl: async () => {
      lookups += 1
      return { provider: 'Test', target: 'url', status: 'clean' }
    },
    lookupDomain: async () => {
      lookups += 1
      return { provider: 'Test', target: 'domain', status: 'clean' }
    },
  }

  await lookupReputation(
    {
      urls: [
        'http://127.0.0.1/private',
        'https://service.example/path',
        'https://service.test/path',
        'http://printer.local/status',
        'http://router.home.arpa/',
      ],
      domains: ['127.0.0.1', 'internal.test', 'printer.local', 'router.home.arpa'],
      hashes: [],
    },
    { providers: [provider], publicIntel: false },
  )

  assert.equal(lookups, 0)
})

test('regional brand domains are owned and concatenated phishing domains are flagged', () => {
  for (const host of ['www.amazon.fr', 'www.paypal.co.uk', 'www.youtube.com', 'github.com']) {
    const hits = inspectBrandUsage(host, '/')
    assert.ok(hits.length > 0 && hits.every((h) => h.owned), `${host} should be recognised as owned`)
  }

  for (const phishHost of ['loginpaypal.com', 'paypalverify.com', 'uspsredelivery.com', 'secure-login-microsoft365.pages.dev']) {
    const hits = inspectBrandUsage(phishHost, '/auth')
    assert.ok(hits.some((h) => !h.owned && h.inHostname), `${phishHost} must be flagged as brand impersonation`)
  }

  const hyphenatedTyposquat = inspectBrandUsage('paypa1-verify-account.xyz', '/login')
  assert.ok(hyphenatedTyposquat.some((h) => !h.owned && h.typosquat && h.brand === 'paypal'))

  assert.equal(isTrustedDomain('cloudflare.com'), true)
  assert.equal(isTrustedDomain('evil.pages.dev'), false)
})

test('URL path risk detects direct executables and open redirects', () => {
  const exeRisks = describeUrlPathRisk(new URL('https://random-drop.xyz/update/payload.exe'))
  assert.ok(exeRisks.some((r) => r.id === 'executable-url' && r.weight >= 5))

  const redirectRisks = describeUrlPathRisk(new URL('https://example.com/out?redirect=https://evil.xyz/login'))
  assert.ok(redirectRisks.some((r) => r.id === 'open-redirect-param'))
})

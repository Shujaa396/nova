import { isIP } from 'node:net'

// A small public-suffix subset is enough to compare registrable domains
// without shipping a full PSL. Anything not listed falls back to the last two labels.
const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.nz', 'net.nz', 'org.nz',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'co.in', 'net.in', 'org.in', 'ac.in',
  'co.za', 'org.za', 'net.za',
  'com.br', 'net.br', 'org.br',
  'com.mx', 'org.mx',
  'com.tr', 'net.tr', 'org.tr',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'com.hk', 'org.hk', 'net.hk',
  'com.sg', 'edu.sg', 'org.sg',
  'co.kr', 'or.kr',
  'com.tw', 'org.tw',
  'co.il', 'org.il',
  'com.ar', 'com.co', 'com.pe', 'com.ve', 'com.ec',
  'co.id', 'or.id', 'web.id',
  'com.my', 'com.ph', 'com.vn', 'com.pk', 'com.sa', 'com.eg',
  'co.th', 'in.th', 'ac.th',
  'com.ua', 'com.pl', 'com.ru',
])

export const POPULAR_BRANDS = [
  { brand: 'paypal', domains: ['paypal.com'] },
  { brand: 'microsoft', domains: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'microsoftonline.com'] },
  { brand: 'apple', domains: ['apple.com', 'icloud.com'] },
  { brand: 'google', domains: ['google.com', 'gmail.com', 'googlemail.com', 'youtube.com'] },
  { brand: 'amazon', domains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'aws.amazon.com'] },
  { brand: 'netflix', domains: ['netflix.com'] },
  { brand: 'facebook', domains: ['facebook.com', 'fb.com'] },
  { brand: 'instagram', domains: ['instagram.com'] },
  { brand: 'whatsapp', domains: ['whatsapp.com'] },
  { brand: 'linkedin', domains: ['linkedin.com'] },
  { brand: 'dhl', domains: ['dhl.com', 'dhl.de'] },
  { brand: 'fedex', domains: ['fedex.com'] },
  { brand: 'ups', domains: ['ups.com'] },
  { brand: 'usps', domains: ['usps.com'] },
  { brand: 'coinbase', domains: ['coinbase.com'] },
  { brand: 'binance', domains: ['binance.com'] },
  { brand: 'metamask', domains: ['metamask.io'] },
  { brand: 'walletconnect', domains: ['walletconnect.com'] },
  { brand: 'steam', domains: ['steampowered.com', 'steamcommunity.com'] },
  { brand: 'roblox', domains: ['roblox.com'] },
  { brand: 'discord', domains: ['discord.com', 'discord.gg'] },
  { brand: 'telegram', domains: ['telegram.org', 't.me'] },
  { brand: 'bankofamerica', domains: ['bankofamerica.com'] },
  { brand: 'chase', domains: ['chase.com'] },
  { brand: 'wellsfargo', domains: ['wellsfargo.com'] },
  { brand: 'hsbc', domains: ['hsbc.com'] },
  { brand: 'barclays', domains: ['barclays.co.uk'] },
  { brand: 'santander', domains: ['santander.com', 'santander.co.uk'] },
]

export const SHORTENER_HOSTS = new Set([
  'bit.ly', 'bitly.com', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'buff.ly',
  'cutt.ly', 'rb.gy', 'ow.ly', 'shorturl.at', 't.ly', 'rebrand.ly', 'tiny.cc',
  'tr.im', 'v.gd', 'shorte.st', 'adf.ly', 'bl.ink', 's.id', 'clck.ru',
])

export const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'top', 'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'click',
  'country', 'download', 'stream', 'review', 'win', 'bid', 'loan', 'men',
  'date', 'racing', 'accountant', 'science', 'party', 'gdn', 'icu', 'buzz',
  'monster', 'quest', 'rest', 'cam', 'surf', 'bar', 'cfd', 'sbs', 'cyou',
])

export const FREE_HOSTING_HINTS = [
  '000webhostapp.com', 'weeblysite.com', 'wixsite.com', 'blogspot.com',
  'wordpress.com', 'github.io', 'netlify.app', 'vercel.app', 'pages.dev',
  'glitch.me', 'firebaseapp.com', 'web.app', 'r2.dev', 'workers.dev',
  'duckdns.org', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com',
  'sharepoint.com', 'onedrive.live.com',
]

export function normalizeHostname(hostname) {
  return hostname.toLowerCase().replace(/\.$/, '')
}

export function getRegistrableDomain(hostname) {
  const host = normalizeHostname(hostname)
  if (isIP(host)) return host
  const labels = host.split('.')
  if (labels.length <= 2) return host
  const lastTwo = labels.slice(-2).join('.')
  if (MULTI_PART_SUFFIXES.has(lastTwo)) {
    return labels.slice(-3).join('.')
  }
  return lastTwo
}

export function getDomainSuffix(hostname) {
  const labels = normalizeHostname(hostname).split('.')
  return labels[labels.length - 1] || ''
}

export function countSubdomainLabels(hostname, registrableDomain) {
  if (!registrableDomain) return 0
  const host = normalizeHostname(hostname)
  if (host === registrableDomain) return 0
  if (!host.endsWith(`.${registrableDomain}`)) return host.split('.').length
  return host.slice(0, -(registrableDomain.length + 1)).split('.').filter(Boolean).length
}

export function isShortenerHost(hostname) {
  const host = normalizeHostname(hostname)
  const registrable = getRegistrableDomain(host)
  return SHORTENER_HOSTS.has(host) || SHORTENER_HOSTS.has(registrable)
}

export function isFreeHostingHost(hostname) {
  const host = normalizeHostname(hostname)
  return FREE_HOSTING_HINTS.some((hint) => host === hint || host.endsWith(`.${hint}`))
}

export function isIpLiteralHost(hostname) {
  return isIP(normalizeHostname(hostname)) !== 0
}

export function isIdnHost(hostname) {
  return normalizeHostname(hostname).split('.').some((label) => label.startsWith('xn--'))
}

export function levenshtein(a, b) {
  if (a === b) return 0
  if (!a.length) return b.length
  if (!b.length) return a.length
  let previous = Array.from({ length: b.length + 1 }, (_, index) => index)
  for (let i = 1; i <= a.length; i += 1) {
    const current = [i]
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      current[j] = Math.min(current[j - 1] + 1, previous[j] + 1, previous[j - 1] + cost)
    }
    previous = current
  }
  return previous[b.length]
}

/**
 * Finds brands referenced by the link and whether the registrable domain
 * actually belongs to that brand.
 */
export function inspectBrandUsage(hostname, pathname, search = '', text = '') {
  const host = normalizeHostname(hostname)
  const registrable = getRegistrableDomain(host)
  const inUrl = `${host}${pathname}${search}`.toLowerCase()
  const haystack = `${inUrl} ${text.slice(0, 20000).toLowerCase()}`
  const hostLabel = registrable.split('.')[0] || ''
  const hits = []

  for (const entry of POPULAR_BRANDS) {
    const mentioned = haystack.includes(entry.brand)

    // Typosquats are detected even when the brand is never spelled correctly.
    const typosquat = entry.domains.some((domain) => {
      const brandLabel = domain.split('.')[0]
      if (brandLabel.length < 5 || !hostLabel) return false
      const distance = levenshtein(hostLabel, brandLabel)
      return distance > 0 && distance <= 2 && Math.abs(hostLabel.length - brandLabel.length) <= 2
    })

    if (!mentioned && !typosquat) continue

    const owned = entry.domains.some(
      (domain) => registrable === domain || registrable.endsWith(`.${domain}`),
    )
    const labelMentionsBrand = host.split('.').some((label) => label.includes(entry.brand))
    if (owned) {
      hits.push({ brand: entry.brand, owned: true, inHostname: labelMentionsBrand, registrable, typosquat: false })
      continue
    }
    hits.push({
      brand: entry.brand,
      owned: false,
      inHostname: labelMentionsBrand,
      inPath: inUrl.includes(entry.brand) && !labelMentionsBrand,
      typosquat,
      registrable,
    })
  }
  return hits
}

export function describeUrlRisk(url) {
  const indicators = []
  const host = normalizeHostname(url.hostname)
  const registrable = getRegistrableDomain(host)
  const suffix = getDomainSuffix(host)
  const subdomains = countSubdomainLabels(host, registrable)

  if (isIpLiteralHost(host)) {
    indicators.push({ id: 'ip-literal', weight: 3, title: 'IP address used instead of a domain name' })
  }
  if (isIdnHost(host)) {
    indicators.push({ id: 'idn-host', weight: 2, title: 'Internationalised (punycode) domain name' })
  }
  if (isShortenerHost(host)) {
    indicators.push({ id: 'shortener', weight: 2, title: 'URL shortener hides the destination' })
  }
  if (SUSPICIOUS_TLDS.has(suffix)) {
    indicators.push({ id: 'suspicious-tld', weight: 1, title: `Frequently abused top-level domain ".${suffix}"` })
  }
  if (subdomains >= 4) {
    indicators.push({ id: 'deep-subdomains', weight: 1, title: `${subdomains} sub-domain levels before "${registrable}"` })
  }
  if (host.length > 40) {
    indicators.push({ id: 'long-host', weight: 1, title: 'Unusually long hostname' })
  }
  if (url.protocol === 'http:') {
    indicators.push({ id: 'no-https', weight: 2, title: 'Link is served over plain HTTP' })
  }
  if (isFreeHostingHost(host)) {
    indicators.push({ id: 'free-hosting', weight: 1, title: 'Hosted on a free website/cloud provider' })
  }
  const hyphenCount = (registrable.match(/-/g) || []).length
  if (hyphenCount >= 2) {
    indicators.push({ id: 'hyphenated-domain', weight: 1, title: 'Domain name uses multiple hyphens' })
  }
  if (/@/.test(url.href.slice(0, url.href.indexOf(host)))) {
    indicators.push({ id: 'credential-url', weight: 3, title: 'URL embeds credentials before the host' })
  }

  return { indicators, registrable, subdomains }
}

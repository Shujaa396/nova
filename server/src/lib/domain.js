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

const CONFUSABLES = {
  '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's',
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j',
  'α': 'a', 'ε': 'e', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'ν': 'v', 'κ': 'k',
}

// Short brand labels collide with ordinary words (live, office, apple, chase),
// so they are never treated as typosquats on their own.
const AMBIGUOUS_BRAND_LABELS = new Set(['live', 'office', 'apple', 'chase'])

function foldConfusables(value) {
  return value
    .toLowerCase()
    .replace(/[013457@$аеорсухіјαρτυνκ]/g, (character) => CONFUSABLES[character] || character)
}

function commonPrefixLength(a, b) {
  let index = 0
  while (index < a.length && index < b.length && a[index] === b[index]) index += 1
  return index
}

function damerauLevenshtein(a, b) {
  const rows = a.length + 1
  const columns = b.length + 1
  const distance = Array.from({ length: rows }, () => new Array(columns).fill(0))
  for (let row = 0; row < rows; row += 1) distance[row][0] = row
  for (let column = 0; column < columns; column += 1) distance[0][column] = column
  for (let row = 1; row < rows; row += 1) {
    for (let column = 1; column < columns; column += 1) {
      const cost = a[row - 1] === b[column - 1] ? 0 : 1
      distance[row][column] = Math.min(
        distance[row - 1][column] + 1,
        distance[row][column - 1] + 1,
        distance[row - 1][column - 1] + cost,
      )
      if (row > 1 && column > 1 && a[row - 1] === b[column - 2] && a[row - 2] === b[column - 1]) {
        distance[row][column] = Math.min(distance[row][column], distance[row - 2][column - 2] + cost)
      }
    }
  }
  return distance[a.length][b.length]
}

function isTyposquatLabel(hostLabel, brandLabel) {
  if (!hostLabel || !brandLabel) return false
  if (brandLabel.length < 5) return false
  const host = foldConfusables(hostLabel)
  const brand = foldConfusables(brandLabel)
  if (host === brand) return hostLabel !== brandLabel
  if (AMBIGUOUS_BRAND_LABELS.has(brand)) return false
  const distance = damerauLevenshtein(host, brand)
  if (distance === 1) return commonPrefixLength(host, brand) >= 2
  if (distance === 2) return brand.length >= 8 && commonPrefixLength(host, brand) >= 4
  return false
}

function tokensOf(value) {
  return value.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)
}

const CREDENTIAL_PATH = /(login|log-in|signin|sign-in|verify|verification|account|password|passcode|secure|auth|update|billing|confirm|wallet)/i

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
  const hostTokens = tokensOf(host)
  const pathTokens = tokensOf(`${pathname}${search}`)
  const textTokens = new Set(tokensOf(text.slice(0, 20000)))
  const hostLabel = registrable.split('.')[0] || ''
  const pathHasCredential = CREDENTIAL_PATH.test(pathname) || CREDENTIAL_PATH.test(search)
  const hits = []

  for (const entry of POPULAR_BRANDS) {
    const brandTokens = tokensOf(entry.brand)
    const mentioned = brandTokens.length > 0 && brandTokens.every((token) => textTokens.has(token))
    const inHostname = brandTokens.some((token) => hostTokens.includes(token))
    const inPath = pathHasCredential && brandTokens.some((token) => pathTokens.includes(token))

    // Typosquats are detected even when the brand is never spelled correctly.
    const typosquat = entry.domains.some((domain) => {
      const brandLabel = domain.split('.')[0]
      return isTyposquatLabel(hostLabel, brandLabel)
    })

    if (!mentioned && !typosquat && !inHostname && !inPath) continue

    const owned = entry.domains.some(
      (domain) => registrable === domain || registrable.endsWith(`.${domain}`),
    )
    if (owned) {
      hits.push({ brand: entry.brand, owned: true, inHostname, inPath, inText: mentioned, registrable, typosquat: false })
      continue
    }
    hits.push({
      brand: entry.brand,
      owned: false,
      inHostname,
      inPath,
      inText: mentioned,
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
    indicators.push({ id: 'ip-literal', weight: 4, title: 'IP address used instead of a domain name' })
  }
  if (isIdnHost(host)) {
    indicators.push({ id: 'idn-host', weight: 2, title: 'Internationalised (punycode) domain name' })
  }
  if (isShortenerHost(host)) {
    indicators.push({ id: 'shortener', weight: 2, title: 'URL shortener hides the destination' })
  }
  if (SUSPICIOUS_TLDS.has(suffix)) {
    indicators.push({ id: 'suspicious-tld', weight: 0, title: `Frequently abused top-level domain ".${suffix}"` })
  }
  if (subdomains >= 4) {
    indicators.push({ id: 'deep-subdomains', weight: 0, title: `${subdomains} sub-domain levels before "${registrable}"` })
  }
  if (host.length > 40) {
    indicators.push({ id: 'long-host', weight: 0, title: 'Unusually long hostname' })
  }
  if (url.protocol === 'http:') {
    indicators.push({ id: 'no-https', weight: 1, title: 'Link is served over plain HTTP' })
  }
  if (isFreeHostingHost(host)) {
    indicators.push({ id: 'free-hosting', weight: 0, title: 'Hosted on a free website/cloud provider' })
  }
  const hyphenCount = (registrable.match(/-/g) || []).length
  if (hyphenCount >= 2) {
    indicators.push({ id: 'hyphenated-domain', weight: 0, title: 'Domain name uses multiple hyphens' })
  }
  if (/@/.test(url.href.slice(0, url.href.indexOf(host)))) {
    indicators.push({ id: 'credential-url', weight: 3, title: 'URL embeds credentials before the host' })
  }

  return { indicators, registrable, subdomains }
}

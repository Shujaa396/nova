import { isIP } from 'node:net'

// A public-suffix subset so registrable domains work accurately across common ccTLDs.
const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'co.in', 'net.in', 'org.in', 'ac.in', 'gov.in',
  'co.za', 'org.za', 'net.za', 'gov.za',
  'com.br', 'net.br', 'org.br', 'gov.br',
  'com.mx', 'org.mx', 'gob.mx',
  'com.tr', 'net.tr', 'org.tr', 'gov.tr',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'com.hk', 'org.hk', 'net.hk', 'gov.hk',
  'com.sg', 'edu.sg', 'org.sg', 'gov.sg',
  'co.kr', 'or.kr', 'go.kr',
  'com.tw', 'org.tw', 'gov.tw',
  'co.il', 'org.il', 'gov.il',
  'com.ar', 'com.co', 'com.pe', 'com.ve', 'com.ec', 'com.uy', 'com.cl',
  'co.id', 'or.id', 'web.id', 'go.id',
  'com.my', 'com.ph', 'com.vn', 'com.pk', 'com.sa', 'com.eg', 'com.ng', 'com.gh', 'co.ke', 'com.ke',
  'co.th', 'in.th', 'ac.th', 'go.th',
  'com.ua', 'com.pl', 'com.ru', 'com.es', 'com.fr', 'com.de',
])

export const POPULAR_BRANDS = [
  { brand: 'paypal', domains: ['paypal.com', 'paypal.me', 'paypalobjects.com', 'paypal.co.uk', 'paypal.de', 'paypal.fr', 'paypal.ca', 'paypal.com.au'] },
  { brand: 'microsoft', domains: ['microsoft.com', 'live.com', 'office.com', 'office365.com', 'outlook.com', 'microsoftonline.com', 'azure.com', 'windows.com', 'xbox.com', 'sharepoint.com', 'onedrive.com', 'aka.ms', 'msn.com', 'bing.com'] },
  { brand: 'apple', domains: ['apple.com', 'icloud.com', 'itunes.com', 'me.com', 'apple.co', 'mzstatic.com'] },
  { brand: 'google', domains: ['google.com', 'gmail.com', 'googlemail.com', 'youtube.com', 'youtu.be', 'g.co', 'goo.gl', 'gstatic.com', 'googleapis.com', 'googleusercontent.com', 'android.com', 'google.co.uk', 'google.de', 'google.fr', 'google.ca', 'google.com.au', 'google.es', 'google.it', 'google.co.jp', 'google.co.in'] },
  { brand: 'youtube', domains: ['youtube.com', 'youtu.be', 'ytimg.com', 'googlevideo.com'] },
  { brand: 'amazon', domains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr', 'amazon.es', 'amazon.it', 'amazon.ca', 'amazon.com.au', 'amazon.co.jp', 'amazon.in', 'amazon.nl', 'amazon.se', 'amazon.pl', 'amazon.com.br', 'amazon.com.mx', 'aws.amazon.com', 'amzn.to', 'amzn.eu', 'primevideo.com', 'audible.com'] },
  { brand: 'netflix', domains: ['netflix.com', 'nflxext.com', 'nflximg.net'] },
  { brand: 'facebook', domains: ['facebook.com', 'fb.com', 'fb.me', 'meta.com', 'messenger.com'] },
  { brand: 'instagram', domains: ['instagram.com', 'cdninstagram.com'] },
  { brand: 'whatsapp', domains: ['whatsapp.com', 'wa.me'] },
  { brand: 'linkedin', domains: ['linkedin.com', 'lnkd.in', 'licdn.com'] },
  { brand: 'dhl', domains: ['dhl.com', 'dhl.de', 'dhl.co.uk', 'dhl.fr', 'dhl.es'] },
  { brand: 'fedex', domains: ['fedex.com'] },
  { brand: 'ups', domains: ['ups.com'] },
  { brand: 'usps', domains: ['usps.com'] },
  { brand: 'royalmail', domains: ['royalmail.com'] },
  { brand: 'dpd', domains: ['dpd.com', 'dpd.co.uk', 'dpd.de'] },
  { brand: 'laposte', domains: ['laposte.fr', 'laposte.net'] },
  { brand: 'coinbase', domains: ['coinbase.com'] },
  { brand: 'binance', domains: ['binance.com', 'binance.us'] },
  { brand: 'metamask', domains: ['metamask.io'] },
  { brand: 'walletconnect', domains: ['walletconnect.com', 'walletconnect.network'] },
  { brand: 'trustwallet', domains: ['trustwallet.com'] },
  { brand: 'ledger', domains: ['ledger.com'] },
  { brand: 'trezor', domains: ['trezor.io'] },
  { brand: 'phantom', domains: ['phantom.app'] },
  { brand: 'kraken', domains: ['kraken.com'] },
  { brand: 'okx', domains: ['okx.com'] },
  { brand: 'bybit', domains: ['bybit.com'] },
  { brand: 'uniswap', domains: ['uniswap.org'] },
  { brand: 'opensea', domains: ['opensea.io'] },
  { brand: 'steam', domains: ['steampowered.com', 'steamcommunity.com', 'valvesoftware.com'] },
  { brand: 'roblox', domains: ['roblox.com', 'rbxcdn.com'] },
  { brand: 'discord', domains: ['discord.com', 'discord.gg', 'discordapp.com'] },
  { brand: 'telegram', domains: ['telegram.org', 't.me'] },
  { brand: 'bankofamerica', domains: ['bankofamerica.com'] },
  { brand: 'chase', domains: ['chase.com', 'jpmorgan.com', 'jpmorganchase.com'] },
  { brand: 'wellsfargo', domains: ['wellsfargo.com'] },
  { brand: 'citibank', domains: ['citibank.com', 'citi.com'] },
  { brand: 'capitalone', domains: ['capitalone.com'] },
  { brand: 'americanexpress', domains: ['americanexpress.com', 'amex.com'] },
  { brand: 'hsbc', domains: ['hsbc.com', 'hsbc.co.uk', 'hsbc.com.hk'] },
  { brand: 'barclays', domains: ['barclays.co.uk', 'barclays.com', 'barclaycard.co.uk'] },
  { brand: 'santander', domains: ['santander.com', 'santander.co.uk', 'bancosantander.es'] },
  { brand: 'revolut', domains: ['revolut.com'] },
  { brand: 'wise', domains: ['wise.com', 'transferwise.com'] },
  { brand: 'stripe', domains: ['stripe.com'] },
  { brand: 'shopify', domains: ['shopify.com', 'myshopify.com'] },
  { brand: 'ebay', domains: ['ebay.com', 'ebay.co.uk', 'ebay.de', 'ebay.fr', 'ebay.ca', 'ebay.com.au'] },
  { brand: 'adobe', domains: ['adobe.com', 'acrobat.com'] },
  { brand: 'dropbox', domains: ['dropbox.com'] },
  { brand: 'docusign', domains: ['docusign.com', 'docusign.net'] },
  { brand: 'zoom', domains: ['zoom.us', 'zoom.com'] },
  { brand: 'slack', domains: ['slack.com'] },
  { brand: 'github', domains: ['github.com', 'githubusercontent.com'] },
  { brand: 'cloudflare', domains: ['cloudflare.com', 'radar.cloudflare.com'] },
  { brand: 'openai', domains: ['openai.com', 'chatgpt.com'] },
  { brand: 'tiktok', domains: ['tiktok.com'] },
  { brand: 'spotify', domains: ['spotify.com', 'scdn.co'] },
  { brand: 'disney', domains: ['disney.com', 'disneyplus.com'] },
  { brand: 'venmo', domains: ['venmo.com'] },
  { brand: 'cashapp', domains: ['cash.app'] },
  { brand: 'zelle', domains: ['zellepay.com'] },
  { brand: 'norton', domains: ['norton.com', 'nortonlifelock.com'] },
  { brand: 'mcafee', domains: ['mcafee.com'] },
  { brand: 'malwarebytes', domains: ['malwarebytes.com'] },
  { brand: 'virustotal', domains: ['virustotal.com'] },
  { brand: 'irs', domains: ['irs.gov'] },
  { brand: 'hmrc', domains: ['gov.uk'] },
]

// High-reputation first-party infrastructure / web domains.
// Multi-tenant hosting platforms (github.io, pages.dev, workers.dev, etc.)
// are intentionally excluded from this set.
export const KNOWN_TRUSTED_DOMAINS = new Set([
  ...POPULAR_BRANDS.flatMap((entry) => entry.domains).filter(
    (domain) => !['sharepoint.com', 'myshopify.com', 'goo.gl', 'g.co', 'aka.ms', 'amzn.to', 't.me', 'discord.gg', 'fb.me', 'lnkd.in', 'wa.me'].includes(domain),
  ),
  'wikipedia.org', 'wikimedia.org', 'mozilla.org', 'w3.org', 'ietf.org',
  'stackoverflow.com', 'stackexchange.com', 'npmjs.com', 'pypi.org', 'gitlab.com',
  'bitbucket.org', 'reddit.com', 'x.com', 'twitter.com', 'twitch.tv',
  'bbc.com', 'bbc.co.uk', 'reuters.com', 'apnews.com', 'nytimes.com',
  'theguardian.com', 'cnn.com', 'npr.org', 'bloomberg.com', 'forbes.com',
  'washingtonpost.com', 'wsj.com', 'economist.com', 'nature.com', 'nih.gov',
  'cdc.gov', 'who.int', 'europa.eu', 'usa.gov', 'gov.uk',
  'python.org', 'nodejs.org', 'rust-lang.org', 'golang.org', 'typescriptlang.org',
  'reactjs.org', 'react.dev', 'vuejs.org', 'docker.com', 'kubernetes.io',
  'anthropic.com', 'claude.ai', 'huggingface.co', 'vercel.com', 'netlify.com',
  'digitalocean.com', 'heroku.com', 'render.com', 'aws.amazon.com', 'cloud.google.com',
  'atlassian.com', 'notion.so', 'figma.com', 'canva.com', 'trello.com',
  'walmart.com', 'target.com', 'bestbuy.com', 'costco.com', 'ikea.com',
  'booking.com', 'airbnb.com', 'uber.com', 'expedia.com', 'tripadvisor.com',
])

// Mapping of official asset/CDN hostnames back to their owning brand so
// phishing pages hotlinking official brand logos/scripts are flagged cleanly.
export const BRAND_ASSET_HOSTS = [
  { brand: 'paypal', pattern: /(?:^|\.)(?:paypalobjects\.com|paypal\.com)$/i },
  { brand: 'microsoft', pattern: /(?:^|\.)(?:microsoft\.com|microsoftonline\.com|msftauth\.net|msauth\.net|office\.com|live\.com|aadcdn\.msftauth\.net)$/i },
  { brand: 'apple', pattern: /(?:^|\.)(?:apple\.com|icloud\.com|mzstatic\.com|apple-cloudkit\.com)$/i },
  { brand: 'google', pattern: /(?:^|\.)(?:google\.com|gstatic\.com|googleusercontent\.com|googleapis\.com)$/i },
  { brand: 'amazon', pattern: /(?:^|\.)(?:amazon\.com|media-amazon\.com|ssl-images-amazon\.com|images-amazon\.com)$/i },
  { brand: 'netflix', pattern: /(?:^|\.)(?:netflix\.com|nflxext\.com|nflximg\.net)$/i },
  { brand: 'facebook', pattern: /(?:^|\.)(?:facebook\.com|fbcdn\.net|fbsbx\.com)$/i },
  { brand: 'instagram', pattern: /(?:^|\.)(?:instagram\.com|cdninstagram\.com)$/i },
  { brand: 'dhl', pattern: /(?:^|\.)dhl\.com$/i },
  { brand: 'fedex', pattern: /(?:^|\.)fedex\.com$/i },
  { brand: 'ups', pattern: /(?:^|\.)ups\.com$/i },
  { brand: 'usps', pattern: /(?:^|\.)usps\.com$/i },
  { brand: 'coinbase', pattern: /(?:^|\.)coinbase\.com$/i },
  { brand: 'binance', pattern: /(?:^|\.)(?:binance\.com|bnbstatic\.com)$/i },
  { brand: 'metamask', pattern: /(?:^|\.)metamask\.io$/i },
  { brand: 'chase', pattern: /(?:^|\.)chase\.com$/i },
  { brand: 'bankofamerica', pattern: /(?:^|\.)(?:bankofamerica\.com|bac-assets\.com)$/i },
  { brand: 'wellsfargo', pattern: /(?:^|\.)wellsfargo\.com$/i },
  { brand: 'docusign', pattern: /(?:^|\.)(?:docusign\.com|docusign\.net)$/i },
  { brand: 'adobe', pattern: /(?:^|\.)adobe\.com$/i },
  { brand: 'steam', pattern: /(?:^|\.)(?:steampowered\.com|steamcommunity\.com|steamstatic\.com)$/i },
  { brand: 'roblox', pattern: /(?:^|\.)(?:roblox\.com|rbxcdn\.com)$/i },
  { brand: 'discord', pattern: /(?:^|\.)(?:discord\.com|discordapp\.com)$/i },
]

export const SHORTENER_HOSTS = new Set([
  'bit.ly', 'bitly.com', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'buff.ly',
  'cutt.ly', 'rb.gy', 'ow.ly', 'shorturl.at', 't.ly', 'rebrand.ly', 'tiny.cc',
  'tr.im', 'v.gd', 'shorte.st', 'adf.ly', 'bl.ink', 's.id', 'clck.ru',
  'qr.ae', 'lnkd.in', 'aka.ms', 'amzn.to', 'fb.me', 'youtu.be', 'g.co',
  'x.co', 'su.pr', 'soo.gd', 'ity.im', 'q.gs', 'po.st', 'mcaf.ee', 'db.tt',
  'chilp.it', 'u.to', 'urlzs.com', 'short.io', 'trib.al', 'kutt.it',
])

export const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'top', 'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'click',
  'country', 'download', 'stream', 'review', 'win', 'bid', 'loan', 'men',
  'date', 'racing', 'accountant', 'science', 'party', 'gdn', 'icu', 'buzz',
  'monster', 'quest', 'rest', 'cam', 'surf', 'bar', 'cfd', 'sbs', 'cyou',
  'bond', 'beauty', 'hair', 'skin', 'makeup', 'shop', 'mom', 'support',
  'fit', 'vip', 'xin', 'fit', 'casa', 'autos', 'boats', 'motorcycles', 'yachts',
])

export const FREE_HOSTING_HINTS = [
  '000webhostapp.com', 'weeblysite.com', 'weebly.com', 'wixsite.com', 'blogspot.com',
  'wordpress.com', 'github.io', 'gitlab.io', 'netlify.app', 'vercel.app', 'pages.dev',
  'glitch.me', 'firebaseapp.com', 'web.app', 'r2.dev', 'workers.dev',
  'duckdns.org', 'ngrok.io', 'ngrok-free.app', 'ngrok.app', 'trycloudflare.com',
  'sharepoint.com', 'onedrive.live.com', 'sites.google.com', 'webflow.io',
  'replit.app', 'repl.co', 'herokuapp.com', 'onrender.com', 'fly.dev',
  's3.amazonaws.com', 'storage.googleapis.com', 'blob.core.windows.net',
  'ipfs.io', 'dweb.link', 'carrd.co', 'notion.site', 'framer.website',
  'ddns.net', 'no-ip.org', 'hopto.org', 'zapto.org', 'serveo.net', 'loca.lt',
]

export const RISKY_EXECUTABLE_EXTENSIONS = new Set([
  '.exe', '.msi', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.vbe',
  '.hta', '.lnk', '.iso', '.img', '.apk', '.dmg', '.pkg', '.jar',
  '.dll', '.pif', '.com', '.cpl', '.wsf', '.jse',
])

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

export function isTrustedDomain(hostname) {
  const host = normalizeHostname(hostname)
  const registrable = getRegistrableDomain(host)
  return KNOWN_TRUSTED_DOMAINS.has(host) || KNOWN_TRUSTED_DOMAINS.has(registrable)
}

export function isReservedTestDomain(hostname) {
  const host = normalizeHostname(hostname)
  const suffix = getDomainSuffix(host)
  return suffix === 'example' || suffix === 'test' || suffix === 'invalid' || suffix === 'localhost'
}

export function getSuspiciousFileExtension(pathname = '') {
  const clean = pathname.split('?')[0].split('#')[0].toLowerCase()
  const dot = clean.lastIndexOf('.')
  if (dot < 0) return null
  const ext = clean.slice(dot)
  return RISKY_EXECUTABLE_EXTENSIONS.has(ext) ? ext : null
}

const CONFUSABLES = {
  '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's',
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j',
  'α': 'a', 'ε': 'e', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'ν': 'v', 'κ': 'k',
}

// Short brand labels collide with ordinary words (live, office, apple, chase, wise),
// so they are never treated as typosquats on their own.
const AMBIGUOUS_BRAND_LABELS = new Set(['live', 'office', 'apple', 'chase', 'wise', 'steam', 'zoom', 'slack', 'stripe'])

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

const PHISHING_AFFIX_RE =
  /^(?:login|signin|sign|logon|verify|verification|secure|security|account|accounts|update|updates|support|billing|wallet|auth|recover|recovery|restore|claim|refund|parcel|track|tracking|redelivery|pay|payment|payments|portal|help|helpdesk|alert|alerts|suspend|suspended|unlock|confirm|activate|renew|renewal|id|online|web|app|center|service|services|official|team|notice|check|\d+)+$/i

function hasConcatenatedBrandAffix(hostTokens, brand) {
  if (brand.length < 4) return false
  for (const token of hostTokens) {
    for (const candidate of new Set([token.toLowerCase(), foldConfusables(token)])) {
      if (candidate.length <= brand.length || !candidate.includes(brand)) continue
      const idx = candidate.indexOf(brand)
      const before = candidate.slice(0, idx)
      const after = candidate.slice(idx + brand.length)
      if (before && !PHISHING_AFFIX_RE.test(before)) continue
      if (after && !PHISHING_AFFIX_RE.test(after)) continue
      if (before || after) return true
    }
  }
  return false
}

function tokensOf(value) {
  return value.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)
}

const CREDENTIAL_PATH = /(login|log-in|signin|sign-in|verify|verification|account|password|passcode|secure|auth|update|billing|confirm|wallet|recover|recovery|restore|redelivery|claim|seed|mnemonic|airdrop|unlock|reset)/i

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
 * Finds brands referenced by the link or text and whether the registrable
 * domain actually belongs to that brand.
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
    const owned = entry.domains.some(
      (domain) => registrable === domain || registrable.endsWith(`.${domain}`),
    )

    const mentioned = brandTokens.length > 0 && brandTokens.every((token) => textTokens.has(token))
    const directHostToken = brandTokens.some((token) => hostTokens.includes(token))
    const concatenatedHost = !owned && hasConcatenatedBrandAffix(hostTokens, entry.brand)
    const inHostname = directHostToken || concatenatedHost
    const inPath = pathHasCredential && brandTokens.some((token) => pathTokens.includes(token))

    // Typosquats are detected even when the brand is never spelled correctly,
    // both on the primary domain label and on hyphen-separated host tokens.
    const registrableTokens = tokensOf(hostLabel).filter((token) => token.length >= 4)
    const typosquat = !owned && entry.domains.some((domain) => {
      const brandLabel = domain.split('.')[0]
      return (
        isTyposquatLabel(hostLabel, brandLabel) ||
        registrableTokens.some((token) => isTyposquatLabel(token, brandLabel))
      )
    })

    if (!mentioned && !typosquat && !inHostname && !inPath) continue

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

/**
 * High-signal URL path/query indicators that indicate credential lures,
 * open-redirect abuse, or direct executable payload delivery.
 */
export function describeUrlPathRisk(url) {
  const indicators = []
  const pathAndQuery = `${url.pathname}${url.search}`
  const host = normalizeHostname(url.hostname)
  const trusted = isTrustedDomain(host)

  const exeExt = getSuspiciousFileExtension(url.pathname)
  if (exeExt) {
    indicators.push({
      id: 'executable-url',
      weight: trusted ? 1 : 5,
      title: `URL points directly to an executable/installer (${exeExt})`,
      explanation: `Direct links to ${exeExt} payloads outside verified software repositories are a primary malware delivery mechanism.`,
    })
  }

  if (!trusted && CREDENTIAL_PATH.test(pathAndQuery)) {
    indicators.push({
      id: 'credential-path',
      weight: 0,
      title: 'Credential or verification path keywords',
      explanation: `The URL path/query contains account-action wording (${url.pathname.slice(0, 80)}).`,
    })
  }

  // Open-redirect parameter wrapping another full URL (common phishing relay)
  for (const [key, value] of url.searchParams.entries()) {
    if (/^(url|redirect|redirect_uri|next|goto|dest|destination|target|continue|return|u|link)$/i.test(key) && /^https?:\/\//i.test(value)) {
      try {
        const embeddedHost = new URL(value).hostname
        if (getRegistrableDomain(embeddedHost) !== getRegistrableDomain(host)) {
          indicators.push({
            id: 'open-redirect-param',
            weight: 2,
            title: 'URL embeds an external redirect target',
            explanation: `Query parameter "${key}" points to external host ${embeddedHost}.`,
          })
          break
        }
      } catch {
        /* ignore malformed param */
      }
    }
  }

  return indicators
}

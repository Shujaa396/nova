import { config } from '../config.js'
import { ScanError, scanErrors } from '../lib/errors.js'
import { detectFileType, IMAGE_KINDS } from '../lib/formats.js'
import { ocrImage } from '../lib/ocr.js'
import { normalizeUrl } from '../lib/url.js'
import {
  inspectBrandUsage,
  isFreeHostingHost,
  isIdnHost,
  isShortenerHost,
  isIpLiteralHost,
  SUSPICIOUS_TLDS,
  getDomainSuffix,
} from '../lib/domain.js'
import { lookupReputation } from '../lib/threatIntel.js'
import {
  buildReport,
  makeCheck,
  makeFinding,
  resolveVerifiedSeverity,
  severityFromScore,
} from '../lib/report.js'

// Each pattern describes wording that scam messages actually use. Weak or
// ambiguous wording is deliberately weighted low: a single generic phrase must
// never be enough to call a message suspicious. Strong patterns describe an
// action (send a code, install remote access, pay with a gift card) rather
// than a topic, so ordinary mentions stay informational.
const MESSAGE_PATTERNS = [
  {
    id: 'urgency',
    weight: 2,
    title: 'Urgency and time pressure',
    pattern:
      /\b(?:urgent|immediately|right away|act now|act fast|final warning|last chance|expires? (?:today|tonight|soon|in \d+)|within (?:the next )?\d+\s*(?:minutes?|hours?|days?)|before it(?:'s| is) too late)\b/i,
    explanation: 'Time pressure is used to stop people from checking the request independently.',
  },
  {
    id: 'account-threat',
    weight: 3,
    title: 'Account suspension or compromise claim',
    pattern:
      /\b(?:account|profile|subscription|card|wallet) (?:has been|was|is|will be) (?:suspended|locked|limited|closed|deactivated|disabled|blocked|frozen)\b|\bunusual (?:activity|sign[- ]?in|login)\b|\bunauthori[sz]ed (?:login|access|transaction|purchase)\b/i,
    explanation: 'Threatening account loss is a standard phishing hook.',
  },
  {
    id: 'verify-request',
    weight: 2,
    title: 'Request to verify account details',
    pattern:
      /\b(?:verify|confirm|validate|update) your (?:account|identity|information|details|billing (?:info|information)|payment method)\b/i,
    explanation: 'Phishing pages imitate routine verification prompts; this wording alone is weak evidence.',
  },
  {
    id: 'credential-request',
    weight: 4,
    title: 'Request for credentials or security codes',
    pattern:
      /(?<!never )(?<!not )(?<!n't )\b(?:send|share|provide|give|reply with|tell (?:me|us)|confirm|verify)\b[^.\n]{0,60}\b(?:password|passcode|one[- ]?time (?:code|password)|otp|verification code|security code|pin\b|ssn\b|social security|card number|cvv|login details|credentials)\b/i,
    explanation:
      'Legitimate providers do not ask you to send passwords or one-time codes. Codes you are asked to enter yourself are not counted.',
  },
  {
    id: 'payment',
    weight: 3,
    title: 'Payment, gift card or crypto request',
    pattern:
      /\b(?:gift cards?|itunes card|steam card|google play card|wire transfer|moneygram|western union|bitcoin|crypto(?:currency)?|usdt|ethereum|payment link|send (?:me |us )?(?:money|funds|cash|payment)|send (?:me |us )?[$£€]\s?\d[\d,.]*|pay (?:a |the )?(?:fee|fine|shipping|redelivery|deposit|balance))\b/i,
    explanation: 'Irreversible payment methods are strongly preferred by fraudsters.',
  },
  {
    id: 'delivery',
    weight: 4,
    title: 'Held parcel, delivery or customs fee',
    pattern:
      /\b(?:parcel|package|shipment|delivery|mail item) (?:is |has been )?(?:held|on hold|waiting|pending|delayed|returned|failed)\b|\b(?:unpaid|outstanding|missing) (?:shipping|delivery|postage|customs) (?:fee|charge|duty)\b|\bredelivery fee\b|\bcustoms (?:fee|duty|charge)\b/i,
    explanation:
      'Delivery-fee smishing is one of the most common campaigns; carriers normally do not collect a small fee through a text link.',
  },
  {
    id: 'toll',
    weight: 4,
    title: 'Unpaid toll or road charge',
    pattern: /\b(?:unpaid|outstanding) toll\b|\btoll (?:violation|fee|charge|due)\b|\bpay (?:your|the) toll\b/i,
    explanation: 'Toll-road scams copy official notices and ask for payment through a link.',
  },
  {
    id: 'new-number',
    weight: 3,
    title: 'New-number or wrong-number introduction',
    pattern:
      /\b(?:this is|it'?s|i'?m) (?:my|your) new (?:number|phone|sim)\b|\bnew number,? (?:who is this|save it|it'?s me)\b|\bwrong number\b|\bhi (?:mum|mom|dad|son|daughter),? (?:it'?s|this is)\b/i,
    explanation:
      'Impersonation scams open by claiming a new number or a wrong number, then ask for money or personal details.',
  },
  {
    id: 'tech-support',
    weight: 4,
    title: 'Computer infection or tech-support claim',
    pattern:
      /\b(?:your )?(?:computer|device|pc|laptop) (?:is|may be|has been) (?:infected|compromised|at risk|hacked)\b|\bvirus(?:es)? (?:detected|found|on your)\b|\b(?:microsoft|apple|windows|google|amazon) (?:support|security team)\b|\bcall (?:our|the) (?:support|help) (?:line|number)\b/i,
    explanation: 'Tech-support scams use fake infection warnings to sell remote access or support.',
  },
  {
    id: 'remote-access',
    weight: 5,
    title: 'Remote access software instruction',
    pattern:
      /\b(?:install|open|download|run|launch|connect (?:with|to)|use)\b[^.\n]{0,50}\b(?:anydesk|teamviewer|screenconnect|logmein|remote (?:access|desktop)|screen shar(?:e|ing))\b|\b(?:anydesk|teamviewer|screenconnect|logmein)\b[^.\n]{0,40}\b(?:id|code|connect|session)\b/i,
    explanation: 'Remote-control tools give a stranger direct access to your computer.',
  },
  {
    id: 'attachment',
    weight: 0,
    title: 'Instruction to open an attachment or enable macros',
    pattern:
      /\b(?:attached (?:file|document|invoice|receipt)|open the attach(?:ed|ment)|enable (?:macros|editing)|download (?:the|this) (?:file|document)|double[- ]click the)\b/i,
    explanation: 'Malicious documents rely on the recipient opening them and enabling active content.',
  },
  {
    id: 'secrecy',
    weight: 3,
    title: 'Request for secrecy',
    pattern: /\b(?:do not (?:tell|inform|discuss)|keep this (?:confidential|between us)|don'?t tell anyone|confidential matter)\b/i,
    explanation: 'Isolating the target prevents a second opinion from a colleague or family member.',
  },
  {
    id: 'legal-threat',
    weight: 1,
    title: 'Legal or law-enforcement threat',
    pattern: /\b(?:legal action|lawsuit|police report|court|fine|penalty|arrest|tax fraud)\b/i,
    explanation: 'Fear of legal consequences is used to force immediate compliance.',
  },
  {
    id: 'crypto-secrets',
    weight: 6,
    title: 'Request for wallet recovery secrets',
    pattern:
      /(?<!never )(?<!not )(?<!n't )\b(?:send|share|enter|provide|type|confirm|verify|recover|restore|unlock|validate)\b[^.\n]{0,60}\b(?:seed phrase|recovery phrase|mnemonic|private key)\b|\b(?:seed phrase|recovery phrase|private key)\b[^.\n]{0,40}\b(?:required|needed|to (?:restore|unlock|validate|recover))\b/i,
    explanation: 'Anyone who obtains these words or keys can take the entire wallet.',
  },
  {
    id: 'investment',
    weight: 2,
    title: 'Guaranteed return or easy-money offer',
    pattern:
      /\b(?:guaranteed (?:returns?|profit)|risk[- ]free (?:profit|investment)|double your (?:money|investment)|passive income|financial freedom|signal group)\b/i,
    explanation: 'Guaranteed high returns are a defining feature of investment fraud.',
  },
  {
    id: 'prize',
    weight: 3,
    title: 'Prize or giveaway claim',
    pattern:
      /\byou(?:'ve| have) won\b|\bcongratulations[^.\n]{0,40}\b(?:winner|won|prize)\b|\bclaim your (?:prize|reward|gift|winnings)\b|\bfree gift\b/i,
    explanation: 'Unexpected prizes are used to collect fees or personal details.',
  },
  {
    id: 'subscription',
    weight: 3,
    title: 'Failed subscription or payment notice',
    pattern:
      /\b(?:subscription|payment|billing|card) (?:has )?(?:expired|failed|declined|been declined)\b|\bauto[- ]?renew(?:al)? (?:failed|charge|payment)\b|\bupdate your (?:payment|billing|card)\b/i,
    explanation:
      'Renewal-failure messages are common phishing bait. This wording alone is weak; the link and brand matter.',
  },
  {
    id: 'tax-refund',
    weight: 2,
    title: 'Tax refund or unclaimed money claim',
    pattern: /\btax refund\b|\bunclaimed (?:refund|money|tax)\b|\bclaim your refund\b/i,
    explanation: 'Refund offers are used to collect bank details and identity data.',
  },
  {
    id: 'defanged-url',
    weight: 4,
    title: 'Deliberately broken (defanged) link',
    pattern: /\bhxxps?:\/\/|\[\.\]|\(\.\)/i,
    explanation: 'Defanged links are used to bypass filters, often in bulk scam campaigns.',
  },
  {
    id: 'short-code',
    weight: 1,
    title: 'Message claims to be from a short code',
    pattern: /\b(?:reply stop|txt stop|msg&data rates|short code)\b/i,
    explanation: 'Bulk SMS gateways are frequently abused for smishing.',
  },
]

const URL_PATTERN = /\b(?:https?:\/\/)[^\s<>"']{4,500}/gi
const BARE_DOMAIN_PATTERN =
  /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|biz|io|co|app|dev|xyz|top|site|online|shop|store|live|link|click|ru|cn|br|in|uk|de|fr|au|ca|us|za|tk|ml|ga|cf|gq|icu|buzz|monster|quest|rest|cam|surf|bar|cfd|sbs|cyou)(?:\/[^\s<>"']*)?/gi

/**
 * Produces a copy of the text with common evasions removed: zero-width
 * characters, full-width characters, spaced-out letters, leetspeak and
 * punctuation used to split words. Patterns run against the original and this
 * copy; the evidence shown to the user always comes from the original text when
 * possible.
 */
export function normalizeForMatching(text) {
  const leet = { 0: 'o', 1: 'l', 3: 'e', 4: 'a', 5: 's', 7: 't', '@': 'a', $: 's', '!': 'i' }
  return text
    .normalize('NFKC')
    .replace(/[\u200B-\u200D\uFEFF]/g, '')
    .replace(/\b(?:[a-z0-9]\s+){2,}[a-z0-9]\b/gi, (match) => match.replace(/\s+/g, ''))
    .replace(/[013457@$!]/g, (character) => leet[character] ?? character)
    .replace(/\s+/g, ' ')
    .toLowerCase()
}

function extractUrls(rawText) {
  const normalized = rawText
    .replace(/\bhxxp(s?):\/\//gi, 'http$1://')
    .replace(/\[\.\]|\(\.\)/g, '.')
    .replace(/\s+\.\s+/g, '.')
  const found = new Map()
  for (const match of normalized.matchAll(URL_PATTERN)) {
    const cleaned = match[0].replace(/[.,;:!?)\]}"']+$/, '')
    found.set(cleaned, cleaned)
  }
  for (const match of normalized.matchAll(BARE_DOMAIN_PATTERN)) {
    const value = match[0].replace(/[.,;:!?)\]}"']+$/, '')
    if (value.includes('@')) continue
    if (!found.has(value)) found.set(value, `https://${value}`)
  }
  return [...found.values()].slice(0, 8)
}

function firstEvidence(text, pattern) {
  const match = text.match(pattern)
  if (!match) return null
  const start = Math.max(0, match.index - 40)
  const end = Math.min(text.length, (match.index || 0) + match[0].length + 40)
  return text.slice(start, end).replace(/\s+/g, ' ').trim()
}

export async function scanMessage({ text, image }, options = {}) {
  const checks = []
  const findings = []
  let score = 0

  const add = (title, explanation, weight) => {
    if (weight > 0) score += weight
    findings.push(makeFinding(title, explanation, weight >= 6 ? 'threat' : weight >= 3 ? 'suspicious' : 'unknown'))
  }

  let messageText = typeof text === 'string' ? text.trim() : ''
  if (messageText.length > config.limits.maxMessageChars) {
    throw new ScanError('MESSAGE_TOO_LONG', 413, `Message text is too long (limit ${config.limits.maxMessageChars} characters).`)
  }

  let ocr = null
  let ocrFailure = null
  if (image) {
    if (image.buffer.length === 0) throw scanErrors.emptyFile()
    if (image.buffer.length > config.limits.screenshotBytes) {
      throw new ScanError('FILE_TOO_LARGE', 413, `Screenshot is too large. Maximum size is ${Math.round(config.limits.screenshotBytes / (1024 * 1024))} MB.`)
    }
    const type = detectFileType(image.buffer, image.filename || '')
    if (!IMAGE_KINDS.has(type.kind)) {
      throw scanErrors.unsupportedFile('Screenshots must be PNG, JPEG, GIF, WebP or BMP images.')
    }
    try {
      ocr = await ocrImage(image.buffer)
      checks.push(
        makeCheck(
          'Screenshot OCR',
          'ok',
          `${type.label} read with ${ocr.confidence}% mean confidence; ${ocr.text.length} characters extracted.`,
        ),
      )
      if (ocr.text.length === 0) {
        add(
          'No text was readable in the screenshot',
          'OCR returned no text, so the image content could not be assessed. A clearer or larger screenshot may help.',
          0,
        )
      } else {
        add(
          'Text extracted from screenshot',
          ocr.text.length > 400 ? `${ocr.text.slice(0, 400)}…` : ocr.text,
          0,
        )
      }
    } catch (error) {
      ocrFailure = error
      checks.push(makeCheck('Screenshot OCR', 'unavailable', error.message))
      add(
        'Screenshot text could not be extracted',
        `${error.message} The image itself was not analysed, so any hidden text in it is unverified.`,
        0,
      )
    }
  }

  const combined = [messageText, ocr?.text || ''].filter(Boolean).join('\n\n').trim()
  if (!combined) {
    if (ocrFailure) throw ocrFailure
    throw scanErrors.noInput('Upload a screenshot with readable text, or paste the message text.')
  }
  checks.push(makeCheck('Text analysis', 'ok', `${combined.length} character(s) analysed.`))

  const normalized = normalizeForMatching(combined)
  const haystack = `${combined}\n${normalized}`

  const matched = []
  for (const pattern of MESSAGE_PATTERNS) {
    if (!pattern.pattern.test(haystack)) continue
    const evidence = firstEvidence(combined, pattern.pattern) || firstEvidence(normalized, pattern.pattern)
    matched.push(pattern.id)
    add(
      pattern.title,
      `${pattern.explanation}${evidence ? ` Evidence: “${evidence}”` : ''}`,
      pattern.weight,
    )
  }

  if (matched.includes('urgency') && matched.includes('credential-request')) {
    add(
      'Urgency combined with a credential request',
      'The message creates time pressure and asks for credentials or a security code at the same time. This combination is the core of most phishing and smishing attacks.',
      4,
    )
  }
  if (matched.includes('urgency') && matched.includes('payment')) {
    add(
      'Urgency combined with a payment request',
      'A rushed payment request is a strong fraud indicator regardless of the amount.',
      3,
    )
  }
  if (matched.includes('account-threat') && matched.includes('credential-request')) {
    add(
      'Account threat combined with a credential request',
      'A claimed account problem plus a request for credentials is the classic account-takeover pattern.',
      3,
    )
  }
  if (matched.includes('new-number') && matched.includes('payment')) {
    add(
      'New-number story combined with a money request',
      'A stranger claiming to be a relative or a wrong number, followed by a request for money, is a well-known impersonation scam.',
      3,
    )
  }
  if (matched.includes('remote-access')) {
    add(
      'High-risk remote support scenario',
      'A stranger asking to install remote-control software can read your screen and control your computer. Stop and contact the organisation through an official number.',
      3,
    )
  }

  const urls = extractUrls(combined)
  const urlContexts = []
  if (urls.length > 0) {
    checks.push(makeCheck('Link extraction', 'ok', `${urls.length} link(s) found in the text.`))
    for (const raw of urls) {
      try {
        const target = normalizeUrl(raw)
        urlContexts.push(target)
        for (const indicator of target.urlRisk.indicators) {
          add(
            `Link indicator: ${indicator.title}`,
            `The link ${target.normalized} shows this property; it is not proof of malice on its own, but it raises risk.`,
            Math.min(indicator.weight, 3),
          )
        }
        if (target.urlRisk.subdomains >= 3 && target.brands.some((brand) => !brand.owned && brand.inHostname)) {
          add(
            'Brand name pushed into a sub-domain',
            `The link uses a ${target.brands.find((brand) => !brand.owned && brand.inHostname)?.brand} brand label inside "${target.hostname}", while the real domain is "${target.registrableDomain}".`,
            5,
          )
        }
        const suffix = getDomainSuffix(target.hostname)
        if (SUSPICIOUS_TLDS.has(suffix)) {
          add('Link uses a frequently abused TLD', `The link ends in .${suffix}.`, 1)
        }
        if (isShortenerHost(target.hostname)) {
          add('Link is shortened', `${target.hostname} hides the real destination. Copy-expand it only in an isolated browser.`, 2)
        }
        if (isIpLiteralHost(target.hostname)) {
          add('Link points to a raw IP address', target.normalized, 3)
        }
        if (isIdnHost(target.hostname)) {
          add('Link uses an internationalised look-alike domain', target.normalized, 3)
        }
        if (isFreeHostingHost(target.hostname)) {
          add('Link is hosted on free infrastructure', `${target.hostname} is a free hosting domain often reused by phishing kits.`, 1)
        }
      } catch {
        add(
          'Malformed link in the message',
          `The text contains something that looks like a link but is not a valid public URL: ${raw.slice(0, 120)}`,
          2,
        )
      }
    }
  } else {
    checks.push(makeCheck('Link extraction', 'skipped', 'No URLs were found in the text.'))
  }

  if (urlContexts.length > 0 && (matched.includes('delivery') || matched.includes('toll') || matched.includes('tax-refund'))) {
    add(
      'Fee or refund story combined with a link',
      'A delivery, toll or refund story that sends you to a link is the standard shape of SMS phishing.',
      2,
    )
  }

  // Brand impersonation against the actual link destinations.
  if (urlContexts.length > 0) {
    const scamContext =
      matched.includes('urgency') ||
      matched.includes('account-threat') ||
      matched.includes('credential-request') ||
      matched.includes('payment') ||
      matched.includes('crypto-secrets') ||
      matched.includes('secrecy')
    const brands = inspectBrandUsage(
      urlContexts[0].hostname,
      urlContexts[0].url.pathname,
      urlContexts[0].url.search,
      combined,
    )
    for (const brand of brands) {
      if (brand.owned) continue
      // A brand word in the body is only evidence when the message is already
      // behaving like a scam; a casual "apple" with a normal link is not.
      if (!brand.typosquat && !brand.inHostname && !brand.inPath) {
        if (!brand.inText || !scamContext) continue
      }
      add(
        `Impersonation: ${brand.brand} named but not the real domain`,
        `The message refers to ${brand.brand} while the link goes to ${brand.registrable || urlContexts[0].registrableDomain}. Official ${brand.brand} messages link to its own domain.`,
        5,
      )
    }
  } else {
    const brandsWithoutLinks = inspectBrandUsage('invalid.example', '/', '', combined)
      .filter((brand) => !brand.owned)
    for (const brand of brandsWithoutLinks.slice(0, 2)) {
      if (matched.includes('urgency') || matched.includes('credential-request')) {
        add(
          `Claimed ${brand.brand} identity without a verifiable link`,
          `The message names ${brand.brand} but contains no link to the official domain. Verify the claim through the ${brand.brand} app or a known phone number.`,
          4,
        )
      }
    }
  }

  let intel = null
  try {
    intel = await lookupReputation(
      {
        urls: urlContexts.map((context) => context.normalized),
        domains: [...new Set(urlContexts.map((context) => context.registrableDomain))],
        hashes: [],
      },
      { providers: options.providers },
    )
  } catch (error) {
    intel = { status: 'unavailable', available: false, results: [], sources: [], detail: error.message }
  }

  if (intel.status === 'malicious' || intel.status === 'suspicious') {
    const positive = intel.results.filter((result) => ['malicious', 'suspicious'].includes(result.status))
    for (const result of positive) {
      add(
        `${result.provider} reputation: ${result.status}`,
        `${result.detail}${result.permalink ? ` Report: ${result.permalink}` : ''}`,
        result.status === 'malicious' ? 14 : 7,
      )
    }
    checks.push(makeCheck('Threat intelligence', 'ok', intel.detail))
  } else if (intel.status === 'clean') {
    checks.push(makeCheck('Threat intelligence', 'ok', intel.detail))
    add('No reputation hits on record', `${intel.detail} This reflects the provider's current data at scan time.`, 0)
  } else {
    checks.push(makeCheck('Threat intelligence', 'unavailable', intel.detail))
    add(
      'External link reputation not verified',
      `${intel.detail} The message is assessed on its wording and link structure only.`,
      0,
    )
  }

  const baseSeverity = severityFromScore(score, { suspicious: 5, threat: 12 })
  const cleanWhenNoIndicators = true
  const severity = resolveVerifiedSeverity({ baseSeverity, intel, cleanWhenNoIndicators })

  const summaryParts = []
  const sourceCount = [messageText ? 'message text' : null, ocr ? 'screenshot text' : null].filter(Boolean)
  summaryParts.push(
    `NOVA analysed ${sourceCount.join(' and ')} (${combined.length} characters)${ocr ? ` with ${ocr.confidence}% OCR confidence` : ''}.`,
  )
  if (findings.filter((finding) => finding.severity !== 'unknown').length > 0) {
    summaryParts.push(`${findings.filter((finding) => finding.severity !== 'unknown').length} scam indicator(s) were found; the evidence is quoted in each finding.`)
  } else {
    summaryParts.push('No scam wording or suspicious link structure was detected in the text.')
  }
  if (intel.status === 'unavailable') {
    summaryParts.push('No external reputation source is configured, so the message is not marked clean.')
  } else if (intel.status !== 'clean') {
    summaryParts.push(intel.detail)
  }

  return buildReport({
    source: image ? (messageText ? 'Screenshot + message' : 'Screenshot') : 'Message',
    severity,
    summary: summaryParts.join(' '),
    findings,
    checks,
    intel: {
      status: intel.status,
      detail: intel.detail,
      sources: intel.sources || [],
      results: intel.results || [],
    },
    extractedText: combined.slice(0, 4000),
    methodology:
      'Local Tesseract OCR for screenshots, deterministic language and link-pattern analysis (including leetspeak and spaced-letter normalisation), URL/domain structure checks and optional threat-intelligence lookups. Links are not opened automatically.',
  })
}

export const __testing = { extractUrls, normalizeForMatching }

import { config } from '../config.js'
import { ScanError, scanErrors } from '../lib/errors.js'
import { detectFileType, IMAGE_KINDS } from '../lib/formats.js'
import { ocrImage } from '../lib/ocr.js'
import { normalizeUrl } from '../lib/url.js'
import { scanLink } from './link.js'
import {
  SUSPICIOUS_TLDS,
  describeUrlPathRisk,
  getDomainSuffix,
  inspectBrandUsage,
  isFreeHostingHost,
  isIdnHost,
  isIpLiteralHost,
  isReservedTestDomain,
  isShortenerHost,
} from '../lib/domain.js'
import { lookupReputation } from '../lib/threatIntel.js'
import {
  buildReport,
  computeRiskScore,
  highestSeverity,
  makeCheck,
  makeFinding,
  makeLayer,
  resolveVerifiedSeverity,
  severityFromScore,
} from '../lib/report.js'

const FILE_EXTENSION_TLDS = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'svg', 'ico',
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'csv', 'rtf',
  'zip', 'rar', '7z', 'tar', 'gz',
  'exe', 'msi', 'dll', 'bat', 'cmd', 'ps1', 'vbs', 'hta', 'apk', 'dmg',
  'js', 'ts', 'jsx', 'tsx', 'css', 'html', 'htm', 'xml', 'json', 'yaml', 'yml', 'md',
  'mp3', 'mp4', 'mov', 'avi', 'wav',
])

// Each pattern describes wording or tactics that scam messages actually use.
// Weak or ambiguous wording is deliberately weighted low so benign notices stay safe.
const MESSAGE_PATTERNS = [
  {
    id: 'urgency',
    weight: 2,
    title: 'Urgency and time pressure',
    pattern:
      /\b(?:urgent|immediately|right away|act now|act fast|final warning|final notice|last chance|expires? (?:today|tonight|soon|in \d+)|within (?:the next )?\d+\s*(?:minutes?|hours?|days?)|before it(?:'s| is) too late)\b|(?:^|[\s:،,.!؟])(?:عاجل|فورًا|فورا)(?=$|[\s:،,.!؟])|خلال\s+\d+\s*(?:دقائق?|ساعات?|أيام?)/i,
    explanation: 'Time pressure is used to stop people from checking the request independently.',
  },
  {
    id: 'account-threat',
    weight: 3,
    category: 'Phishing',
    title: 'Account suspension or compromise claim',
    pattern:
      /\b(?:account|profile|subscription|card|wallet|access) (?:has been|was|is|will be) (?:temporarily )?(?:suspended|locked|limited|restricted|closed|deactivated|disabled|blocked|frozen|compromised|flagged)\b|\bunusual (?:activity|sign[- ]?in|login)\b|\bunauthori[sz]ed (?:login|access|transaction|purchase|charge|transfer)\b|\b(?:login|sign[- ]?in) attempt (?:blocked|detected)\b|\b(?:2fa|mfa|two[- ]?factor) (?:was )?(?:disabled|changed|removed)\b|(?:تم\s+)?(?:تعليق|إيقاف|تجميد|حظر)\s+(?:حسابك|بطاقتك|اشتراكك)/i,
    explanation: 'Threatening account loss or unauthorized access is a standard phishing hook.',
  },
  {
    id: 'verify-request',
    weight: 2,
    title: 'Request to verify or reactivate account details',
    pattern:
      /\b(?:verify|confirm|validate|update|reactivate|restore|unlock) your (?:account|identity|information|details|billing (?:info|information)|payment method|card|address|profile)\b|\bavoid (?:account )?(?:suspension|deactivation|closure|interruption)\b/i,
    explanation: 'Phishing lures imitate routine verification prompts; combined with links or threats this raises risk.',
  },
  {
    id: 'credential-request',
    weight: 4,
    category: 'Credential Theft',
    title: 'Request for credentials or security codes',
    pattern:
      /(?<!never )(?<!not )(?<!n't )\b(?:send|share|provide|give|reply with|tell (?:me|us)|confirm|verify|enter|submit)\b[^.\n]{0,60}\b(?:password|passcode|one[- ]?time (?:code|password)|otp|verification code|security code|pin\b|ssn\b|social security|card number|credit card|debit card|card details|cvv|cvc|iban|routing number|sort code|bank details|bank account(?: number| details?)?|account number|account details|banking information|login details|credentials|passport|driver'?s licen[sc]e)\b|(?:أرسل|ارسل|شارك|قدم|قدّم|أدخل|ادخل|زودنا)\s+(?:لي|لنا)?\s*(?:رمز التحقق|رمزك|كلمة المرور|بياناتك|رقم بطاقتك|رقم حسابك البنكي)/i,
    explanation:
      'Legitimate providers do not ask you to send passwords, card details, or one-time codes. Codes you are told not to share are excluded.',
  },
  {
    id: 'payment',
    weight: 3,
    category: 'Financial Fraud',
    title: 'Payment, gift card or crypto request',
    pattern:
      /\b(?:gift cards?|itunes card|steam card|google play card|apple card|wire transfer|moneygram|western union|bitcoin|btc\b|crypto(?:currency)?|usdt|ethereum|eth\b|payment link|send (?:me |us )?(?:money|funds|cash|payment)|send (?:me |us )?[$£€]\s?\d[\d,.]*|transfer\s+(?:[\d.]+\s*)?(?:btc|eth|usdt|[$£€]\s?\d)|pay (?:a |the )?(?:fee|fine|shipping|redelivery|deposit|balance))\b|(?:ادفع|سدد|سدّد)\s+(?:رسوم|مبلغ|قيمة)|(?:أرسل|ارسل)(?:ي)?\s+لي\s+\d[\d,.]*\s*(?:دولار|جنيه|ريال|يورو)/i,
    explanation: 'Irreversible payment methods are strongly preferred by fraudsters.',
  },
  {
    id: 'callback-refund',
    weight: 4,
    category: 'Callback / Refund Scam',
    title: 'Fake charge or refund callback lure',
    pattern:
      /\b(?:if you did(?:n't| not) (?:make|authori[sz]e|place) this (?:purchase|transaction|charge|payment|order)|to (?:cancel|dispute|stop|refund) (?:this|the) (?:charge|order|payment|renewal|subscription)|you (?:have )?sent [$£€]\s?\d[\d,.]* to)\b[\s\S]{0,120}\b(?:call|dial|contact|reach)\b|\b(?:charged|debited|billed)\s+[$£€]\s?\d[\d,.]*\s+(?:for|from)\b[\s\S]{0,80}\b(?:auto[- ]?renew|geek squad|norton|mcafee|paypal|apple|amazon|call)\b|(?:تم\s+)?(?:خصم|سحب)\s+[\d,.]+\s*(?:دولار|جنيه|ريال|يورو)[\s\S]{0,100}(?:إذا|اذا)\s+لم\s+تقم[\s\S]{0,100}(?:اتصل بنا|اتصل فورا|اتصل فورًا)[\s\S]{0,80}(?:إلغاء|الغاء|استرداد|إيقاف)/i,
    explanation: 'Fake invoice and refund scams invent a large charge to make you call a fraudulent support number.',
  },
  {
    id: 'sextortion',
    weight: 6,
    category: 'Blackmail / Extortion',
    title: 'Hacked-device blackmail or extortion threat',
    pattern:
      /\b(?:hacked|infected|compromised|recorded|accessed)\b[^.\n]{0,60}\b(?:your )?(?:phone|device|computer|webcam|camera|photos|videos|contacts|messages)\b[\s\S]{0,160}\b(?:send|transfer|pay|leak|expose|publish|contacts|friends|family|btc|bitcoin|crypto|wallet)\b|\b(?:leak|send|publish|expose|share)\b[^.\n]{0,60}\b(?:video|photos|recordings|everything)\b[^.\n]{0,60}\b(?:contacts|friends|family|everyone)\b/i,
    explanation: 'Extortion scams claim device compromise or private recordings to coerce cryptocurrency payments.',
  },
  {
    id: 'task-job-scam',
    weight: 5,
    category: 'Job / Task Scam',
    title: 'Unsolicited remote task or easy-money recruitment',
    pattern:
      /\b(?:part[- ]?time|remote|online|flexible)\s+(?:job|work|position|role|opportunity)\b[\s\S]{0,100}\b(?:[$£€]\s?\d{2,4}[^.\n]{0,20}(?:day|daily|hour|week)|earn [$£€]\s?\d|liking videos|rating products|reviewing apps|no experience)\b|\b(?:earn|make)\s+[$£€]\s?\d{2,4}(?:\s*[-–to]+\s*[$£€]?\s?\d{2,4})?\s*(?:a |per )?(?:day|daily|hour|hourly)\b|(?:وظيفة|عمل)\s+(?:عن بعد|أونلاين|عبر الإنترنت)[\s\S]{0,120}(?:اربح|اكسب)\s+\d{2,4}\s*(?:دولار|جنيه|ريال|يورو)[\s\S]{0,70}(?:يوميا|يوميًا|دون خبرة|تقييم المنتجات|تقييم التطبيقات)/i,
    explanation: 'Task and recruitment scams offer high daily pay for simple clicks and move victims to encrypted messaging apps.',
  },
  {
    id: 'delivery',
    weight: 4,
    category: 'Smishing',
    title: 'Held parcel, delivery or customs fee',
    pattern:
      /\b(?:parcel|package|shipment|delivery|mail item)\s+(?:is |has been |was )?(?:held|on hold|waiting|pending|delayed|returned|failed|suspended)\b|\b(?:could not|unable to)\s+be delivered\b|\b(?:incomplete|incorrect|missing|invalid)\s+(?:shipping |delivery )?(?:address|house number|postal code|zip code)\b|\b(?:update|confirm)\s+your\s+(?:shipping |delivery )?address\b|\breschedule\s+(?:your\s+)?delivery\b|\b(?:unpaid|outstanding|missing)\s+(?:shipping|delivery|postage|customs)\s+(?:fee|charge|duty)\b|\bredelivery fee\b|\bcustoms (?:fee|duty|charge)\b|(?:شحنتك|طردك)[^.\n]{0,40}(?:موقوفة|متوقفة|محتجزة|عالقة)[^.\n]{0,30}(?:الجمارك|التوصيل)|(?:ادفع|سدد)\s+(?:رسوم|تكاليف)\s+(?:التوصيل|الشحن|الجمارك)/i,
    explanation:
      'Delivery-fee and incomplete-address smishing are top mobile campaigns; carriers do not collect fees or addresses via unverified text links.',
  },
  {
    id: 'toll',
    weight: 4,
    category: 'Smishing',
    title: 'Unpaid toll or road charge',
    pattern: /\b(?:unpaid|outstanding|overdue) toll\b|\btoll (?:violation|fee|charge|due|invoice|balance)\b|\bpay (?:your|the) toll\b/i,
    explanation: 'Toll-road scams copy official notices and ask for payment through a link.',
  },
  {
    id: 'new-number',
    weight: 3,
    category: 'Impersonation',
    title: 'New-number or wrong-number introduction',
    pattern:
      /\b(?:this is|it'?s|i'?m) (?:my|your) new (?:number|phone|sim)\b|\bnew number,? (?:who is this|save it|it'?s me)\b|\bwrong number\b|\bhi (?:mum|mom|dad|son|daughter),? (?:it'?s|this is)\b|(?:هذا|ده)\s+رقمي\s+الجديد/i,
    explanation:
      'Impersonation scams open by claiming a new number or a wrong number, then ask for money or personal details.',
  },
  {
    id: 'tech-support',
    weight: 4,
    category: 'Tech Support Scam',
    title: 'Computer infection or tech-support claim',
    pattern:
      /\b(?:your )?(?:computer|device|pc|laptop|phone) (?:is|may be|has been) (?:infected|compromised|at risk|hacked)\b|\bvirus(?:es)? (?:detected|found|on your)\b|\b(?:microsoft|apple|windows|google|amazon) (?:support|security team)\b|\bcall (?:our|the) (?:support|help|toll[- ]?free) (?:line|number)\b/i,
    explanation: 'Tech-support scams use fake infection warnings to sell remote access or support.',
  },
  {
    id: 'remote-access',
    weight: 5,
    category: 'Tech Support Scam',
    title: 'Remote access software instruction',
    pattern:
      /\b(?:install|open|download|run|launch|connect (?:with|to)|use)\b[^.\n]{0,50}\b(?:anydesk|teamviewer|screenconnect|logmein|ultraviewer|rustdesk|remote (?:access|desktop)|screen shar(?:e|ing))\b|\b(?:anydesk|teamviewer|screenconnect|logmein|ultraviewer|rustdesk)\b[^.\n]{0,40}\b(?:id|code|connect|session)\b/i,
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
    id: 'document-phish',
    weight: 3,
    category: 'Phishing',
    title: 'Shared document or voicemail sign-in lure',
    pattern:
      /\b(?:shared a (?:document|file)|received a (?:secure|encrypted|new) (?:document|message|voicemail|e-?fax)|view (?:the )?(?:secure|shared) (?:document|file|voicemail)|docusign)\b[\s\S]{0,80}\b(?:sign in|log in|verify|open|click|view|review)\b/i,
    explanation: 'Credential phishing frequently poses as a shared document, DocuSign envelope, or voicemail notification.',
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
    pattern: /\b(?:legal action|lawsuit|police report|court|fine|penalty|arrest(?: warrant)?|tax fraud|legal proceedings)\b/i,
    explanation: 'Fear of legal consequences is used to force immediate compliance.',
  },
  {
    id: 'crypto-secrets',
    weight: 6,
    category: 'Crypto Fraud',
    title: 'Request for wallet recovery secrets',
    pattern:
      /(?<!never )(?<!not )(?<!n't )\b(?:send|share|enter|provide|type|confirm|verify|recover|restore|unlock|validate)\b[^.\n]{0,60}\b(?:seed phrase|recovery phrase|mnemonic|private key)\b|\b(?:seed phrase|recovery phrase|private key)\b[^.\n]{0,40}\b(?:required|needed|to (?:restore|unlock|validate|recover))\b/i,
    explanation: 'Anyone who obtains these words or keys can take the entire wallet.',
  },
  {
    id: 'investment',
    weight: 2,
    category: 'Investment Fraud',
    title: 'Guaranteed return or easy-money offer',
    pattern:
      /\b(?:guaranteed (?:returns?|profit)|risk[- ]free (?:profit|investment)|double your (?:money|investment)|passive income|financial freedom|signal group|crypto mentorship)\b/i,
    explanation: 'Guaranteed high returns are a defining feature of investment fraud.',
  },
  {
    id: 'prize',
    weight: 3,
    category: 'Scam',
    title: 'Prize or giveaway claim',
    pattern:
      /\byou(?:'ve| have) won\b|\bcongratulations[^.\n]{0,40}\b(?:winner|won|prize)\b|\bclaim your (?:prize|reward|gift|winnings)\b|\bfree gift\b|مبروك[^.\n]{0,40}(?:ربحت|فزت)[^.\n]{0,30}جائزة/i,
    explanation: 'Unexpected prizes are used to collect fees or personal details.',
  },
  {
    id: 'subscription',
    weight: 3,
    category: 'Phishing',
    title: 'Failed subscription or billing notice',
    pattern:
      /\b(?:subscription|payment|billing|card|membership) (?:has )?(?:expired|failed|declined|been declined|issue)\b|\bauto[- ]?renew(?:al)? (?:failed|charge|payment)\b|\bupdate your (?:payment|billing|card)\b|\bupdate payment\b/i,
    explanation: 'Renewal-failure messages are common phishing bait when paired with links or brand claims.',
  },
  {
    id: 'tax-refund',
    weight: 2,
    category: 'Phishing',
    title: 'Tax refund or unclaimed money claim',
    pattern: /\btax refund\b|\bunclaimed (?:refund|money|tax|funds|grant|compensation)\b|\bclaim your (?:refund|compensation|grant|benefit)\b/i,
    explanation: 'Refund and grant offers are used to collect bank details and identity data.',
  },
  {
    id: 'click-lure',
    weight: 2,
    title: 'Call-to-action link prompt',
    pattern:
      /\b(?:click|tap|follow|open|visit)\s+(?:the |this )?(?:link|url|button)\s+(?:below|here|above)\s+(?:to|and)\s+(?:verify|confirm|update|claim|unlock|reactivate|cancel|dispute|track|reschedule|view|restore|log\s?in|sign\s?in)\b/i,
    explanation: 'Urgent call-to-action prompts funnel recipients onto phishing landing pages.',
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
  /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,15}(?:\/[^\s<>"']*)?/gi
const PHONE_PATTERN = /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\d{3})[\s.-]\d{3,4}[\s.-]\d{4}\b|\b1[-.\s]?(?:800|888|877|866|855|844|833)[-.\s]\d{3}[-.\s]\d{4}\b/g
const CRYPTO_ADDRESS_PATTERN = /\b(?:bc1[ac-hj-np-z02-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40}|T[A-Za-z0-9]{33})\b/g

/**
 * Produces a copy of the text with common evasions removed: zero-width
 * characters, full-width characters, spaced-out letters, leetspeak and
 * punctuation used to split words.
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
    const hostPart = value.split('/')[0]
    const tld = hostPart.split('.').pop()?.toLowerCase() || ''
    if (FILE_EXTENSION_TLDS.has(tld)) continue
    if (/^\d+\.\d+/.test(hostPart)) continue
    // Avoid matching two-letter abbreviations unless followed by a path or known web TLD
    if (tld.length === 2 && !value.includes('/') && !['io', 'co', 'me', 'tv', 'cc', 'uk', 'de', 'fr', 'ru', 'cn', 'br', 'in', 'au', 'ca', 'us', 'es', 'it', 'nl', 'se', 'pl', 'ua', 'tr', 'za', 'ly', 'gl', 'gg', 'to', 'gd', 'gs'].includes(tld)) {
      continue
    }
    const alreadyCovered = [...found.values()].some((existing) => existing.includes(value))
    if (!alreadyCovered && !found.has(value)) {
      found.set(value, `https://${value}`)
    }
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
  const categories = new Set()
  let score = 0

  const layerStatuses = {
    text: [],
    links: [],
    brand: [],
    intel: [],
  }

  const add = (title, explanation, weight, layer = 'text', category = null) => {
    if (weight > 0) score += weight
    const sev = weight >= 6 ? 'threat' : weight >= 3 ? 'suspicious' : 'unknown'
    findings.push(makeFinding(title, explanation, sev))
    if (weight > 0 && layer && layerStatuses[layer]) {
      layerStatuses[layer].push(sev)
    }
    if (category && weight >= 3) categories.add(category)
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
          'text',
        )
      } else {
        add(
          'Text extracted from screenshot',
          ocr.text.length > 400 ? `${ocr.text.slice(0, 400)}…` : ocr.text,
          0,
          'text',
        )
      }
    } catch (error) {
      ocrFailure = error
      checks.push(makeCheck('Screenshot OCR', 'unavailable', error.message))
      add(
        'Screenshot text could not be extracted',
        `${error.message} The image itself was not analysed, so any hidden text in it is unverified.`,
        0,
        'text',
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
      'text',
      pattern.category || null,
    )
  }

  const phoneNumbers = [...new Set(combined.match(PHONE_PATTERN) || [])]
  const cryptoAddresses = [...new Set(combined.match(CRYPTO_ADDRESS_PATTERN) || [])]
  const hasMessagingRedirect = /\b(?:whatsapp|telegram|signal)\b|واتساب|تيليجرام|سيجنال/i.test(combined)

  if (matched.includes('urgency') && matched.includes('credential-request')) {
    add(
      'Urgency combined with a credential request',
      'The message creates time pressure and asks for credentials or a security code at the same time. This combination is the core of most phishing and smishing attacks.',
      4,
      'text',
      'Phishing',
    )
  }
  if (matched.includes('urgency') && matched.includes('payment')) {
    add(
      'Urgency combined with a payment request',
      'A rushed payment request is a strong fraud indicator regardless of the amount.',
      3,
      'text',
      'Financial Fraud',
    )
  }
  if (matched.includes('account-threat') && matched.includes('credential-request')) {
    add(
      'Account threat combined with a credential request',
      'A claimed account problem plus a request for credentials is the classic account-takeover pattern.',
      3,
      'text',
      'Phishing',
    )
  }
  if (matched.includes('new-number') && matched.includes('payment')) {
    add(
      'New-number story combined with a money request',
      'A stranger claiming to be a relative or a wrong number, followed by a request for money, is a well-known impersonation scam.',
      3,
      'text',
      'Impersonation',
    )
  }
  if (matched.includes('prize') && matched.includes('credential-request')) {
    add(
      'Prize claim combined with a request for financial details',
      'An unexpected win paired with a request for bank or other sensitive account details is a strong prize-scam pattern.',
      4,
      'text',
      'Financial Fraud',
    )
  }
  if (matched.includes('remote-access')) {
    add(
      'High-risk remote support scenario',
      'A stranger asking to install remote-control software can read your screen and control your computer. Stop and contact the organisation through an official number.',
      3,
      'text',
      'Tech Support Scam',
    )
  }
  if (matched.includes('callback-refund') && (phoneNumbers.length > 0 || matched.includes('urgency'))) {
    add(
      'Fake invoice / refund callback scam',
      `Claims an unauthorized charge and urges calling ${phoneNumbers[0] || 'a support number'} to cancel or refund.`,
      4,
      'text',
      'Callback / Refund Scam',
    )
  }
  if (matched.includes('sextortion') && (matched.includes('payment') || cryptoAddresses.length > 0 || matched.includes('urgency'))) {
    add(
      'Active extortion / blackmail demand',
      'Combines claims of device compromise or private recordings with a payment deadline.',
      4,
      'text',
      'Blackmail / Extortion',
    )
  }
  if (matched.includes('task-job-scam') && (hasMessagingRedirect || matched.includes('investment') || matched.includes('payment'))) {
    add(
      'Task or recruitment scam pattern',
      'Promises unusually easy remote pay and directs communication to WhatsApp or Telegram.',
      4,
      'text',
      'Job / Task Scam',
    )
  }
  if (
    cryptoAddresses.length > 0 &&
    (matched.includes('payment') || matched.includes('sextortion') || matched.includes('urgency') || matched.includes('investment') || matched.includes('prize'))
  ) {
    add(
      'Cryptocurrency wallet address in scam context',
      `Contains a cryptocurrency address (${cryptoAddresses[0]}) alongside payment, urgency, or blackmail wording.`,
      3,
      'text',
      'Crypto Fraud',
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
            'links',
          )
        }
        for (const pathRisk of describeUrlPathRisk(target.url)) {
          if (pathRisk.weight > 0) {
            add(`Link indicator: ${pathRisk.title}`, pathRisk.explanation, pathRisk.weight, 'links', 'Malware Delivery')
          }
        }
        if (target.urlRisk.subdomains >= 3 && target.brands.some((brand) => !brand.owned && brand.inHostname)) {
          add(
            'Brand name pushed into a sub-domain',
            `The link uses a ${target.brands.find((brand) => !brand.owned && brand.inHostname)?.brand} brand label inside "${target.hostname}", while the real domain is "${target.registrableDomain}".`,
            5,
            'brand',
            'Brand Impersonation',
          )
        }
        const suffix = getDomainSuffix(target.hostname)
        if (SUSPICIOUS_TLDS.has(suffix)) {
          add('Link uses a frequently abused TLD', `The link ends in .${suffix}.`, 1, 'links')
        }
        if (isShortenerHost(target.hostname)) {
          add('Link is shortened', `${target.hostname} hides the real destination.`, 2, 'links')
        }
        if (isIpLiteralHost(target.hostname)) {
          add('Link points to a raw IP address', target.normalized, 3, 'links')
        }
        if (isIdnHost(target.hostname)) {
          add('Link uses an internationalised look-alike domain', target.normalized, 3, 'links', 'Brand Impersonation')
        }
        if (isFreeHostingHost(target.hostname)) {
          add('Link is hosted on free infrastructure', `${target.hostname} is a free hosting domain often reused by phishing kits.`, 1, 'links')
        }
      } catch {
        add(
          'Malformed link in the message',
          `The text contains something that looks like a link but is not a valid public URL: ${raw.slice(0, 120)}`,
          2,
          'links',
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
      'links',
      'Smishing',
    )
  }
  if (urlContexts.length > 0 && matched.includes('document-phish')) {
    add(
      'Shared document lure combined with a link',
      'Directs you to sign in or view a document via an unverified link.',
      2,
      'links',
      'Phishing',
    )
  }

  // Brand impersonation against the actual link destinations or callback numbers.
  if (urlContexts.length > 0) {
    const scamContext =
      matched.includes('urgency') ||
      matched.includes('account-threat') ||
      matched.includes('credential-request') ||
      matched.includes('payment') ||
      matched.includes('crypto-secrets') ||
      matched.includes('secrecy') ||
      matched.includes('delivery') ||
      matched.includes('subscription') ||
      matched.includes('verify-request') ||
      matched.includes('click-lure') ||
      matched.includes('callback-refund') ||
      matched.includes('document-phish')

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
        'brand',
        'Brand Impersonation',
      )
    }
  } else {
    const brandsWithoutLinks = inspectBrandUsage('invalid.example', '/', '', combined)
      .filter((brand) => !brand.owned)
    for (const brand of brandsWithoutLinks.slice(0, 2)) {
      if (
        matched.includes('urgency') ||
        matched.includes('credential-request') ||
        matched.includes('callback-refund') ||
        (matched.includes('account-threat') && phoneNumbers.length > 0)
      ) {
        add(
          `Claimed ${brand.brand} identity without a verifiable link`,
          `The message names ${brand.brand} and uses urgency, credential, or callback wording without an official domain link. Verify directly through the ${brand.brand} app or official website.`,
          4,
          'brand',
          'Brand Impersonation',
        )
      }
    }
  }

  // ---- Reputation & live inspection of extracted public links ------------
  let intel = null
  try {
    intel = await lookupReputation(
      {
        urls: urlContexts.map((context) => context.normalized),
        domains: [...new Set(urlContexts.map((context) => context.registrableDomain))],
        hashes: [],
      },
      { providers: options.providers, publicIntel: options.publicIntel },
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
        'intel',
        'Threat Intelligence Hit',
      )
    }
    checks.push(makeCheck('Threat intelligence', 'ok', intel.detail))
  } else if (intel.status === 'clean') {
    checks.push(makeCheck('Threat intelligence', 'ok', intel.detail))
    add('No reputation hits on record', `${intel.detail} This reflects the provider's current data at scan time.`, 0, 'intel')
  } else {
    checks.push(makeCheck('Threat intelligence', 'unavailable', intel.detail))
    add(
      'External link reputation not verified',
      `${intel.detail} The message is assessed on its wording, link structure and live public feeds.`,
      0,
      'intel',
    )
  }

  const domainRecord = (intel.results || []).find((result) => result.target === 'domain' && result.creationDate)
  if (domainRecord) {
    const ageDays = Math.floor((Date.now() - new Date(domainRecord.creationDate).getTime()) / 86400000)
    if (ageDays >= 0 && ageDays < 7) {
      add(
        'Message link uses a very newly registered domain (< 7 days)',
        `The linked domain was registered on ${domainRecord.creationDate} (${ageDays} day(s) ago).`,
        5,
        'links',
        'Newly Registered Domain',
      )
    } else if (ageDays >= 7 && ageDays < 30) {
      add(
        'Message link uses a recently registered domain',
        `The linked domain was registered on ${domainRecord.creationDate} (${ageDays} day(s) ago).`,
        3,
        'links',
        'Newly Registered Domain',
      )
    }
  }

  const shouldInspectLink =
    options.inspectLinks !== false &&
    config.threatIntel.enablePublicIntel &&
    score < 9 &&
    urlContexts.length > 0 &&
    !isReservedTestDomain(urlContexts[0].hostname) &&
    !isIpLiteralHost(urlContexts[0].hostname)

  if (shouldInspectLink) {
    try {
      const linkReport = await Promise.race([
        scanLink(
          { url: urlContexts[0].normalized },
          { providers: [], publicIntel: false, allowPrivate: options.allowPrivate },
        ),
        new Promise((_, reject) => setTimeout(() => reject(new Error('Link inspection timeout')), 7000)),
      ])
      if (linkReport.severity === 'threat') {
        add(
          'Extracted link destination is dangerous',
          `Live inspection of ${urlContexts[0].normalized} found high-confidence phishing or malware indicators: ${linkReport.findings.filter((f) => f.severity === 'threat').slice(0, 2).map((f) => f.title).join(', ') || linkReport.verdict}.`,
          8,
          'links',
          'Phishing',
        )
      } else if (linkReport.severity === 'suspicious') {
        add(
          'Extracted link destination has suspicious signals',
          `Live inspection of ${urlContexts[0].normalized} surfaced suspicious page or domain indicators.`,
          4,
          'links',
        )
      }
      checks.push(makeCheck('Embedded link inspection', 'ok', `Inspected ${urlContexts[0].normalized}: ${linkReport.verdict}.`))
    } catch {
      checks.push(makeCheck('Embedded link inspection', 'skipped', 'Could not inspect the embedded destination within the message scan budget.'))
    }
  }

  const baseSeverity = severityFromScore(score, { suspicious: 4, threat: 9 })
  const cleanWhenNoIndicators = true
  const severity = resolveVerifiedSeverity({ baseSeverity, intel, cleanWhenNoIndicators })

  const summaryParts = []
  const sourceCount = [messageText ? 'message text' : null, ocr ? 'screenshot text' : null].filter(Boolean)
  summaryParts.push(
    `NOVA analysed ${sourceCount.join(' and ')} (${combined.length} characters)${ocr ? ` with ${ocr.confidence}% OCR confidence` : ''}.`,
  )
  const activeCount = findings.filter((finding) => finding.severity !== 'unknown').length
  if (activeCount > 0) {
    summaryParts.push(`${activeCount} scam indicator(s) were found; the evidence is quoted in each finding.`)
  } else {
    summaryParts.push('No scam wording or suspicious link structure was detected in the text.')
  }
  if (intel.status === 'unavailable') {
    summaryParts.push('No full external reputation source is configured, so clearance reflects text/link inspection and live public feeds.')
  } else if (intel.status !== 'clean') {
    summaryParts.push(intel.detail)
  }

  const layers = [
    makeLayer(
      'Message Wording',
      layerStatuses.text.length > 0 ? highestSeverity(layerStatuses.text) : 'safe',
      matched.length > 0 ? `${matched.length} scam pattern(s) matched` : 'No social-engineering patterns',
    ),
    makeLayer(
      'Extracted Links',
      layerStatuses.links.length > 0 ? highestSeverity(layerStatuses.links) : urlContexts.length > 0 ? 'safe' : 'safe',
      urlContexts.length > 0 ? `${urlContexts.length} URL(s) analysed` : 'No links in message',
    ),
    makeLayer(
      'Brand & Identity',
      layerStatuses.brand.length > 0 ? highestSeverity(layerStatuses.brand) : 'safe',
      layerStatuses.brand.length > 0 ? 'Brand mismatch or impersonation' : 'No impersonation detected',
    ),
    makeLayer(
      'Threat Intel',
      layerStatuses.intel.length > 0
        ? highestSeverity(layerStatuses.intel)
        : intel.status === 'clean'
          ? 'safe'
          : (intel.publicChecks?.length || 0) > 0
            ? 'safe'
            : 'unknown',
      intel.status === 'malicious' || intel.status === 'suspicious'
        ? intel.detail
        : (intel.publicChecks?.length || 0) > 0
          ? 'Public security DNS/feeds clear'
          : 'No API key configured',
    ),
  ]

  const riskScore = computeRiskScore(score, severity, { threatThreshold: 9 })
  if (categories.size === 0 && severity === 'safe') categories.add('Clean')

  return buildReport({
    source: image ? (messageText ? 'Screenshot + message' : 'Screenshot') : 'Message',
    severity,
    summary: summaryParts.join(' '),
    findings,
    checks,
    riskScore,
    categories: [...categories],
    layers,
    intel: {
      status: intel.status,
      detail: intel.detail,
      sources: intel.sources || [],
      results: intel.results || [],
    },
    extractedText: combined.slice(0, 4000),
    methodology:
      'Local Tesseract OCR for screenshots, deterministic social-engineering & scam-pattern analysis (including leetspeak and spaced-letter normalisation), URL/domain structure checks, live public feed lookups and safe destination inspection. Links are never executed.',
  })
}

export const __testing = { extractUrls, normalizeForMatching }

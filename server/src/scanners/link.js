import { config } from '../config.js'
import { ScanError } from '../lib/errors.js'
import { normalizeUrl } from '../lib/url.js'
import { collectDnsRecords } from '../lib/dns.js'
import { safeFetch } from '../lib/http.js'
import { analyzeHtml, annotateForms } from '../lib/html.js'
import { analyzeJavaScript } from '../lib/jsStatic.js'
import { lookupReputation } from '../lib/threatIntel.js'
import {
  BRAND_ASSET_HOSTS,
  SUSPICIOUS_TLDS,
  describeUrlPathRisk,
  getDomainSuffix,
  getRegistrableDomain,
  inspectBrandUsage,
  isFreeHostingHost,
  isIpLiteralHost,
  isShortenerHost,
  isTrustedDomain,
} from '../lib/domain.js'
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

const JS_SCORE_CAP = 10

const NON_EXECUTABLE_SCRIPT_TYPES = new Set([
  'application/json',
  'application/ld+json',
  'importmap',
  'speculationrules',
  'text/template',
  'text/html',
  'text/plain',
  'text/ng-template',
])

const SCAREWARE_HTML_RE =
  /\b(?:windows defender|microsoft security|apple security|your (?:pc|computer|device|mac) (?:is|has been) (?:infected|locked|blocked)|call (?:microsoft |apple |windows )?support immediately|do not restart|error code[: ]*(?:0x|dw|#)?[0-9a-z-]{4,})\b/i
const CLICKFIX_HTML_RE =
  /(?:press|hold)\s+(?:the\s+)?(?:windows\s*(?:key|\+|and)\s*r|win\s*\+\s*r)[\s\S]{0,160}(?:ctrl\s*\+\s*v|paste|enter|powershell|verify)/i

function shouldScoreJsIndicator(indicator, pageRisk) {
  return pageRisk || indicator.weight >= 3
}

function certificateExpiryRiskWeight(expiry, now = Date.now()) {
  const expiresAt = expiry.getTime()
  if (!Number.isFinite(expiresAt)) return null
  if (expiresAt < now) return 3
  if (expiresAt - now < 14 * 24 * 3600 * 1000) return 0
  return null
}

function isWafChallengeResponse(page) {
  if (!page) return false
  if (![401, 403, 406, 429, 503].includes(page.status)) return false
  const server = (page.headers?.server || '').toLowerCase()
  const body = (page.text || '').slice(0, 4000).toLowerCase()
  return (
    Boolean(page.headers?.['cf-ray'] || page.headers?.['cf-mitigated']) ||
    server.includes('cloudflare') ||
    server.includes('akamai') ||
    server.includes('cloudfront') ||
    body.includes('just a moment') ||
    body.includes('attention required') ||
    body.includes('access denied') ||
    body.includes('enable javascript and cookies')
  )
}

export async function scanLink({ url: rawUrl }, options = {}) {
  const allowPrivate = options.allowPrivate ?? config.allowPrivateTargetsFromEnv()
  const target = normalizeUrl(rawUrl, { allowAnyPort: allowPrivate })
  const checks = []
  const findings = []
  const categories = new Set()
  let score = 0

  const layerStatuses = {
    url: [],
    dns: [],
    tls: [],
    page: [],
    intel: [],
  }

  const add = (title, explanation, weight, layer = 'url', category = null) => {
    if (weight > 0) score += weight
    const sev = weight >= 6 ? 'threat' : weight >= 3 ? 'suspicious' : 'unknown'
    findings.push(makeFinding(title, explanation, sev))
    if (weight > 0 && layer && layerStatuses[layer]) {
      layerStatuses[layer].push(sev)
    }
    if (category && weight >= 3) categories.add(category)
  }

  checks.push(makeCheck('URL validation', 'ok', `Normalised to ${target.normalized}`))

  const trustedInitial = isTrustedDomain(target.hostname)
  const initialSuffix = getDomainSuffix(target.hostname)
  const hasSuspiciousTld = SUSPICIOUS_TLDS.has(initialSuffix)
  const hasFreeHosting = isFreeHostingHost(target.hostname)

  for (const indicator of target.urlRisk.indicators) {
    const explanation =
      indicator.id === 'no-https'
        ? 'The link uses unencrypted HTTP, so traffic can be read or modified in transit.'
        : indicator.id === 'shortener'
          ? 'Shortened links hide where the browser will actually end up.'
          : indicator.id === 'ip-literal'
            ? 'Legitimate services rarely present raw IP addresses as their public address.'
            : indicator.id === 'idn-host'
              ? 'Punycode hostnames can visually imitate a brand using look-alike characters.'
              : indicator.id === 'suspicious-tld'
                ? 'This top-level domain is disproportionately used for abuse and cheap throwaway sites.'
                : indicator.id === 'deep-subdomains'
                  ? 'Deeply nested sub-domains are often used to push the real domain out of view in a mobile address bar.'
                  : indicator.id === 'free-hosting'
                    ? 'Free hosting is frequently used for short-lived phishing pages.'
                    : indicator.id === 'long-host'
                      ? 'Long hostnames are harder to verify at a glance.'
                      : indicator.id === 'hyphenated-domain'
                        ? 'Multiple hyphens are common in look-alike domains.'
                        : 'This URL construction is often used to mislead users.'
    add(indicator.title, explanation, indicator.weight, 'url')
  }

  const pathRiskIndicators = describeUrlPathRisk(target.url)
  for (const indicator of pathRiskIndicators) {
    add(
      indicator.title,
      indicator.explanation,
      indicator.weight,
      'url',
      indicator.id === 'executable-url' ? 'Malware Delivery' : null,
    )
  }

  const hasCredentialPath = pathRiskIndicators.some((i) => i.id === 'credential-path')
  let urlBrandImpersonation = false

  for (const brand of target.brands) {
    if (brand.owned) continue
    // A brand mentioned only in the surrounding text is not URL evidence.
    if (!brand.typosquat && !brand.inHostname && !brand.inPath) continue
    urlBrandImpersonation = true
    if (brand.typosquat) {
      add(
        `Look-alike domain for ${brand.brand}`,
        `"${target.registrableDomain}" is only a couple of characters away from the official ${brand.brand} domain, but it is not operated by ${brand.brand}.`,
        6,
        'url',
        'Brand Impersonation',
      )
    } else if (brand.inHostname) {
      add(
        `${brand.brand} name used in the hostname`,
        `The host "${target.hostname}" contains the ${brand.brand} brand while the real domain is "${target.registrableDomain}".`,
        5,
        'url',
        'Brand Impersonation',
      )
    } else if (brand.inPath) {
      add(
        `${brand.brand} referenced in the URL path`,
        `The link mentions ${brand.brand} inside an account/login path on "${target.registrableDomain}".`,
        3,
        'url',
        'Phishing',
      )
    }
  }

  // Escalate unmistakable phishing URL combinations even if the site goes offline or blocks bots.
  if (urlBrandImpersonation && hasCredentialPath) {
    add(
      'Brand impersonation paired with credential URL path',
      `The URL targets ${target.brands.find((b) => !b.owned)?.brand || 'a brand'} inside an account/login/verification path on "${target.registrableDomain}".`,
      3,
      'url',
      'Phishing',
    )
  }
  if (urlBrandImpersonation && (hasSuspiciousTld || hasFreeHosting || target.urlRisk.subdomains >= 3)) {
    add(
      'Brand impersonation on high-risk infrastructure',
      `Combines brand impersonation with ${hasFreeHosting ? 'free multi-tenant hosting' : hasSuspiciousTld ? `a high-abuse .${initialSuffix} TLD` : 'deep sub-domain nesting'}.`,
      3,
      'url',
      'Phishing',
    )
  }
  if (pathRiskIndicators.some((i) => i.id === 'executable-url') && (hasSuspiciousTld || hasFreeHosting || target.isIpLiteral)) {
    add(
      'Payload download on untrusted infrastructure',
      'An executable/installer link is served from a raw IP, free host, or high-abuse TLD.',
      4,
      'url',
      'Malware Delivery',
    )
  }

  if (isShortenerHost(target.hostname)) {
    checks.push(makeCheck('Destination resolution', 'ok', 'Shortener detected; the redirect chain was followed to the final destination.'))
  }

  // ---- DNS ---------------------------------------------------------------
  let dns = null
  try {
    dns = await collectDnsRecords(target.hostname)
    const recordSummary = Object.entries(dns.records)
      .map(([type, values]) => `${type}: ${values.length}`)
      .join(', ')
    const errors = Object.keys(dns.errors)
    checks.push(
      makeCheck(
        'DNS records',
        'ok',
        errors.length > 0 ? `${recordSummary} (unavailable: ${errors.join(', ')})` : recordSummary || 'No records returned.',
      ),
    )
    if (!dns.isIpLiteral && !dns.records.A && !dns.records.AAAA) {
      add(
        'Domain has no address records',
        'DNS returned no A or AAAA records, so the host cannot currently be reached directly. This is typical for parked or recently removed phishing domains.',
        1,
        'dns',
      )
    }
    if (dns.records.MX && dns.records.MX.length > 0) {
      checks.push(makeCheck('Mail configuration', 'ok', `${dns.records.MX.length} MX record(s) present.`))
    } else if (!dns.isIpLiteral) {
      checks.push(makeCheck('Mail configuration', 'ok', 'No MX records; the domain does not receive mail.'))
    }
    checks.push(
      makeCheck(
        'Email authentication records',
        'ok',
        `SPF: ${dns.spf ? 'present' : 'not found'}; DMARC: ${dns.dmarc ? 'present' : 'not found'}.`,
      ),
    )
  } catch (error) {
    checks.push(makeCheck('DNS records', 'failed', error.message))
    add('DNS lookup failed', `${error.message} The site content could not be assessed.`, 1, 'dns')
  }

  const reachable = Boolean(dns && !dns.isIpLiteral && (dns.records.A || dns.records.AAAA))

  // ---- Retrieval ---------------------------------------------------------
  let page = null
  let fetchError = null
  if (!reachable && !target.isIpLiteral) {
    checks.push(makeCheck('Website retrieval', 'skipped', 'No address record to connect to.'))
  } else {
    try {
      page = await safeFetch(target.normalized, {
        maxBytes: config.limits.maxHtmlBytes,
        timeoutMs: config.timeouts.fetch,
        deadlineMs: config.timeouts.overallLink,
        allowPrivate: options.allowPrivate,
      })
      checks.push(
        makeCheck(
          'Website retrieval',
          'ok',
          `HTTP ${page.status} in ${page.elapsedMs} ms, ${page.redirects} redirect(s), ${page.bytesRead} bytes read${page.truncated ? ' (truncated at limit)' : ''}.`,
        ),
      )
    } catch (error) {
      if (error instanceof ScanError && (error.code === 'BLOCKED_TARGET' || error.code === 'INVALID_URL')) {
        throw error
      }
      fetchError = error
      checks.push(makeCheck('Website retrieval', 'failed', error.message))
      if (error.tlsInvalid) {
        const isLocalCaGap =
          trustedInitial &&
          (error.tlsCode === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' ||
            error.tlsCode === 'SELF_SIGNED_CERT_IN_CHAIN')
        add(
          isLocalCaGap ? 'TLS chain could not be verified locally' : 'Invalid or untrusted TLS certificate',
          `${error.message} ${isLocalCaGap ? 'This commonly occurs when local antivirus or proxy software inspects HTTPS traffic.' : 'Untrusted certificates are common on misconfigured or malicious hosts.'}`,
          isLocalCaGap ? 0 : 4,
          'tls',
        )
      } else {
        add(
          'Website could not be retrieved',
          `${error.message} Only URL structure, DNS and reputation data were assessed; the page content is unverified.`,
          0,
          'page',
        )
      }
    }
  }

  // ---- Redirect chain ----------------------------------------------------
  let finalHostname = target.hostname
  let finalRegistrable = target.registrableDomain
  if (page) {
    finalHostname = new URL(page.finalUrl).hostname
    finalRegistrable = getRegistrableDomain(finalHostname)
    const chain = page.chain
    if (chain.length > 1) {
      const chainText = chain.map((hop) => `${hop.status} ${hop.url}`).join(' → ')
      const crossDomain = chain.filter((hop) => getRegistrableDomain(hop.host) !== target.registrableDomain)
      const finalTrusted = isTrustedDomain(finalHostname)
      const finalRiskyTarget =
        !finalTrusted &&
        (SUSPICIOUS_TLDS.has(getDomainSuffix(finalHostname)) ||
          isFreeHostingHost(finalHostname) ||
          isIpLiteralHost(finalHostname))

      add(
        'Redirect chain',
        `The link resolved through ${chain.length - 1} redirect(s): ${chainText}`,
        finalRiskyTarget && crossDomain.length > 0 ? 2 : 0,
        'url',
      )
      checks.push(makeCheck('Redirect analysis', 'ok', `${chain.length - 1} hop(s), ${crossDomain.length} on a different registrable domain.`))
      if (crossDomain.length >= 3 && !finalTrusted) {
        add(
          'Multiple redirects across domains',
          `${crossDomain.length} hops left the original domain, which is commonly used to obscure the final landing page.`,
          2,
          'url',
        )
      }
      const finalProtocol = new URL(page.finalUrl).protocol
      if (target.url.protocol === 'https:' && finalProtocol === 'http:') {
        add('HTTPS downgraded during redirect', 'A secure link ended on a plain HTTP page, removing transport protection.', 3, 'tls')
      }
      if (isIpLiteralHost(finalHostname)) {
        add('Final destination is a raw IP address', `The redirect chain ended at ${finalHostname}.`, 4, 'url')
      }
      if (finalRegistrable !== target.registrableDomain) {
        const finalBrands = inspectBrandUsage(finalHostname, new URL(page.finalUrl).pathname, new URL(page.finalUrl).search)
        if (finalBrands.some((b) => !b.owned && (b.typosquat || b.inHostname))) {
          add(
            'Redirect lands on a look-alike domain',
            `The link redirected to ${finalHostname}, which imitates a known brand.`,
            6,
            'url',
            'Brand Impersonation',
          )
        }
      }
    } else {
      checks.push(makeCheck('Redirect analysis', 'ok', 'No redirects.'))
    }

    if (page.status >= 400) {
      const waf = isWafChallengeResponse(page)
      add(
        waf ? `Website returned WAF / bot challenge (HTTP ${page.status})` : `Website returned HTTP ${page.status}`,
        waf
          ? 'The server presented an automated bot-protection challenge, so full HTML inspection was limited.'
          : 'The server did not return a normal page; content analysis was limited.',
        0,
        'page',
      )
    }

    if (page.tls) {
      const expiry = page.tls.validTo ? new Date(page.tls.validTo) : null
      checks.push(
        makeCheck(
          'TLS certificate',
          page.tls.authorized ? 'ok' : 'failed',
          `${page.tls.subject || 'certificate'} issued by ${page.tls.issuer || 'unknown'}, valid to ${page.tls.validTo || 'unknown'}.`,
        ),
      )
      if (!page.tls.authorized) {
        add(
          'TLS certificate failed validation',
          `Certificate validation error: ${page.tls.authorizationError || 'untrusted certificate'}.`,
          4,
          'tls',
        )
      }
      const expiryWeight = expiry ? certificateExpiryRiskWeight(expiry) : null
      if (expiryWeight !== null) {
        const expired = expiryWeight > 0
        add(
          expired ? 'TLS certificate has expired' : 'TLS certificate expires soon',
          `The certificate ${expired ? 'expired' : 'expires'} on ${page.tls.validTo}.`,
          expiryWeight,
          'tls',
        )
      }
    }
  }

  // ---- HTML and forms ----------------------------------------------------
  let html = null
  let forms = []
  const isHtml = page && (page.skippedBinary
    ? false
    : /html|xhtml/i.test(page.contentType || '') || page.text.trimStart().startsWith('<'))

  if (!page) {
    checks.push(makeCheck('HTML and form inspection', 'skipped', 'No page content was retrieved.'))
  } else if (!isHtml) {
    checks.push(
      makeCheck(
        'HTML and form inspection',
        'skipped',
        page.skippedBinary
          ? `Destination returned ${page.contentType || 'binary content'}, not HTML; the body was not downloaded.`
          : `Content type ${page.contentType || 'unknown'} is not HTML.`,
      ),
    )
    add(
      'Destination is not an HTML page',
      `The response content type is ${page.contentType || 'unknown'}. Form, link and inline script analysis therefore did not apply.`,
      0,
      'page',
    )
  } else {
    try {
      html = analyzeHtml(page.text, page.finalUrl)
      forms = annotateForms(page.text, page.finalUrl)
      checks.push(
        makeCheck(
          'HTML and form inspection',
          'ok',
          `${html.forms.length} form(s), ${html.iframes.length} iframe(s), ${html.scripts.length} script tag(s), ${html.links.total} link(s).`,
        ),
      )
    } catch (error) {
      checks.push(makeCheck('HTML and form inspection', 'failed', error.message))
      add('HTML could not be parsed', 'The response could not be parsed as HTML, so page-level indicators were not assessed.', 0, 'page')
    }
  }

  const finalSuffix = getDomainSuffix(finalHostname)
  const finalSuspiciousTld = SUSPICIOUS_TLDS.has(finalSuffix)
  const finalFreeHosting = isFreeHostingHost(finalHostname)
  const finalTrusted = isTrustedDomain(finalHostname)
  let hasSensitiveInputs = false

  if (html && page.status < 400) {
    const sensitiveForms = forms.filter(
      (form) => form.inputs.password > 0 || form.inputs.otp > 0 || form.inputs.payment > 0 || form.inputs.wallet > 0,
    )
    const passwordForms = forms.filter((form) => form.inputs.password > 0 || form.inputs.otp > 0)
    const externalCredentialForm = sensitiveForms.find(
      (form) => form.host && getRegistrableDomain(form.host) !== finalRegistrable,
    )
    hasSensitiveInputs =
      html.inputs.password > 0 ||
      html.inputs.otp > 0 ||
      html.inputs.payment > 0 ||
      html.inputs.wallet > 0

    if (externalCredentialForm) {
      add(
        'Credential form submits to another domain',
        `A sensitive form on ${finalHostname} posts to ${externalCredentialForm.action}. Collecting credentials or payment details on one site and sending them to another is a direct phishing pattern.`,
        8,
        'page',
        'Phishing',
      )
    }
    for (const form of forms) {
      if (form.action && form.host && isIpLiteralHost(form.host)) {
        add('Form posts to a raw IP address', `The form action is ${form.action}.`, 5, 'page', 'Phishing')
      }
      if (form.action && form.action.startsWith('http:') && sensitiveForms.includes(form)) {
        add('Credential form posts over plain HTTP', `The form at ${form.action} is unencrypted.`, 4, 'tls', 'Phishing')
      }
    }

    if (html.inputs.wallet > 0) {
      add(
        'Web page asks for a wallet recovery phrase or private key',
        'Detected an input field asking for a seed phrase, recovery phrase, mnemonic or private key. Legitimate services never ask you to type wallet recovery secrets into a website.',
        8,
        'page',
        'Crypto Drainer',
      )
    }

    if (html.inputs.password > 0 && new URL(page.finalUrl).protocol === 'http:') {
      add('Password field on an unencrypted page', 'Credentials entered on this page would travel without TLS protection.', 5, 'tls', 'Phishing')
    }
    if (html.inputs.otp > 0 && (passwordForms.length > 0 || externalCredentialForm || finalSuspiciousTld || finalFreeHosting)) {
      add(
        'One-time code field present',
        `${html.inputs.otp} input(s) look like OTP/MFA fields on a page collecting credentials or hosted on risky infrastructure.`,
        3,
        'page',
        'Phishing',
      )
    }
    if (html.hasHiddenIframe) {
      add(
        'Hidden iframe on the page',
        'An iframe is hidden with zero size or display:none. Analytics and media widgets do this legitimately; it only becomes a phishing signal when combined with credential collection or other indicators.',
        0,
        'page',
      )
    }
    for (const frame of html.iframes) {
      if (frame.dataUri) {
        add('Inline data: iframe', 'The page embeds a data: URI frame, which can smuggle markup or script without a network request.', 3, 'page')
      }
      if (frame.srcdoc) {
        add('Inline srcdoc iframe', 'The iframe content is embedded directly in the page rather than loaded from a URL.', 1, 'page')
      }
    }
    const externalFrames = html.iframes.filter((frame) => frame.external)
    if (externalFrames.length > 3) {
      add('Many third-party frames', `${externalFrames.length} cross-site iframes were found on a single page.`, 0, 'page')
    }
    if (html.metaRefresh && html.metaRefresh.target) {
      const targetHost = new URL(html.metaRefresh.target).hostname
      if (getRegistrableDomain(targetHost) !== finalRegistrable) {
        const metaTargetRisky =
          !isTrustedDomain(targetHost) &&
          (SUSPICIOUS_TLDS.has(getDomainSuffix(targetHost)) || isFreeHostingHost(targetHost) || isIpLiteralHost(targetHost))
        add(
          'Automatic redirect to another domain',
          `A meta refresh sends visitors to ${html.metaRefresh.target} after ${html.metaRefresh.delay} second(s).`,
          metaTargetRisky ? 4 : 2,
          'page',
        )
      }
    }
    if (html.objects.length > 0) {
      add('Embedded object/plugin content', `${html.objects.length} object/embed/applet element(s) can load external content.`, 1, 'page')
    }
    if (html.inputs.file > 0 && passwordForms.length > 0) {
      add('File upload input on the page', 'Requests for documents or ID scans alongside login fields are common in identity-theft scams.', 2, 'page')
    }

    // Page-level brand impersonation: check title, headings, og tags, submit labels, and hotlinked brand assets.
    const pageIdentityText = [
      html.title,
      html.ogTitle,
      html.ogSiteName,
      ...html.headings,
      ...forms.map((f) => f.submitLabel).filter(Boolean),
    ]
      .filter(Boolean)
      .join(' ')

    const pageBrands = inspectBrandUsage(
      finalHostname,
      new URL(page.finalUrl).pathname,
      new URL(page.finalUrl).search,
      pageIdentityText,
    )
    const unownedPageBrand =
      pageBrands.find((brand) => !brand.owned && (brand.inHostname || brand.typosquat)) ||
      pageBrands.find((brand) => !brand.owned && brand.inText)

    const hotlinkedBrands = []
    if (!finalTrusted) {
      for (const assetHost of html.assetHosts || []) {
        for (const entry of BRAND_ASSET_HOSTS) {
          if (entry.pattern.test(assetHost)) {
            const ownedByFinal = pageBrands.some((b) => b.brand === entry.brand && b.owned)
            if (!ownedByFinal && !hotlinkedBrands.includes(entry.brand)) {
              hotlinkedBrands.push(entry.brand)
            }
          }
        }
      }
    }

    if (hotlinkedBrands.length > 0) {
      add(
        `Hotlinked official ${hotlinkedBrands[0]} branding assets`,
        `The page on "${finalRegistrable}" loads icons, images, or stylesheets directly from official ${hotlinkedBrands[0]} infrastructure (${html.assetHosts.slice(0, 3).join(', ')}).`,
        hasSensitiveInputs ? 7 : 4,
        'page',
        'Brand Impersonation',
      )
    }

    if (unownedPageBrand && hasSensitiveInputs && !finalTrusted) {
      add(
        'Brand impersonation combined with credential collection',
        `The page asks for sensitive inputs while presenting ${unownedPageBrand.brand} branding on "${finalRegistrable}", which does not belong to ${unownedPageBrand.brand}.`,
        8,
        'page',
        'Phishing',
      )
    }

    if (hasSensitiveInputs && !finalTrusted) {
      if (finalFreeHosting) {
        add(
          'Sensitive inputs hosted on free multi-tenant platform',
          `Password, OTP, or payment fields are served from ${finalHostname}, a free hosting service frequently abused for phishing.`,
          5,
          'page',
          'Phishing',
        )
      }
      if (finalSuspiciousTld) {
        add(
          'Sensitive inputs on high-abuse top-level domain',
          `Password, OTP, or payment fields are hosted on ".${finalSuffix}".`,
          4,
          'page',
          'Phishing',
        )
      }
      if (isIpLiteralHost(finalHostname)) {
        add(
          'Sensitive inputs served from raw IP address',
          `Credentials or payment fields are hosted directly on ${finalHostname}.`,
          6,
          'page',
          'Phishing',
        )
      }
      if (html.inputs.payment > 0 && (finalFreeHosting || finalSuspiciousTld || Boolean(unownedPageBrand))) {
        add(
          'Payment card or SSN fields on unverified site',
          'Payment card, CVV, or government ID fields appear alongside untrusted domain/branding signals.',
          4,
          'page',
          'Financial Fraud',
        )
      }
      if (sensitiveForms.some((f) => f.actionIsPlaceholder) && (finalFreeHosting || finalSuspiciousTld || Boolean(unownedPageBrand))) {
        add(
          'Credential form uses placeholder action for script interception',
          'The form has no server action URL and relies on client-side scripts to intercept and transmit credentials.',
          3,
          'page',
          'Phishing',
        )
      }
    }

    const visibleSample = `${html.title} ${html.visibleText || ''}`
    if (SCAREWARE_HTML_RE.test(visibleSample) && !finalTrusted) {
      add(
        'Tech-support or fake infection scareware alert',
        'The page displays fake virus-infection or security-lock wording typical of tech-support scams.',
        8,
        'page',
        'Tech Support Scam',
      )
    }
    if (CLICKFIX_HTML_RE.test(visibleSample)) {
      add(
        'ClickFix command-paste social engineering',
        'The page instructs the visitor to open Windows Run (Win+R) and paste commands, a malware delivery technique.',
        7,
        'page',
        'Malware Delivery',
      )
    }

    if (new URL(page.finalUrl).protocol === 'https:') {
      const insecureScriptRefs = html.scripts
        .filter((script) => script.src && script.src.startsWith('http:'))
        .map((script) => script.src)
      const insecureFrameRefs = html.iframes
        .filter((frame) => frame.src && frame.src.startsWith('http:'))
        .map((frame) => frame.src)
      if (insecureScriptRefs.length > 0 || insecureFrameRefs.length > 0) {
        add(
          'Mixed content on an HTTPS page',
          `Encrypted page loads unencrypted resource(s): ${[...insecureScriptRefs, ...insecureFrameRefs].slice(0, 4).join(', ')}.`,
          hasSensitiveInputs && insecureScriptRefs.length > 0 ? 2 : 0,
          'tls',
        )
      }
    }

    if (html.events.length > 10) {
      add('Heavy inline event-handler usage', `${html.events.length} inline event handler attribute(s) were found.`, 0, 'page')
    }
  }

  // ---- Static JavaScript -------------------------------------------------
  let jsIndicatorCount = 0
  if (!html) {
    checks.push(makeCheck('Static JavaScript analysis', 'skipped', 'No inline or same-site scripts were available.'))
  } else {
    const scriptSources = html.scripts.filter((script) => {
      if (script.src || script.inlineLength <= 40) return false
      const type = (script.type || '').trim().toLowerCase()
      return !type || !NON_EXECUTABLE_SCRIPT_TYPES.has(type)
    })
    const externalScriptUrls = [...new Set(html.scripts.filter((script) => script.src).map((script) => script.src))]
      .slice(0, config.limits.maxScriptsToFetch)
    const pageHost = new URL(page.finalUrl).hostname

    const collected = new Map()
    let analysedSources = 0
    let jsScore = 0

    const merge = (analysis) => {
      analysedSources += 1
      for (const indicator of analysis.indicators) {
        const existing = collected.get(indicator.id)
        if (existing) {
          existing.occurrences += 1
        } else {
          collected.set(indicator.id, { ...indicator, occurrences: 1 })
        }
      }
    }

    for (const script of scriptSources.slice(0, 20)) {
      merge(analyzeJavaScript(script.inline, { sourceName: 'inline script' }))
    }

    const scriptResults = await Promise.allSettled(
      externalScriptUrls.map(async (scriptUrl) => {
        const parsed = new URL(scriptUrl)
        if (parsed.hostname !== pageHost) {
          return { skipped: true, scriptUrl }
        }
        const response = await safeFetch(scriptUrl, {
          maxBytes: config.limits.maxScriptBytes,
          timeoutMs: 6000,
          allowPrivate: options.allowPrivate,
        })
        if (response.skippedBinary) return { skipped: true, scriptUrl }
        return { scriptUrl, body: response.body.toString('utf8') }
      }),
    )

    let externalAnalysed = 0
    let externalFailed = 0
    for (const entry of scriptResults) {
      if (entry.status !== 'fulfilled') {
        externalFailed += 1
        continue
      }
      if (entry.value.skipped || !entry.value.body) continue
      merge(analyzeJavaScript(entry.value.body, { sourceName: entry.value.scriptUrl }))
      externalAnalysed += 1
    }

    // Generic JS patterns (base64 blobs, location assignments, decoding calls)
    // are ubiquitous in ordinary minified bundles. They only add risk when the
    // page already shows another indicator or when the primitive is high-signal on its own.
    const pageRisk = findings.some(
      (finding) => finding.severity === 'suspicious' || finding.severity === 'threat',
    )
    for (const indicator of collected.values()) {
      const contributes = shouldScoreJsIndicator(indicator, pageRisk)
      const applied = contributes
        ? Math.min(indicator.weight, Math.max(0, JS_SCORE_CAP - jsScore))
        : 0
      jsScore += applied
      const cat =
        indicator.id === 'drainer-tx' || indicator.id === 'wallet-secret-prompt'
          ? 'Crypto Drainer'
          : indicator.id === 'webhook-exfil'
            ? 'Phishing'
            : indicator.id === 'clickfix-clipboard'
              ? 'Malware Delivery'
              : null
      add(
        indicator.title,
        `${indicator.explanation} Found in ${indicator.occurrences} script(s)${indicator.source && indicator.source.startsWith('http') ? ` (source: ${indicator.source})` : ' on the page'}.`,
        applied,
        'page',
        cat,
      )
    }
    jsIndicatorCount = collected.size
    checks.push(
      makeCheck(
        'Static JavaScript analysis',
        'ok',
        `${analysedSources} script source(s) analysed (${externalAnalysed} external fetched, ${externalFailed} fetch failure(s)); ${jsIndicatorCount} indicator type(s). Scripts were not executed.`,
      ),
    )
  }

  // ---- Reputation & RDAP Domain Age --------------------------------------
  let intel = null
  try {
    const urls = [...new Set([target.normalized, page?.finalUrl].filter(Boolean))]
    const domains = [...new Set([target.registrableDomain, finalRegistrable].filter(Boolean))]
    intel = await lookupReputation(
      { urls, domains, hashes: [] },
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
        result.status === 'malicious' ? 'Threat Intelligence Hit' : null,
      )
    }
    checks.push(makeCheck('Threat intelligence', 'ok', intel.detail))
  } else if (intel.status === 'clean') {
    checks.push(makeCheck('Threat intelligence', 'ok', intel.detail))
    add('No reputation hits on record', `${intel.detail} This reflects the provider's current data at scan time.`, 0, 'intel')
  } else {
    checks.push(makeCheck('Threat intelligence', 'unavailable', intel.detail))
    add(
      'External reputation not verified',
      `${intel.detail} The link therefore cannot be reported as clean solely on third-party lists; local inspection and public feeds apply.`,
      0,
      'intel',
    )
  }

  for (const pub of intel.publicChecks || []) {
    if (pub.status !== 'malicious') {
      checks.push(makeCheck(pub.name, 'ok', pub.detail))
    }
  }

  let domainInfo = null
  const domainRecord = (intel.results || []).find((result) => result.target === 'domain' && result.creationDate)
  if (domainRecord) {
    const ageDays = Math.floor((Date.now() - new Date(domainRecord.creationDate).getTime()) / 86400000)
    domainInfo = {
      creationDate: domainRecord.creationDate,
      registrar: domainRecord.registrar || null,
      ageDays: Number.isFinite(ageDays) && ageDays >= 0 ? ageDays : null,
    }
    if (ageDays >= 0 && ageDays < 7) {
      add(
        'Very newly registered domain (< 7 days)',
        `Domain registration dates to ${domainRecord.creationDate} (${ageDays} day(s) old). Brand-new domains are strongly correlated with active phishing and scam campaigns.`,
        6,
        'dns',
        'Newly Registered Domain',
      )
    } else if (ageDays >= 7 && ageDays < 30) {
      add(
        'Recently registered domain',
        `Domain registration dates to ${domainRecord.creationDate} (${ageDays} day(s) old). Phishing domains are usually very new.`,
        4,
        'dns',
        'Newly Registered Domain',
      )
    } else if (ageDays >= 365) {
      add(
        'Established domain registration',
        `Registered on ${domainRecord.creationDate.slice(0, 10)} (${Math.floor(ageDays / 365)} year(s) old)${domainRecord.registrar ? ` via ${domainRecord.registrar}` : ''}.`,
        0,
        'dns',
      )
    }
    if (ageDays < 30 && hasSensitiveInputs) {
      add(
        'Newly registered domain collecting sensitive inputs',
        'A domain less than 30 days old is requesting passwords, OTP codes, or payment information.',
        4,
        'page',
        'Phishing',
      )
    }
    checks.push(makeCheck('Domain registration data', 'ok', `Registered ${domainRecord.creationDate.slice(0, 10)}${domainRecord.registrar ? ` via ${domainRecord.registrar}` : ''}.`))
  }

  // ---- Verdict -----------------------------------------------------------
  const establishedDomain = Boolean(
    finalTrusted || (domainInfo?.ageDays !== null && domainInfo?.ageDays >= 365),
  )
  const wafOnlyBlock = Boolean(
    page &&
      (isWafChallengeResponse(page) || (finalTrusted && page.status >= 400 && page.status < 500)) &&
      establishedDomain &&
      (!page.tls || page.tls.authorized) &&
      score === 0,
  )
  const pageInspected = Boolean(
    (page && html && page.status < 400) ||
      wafOnlyBlock ||
      (page && !page.skippedBinary && page.status < 400 && establishedDomain && score === 0) ||
      (finalTrusted && reachable && score === 0 && intel.status !== 'malicious' && intel.status !== 'suspicious'),
  )

  const baseSeverity = severityFromScore(score, { suspicious: 5, threat: 10 })
  const severity = resolveVerifiedSeverity({ baseSeverity, intel, cleanWhenNoIndicators: pageInspected })

  const summaryParts = []
  if (page) {
    summaryParts.push(
      `NOVA retrieved ${page.finalUrl} (HTTP ${page.status}${page.redirects ? `, ${page.redirects} redirect(s)` : ''}) and analysed the page without executing any of its scripts.`,
    )
  } else {
    summaryParts.push(`NOVA analysed the URL ${target.normalized} but could not retrieve its content.`)
  }

  const activeFindings = findings.filter((finding) => finding.severity !== 'unknown')
  if (activeFindings.length > 0) {
    summaryParts.push(`${activeFindings.length} indicator(s) were identified; see the findings for the exact evidence.`)
  } else {
    summaryParts.push('No phishing or malware indicators were found in the available evidence.')
  }

  if (intel.status === 'unavailable') {
    summaryParts.push('No full external reputation API key is configured, so clearance reflects local analysis and live public feeds.')
  } else if (intel.status === 'clean') {
    summaryParts.push('The URL and domain were also cleared by the configured threat-intelligence provider.')
  } else {
    summaryParts.push(intel.detail)
  }

  if (fetchError && !page) {
    summaryParts.push(`Retrieval error: ${fetchError.message}`)
  }

  const layers = [
    makeLayer(
      'URL & Brand',
      layerStatuses.url.length > 0 ? highestSeverity(layerStatuses.url) : 'safe',
      urlBrandImpersonation ? 'Brand impersonation indicator detected' : target.urlRisk.indicators.length > 0 ? 'URL structural traits flagged' : 'Clean URL structure',
    ),
    makeLayer(
      'Domain & DNS',
      layerStatuses.dns.length > 0 ? highestSeverity(layerStatuses.dns) : reachable || target.isIpLiteral ? 'safe' : 'unknown',
      domainInfo?.ageDays != null
        ? `Age: ${domainInfo.ageDays >= 365 ? `${Math.floor(domainInfo.ageDays / 365)} yr(s)` : `${domainInfo.ageDays} day(s)`}`
        : reachable
          ? 'DNS resolved'
          : 'DNS unresolved',
    ),
    makeLayer(
      'Transport & TLS',
      layerStatuses.tls.length > 0
        ? highestSeverity(layerStatuses.tls)
        : page?.tls?.authorized
          ? 'safe'
          : target.url.protocol === 'https:'
            ? 'unknown'
            : 'suspicious',
      page?.tls?.authorized
        ? `${page.tls.protocol || 'TLS'} valid (${page.tls.issuer || 'CA'})`
        : fetchError?.tlsInvalid
          ? 'Invalid TLS certificate'
          : target.url.protocol === 'http:'
            ? 'Unencrypted HTTP'
            : 'TLS unverified',
    ),
    makeLayer(
      'Page & Scripts',
      layerStatuses.page.length > 0
        ? highestSeverity(layerStatuses.page)
        : pageInspected
          ? 'safe'
          : 'unknown',
      html
        ? `${html.forms.length} form(s), ${jsIndicatorCount} JS indicator(s)`
        : wafOnlyBlock
          ? 'WAF challenge on established domain'
          : 'Content not inspected',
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
          : intel.status === 'clean'
            ? intel.detail
            : 'No API key configured',
    ),
  ]

  const riskScore = computeRiskScore(score, severity, { threatThreshold: 10 })
  if (categories.size === 0 && severity === 'safe') categories.add('Clean')

  return buildReport({
    source: target.normalized,
    severity,
    summary: summaryParts.join(' '),
    findings,
    checks,
    riskScore,
    categories: [...categories],
    domainInfo,
    layers,
    intel: {
      status: intel.status,
      detail: intel.detail,
      sources: intel.sources || [],
      results: intel.results || [],
    },
    methodology:
      'URL normalisation, DNS record collection, RDAP domain-age lookup, SSRF-guarded page retrieval with decompression and redirect validation, static HTML/DOM inspection, static JavaScript pattern analysis, TLS metadata, Cloudflare Security DNS (1.1.1.2), OpenPhish and optional threat-intelligence APIs. No page script is executed.',
  })
}

export const __testing = { shouldScoreJsIndicator, certificateExpiryRiskWeight }

import { config } from '../config.js'
import { ScanError } from '../lib/errors.js'
import { normalizeUrl } from '../lib/url.js'
import { collectDnsRecords } from '../lib/dns.js'
import { safeFetch } from '../lib/http.js'
import { analyzeHtml, annotateForms } from '../lib/html.js'
import { analyzeJavaScript } from '../lib/jsStatic.js'
import { lookupReputation } from '../lib/threatIntel.js'
import {
  getRegistrableDomain,
  isIpLiteralHost,
  isShortenerHost,
} from '../lib/domain.js'
import {
  buildReport,
  makeCheck,
  makeFinding,
  resolveVerifiedSeverity,
  severityFromScore,
} from '../lib/report.js'

const JS_SCORE_CAP = 4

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

export async function scanLink({ url: rawUrl }, options = {}) {
  const allowPrivate = options.allowPrivate ?? config.allowPrivateTargetsFromEnv()
  const target = normalizeUrl(rawUrl, { allowAnyPort: allowPrivate })
  const checks = []
  const findings = []
  let score = 0

  const add = (title, explanation, weight) => {
    if (weight > 0) score += weight
    findings.push(makeFinding(title, explanation, weight >= 6 ? 'threat' : weight >= 3 ? 'suspicious' : 'unknown'))
  }

  checks.push(makeCheck('URL validation', 'ok', `Normalised to ${target.normalized}`))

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
    add(indicator.title, explanation, indicator.weight)
  }

  for (const brand of target.brands) {
    if (brand.owned) continue
    // A brand mentioned only in the surrounding text is not URL evidence.
    if (!brand.typosquat && !brand.inHostname && !brand.inPath) continue
    if (brand.typosquat) {
      add(
        `Look-alike domain for ${brand.brand}`,
        `"${target.registrableDomain}" is only a couple of characters away from the official ${brand.brand} domain, but it is not operated by ${brand.brand}.`,
        6,
      )
    } else if (brand.inHostname) {
      add(
        `${brand.brand} name used in the hostname`,
        `The host "${target.hostname}" contains the ${brand.brand} brand while the real domain is "${target.registrableDomain}".`,
        5,
      )
    } else if (brand.inPath) {
      add(
        `${brand.brand} referenced in the URL path`,
        `The link mentions ${brand.brand} but is hosted on "${target.registrableDomain}".`,
        2,
      )
    }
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
    add('DNS lookup failed', `${error.message} The site content could not be assessed.`, 1)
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
      add(
        'Website could not be retrieved',
        `${error.message} Only URL structure, DNS and reputation data were assessed; the page content is unverified.`,
        0,
      )
    }
  }

  // ---- Redirect chain ----------------------------------------------------
  if (page) {
    const chain = page.chain
    if (chain.length > 1) {
      const chainText = chain.map((hop) => `${hop.status} ${hop.url}`).join(' → ')
      const crossDomain = chain.filter((hop) => getRegistrableDomain(hop.host) !== target.registrableDomain)
      add(
        'Redirect chain',
        `The link resolved through ${chain.length - 1} redirect(s): ${chainText}`,
        crossDomain.length > 0 ? 1 : 0,
      )
      checks.push(makeCheck('Redirect analysis', 'ok', `${chain.length - 1} hop(s), ${crossDomain.length} on a different registrable domain.`))
      if (crossDomain.length >= 2) {
        add(
          'Multiple redirects across domains',
          `${crossDomain.length} hops left the original domain, which is commonly used to obscure the final landing page.`,
          1,
        )
      }
      const finalProtocol = new URL(page.finalUrl).protocol
      if (target.url.protocol === 'https:' && finalProtocol === 'http:') {
        add('HTTPS downgraded during redirect', 'A secure link ended on a plain HTTP page, removing transport protection.', 3)
      }
      const finalHost = new URL(page.finalUrl).hostname
      if (isIpLiteralHost(finalHost)) {
        add('Final destination is a raw IP address', `The redirect chain ended at ${finalHost}.`, 3)
      }
    } else {
      checks.push(makeCheck('Redirect analysis', 'ok', 'No redirects.'))
    }

    if (page.status >= 400) {
      add(`Website returned HTTP ${page.status}`, 'The server did not return a normal page; content analysis was limited.', 0)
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
      const expiryWeight = expiry ? certificateExpiryRiskWeight(expiry) : null
      if (expiryWeight !== null) {
        const expired = expiryWeight > 0
        add(
          expired ? 'TLS certificate has expired' : 'TLS certificate expires soon',
          `The certificate ${expired ? 'expired' : 'expires'} on ${page.tls.validTo}.`,
          expiryWeight,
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
      add('HTML could not be parsed', 'The response could not be parsed as HTML, so page-level indicators were not assessed.', 0)
    }
  }

  if (html) {
    const passwordForms = forms.filter((form) => form.inputs.password > 0 || form.inputs.otp > 0)
    const externalCredentialForm = passwordForms.find((form) => form.external)
    const finalHost = new URL(page.finalUrl).hostname

    if (externalCredentialForm) {
      add(
        'Credential form submits to another domain',
        `A password/one-time-code form on ${finalHost} posts to ${externalCredentialForm.action}. Collecting credentials on one site and sending them to another is a direct phishing pattern.`,
        8,
      )
    }
    for (const form of forms) {
      if (form.action && isIpLiteralHost(new URL(form.action).hostname)) {
        add('Form posts to a raw IP address', `The form action is ${form.action}.`, 4)
      }
      if (form.action && form.action.startsWith('http:') && passwordForms.includes(form)) {
        add('Credential form posts over plain HTTP', `The form at ${form.action} is unencrypted.`, 4)
      }
    }

    if (html.inputs.password > 0 && new URL(page.finalUrl).protocol === 'http:') {
      add('Password field on an unencrypted page', 'Credentials entered on this page would travel without TLS protection.', 5)
    }
    if (html.inputs.otp > 0 && (passwordForms.length > 0 || externalCredentialForm)) {
      add(
        'One-time code field present',
        `${html.inputs.otp} input(s) look like OTP/MFA fields. Real banks never ask you to type an OTP into a page reached from a message link.`,
        3,
      )
    }
    if (html.hasHiddenIframe) {
      add(
        'Hidden iframe on the page',
        'An iframe is hidden with zero size or display:none. Analytics and media widgets do this legitimately; it only becomes a phishing signal when combined with credential collection or other indicators.',
        0,
      )
    }
    for (const frame of html.iframes) {
      if (frame.dataUri) {
        add('Inline data: iframe', 'The page embeds a data: URI frame, which can smuggle markup or script without a network request.', 3)
      }
      if (frame.srcdoc) {
        add('Inline srcdoc iframe', 'The iframe content is embedded directly in the page rather than loaded from a URL.', 1)
      }
    }
    const externalFrames = html.iframes.filter((frame) => frame.external)
    if (externalFrames.length > 3) {
      add('Many third-party frames', `${externalFrames.length} cross-site iframes were found on a single page.`, 1)
    }
    if (html.metaRefresh && html.metaRefresh.target) {
      const targetHost = new URL(html.metaRefresh.target).hostname
      if (getRegistrableDomain(targetHost) !== getRegistrableDomain(finalHost)) {
        add(
          'Automatic redirect to another domain',
          `A meta refresh sends visitors to ${html.metaRefresh.target} after ${html.metaRefresh.delay} second(s).`,
          2,
        )
      }
    }
    if (html.objects.length > 0) {
      add('Embedded object/plugin content', `${html.objects.length} object/embed/applet element(s) can load external content.`, 1)
    }
    if (html.inputs.file > 0 && passwordForms.length > 0) {
      add('File upload input on the page', 'Requests for documents or ID scans are common in advance-fee and identity-theft scams.', 2)
    }

    const brandInTitle = target.brands.find((brand) => !brand.owned && brand.inHostname)
    if (brandInTitle && (html.inputs.password > 0 || html.inputs.otp > 0)) {
      add(
        'Brand impersonation combined with credential collection',
        `The page asks for credentials while using the ${brandInTitle.brand} name on a domain that does not belong to ${brandInTitle.brand}.`,
        6,
      )
    }

    if (new URL(page.finalUrl).protocol === 'https:') {
      const insecureRefs = [
        ...html.scripts.filter((script) => script.src && script.src.startsWith('http:')).map((script) => script.src),
        ...html.iframes.filter((frame) => frame.src && frame.src.startsWith('http:')).map((frame) => frame.src),
      ]
      if (insecureRefs.length > 0) {
        add('Mixed content on an HTTPS page', `Encrypted page loads unencrypted resource(s): ${insecureRefs.slice(0, 4).join(', ')}.`, 1)
      }
    }

    if (html.events.length > 10) {
      add('Heavy inline event-handler usage', `${html.events.length} inline event handler attribute(s) were found.`, 1)
    }
  }

  // ---- Static JavaScript -------------------------------------------------
  let jsIndicatorCount = 0
  if (!html) {
    checks.push(makeCheck('Static JavaScript analysis', 'skipped', 'No inline or same-site scripts were available.'))
  } else {
    const scriptSources = html.scripts.filter((script) => !script.src && script.inlineLength > 40)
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
    // page already shows another indicator, when they form an obfuscation
    // cluster, or when the primitive is high-signal on its own.
    const pageRisk = findings.some(
      (finding) => finding.severity === 'suspicious' || finding.severity === 'threat',
    )
    for (const indicator of collected.values()) {
      const contributes = shouldScoreJsIndicator(indicator, pageRisk)
      const applied = contributes
        ? Math.min(indicator.weight, Math.max(0, JS_SCORE_CAP - jsScore))
        : 0
      jsScore += applied
      add(
        indicator.title,
        `${indicator.explanation} Found in ${indicator.occurrences} script(s)${indicator.source && indicator.source.startsWith('http') ? ` (source: ${indicator.source})` : ' on the page'}.`,
        applied,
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

  // ---- Reputation --------------------------------------------------------
  let intel = null
  try {
    const urls = [...new Set([target.normalized, page?.finalUrl].filter(Boolean))]
    const domains = [...new Set(
      [target.registrableDomain, page ? getRegistrableDomain(new URL(page.finalUrl).hostname) : null].filter(Boolean),
    )]
    intel = await lookupReputation({ urls, domains, hashes: [] }, { providers: options.providers })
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
      'External reputation not verified',
      `${intel.detail} The link therefore cannot be reported as clean; only URL, DNS and page analysis ran.`,
      0,
    )
  }

  const domainRecord = (intel.results || []).find((result) => result.target === 'domain' && result.creationDate)
  if (domainRecord) {
    const ageDays = Math.floor((Date.now() - new Date(domainRecord.creationDate).getTime()) / 86400000)
    if (ageDays >= 0 && ageDays < 30) {
      add(
        'Recently registered domain',
        `Threat-intelligence data dates the domain registration to ${domainRecord.creationDate} (${ageDays} day(s) old). Phishing domains are usually very new.`,
        4,
      )
    }
    checks.push(makeCheck('Domain registration data', 'ok', `Registered ${domainRecord.creationDate}${domainRecord.registrar ? ` via ${domainRecord.registrar}` : ''}.`))
  }

  // ---- Verdict -----------------------------------------------------------
  const pageInspected = Boolean(page && html && page.status < 400)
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

  if (findings.filter((finding) => finding.severity !== 'unknown').length > 0) {
    summaryParts.push(`${findings.filter((finding) => finding.severity !== 'unknown').length} indicator(s) were identified; see the findings for the exact evidence.`)
  } else {
    summaryParts.push('No phishing or malware indicators were found in the available evidence.')
  }

  if (intel.status === 'unavailable') {
    summaryParts.push('No external reputation source is configured, so this link is reported as unverified rather than clean.')
  } else if (intel.status === 'clean') {
    summaryParts.push('The URL and domain were also cleared by the configured threat-intelligence provider.')
  } else {
    summaryParts.push(intel.detail)
  }

  if (fetchError && !page) {
    summaryParts.push(`Retrieval error: ${fetchError.message}`)
  }

  return buildReport({
    source: target.normalized,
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
    methodology:
      'URL normalisation, DNS record collection, SSRF-guarded page retrieval with manual redirect validation, static HTML/DOM inspection, static JavaScript pattern analysis, TLS metadata and optional threat-intelligence lookups. No page script is executed.',
  })
}

export const __testing = { shouldScoreJsIndicator, certificateExpiryRiskWeight }

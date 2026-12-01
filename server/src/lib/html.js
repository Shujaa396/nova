import { parse } from 'parse5'

const MAX_NODES = 8000
const MAX_SCRIPTS = 60

function attribute(node, name) {
  const attr = (node.attrs || []).find((entry) => entry.name === name)
  return attr ? attr.value : null
}

function resolve(value, baseUrl) {
  if (!value) return null
  try {
    return new URL(value, baseUrl).href
  } catch {
    return null
  }
}

function textContent(node) {
  if (!node) return ''
  if (node.nodeName === '#text') return node.value || ''
  return (node.childNodes || []).map(textContent).join('')
}

const PAYMENT_INPUT_RE = /\b(?:card[-_ ]?(?:number|num|no)|cc[-_ ]?(?:number|num|exp|csc|cvv|cvc)|cvv|cvc|iban|routing[-_ ]?number|sort[-_ ]?code|ssn|social[-_ ]?security)\b/i
const WALLET_INPUT_RE = /\b(?:seed[-_ ]?phrase|recovery[-_ ]?phrase|secret[-_ ]?phrase|mnemonic|private[-_ ]?key|12[-_ ]?words|24[-_ ]?words)\b/i

/**
 * Static inspection of the served HTML. The page is parsed, never rendered,
 * so no scripts, iframes or event handlers are ever executed.
 */
export function analyzeHtml(html, baseUrl) {
  let document
  try {
    document = parse(html)
  } catch (error) {
    throw new Error(`HTML could not be parsed: ${error.message}`)
  }

  const baseHost = new URL(baseUrl).hostname
  const baseTag = findFirst(document, 'base')
  const effectiveBase = (baseTag && resolve(attribute(baseTag, 'href'), baseUrl)) || baseUrl

  const result = {
    title: '',
    ogTitle: '',
    ogSiteName: '',
    metaDescription: '',
    generator: '',
    headings: [],
    baseHref: baseTag ? attribute(baseTag, 'href') : null,
    forms: [],
    iframes: [],
    scripts: [],
    metaRefresh: null,
    events: [],
    objects: [],
    links: { total: 0, external: 0, hosts: {}, javascript: 0, empty: 0 },
    assetHosts: [],
    inputs: { total: 0, password: 0, hidden: 0, email: 0, file: 0, otp: 0, payment: 0, wallet: 0 },
    comments: 0,
    inlineScriptBytes: 0,
    externalScripts: 0,
    hasPasswordField: false,
    hasLoginWords: false,
    hasHiddenIframe: false,
    styleTags: 0,
  }

  const externalHosts = new Map()
  const assetHosts = new Set()
  let visited = 0

  function recordAssetHost(rawUrl) {
    const resolved = resolve(rawUrl, effectiveBase)
    if (!resolved) return
    try {
      const host = new URL(resolved).hostname.toLowerCase()
      if (host && host !== baseHost) assetHosts.add(host)
    } catch {
      /* ignore invalid asset URL */
    }
  }

  function walk(node) {
    if (!node || visited >= MAX_NODES) return
    visited += 1
    const tag = node.tagName

    if (node.nodeName === '#comment') {
      result.comments += 1
      return
    }

    if (tag === 'title' && !result.title) {
      result.title = textContent(node).trim().slice(0, 300)
    }

    if ((tag === 'h1' || tag === 'h2') && result.headings.length < 8) {
      const heading = textContent(node).replace(/\s+/g, ' ').trim().slice(0, 200)
      if (heading) result.headings.push(heading)
    }

    if (tag === 'meta') {
      const name = (attribute(node, 'name') || '').toLowerCase()
      const property = (attribute(node, 'property') || '').toLowerCase()
      const content = attribute(node, 'content') || ''
      if (name === 'description' || property === 'og:description') {
        result.metaDescription = content.trim().slice(0, 500)
      }
      if (property === 'og:title' && !result.ogTitle) {
        result.ogTitle = content.trim().slice(0, 300)
      }
      if (property === 'og:site_name' && !result.ogSiteName) {
        result.ogSiteName = content.trim().slice(0, 200)
      }
      if (name === 'generator') result.generator = content.trim().slice(0, 200)
      if ((attribute(node, 'http-equiv') || '').toLowerCase() === 'refresh') {
        const parsed = content.match(/^\s*(\d+)\s*;?\s*(?:url\s*=\s*)?(.+)?$/i)
        if (parsed) {
          result.metaRefresh = {
            delay: Number(parsed[1]),
            target: parsed[2] ? resolve(parsed[2].trim().replace(/^['"]|['"]$/g, ''), effectiveBase) : null,
          }
        }
      }
    }

    if (tag === 'style') result.styleTags += 1

    if (tag === 'img') {
      const src = attribute(node, 'src')
      if (src) recordAssetHost(src)
    }

    if (tag === 'link') {
      const rel = (attribute(node, 'rel') || '').toLowerCase()
      const href = attribute(node, 'href')
      if (href && (rel.includes('icon') || rel.includes('stylesheet'))) {
        recordAssetHost(href)
      }
    }

    if (tag === 'script') {
      const src = attribute(node, 'src')
      const inline = src ? '' : textContent(node)
      result.inlineScriptBytes += inline.length
      if (result.scripts.length < MAX_SCRIPTS) {
        result.scripts.push({
          src: src ? resolve(src, effectiveBase) : null,
          inline: inline.slice(0, 20000),
          inlineLength: inline.length,
          type: attribute(node, 'type'),
          external: Boolean(src),
        })
      }
      if (src) result.externalScripts += 1
    }

    if (tag === 'iframe' || tag === 'frame') {
      const src = attribute(node, 'src')
      const resolved = src ? resolve(src, effectiveBase) : null
      const style = (attribute(node, 'style') || '').replace(/\s/g, '').toLowerCase()
      const width = attribute(node, 'width')
      const height = attribute(node, 'height')
      const hidden =
        style.includes('display:none') ||
        style.includes('visibility:hidden') ||
        width === '0' ||
        height === '0'
      const frame = {
        src: resolved,
        rawSrc: src,
        srcdoc: attribute(node, 'srcdoc') ? (attribute(node, 'srcdoc') || '').slice(0, 2000) : null,
        sandbox: attribute(node, 'sandbox'),
        hidden,
        external: resolved ? new URL(resolved).hostname !== baseHost : Boolean(attribute(node, 'srcdoc')),
        dataUri: Boolean(src && src.trim().toLowerCase().startsWith('data:')),
      }
      result.iframes.push(frame)
      if (hidden && frame.src) result.hasHiddenIframe = true
    }

    if (tag === 'object' || tag === 'embed' || tag === 'applet') {
      result.objects.push({ tag, data: attribute(node, 'data') || attribute(node, 'src') })
    }

    if (tag === 'form') {
      const action = attribute(node, 'action')
      const resolvedAction = action ? resolve(action, effectiveBase) : effectiveBase
      const method = (attribute(node, 'method') || 'get').toLowerCase()
      const external = resolvedAction ? new URL(resolvedAction).hostname !== baseHost : false
      result.forms.push({
        action: resolvedAction,
        method,
        external,
        crossSite: Boolean(resolvedAction) &&
          new URL(resolvedAction).hostname !== baseHost &&
          new URL(resolvedAction).protocol !== 'mailto:',
      })
    }

    if (tag === 'input' || tag === 'textarea') {
      const type = tag === 'textarea' ? 'textarea' : (attribute(node, 'type') || 'text').toLowerCase()
      const meta = `${attribute(node, 'name') || ''} ${attribute(node, 'id') || ''} ${attribute(node, 'placeholder') || ''} ${attribute(node, 'aria-label') || ''} ${attribute(node, 'autocomplete') || ''}`.toLowerCase()
      result.inputs.total += 1
      if (type === 'password') {
        result.inputs.password += 1
        result.hasPasswordField = true
      }
      if (type === 'hidden') result.inputs.hidden += 1
      if (type === 'email') result.inputs.email += 1
      if (type === 'file') result.inputs.file += 1
      if (/otp|code|token|mfa|2fa|one-time/.test(meta) || attribute(node, 'autocomplete') === 'one-time-code') {
        result.inputs.otp += 1
      }
      if (PAYMENT_INPUT_RE.test(meta)) {
        result.inputs.payment += 1
      }
      if (WALLET_INPUT_RE.test(meta)) {
        result.inputs.wallet += 1
      }
    }

    if (tag === 'a') {
      const href = attribute(node, 'href')
      result.links.total += 1
      if (!href) result.links.empty += 1
      else if (href.trim().toLowerCase().startsWith('javascript:')) result.links.javascript += 1
      else {
        const resolved = resolve(href, effectiveBase)
        if (resolved) {
          try {
            const host = new URL(resolved).hostname
            if (host && host !== baseHost) {
              result.links.external += 1
              externalHosts.set(host, (externalHosts.get(host) || 0) + 1)
            }
          } catch {
            /* ignore malformed link */
          }
        }
      }
    }

    for (const attr of node.attrs || []) {
      if (attr.name.startsWith('on') && attr.value && attr.value.trim()) {
        if (result.events.length < 30) {
          result.events.push({ tag: tag || node.nodeName, handler: attr.name, length: attr.value.length })
        }
      }
    }

    for (const child of node.childNodes || []) walk(child)
  }

  walk(document)

  result.links.hosts = Object.fromEntries(
    [...externalHosts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10),
  )
  result.assetHosts = [...assetHosts].slice(0, 30)
  const visibleText = visibleTextOf(document).slice(0, 5000)
  result.visibleText = visibleText
  result.hasLoginWords = /\b(sign in|log in|login|password|verify your account|confirm your identity)\b/i.test(
    `${result.title} ${visibleText}`,
  )
  result.passwordFormCount = result.forms.filter((form) => form).length
  return result
}

function findFirst(node, tagName) {
  if (!node) return null
  if (node.tagName === tagName) return node
  for (const child of node.childNodes || []) {
    const found = findFirst(child, tagName)
    if (found) return found
  }
  return null
}

function visibleTextOf(node) {
  if (!node) return ''
  if (node.nodeName === '#text') return node.value || ''
  if (['script', 'style', 'noscript', 'template'].includes(node.tagName)) return ''
  return (node.childNodes || []).map(visibleTextOf).join(' ')
}

/**
 * Adds form input details that live inside each <form> element.
 */
export function annotateForms(documentHtml, baseUrl) {
  let document
  try {
    document = parse(documentHtml)
  } catch {
    return []
  }
  const forms = []
  const baseHost = new URL(baseUrl).hostname

  function walk(node) {
    if (!node) return
    if (node.tagName === 'form') {
      const rawAction = attribute(node, 'action')
      const resolvedAction = rawAction ? resolve(rawAction, baseUrl) : baseUrl
      const inputs = { password: 0, hidden: 0, email: 0, text: 0, tel: 0, file: 0, otp: 0, payment: 0, wallet: 0 }
      let submitLabel = ''
      function inputsOf(child) {
        if (!child) return
        if (child.tagName === 'input' || child.tagName === 'textarea') {
          const type = child.tagName === 'textarea' ? 'text' : (attribute(child, 'type') || 'text').toLowerCase()
          if (type in inputs) inputs[type] += 1
          const idName = `${attribute(child, 'name') || ''} ${attribute(child, 'id') || ''} ${attribute(child, 'placeholder') || ''} ${attribute(child, 'autocomplete') || ''}`
          if (/otp|one-time|code|token|mfa|2fa/i.test(idName)) inputs.otp += 1
          if (PAYMENT_INPUT_RE.test(idName)) inputs.payment += 1
          if (WALLET_INPUT_RE.test(idName)) inputs.wallet += 1
        }
        if (child.tagName === 'button' || (child.tagName === 'input' && (attribute(child, 'type') || '').toLowerCase() === 'submit')) {
          submitLabel = (textContent(child) || attribute(child, 'value') || '').trim().slice(0, 80)
        }
        for (const grandchild of child.childNodes || []) inputsOf(grandchild)
      }
      inputsOf(node)
      let host = null
      try {
        host = resolvedAction ? new URL(resolvedAction).hostname : null
      } catch {
        host = null
      }
      const actionTrimmed = (rawAction || '').trim().toLowerCase()
      const actionIsPlaceholder =
        !actionTrimmed || actionTrimmed === '#' || actionTrimmed.startsWith('javascript:')
      forms.push({
        action: resolvedAction,
        rawAction,
        actionIsPlaceholder,
        hasOnSubmit: Boolean(attribute(node, 'onsubmit')),
        method: (attribute(node, 'method') || 'get').toLowerCase(),
        host,
        external: Boolean(host) && host !== baseHost,
        inputs,
        submitLabel,
      })
      return
    }
    for (const child of node.childNodes || []) walk(child)
  }

  walk(document)
  return forms
}

const URL_PATTERN = /\b(?:https?:\/\/|hxxps?:\/\/|www\.)[^\s'"<>(){}[\]]{3,300}/gi
const DOMAIN_PATTERN = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b/gi

const PATTERNS = [
  {
    id: 'eval',
    weight: 2,
    title: 'Dynamic code evaluation (eval/new Function)',
    pattern: /\b(?:eval|Function)\s*\(/,
    explanation: 'Runtime code construction hides intent from simple signature checks and is common in droppers.',
  },
  {
    id: 'unescape',
    weight: 2,
    title: 'String de-obfuscation routines',
    pattern: /\bunescape\s*\(/,
    explanation: 'Encoded strings are decoded at runtime, a frequent evasion technique.',
  },
  {
    id: 'fromCharCode',
    weight: 2,
    title: 'Character-code string building',
    pattern: /String\.fromCharCode\s*\(/,
    explanation: 'Character codes rebuild hidden strings such as payloads or URLs.',
  },
  {
    id: 'atob',
    weight: 1,
    title: 'Base64 decoding in browser script',
    pattern: /\batob\s*\(|Buffer\.from\s*\([^)]*['"]base64['"]/,
    explanation: 'Embedded Base64 blobs are commonly used to conceal scripts.',
  },
  {
    id: 'document-write',
    weight: 1,
    title: 'document.write payload injection',
    pattern: /document\.write(?:ln)?\s*\(/,
    explanation: 'Writes markup or scripts into the page at runtime.',
  },
  {
    id: 'activex',
    weight: 2,
    title: 'ActiveX object instantiation',
    pattern: /new\s+ActiveXObject\s*\(/,
    explanation: 'Legacy ActiveX can launch local components and is heavily abused by malicious pages.',
  },
  {
    id: 'wscript',
    weight: 3,
    title: 'Windows Script Host access',
    pattern: /WScript\.(?:Shell|Network)|Shell\.Application|CreateObject\s*\(\s*['"]WScript/i,
    explanation: 'Script-host access can start local programs.',
  },
  {
    id: 'powershell',
    weight: 3,
    title: 'PowerShell invocation from page script',
    pattern: /powershell(?:\.exe)?\b/i,
    explanation: 'Page scripts invoking PowerShell usually attempt to run local commands.',
  },
  {
    id: 'clipboard',
    weight: 2,
    title: 'Clipboard read / write access',
    pattern: /navigator\.clipboard\.(?:readText|writeText)|execCommand\s*\(\s*['"]copy/i,
    explanation: 'Clipboard manipulation is used to swap crypto wallet addresses or plant commands.',
  },
  {
    id: 'key-capture',
    weight: 2,
    title: 'Keyboard event capture',
    pattern: /addEventListener\s*\(\s*['"]key(?:down|press|up)['"]/,
    explanation: 'Key handlers can collect typed credentials when combined with credential forms.',
  },
  {
    id: 'wallet',
    weight: 3,
    title: 'Crypto wallet / seed phrase prompt',
    pattern: /\b(seed phrase|recovery phrase|mnemonic|private key|connect wallet|walletconnect)\b/i,
    explanation: 'Requests for wallet secrets are a hallmark of crypto theft.',
  },
  {
    id: 'hidden-iframe',
    weight: 2,
    title: 'Hidden iframe creation',
    pattern: /createElement\s*\(\s*['"]iframe['"]|display\s*:\s*none[^;]*;\s*(?:width|height)\s*:\s*0/i,
    explanation: 'Invisible frames are used to load third-party content or clickjacking.',
  },
  {
    id: 'cookie-exfil',
    weight: 3,
    title: 'Cookie / storage exfiltration pattern',
    pattern: /document\.cookie[\s\S]{0,80}(?:fetch|XMLHttpRequest|\.send|Image\s*\()/i,
    explanation: 'Reading cookies and sending them elsewhere can indicate session theft.',
  },
  {
    id: 'redirect',
    weight: 1,
    title: 'Automatic client-side redirect',
    pattern: /(?:location\.(?:href|replace|assign)\s*=|window\.location\s*=)/,
    explanation: 'Client-side redirects can hide the final destination from users.',
  },
]

const SHELL_PATTERNS = [
  {
    id: 'ps-encoded',
    weight: 3,
    title: 'Encoded PowerShell command',
    pattern: /(?:-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{24,}|FromBase64String\s*\()/i,
    explanation: 'Encoded commands hide what will actually run.',
  },
  {
    id: 'ps-iex',
    weight: 3,
    title: 'In-memory PowerShell execution',
    pattern: /\b(?:IEX|Invoke-Expression)\b|DownloadString\s*\(|Invoke-WebRequest|Net\.WebClient/i,
    explanation: 'Downloads and runs code directly in memory, a classic loader pattern.',
  },
  {
    id: 'certutil',
    weight: 3,
    title: 'certutil download abuse',
    pattern: /certutil(?:\.exe)?\s+-(?:urlcache|decode)/i,
    explanation: 'A signed Windows utility abused to download or decode payloads.',
  },
  {
    id: 'bitsadmin',
    weight: 2,
    title: 'BITS transfer abuse',
    pattern: /bitsadmin(?:\.exe)?\s+\/transfer/i,
    explanation: 'Background transfer utility used to fetch payloads quietly.',
  },
  {
    id: 'mshta',
    weight: 3,
    title: 'mshta remote payload',
    pattern: /mshta(?:\.exe)?\s+(?:https?:|vbscript:|javascript:)/i,
    explanation: 'Executes HTA/VBScript payloads, often from a remote URL.',
  },
  {
    id: 'regsvr32',
    weight: 3,
    title: 'regsvr32 scriptlet execution',
    pattern: /regsvr32(?:\.exe)?[\s\S]{0,40}scrobj\.dll/i,
    explanation: 'Squiblydoo technique runs remote scriptlets while bypassing restrictions.',
  },
  {
    id: 'wmic',
    weight: 2,
    title: 'WMIC process execution',
    pattern: /wmic(?:\.exe)?\s+process\s+call\s+create/i,
    explanation: 'Remote process creation is frequently used for lateral movement.',
  },
]

function collectUrls(source) {
  const found = new Set()
  for (const match of source.matchAll(URL_PATTERN)) {
    found.add(match[0].replace(/[.,;:)\]}"']+$/, ''))
  }
  return [...found].slice(0, 25)
}

function looksBase64(value) {
  if (value.length < 80 || value.length % 4 !== 0) return false
  if (!/^[A-Za-z0-9+/=]+$/.test(value)) return false
  return true
}

/**
 * Static JavaScript inspection. Nothing is evaluated; only source text patterns
 * and structural properties are examined.
 */
export function analyzeJavaScript(source, { sourceName = 'inline script' } = {}) {
  const indicators = []
  for (const pattern of PATTERNS) {
    if (pattern.pattern.test(source)) {
      indicators.push({
        id: pattern.id,
        title: pattern.title,
        weight: pattern.weight,
        explanation: pattern.explanation,
        source: sourceName,
      })
    }
  }

  const base64Blobs = (source.match(/[A-Za-z0-9+/=]{120,}/g) || []).filter(looksBase64)
  if (base64Blobs.length > 0) {
    indicators.push({
      id: 'base64-blob',
      title: 'Long Base64-encoded blob',
      weight: 1,
      explanation: `Found ${base64Blobs.length} long Base64-looking string(s); payloads are often embedded this way.`,
      source: sourceName,
    })
  }

  const hexEscapes = (source.match(/\\x[0-9a-fA-F]{2}/g) || []).length
  // Minified vendor bundles contain incidental \x sequences; only a high
  // density of escapes indicates deliberate obfuscation.
  const hexDensity = source.length > 0 ? hexEscapes / source.length : 0
  if (hexEscapes >= 100 && hexDensity > 0.02) {
    indicators.push({
      id: 'hex-obfuscation',
      title: 'Heavy hex-escape obfuscation',
      weight: 1,
      explanation: `${hexEscapes} hex escapes make up ${(hexDensity * 100).toFixed(1)}% of this source, suggesting deliberately obfuscated code.`,
      source: sourceName,
    })
  }

  const urls = collectUrls(source)
  const domains = new Set()
  for (const value of urls) {
    const text = value.replace(/^hxxp/i, 'http').replace(/\[\.\]/g, '.')
    for (const match of text.matchAll(DOMAIN_PATTERN)) {
      if (!/\.(?:js|css|png|jpg|jpeg|svg|woff2?|ttf|map)$/i.test(match[0])) {
        domains.add(match[0].toLowerCase())
      }
    }
  }

  return {
    sourceName,
    bytes: source.length,
    indicators,
    urls,
    domains: [...domains].slice(0, 20),
    longLines: source.split('\n').some((line) => line.length > 5000),
  }
}

/**
 * Static analysis for command/shell script files (JS, PS1, VBS, BAT, HTA).
 */
export function analyzeCommandScript(source) {
  const combined = analyzeJavaScript(source)
  for (const pattern of SHELL_PATTERNS) {
    if (pattern.pattern.test(source)) {
      combined.indicators.push({
        id: pattern.id,
        title: pattern.title,
        weight: pattern.weight,
        explanation: pattern.explanation,
        source: combined.sourceName,
      })
    }
  }
  if (/\bcmd(?:\.exe)?\s*\/c\b/i.test(source) || /\bpowershell\b/i.test(source)) {
    combined.indicators.push({
      id: 'shell-invocation',
      title: 'Shell command execution',
      weight: 2,
      explanation: 'The script launches a command interpreter.',
      source: combined.sourceName,
    })
  }
  return combined
}

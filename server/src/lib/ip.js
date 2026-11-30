import { isIP } from 'node:net'

function ipv4ToInt(address) {
  return address.split('.').reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0
}

function inCidr(address, base, prefix) {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  return (ipv4ToInt(address) & mask) === (ipv4ToInt(base) & mask)
}

const BLOCKED_V4 = [
  ['0.0.0.0', 8], // "this network"
  ['10.0.0.0', 8], // RFC1918
  ['100.64.0.0', 10], // carrier grade NAT
  ['127.0.0.0', 8], // loopback
  ['169.254.0.0', 16], // link local / cloud metadata
  ['172.16.0.0', 12], // RFC1918
  ['192.0.0.0', 24], // IETF protocol assignments
  ['192.0.2.0', 24], // documentation
  ['192.168.0.0', 16], // RFC1918
  ['198.18.0.0', 15], // benchmarking
  ['198.51.100.0', 24], // documentation
  ['203.0.113.0', 24], // documentation
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved
]

function isBlockedV4(address) {
  return BLOCKED_V4.some(([base, prefix]) => inCidr(address, base, prefix))
}

function parseV6(address) {
  let value = address.split('%')[0].toLowerCase()

  const mapped = value.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/)
  if (mapped) return { mappedV4: mapped[1], groups: null }

  const [head, tail] = value.split('::')
  const headGroups = head ? head.split(':') : []
  const tailGroups = tail === undefined ? [] : tail ? tail.split(':') : []
  const missing = 8 - headGroups.length - tailGroups.length
  if (tail === undefined && headGroups.length !== 8) return null
  if (missing < 0) return null
  const groups = [...headGroups, ...Array(missing).fill('0'), ...tailGroups]
  if (groups.length !== 8) return null
  const parsed = groups.map((group) => parseInt(group, 16))
  if (parsed.some((group) => Number.isNaN(group) || group < 0 || group > 0xffff)) return null
  return { groups: parsed, mappedV4: null }
}

/**
 * True only for globally routable addresses. Everything local, reserved,
 * multicast, documentation-only or unparseable is treated as non-public.
 */
export function isPublicAddress(address) {
  if (!address) return false
  const version = isIP(address)
  if (version === 4) return !isBlockedV4(address)
  if (version === 6) {
    const parsed = parseV6(address)
    if (!parsed) return false
    if (parsed.mappedV4) return !isBlockedV4(parsed.mappedV4)
    const groups = parsed.groups
    const [g0, g1] = groups
    if (groups.every((group) => group === 0)) return false // ::
    if (groups.slice(0, 7).every((group) => group === 0) && groups[7] === 1) return false // ::1
    if ((g0 & 0xfe00) === 0xfc00) return false // unique local fc00::/7
    if ((g0 & 0xffc0) === 0xfe80) return false // link local fe80::/10
    if ((g0 & 0xff00) === 0xff00) return false // multicast ff00::/8
    if (g0 === 0x2001 && g1 === 0x0db8) return false // documentation
    if (g0 === 0x0064 && g1 === 0xff9b) return false // NAT64
    if (g0 === 0x2002) return false // 6to4
    return true
  }
  return false
}

export function describeAddressClass(address) {
  const version = isIP(address)
  if (version === 4) {
    if (address.startsWith('127.')) return 'loopback'
    if (address.startsWith('10.') || address.startsWith('192.168.')) return 'private network'
    if (/^172\.(1[6-9]|2\d|3[01])\./.test(address)) return 'private network'
    if (address.startsWith('169.254.')) return 'link-local'
    return isBlockedV4(address) ? 'reserved' : 'public'
  }
  if (version === 6) {
    return isPublicAddress(address) ? 'public' : 'non-public'
  }
  return 'unknown'
}

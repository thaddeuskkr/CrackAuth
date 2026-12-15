/** Reads an IPv6 address into eight 16-bit groups, or null if it isn't one. */
function ipv6Groups(address: string): number[] | null {
  let text = address
  const tail: number[] = []
  // An embedded IPv4 tail (::ffff:192.0.2.1) becomes the last two groups.
  const dotted = /^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(text)
  if (dotted) {
    const octets = dotted[2].split(".").map(Number)
    if (octets.some((octet) => octet > 255)) return null
    tail.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3])
    text = dotted[1].endsWith("::") ? dotted[1] : dotted[1].slice(0, -1)
  }
  const halves = text.split("::")
  if (halves.length > 2) return null
  const parse = (part: string) => (part === "" ? [] : part.split(":"))
  const head = parse(halves[0])
  const rest = halves.length === 2 ? parse(halves[1]) : []
  if ([...head, ...rest].some((group) => !/^[0-9a-f]{1,4}$/i.test(group)))
    return null
  const known = head.length + rest.length + tail.length
  if (halves.length === 2 ? known > 7 : known !== 8) return null
  const zeros = new Array<number>(8 - known).fill(0)
  return [
    ...head.map((g) => parseInt(g, 16)),
    ...zeros,
    ...rest.map((g) => parseInt(g, 16)),
    ...tail,
  ]
}

/** Writes IPv6 groups the way RFC 5952 recommends: lowercase, no leading zeros, the longest run of zeros as "::". */
function compress(groups: number[]): string {
  let bestStart = -1
  let bestLength = 1
  for (let start = 0; start < 8;) {
    if (groups[start] !== 0) {
      start++
      continue
    }
    let end = start
    while (end < 8 && groups[end] === 0) end++
    if (end - start > bestLength) {
      bestStart = start
      bestLength = end - start
    }
    start = end
  }
  const hex = groups.map((group) => group.toString(16))
  if (bestStart < 0) return hex.join(":")
  const left = hex.slice(0, bestStart).join(":")
  const right = hex.slice(bestStart + bestLength).join(":")
  return `${left}::${right}`
}

/**
 * Makes an address as short and readable as it can be: Java writes IPv6 in full ("2001:db8:0:0:0:0:0:1"), so it is
 * compressed, and IPv4-mapped IPv6 is shown as the IPv4 address it is. Anything unrecognised is returned unchanged.
 */
export function formatAddress(raw: string): string {
  const address = raw
    .trim()
    .replace(/^\[|\]$/g, "")
    .replace(/%.*$/, "")
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(address)) return address
  const groups = address.includes(":") ? ipv6Groups(address) : null
  if (!groups) return raw
  const mapped =
    groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff
  if (mapped) {
    const octets = [
      groups[6] >> 8,
      groups[6] & 0xff,
      groups[7] >> 8,
      groups[7] & 0xff,
    ]
    return octets.join(".")
  }
  return compress(groups)
}

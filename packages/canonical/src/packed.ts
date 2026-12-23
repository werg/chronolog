/**
 * The WebAssembly modules a page starts with travel in its code, deflated (RFC 1951) and then in base64. In base64 alone the
 * network's compression finds little to save, and the page loads half as much again.
 */

/** The bytes of `text`, base64. */
export function fromBase64(text: string): Uint8Array<ArrayBuffer> {
  const native = (Uint8Array as { fromBase64?: (s: string) => Uint8Array<ArrayBuffer> }).fromBase64
  if (typeof native === 'function') return native.call(Uint8Array, text)
  const binary = globalThis.atob(text)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

const broken = (): Error => new Error('PACKED_BYTES: they do not unpack')

/** What the next bits say, as many as the longest code has (at most 15): the symbol, and its length in the low 4 bits. */
function codes(lengths: Uint8Array): Uint16Array {
  const table = new Uint16Array(1 << Math.max(...lengths)), next = new Uint16Array(17)
  for (const length of lengths) if (length > 0) next[length + 1]!++
  for (let i = 1, code = 0; i < 16; i++) { code = code + next[i]! << 1; next[i] = code }
  for (let symbol = 0; symbol < lengths.length; symbol++) {
    const length = lengths[symbol]!
    if (length === 0) continue
    let code = next[length]!++, reversed = 0
    for (let i = 0; i < length; i++, code >>= 1) reversed = reversed << 1 | code & 1
    for (let at = reversed; at < table.length; at += 1 << length) table[at] = symbol << 4 | length
  }
  return table
}

const ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]

/** `size` bytes out of raw deflate. */
export function inflate(packed: Uint8Array, size: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(size)
  let at = 0, to = 0, held = 0, count = 0
  const need = (n: number): void => {
    // A code is looked up with up to 15 bits, which may be more than are left
    if (at > packed.length + 2) throw broken()
    for (; count < n; count += 8) held |= (packed[at++] ?? 0) << count
  }
  const bits = (n: number): number => { need(n); const value = held & (1 << n) - 1; held >>>= n; count -= n; return value }
  const symbol = (table: Uint16Array): number => {
    need(15)
    const entry = table[held & table.length - 1]!, length = entry & 15
    if (length === 0) throw broken()
    held >>>= length
    count -= length
    return entry >> 4
  }
  for (let last = 0; last === 0;) {
    last = bits(1)
    const kind = bits(2)
    if (kind === 0) {
      at -= count >> 3
      held = count = 0
      const length = packed[at]! | packed[at + 1]! << 8
      if (to + length > size || at + 4 + length > packed.length) throw broken()
      out.set(packed.subarray(at += 4, at += length), to)
      to += length
      continue
    }
    const lengths = new Uint8Array(320)
    let literals = 288
    if (kind === 1) lengths.fill(8, 0, 144).fill(9, 144, 256).fill(7, 256, 280).fill(8, 280, 288).fill(5, 288)
    else {
      literals = bits(5) + 257
      const all = literals + bits(5) + 1, some = bits(4) + 4, small = new Uint8Array(19)
      for (let i = 0; i < some; i++) small[ORDER[i]!] = bits(3)
      const table = codes(small)
      for (let i = 0; i < all;) {
        const s = symbol(table)
        if (s < 16) lengths[i++] = s
        else {
          const value = s === 16 ? lengths[i - 1]! : 0, times = s === 16 ? 3 + bits(2) : s === 17 ? 3 + bits(3) : 11 + bits(7)
          lengths.fill(value, i, i += times)
        }
      }
      lengths.fill(0, all)
    }
    const literal = codes(lengths.subarray(0, literals)), distance = codes(lengths.subarray(literals))
    for (;;) {
      const s = symbol(literal)
      if (s === 256) break
      if (s < 256) { out[to++] = s; continue }
      const l = s - 257, more = l < 8 || l === 28 ? 0 : (l >> 2) - 1
      const length = l === 28 ? 258 : (l < 8 ? l : (4 + (l & 3)) << more) + 3 + bits(more)
      const d = symbol(distance), far = d < 4 ? 0 : (d >> 1) - 1
      const back = (d < 4 ? d : (2 + (d & 1)) << far) + 1 + bits(far)
      if (back > to || to + length > size) throw broken()
      for (const end = to + length; to < end; to++) out[to] = out[to - back]!
    }
  }
  if (to !== size) throw broken()
  return out
}

export interface PackedBytes { readonly size: number; readonly base64: string }

/** `unpack` by the browser's own code, several times faster and off this thread, where it has one. */
export async function unpackAhead(packed: PackedBytes): Promise<Uint8Array<ArrayBuffer>> {
  if (typeof DecompressionStream !== 'function') return unpack(packed)
  const { size, base64 } = packed, stream = new DecompressionStream('deflate-raw'), to = stream.writable.getWriter()
  void to.write(fromBase64(base64)).catch(() => undefined)
  void to.close().catch(() => undefined)
  const out = new Uint8Array(size), from = stream.readable.getReader()
  let at = 0
  for (let next = await from.read(); !next.done; next = await from.read()) {
    if (at + next.value.length > size) throw broken()
    out.set(next.value, at)
    at += next.value.length
  }
  if (at !== size) throw broken()
  return out
}

export const unpack = ({ size, base64 }: PackedBytes): Uint8Array<ArrayBuffer> => inflate(fromBase64(base64), size)

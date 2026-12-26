// A WebAssembly module as a page's code carries it: deflated, then base64 (packages/canonical/src/packed.ts).
import { Buffer } from 'node:buffer'
import { deflateRawSync, inflateRawSync } from 'node:zlib'

const text = (bytes: Uint8Array, base64: string): string =>
  // An array join, not a + chain, whose depth ESLint's parser can't take. Pure, so a bundle that does not use it drops the text
  `{\n  size: ${bytes.length},\n  base64: /* @__PURE__ */ [\n${(base64.match(/.{1,120}/gu) ?? []).map(l => `    '${l}',`).join('\n')}\n  ].join(''),\n}\n`

/** `before`, the source up to the value, and then the module: `present`, the file as it is, if it says that already. */
export const packedSource = (before: string, bytes: Uint8Array, present = ''): string =>
  packedMatches(present, before, bytes) ? present : before + text(bytes, deflateRawSync(bytes, { level: 9 }).toString('base64'))

/** Whether `source` is what `packedSource` makes. Another zlib may pack the same bytes differently, so what counts is what comes out. */
export function packedMatches(source: string, before: string, bytes: Uint8Array): boolean {
  const normalized = source.replaceAll('\r\n', '\n')
  const base64 = [...normalized.matchAll(/^ {4}'([^']*)',$/gmu)].map(m => m[1]).join('')
  try {
    return normalized === before + text(bytes, base64) && inflateRawSync(Buffer.from(base64, 'base64')).equals(bytes)
  } catch {
    return false
  }
}

import { principalIdSync, hexToBytes } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { draftParts, readEntry, type EntryDraft, type LogEntry } from './log-entry.js'

const ids = new Map<string, Uint8Array>()
const random = () => globalThis.crypto.getRandomValues(new Uint8Array(32))

/** An entry by the one with `signingSeed`, as a fold gets it. Nobody signs it: a fold checks no signatures. */
export function entryBy(signingSeed: Uint8Array, at: number, { log = 'a'.repeat(64), domain = 'app', ...draft }: EntryDraft & { readonly log?: string; readonly domain?: string }): LogEntry {
  const key = signingSeed.join(), by = ids.get(key) ?? principalIdSync(mldsa65PublicKeyFromSeedSync(signingSeed))
  ids.set(key, by)
  const seed = random()
  return readEntry({ head: { log: hexToBytes(log), domain, by, at }, seed, parts: draftParts(draft, seed) })
}

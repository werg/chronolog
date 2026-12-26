/** How a session's folds judge what an entry shows of another log (`@chronolog/state-tree/shown`, docs/SHOWN.md). */
import { blake3Sync, bytesToHex } from '@chronolog/canonical'
import { encodeKernelCbor, FoldInterruptedError, type HeldRoot, type KeyOf, type SourceOf } from '@chronolog/kernel'
import { seated, WitnessError } from '@chronolog/state-tree/check'
import { firstRecord, readSelfWord, readSourceRule, readWord, ShownError, ShownKeyMissing, ShownZkPending, takeShown, type SourceRecord, type Word } from '@chronolog/state-tree/shown'
import type { LogSigners } from '@chronolog/state-tree/signers'
import type { AuthorityCheck } from './authority-sources.js'
import { readSources, settleSources } from './source-rules.js'

/** So many words are remembered: entries of one time bring the same few. */
const WORDS_KEPT = 256

/** The signatures of a word are checked once here, whoever brings it and however often a fold runs again. */
export function shownCheck(keyOf: KeyOf): AuthorityCheck {
  const names = new WeakMap<object, string>(), known = new Map<string, Word | ShownError>()
  const selfKnown = new Map<string, HeldRoot | ShownError>()
  const word = (of: SourceOf, root: Uint8Array, value: unknown): Word => {
    let name = names.get(value as object)
    if (name === undefined) names.set(value as object, name = bytesToHex(blake3Sync(encodeKernelCbor([of, root, value]))))
    let found = known.get(name)
    if (found === undefined) {
      try { found = readWord(of, root, value, keyOf) } catch (error) { if (!(error instanceof ShownError)) throw error; found = error }
      if (known.size >= WORDS_KEPT) known.delete(known.keys().next().value!)
      known.set(name, found)
    }
    if (found instanceof ShownError) throw found
    return found
  }
  const selfWord = (signers: LogSigners, domain: string, root: Uint8Array, value: unknown): HeldRoot => {
    const key = bytesToHex(blake3Sync(encodeKernelCbor(['self', signers.signers.step.hash, domain, root, value])))
    let found = selfKnown.get(key)
    if (found === undefined) {
      try { found = readSelfWord(signers, domain, root, value, keyOf) } catch (error) { if (!(error instanceof ShownError)) throw error; found = error }
      if (selfKnown.size >= WORDS_KEPT) selfKnown.delete(selfKnown.keys().next().value!)
      selfKnown.set(key, found)
    }
    if (found instanceof ShownError) throw found
    return found
  }
  return {
    take: (shown, held, atMs, may) => {
      try {
        const { given, record, takes, settled } = takeShown(shown, (held ?? null) as SourceRecord | null, atMs, word, may, selfWord)
        // One that had ended before is refused, so this part ended it
        return { given, record, takes, ended: record !== null && record.ended !== null, ...(settled === undefined ? {} : { settled }) }
      } catch (error) {
        // The code alone: an outcome stands in the state, and the words of an error do not
        if (error instanceof ShownError) return { refused: error.code }
        if (error instanceof ShownKeyMissing || error instanceof ShownZkPending) throw new FoldInterruptedError({ reason: 'host-fault', detail: error.message })
        throw error
      }
    },
    seated: sits,
    rules: { readSources, settleSources },
    source: (value, held) => {
      const said = readSourceRule(value)
      if (said === null) return null
      const { name, rule } = said, kept = held as SourceRecord | null | undefined
      return { name, record: rule === null ? null : kept != null && JSON.stringify(kept.rule, inOrder) === JSON.stringify(rule, inOrder) ? kept : firstRecord(rule) }
    },
  }
}

/** The fields of an object in one order: a record that was stored comes back with them sorted. */
const inOrder = (_: string, v: unknown): unknown =>
  typeof v === 'object' && v !== null && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1))) : v

function sits(record: Uint8Array, device: Uint8Array, cohort: number, until: number, slots: Uint8Array): boolean {
  try { return seated(record, device, cohort, until, slots) } catch (error) { if (error instanceof WitnessError) return false; throw error }
}

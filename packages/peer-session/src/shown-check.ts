/** How a session's folds judge what an entry shows of another log (`@chronolog/state-tree/shown`, docs/SHOWN.md). */
import { endMs, PAGE } from '@chronolog/authority'
import { blake3Sync, bytesToHex } from '@chronolog/canonical'
import { encodeKernelCbor, FoldInterruptedError, type EarlyRight, type Given, type KeyOf, type ShownCheck, type SourceOf } from '@chronolog/kernel'
import { seated, WitnessError } from '@chronolog/state-tree/check'
import { firstRecord, readSourceRule, readWord, ShownError, ShownKeyMissing, takeShown, type SourceRecord, type Word } from '@chronolog/state-tree/shown'

/** So many words are remembered: entries of one time bring the same few. */
const WORDS_KEPT = 256

/** The signatures of a word are checked once here, whoever brings it and however often a fold runs again. */
export function shownCheck(keyOf: KeyOf): ShownCheck {
  const names = new WeakMap<object, string>(), known = new Map<string, Word | ShownError>()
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
  return {
    take: (shown, held, atMs, may) => {
      try {
        const { given, record, takes } = takeShown(shown, (held ?? null) as SourceRecord | null, atMs, word, may)
        // One that had ended before is refused, so this part ended it
        return { given, record, takes, ended: record !== null && record.ended !== null }
      } catch (error) {
        // The code alone: an outcome stands in the state, and the words of an error do not
        if (error instanceof ShownError) return { refused: error.code }
        if (error instanceof ShownKeyMissing) throw new FoldInterruptedError({ reason: 'host-fault', detail: error.message })
        throw error
      }
    },
    seated: sits,
    early: (said, under, record) => { try { return earlySays(said, under, record) } catch (error) { if (error instanceof EarlyRefused) return { refused: error.message }; throw error } },
    source: value => { const said = readSourceRule(value); return said === null ? null : { name: said.name, record: said.rule === null ? null : firstRecord(said.rule) } },
  }
}

function sits(record: Uint8Array, device: Uint8Array, cohort: number, until: number, slots: Uint8Array): boolean {
  try { return seated(record, device, cohort, until, slots) } catch (error) { if (error instanceof WitnessError) return false; throw error }
}

class EarlyRefused extends Error {}
/** The row that says that a device was removed there. */
export const removedPath = (device: string): readonly [string, string] => ['registers', `s/revoked/${device}`]

/**
 * What an early word may do. One of the owner's proofs: put out anybody, and it bars a device of theirs that signs and that they removed. Any other key goes by the newest root
 * of enough signers that this log knows, shown beside it (`under`): it may put out devices of its own person, and anybody if that person lets people in there.
 * But nobody who signs for the source, whom it has to name by their seats: whoever may be put out by a word can't be outvoted by whoever put them out.
 */
function earlySays(said: Given, under: readonly Given[], record: unknown): EarlyRight {
  const { by, devices, proofs, opens } = said.early!, no = (reason: string) => new EarlyRefused(reason)
  const gone = said.rows.flatMap(({ path, found }) => (path[0] === 'registers' && found !== false ? [String(path[1]).slice('s/revoked/'.length)] : []))
  if (said.rows.some(({ path }) => path[0] === 'registers' && !devices.some(d => removedPath(d).every((step, i) => step === path[i]) && path.length === 2))) throw no('of the rest an early state shows which signers were removed')
  if (proofs.includes(by)) {
    if (under.length > 0) throw no('a proof needs nothing beside it')
    return { mayTake: () => true, barred: gone }
  }
  if (gone.length > 0) throw no('only the owner\'s proofs put out a device that signs')
  const { roots } = record as { readonly roots: readonly { readonly root: string }[] }
  if (roots[0] === undefined || under.length === 0 || under.some(part => bytesToHex(part.root) !== roots[0]!.root)) throw no('it goes with rows under the newest root that enough signers signed')
  const rows = new Map(under.flatMap(part => part.rows.map(r => [JSON.stringify(r.path), r] as const))), at = (...path: (string | number)[]) => { const row = rows.get(JSON.stringify(path)); return row === undefined || row.found === false ? null : row.value }
  const seats = opens.map(({ device, seat, cohort, until, slots }) => {
    const seatRecord = at('seats', seat)
    if (!(seatRecord instanceof Uint8Array) || !sits(seatRecord, device, cohort, until, slots)) throw no('a seat is not as it says')
    return { device: bytesToHex(device), seat, cohort, untilMs: endMs(until) }
  })
  const kept = new Set(devices.flatMap(d => {
    const sit = seats.find(s => s.device === d)
    if (sit === undefined && at(...removedPath(d)) === null) throw no('it does not show the seat of everybody who signs')
    return sit === undefined ? [] : [sit.seat]
  }))
  const own = seats.filter(s => s.device === by && s.untilMs > said.by!.throughMs)
  if (own.length === 0) throw no('its author has no seat there')
  const lets = own.some(({ cohort }) => [...rows.values()].some(({ path: [kind, audience, field, i], value }) => {
    if (kind !== 'audience' || field !== 'caps' || value !== 'admit' || typeof audience !== 'string' || typeof i !== 'number') return false
    const until = at('audience', audience, 'cohorts', String(cohort))
    return at('audience', audience, 'target') === PAGE && typeof until === 'number' && endMs(until) > said.by!.throughMs
  }))
  return { mayTake: seat => !kept.has(seat) && (lets || own.some(o => o.seat === seat)), barred: [] }
}

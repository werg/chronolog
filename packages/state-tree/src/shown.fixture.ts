/** A log that others go by, and what an entry shows of it, for the tests of whoever reads that. */
import { firstListsHash, listHashes, signerChangesHash, type SignerChange } from '@chronolog/authority/signers'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { genesisId, GENESIS_PARTS, showGenesisPart, type GenesisParts, type ShownRows, type SourceOf } from '@chronolog/kernel'
import { Tree } from './index.js'
import { A, F, fill, laptop, logSigners, phone, service, tablet, usual, vote, type Person, type VoteSaid } from './path-check.fixture.js'
import type { LogSigners, ShownEntry, ShownStep } from './signers.js'
import { pathsOf, wordValues, type SourceRule, type WordStart } from './shown.js'

/** A log whose genesis says who signs, so its id covers them. */
export function source(...on: readonly (readonly [Person, number])[]) {
  const at = logSigners([['roots', usual(...on)]]), { step: _step, former: _former, ...now } = at.signers
  const genesis: GenesisParts = { seed: fill(0x31), parts: GENESIS_PARTS.map(name => [name, name === 'start' ? hexToBytes(firstListsHash(listHashes(now, at.lists))) : name === 'settings' ? 0 : null]) }
  const log = genesisId(genesis), first: WordStart = { genesis: showGenesisPart(genesis, 'start')! }
  return { log, domain: 'app', of: [log, 'app'] as SourceOf, from: { ...at, log: bytesToHex(log) } as LogSigners, first }
}
export type Source = ReturnType<typeof source>
export const inDomain = (of: Source, domain: string): Source => ({ ...of, domain, of: [of.log, domain] })
export const src = source([phone, 1], [laptop, 1], [service, 1]), other = source([phone, 1], [laptop, 1], [service, 2])

export const STATE = { notes: { ann: 'hello' }, out: { bank: { id1: { amount: 5 }, id2: { amount: 7, ends: F + 100 }, id3: { ends: 'soon' } } } }
let tree: Tree | undefined
export const stateTree = (): Tree => tree ??= Tree.of(STATE)

export const ROW = ['out', 'bank', 'id1'], TAKER = ['topic', 'payments']
export interface Said { readonly by?: readonly Person[]; readonly from?: WordStart; readonly at?: LogSigners; readonly steps?: readonly ShownStep[]; readonly under?: LogSigners; readonly vote?: VoteSaid; readonly rows?: ShownRows['rows']; readonly over?: Tree }
export const votes = (log: Uint8Array, by: readonly Person[], said: VoteSaid): ShownEntry[] => by.map(p => vote(p, { log, ...said }))
/** Rows of `log` with the word for their root. */
export function show(of: ShownRows['of'], log: Source, { by = [phone, service], from = log.first, at = log.from, steps = [], under = at, vote: said, rows = [{ path: ['notes', 'ann'], taker: null }], over = stateTree() }: Said = {}): ShownRows {
  const { number, hash } = under.signers.step
  const proof = rows.length === 0 ? new Uint8Array() : over.record(t => { for (const path of pathsOf(rows)) t.get(path) }, { neighbours: true })
  return { of, root: said?.over ?? over.root, word: wordValues(from, at, log.domain, steps, votes(log.log, by, { domain: `votes/${log.domain}`, over: over.root, step: { number, hash }, ...said })), rows, proof }
}
export const RULE: SourceRule = { of: [src.from.log, 'app'], at: [['notes'], ['out', 'bank']], need: null, who: null, sample: null, old: 1000, age: null, stronger: 'follow', from: null }
/** A root of its own for each `n`. */
export const at = (n: number, more: VoteSaid = {}): Said => ({ rows: [], vote: { over: fill(n), through: F + n, authority: A + n, ...more } })

/** The laptop goes, the tablet comes; then the phone goes. */
export const SWAP: readonly SignerChange[] = [{ remove: [laptop.id] }, { admit: tablet.id, lists: { roots: 1 } }], KINDS = { [tablet.id]: 'device' } as const
export const AGAIN: readonly SignerChange[] = [{ remove: [phone.id] }]
export const after = (before: LogSigners, changes: readonly SignerChange[], now: LogSigners): WordStart => ({ number: now.signers.step.number, before: before.signers.step.hash, changes: signerChangesHash(changes) })

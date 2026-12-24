/** What came of an entry, for somebody who has nothing of the log (docs/SHOWN.md §2): the proof of a path into a domain's history. Loaded with the first rows that are shown. */
import { equalBytes, hexToBytes } from '@chronolog/canonical'
import { encodeKernelCbor, type FoldedEntry } from '@chronolog/kernel'
import type { Path, Tree } from '@chronolog/state-tree'
import { checkAll } from '@chronolog/state-tree/check'
import { HISTORY, inHistory } from '@chronolog/state-tree/shown'
import { type HistoryEnd, historyLength, outcomeRoot, outcomeTree, withItems } from './domain-history.js'
import type { StateRef } from './domain-tree.js'
import type { DomainStates } from './log-session-states.js'
import type { SettledOutcomes } from './past-reads.js'

/** The history of a signed state, as far as somebody has its entries: `entries` follow what `from` ends with (null: there was nothing before them) and come to `list`. */
export interface HistoryThere { readonly list: Uint8Array; readonly from: HistoryEnd | null; readonly entries: readonly FoldedEntry[] }

export const rowMissing = (): Error => Object.assign(new Error('SHOW_ROW_MISSING: what is to be shown does not stand in this state'), { code: 'SHOW_ROW_MISSING' })

/** The end of the history in a state, or null where no entry was folded yet. */
const endIn = (states: Pick<DomainStates, 'reading'>, domain: string, state: StateRef): Promise<HistoryEnd | null> => states.reading(domain, state, async tree => {
  const root = hexToBytes(state.root), paths = [HISTORY, ['history', 'edge']], [list, edge] = checkAll(root, paths, await tree.prove(state, paths, { neighbours: true }))
  return list?.found === 'value' && edge?.found === 'value' ? { list: list.value as Uint8Array, edge: edge.value as Uint8Array } : null
}, true)

/** The history of the state `at`, out of what came of the entries that are final here: there may be more of them by now. Null where this device lacks some. */
export async function historyAt(states: Pick<DomainStates, 'reading'>, domain: string, at: StateRef, settled: SettledOutcomes): Promise<HistoryThere | null> {
  const [end, from] = await Promise.all([endIn(states, domain, at), settled.base === null ? null : endIn(states, domain, settled.base)])
  if (end === null) return null
  const count = historyLength(end) - (from === null ? 0 : historyLength(from))
  return count < 0 || count > settled.entries.length ? null : { list: end.list, from, entries: settled.entries.slice(0, count) }
}

/** The path of `id`'s item, or null where it isn't among the entries at hand. */
export function itemPath({ from, entries }: HistoryThere, id: string): Path | null {
  const at = entries.findIndex(entry => entry.id === id)
  return at < 0 ? null : [...HISTORY, at + (from === null ? 0 : historyLength(from))]
}

const looked = (tree: Tree, paths: readonly Path[]): Uint8Array => tree.record(at => {
  for (const path of paths) if (at.get(path).found === 'missing') throw new Error('SHOW_HISTORY: this device no longer has what came before')
}, { neighbours: true })

/**
 * The proof of what stands at `paths`, some of which may lead into the history (`answersAt` in `@chronolog/state-tree/shown` checks it). `under` gives the one under
 * the state's own root. `history`: null where that state has none.
 */
export async function proveThrough(paths: readonly Path[], under: (paths: readonly Path[]) => Promise<Uint8Array>, history: HistoryThere | null): Promise<Uint8Array> {
  const into = paths.filter(inHistory), proofs = [await under(paths.map(path => inHistory(path) ? HISTORY : path))]
  if (into.length === 0) return proofs[0]!
  if (history !== null) {
    const { list, from, entries } = history, first = from === null ? 0 : historyLength(from), deeper = into.filter(path => path.length > HISTORY.length + 1)
    proofs.push(withItems(from, entries.map(outcomeRoot), tree => {
      // Something was withdrawn since: what is folded here now is not what they signed
      if (!equalBytes(tree.root, list)) throw rowMissing()
      return looked(tree, into.map(path => [path[2]!]))
    }))
    for (const n of new Set(deeper.map(path => path[2]))) {
      const entry = typeof n === 'number' ? entries[n - first] : undefined
      if (entry === undefined) continue
      const tree = outcomeTree(entry)
      try { proofs.push(looked(tree, deeper.flatMap(path => path[2] === n ? [path.slice(3)] : []))) } finally { tree.release() }
    }
  }
  return encodeKernelCbor(proofs)
}

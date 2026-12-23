/** For tests: what a checkpoint says, read from the parts that came along with it, and one that says something else. */
import { decodeCasNode, encodeCasNode, hashCasNode } from '@chronolog/records'
import { TopicPage, type DomainRows } from '@chronolog/kernel'
import { DomainTree, type StateKey, type StateNode } from './domain-tree.js'
import type { LogCheckpointBundle } from './log-session-checkpoint-format.js'

type Bundle = Pick<LogCheckpointBundle, 'base' | 'first'>

const treeOf = (bundle: Bundle, key?: StateKey): DomainTree => {
  const nodes = new Map(bundle.first.map((encoded): [string, StateNode] => { const hash = hashCasNode(encoded); return [hash, { hash, ...decodeCasNode(encoded) }] }))
  const read = async (hashes: readonly string[]) => hashes.map(hash => { const node = nodes.get(hash); if (node === undefined) throw new Error(`a part did not come along: ${hash}`); return node })
  return new DomainTree(key, { all: read, here: read, bad: () => undefined })
}

/** All rows of the state. */
export async function rowsIn(bundle: Bundle, key?: StateKey): Promise<DomainRows> {
  const { rows } = await treeOf(bundle, key).open(bundle.base.state!)
  for (const topic of rows.states.keys()) for (const page of [rows.states.raw(topic), rows.results.get(topic)]) if (page instanceof TopicPage) await page.hydrate()
  return rows
}

/** The same checkpoint with `topic` in another state. */
export async function lyingAbout<B extends Bundle>(bundle: B, topic: string, value: unknown): Promise<B> {
  const rows = await rowsIn(bundle), states = rows.states.snapshot()
  states.set(topic, value)
  const { log } = await treeOf(bundle).open(bundle.base.state!)
  const { ref, nodes } = new DomainTree().save({ ...rows, states }, log ?? undefined)
  return { ...bundle, base: { ...bundle.base, state: ref, stateRoot: ref.root }, first: nodes.map(node => encodeCasNode(node.bytes, node.links)).reverse() }
}

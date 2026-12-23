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

/** The checkpoint of `base` by whoever has `key`, whether they are asked to sign roots or tell the truth, or neither. */
export async function saidBy(key: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }, base: LogCheckpointBase, { under = NO_STEP, atMs = base.cut.throughMs + 1 }: { readonly under?: StepName; readonly atMs?: number } = {}): Promise<LogCheckpoint> {
  const { domain, throughMs, before, cut, stateRoot } = base
  const parts: EntryPart[] = [['after', null], ...voteParts({ under, root: { through: cut.throughMs, authority: cut.authorityMs, root: hexToBytes(stateRoot) } })]
  const { entry } = await signVote({ head: { log: hexToBytes(base.logId), domain: votesDomain(domain), by: authorId('ml-dsa-65', key.publicKey), at: atMs }, parts, key })
  return { domain, throughMs, before, votes: [showRoot({ entry, sealing: null }, key.publicKey)] }
}

/** `bundle` of the authority with other registers, and the root they come to. */
export function otherAuthority(bundle: LogCheckpointBundle, change: Partial<AuthorityRegistersRecord>): LogCheckpointBundle {
  const { base } = bundle, registers = { ...base.authority!.registers, ...change }
  return { ...bundle, base: { ...base, stateRoot: authorityRoot(AuthorityRegisters.fromRecord(registers)), authority: { ...base.authority!, registers } } }
}

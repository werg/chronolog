/**
 * The nodes of batch programs' topics (docs/BATCH_PROGRAMS.md), on one device and for one domain.
 *
 * Most states that a fold makes are gone before anybody keeps them. So new nodes stay in memory, held by the states that need them, and go with those. They are
 * written when the domain's state that names them is (`save`), the lower ones first. What was written lies with the parts of the domain's state (kept-parts.ts).
 * It is thrown away there once no record names it and no state here needs it (`needed`).
 */
import { bytesToHex } from '@chronolog/canonical'
import type { TreeState } from '@chronolog/kernel'
import type { StatePart } from '@chronolog/materializer'
import type { BatchNode, BatchState } from '@chronolog/materializer/batch-program'
import type { CasNode } from '@chronolog/records'

/** A part of a state as content, to be kept under its hash. */
export interface StateNode extends CasNode { readonly hash: string }

/** A new node that nobody has written yet. */
interface NewNode {
  readonly node: StateNode
  /** Those of its links that are new too, until it is written. */
  below: readonly NewNode[]
  written: boolean
}
/** Where this device finds a state. */
interface Top extends StatePart { made: NewNode | undefined }

/** So many bytes of nodes that were read or written stay at hand. */
const AT_HAND_BYTES = 8 * 1024 * 1024

export class TopicNodes {
  /** New nodes by hash, as long as a state needs them. */
  readonly #made = new Map<string, WeakRef<NewNode>>()
  /** The states there are, by root: one object for each. */
  readonly #states = new Map<string, WeakRef<TreeState>>()
  readonly #gone = new FinalizationRegistry<() => void>(forget => { forget() })
  readonly #atHand = new Map<string, CasNode>()
  #bytes = 0

  /** A state that lies in the store. */
  at(root: Uint8Array, top: StatePart): TreeState { return this.#state(root, top, undefined) }

  /** The states a program made, with the nodes that came with them. */
  made(nodes: readonly BatchNode[]): (state: BatchState) => TreeState {
    const all = new Map<string, NewNode>()
    const find = (hash: string): NewNode | undefined => all.get(hash) ?? this.#new(hash)
    for (const { bytes, links, prepared: { hash } } of nodes) {
      if (all.has(hash)) continue
      const made = this.#new(hash) ?? { node: { bytes, links, hash }, below: links.flatMap(link => find(link) ?? []), written: false }
      all.set(hash, made)
      if (this.#made.get(hash)?.deref() === made) continue
      const ref = new WeakRef(made)
      this.#made.set(hash, ref)
      this.#gone.register(made, () => { if (this.#made.get(hash) === ref) this.#made.delete(hash) })
    }
    return ({ root, top }) => this.#state(root, top, find(top.hash))
  }

  #new(hash: string): NewNode | undefined {
    const made = this.#made.get(hash)?.deref()
    return made?.written === false ? made : undefined
  }

  #state(root: Uint8Array, { hash, level, near }: StatePart, made: NewNode | undefined): TreeState {
    const name = bytesToHex(root), held = this.#states.get(name)?.deref(), top: Top = { hash, level, near, made }
    if (held !== undefined) {
      // Made once more: the parts it was found by may be damaged or gone
      if (made !== undefined) Object.assign(held.top as Top, top)
      return held
    }
    const state: TreeState = { root, top }, ref = new WeakRef(state)
    this.#states.set(name, ref)
    this.#gone.register(state, () => { if (this.#states.get(name) === ref) this.#states.delete(name) })
    return state
  }

  /** The node with this hash, if it is in memory. */
  node(hash: string): CasNode | undefined {
    const made = this.#new(hash)
    if (made !== undefined) return made.node
    const node = this.#atHand.get(hash)
    // Used last, so it goes last
    if (node !== undefined) { this.#atHand.delete(hash); this.#atHand.set(hash, node) }
    return node
  }

  /** `node` was read from the store. */
  read(hash: string, node: CasNode): void {
    if (this.#atHand.has(hash)) return
    this.#atHand.set(hash, node)
    this.#bytes += node.bytes.length
    for (const [old, { bytes }] of this.#atHand) {
      if (this.#bytes <= AT_HAND_BYTES) break
      this.#atHand.delete(old)
      this.#bytes -= bytes.length
    }
  }
  /** The node with this hash is not what it should be. */
  bad(hash: string): void {
    this.#bytes -= this.#atHand.get(hash)?.bytes.length ?? 0
    this.#atHand.delete(hash)
  }

  /** Where the state with this root lies, and what has to be written for it now. */
  save(root: Uint8Array): { readonly part: StatePart; readonly nodes: readonly StateNode[] } {
    const state = this.#states.get(bytesToHex(root))?.deref()
    if (state === undefined) throw new Error(`TOPIC_STATE_UNKNOWN: ${bytesToHex(root)}`)
    const top = state.top as Top, nodes: StateNode[] = []
    const write = (made: NewNode): void => {
      if (made.written) return
      made.below.forEach(write)
      nodes.push(made.node)
      made.written = true
      made.below = []
      this.#made.delete(made.node.hash)
      this.read(made.node.hash, made.node)
    }
    if (top.made !== undefined) write(top.made)
    top.made = undefined
    return { part: { hash: top.hash, level: top.level, near: top.near }, nodes }
  }

  /** The hashes in the store that the states here still lead to. */
  needed(): readonly string[] {
    const out = new Set<string>(), seen = new Set<NewNode>()
    const look = (made: NewNode): void => {
      if (seen.has(made)) return
      seen.add(made)
      const below = new Map(made.below.filter(b => !b.written).map(b => [b.node.hash, b]))
      for (const link of made.node.links) { const next = below.get(link); if (next === undefined) out.add(link); else look(next) }
    }
    for (const ref of this.#states.values()) {
      const top = ref.deref()?.top as Top | undefined
      if (top?.made?.written === false) look(top.made)
      else if (top !== undefined) out.add(top.hash)
    }
    return [...out]
  }
}

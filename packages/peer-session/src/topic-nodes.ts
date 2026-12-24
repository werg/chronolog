/**
 * The nodes of batch programs' topics (docs/BATCH_PROGRAMS.md), on one device and for one domain.
 *
 * Most states that a fold makes are gone before anybody keeps them. So new nodes stay in memory, held by the states that need them, and go with those. They are
 * written when the domain's state that names them is (`save`), the lower ones first. What was written lies with the parts of the domain's state (kept-parts.ts).
 * It is thrown away there once no record names it and no state here needs it (`needed`).
 *
 * **In a private domain** a node is written sealed, with the group's key of when it was made: the store gets another node than the program, under another hash.
 * It leads to the sealed ones below it. Content that a node names lies where its readers find it, and the node says which is which, for them alone.
 */
import { bytesToHex, concatBytes, hexToBytes } from '@chronolog/canonical'
import { throwHostFault } from '@chronolog/crypto'
import type { TreeState } from '@chronolog/kernel'
import { decodeStateNode, encodeStateNode, type StatePart } from '@chronolog/materializer/state-node'
import type { BatchNode, BatchState } from '@chronolog/materializer/batch-program'
import type { CasNode } from '@chronolog/records'
import type { StateKey } from './domain-tree.js'
import { openBody, sealBody, sealedEpoch } from './log-sealed-content.js'

/** A part of a state as content, to be kept under its hash. */
export interface StateNode extends CasNode { readonly hash: string }

/** A new node that nobody has written yet. */
interface NewNode {
  readonly node: StateNode
  /** Of the key to seal it with, in a private domain. */
  readonly epoch: number | undefined
  /** Those of its links that are new too, until it is written. */
  below: readonly NewNode[]
  written: boolean
}
/** Where this device finds a state. */
interface Top extends StatePart { made: NewNode | undefined }

/** So many bytes of nodes that were read or written stay at hand. */
const AT_HAND_BYTES = 8 * 1024 * 1024
/** Before a sealed node's own bytes: how many contents it names (2, the lower byte first), and for each its number among those in the clear (1) and its hash (32). */
const NAMES = 2, NAME = 33

export class TopicNodes {
  /** New nodes by hash, as long as a state needs them. */
  readonly #made = new Map<string, WeakRef<NewNode>>()
  /** The states there are, by root: one object for each. */
  readonly #states = new Map<string, WeakRef<TreeState>>()
  readonly #gone = new FinalizationRegistry<() => void>(forget => { forget() })
  /** By their place in the store. */
  readonly #atHand = new Map<string, CasNode>()
  #bytes = 0
  readonly #keyOf: ((epoch: number) => StateKey) | undefined
  /** Where the store has what a private domain knows by another hash: nodes that were made here, and content that nodes name. */
  readonly #places = new Map<string, { readonly at: string }>()

  /** `keyOf`: for a private domain. It throws for a key that this device lacks. */
  constructor(keyOf?: (epoch: number) => StateKey) { this.#keyOf = keyOf }

  /** A state that lies in the store. */
  at(root: Uint8Array, top: StatePart): TreeState { return this.#state(root, top, undefined) }

  /** The states a program made, with the nodes that came with them; in a private domain, under the key of this epoch. */
  made(nodes: readonly BatchNode[], epoch?: number): (state: BatchState) => TreeState {
    const all = new Map<string, NewNode>()
    const find = (hash: string): NewNode | undefined => all.get(hash) ?? this.#new(hash)
    for (const { bytes, links, prepared: { hash } } of nodes) {
      if (all.has(hash)) continue
      const made = this.#new(hash) ?? { node: { bytes, links, hash }, epoch, below: links.flatMap(link => find(link) ?? []), written: false }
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
    const at = this.#place(hash), node = this.#atHand.get(at)
    // Used last, so it goes last
    if (node !== undefined) { this.#atHand.delete(at); this.#atHand.set(at, node) }
    return node
  }

  #place(hash: string): string { return this.#places.get(hash)?.at ?? hash }
  /** Where content lies that a private state names. */
  placeOf(hash: string): string | undefined { return this.#places.get(hash)?.at }
  tell(places: Iterable<readonly [string, string]>): void { for (const [hash, at] of places) this.#places.set(hash, { at }) }

  /** The nodes with these hashes, which `from` reads from the store. */
  async read(hashes: readonly string[], from: (places: readonly string[]) => Promise<readonly CasNode[]>): Promise<readonly CasNode[]> {
    const places = hashes.map(hash => this.#place(hash)), nodes = await from(places)
    return nodes.map((stored, i) => {
      const node = this.#open(stored)
      this.#keep(places[i]!, node)
      return node
    })
  }
  #open(stored: CasNode): CasNode {
    if (this.#keyOf === undefined) return stored
    const part = decodeStateNode(stored), damaged = new Error('TOPIC_PART_SEALED: not a part of a private state')
    if (part === null) throw damaged
    const key = this.#keyOf(sealedEpoch(part.bytes))
    let body: Uint8Array
    try { body = openBody(key, part.bytes) } catch (error) { throwHostFault(error); throw damaged }
    const from = NAMES + NAME * ((body[0] ?? 0) + 256 * (body[1] ?? 0)), content: string[] = []
    for (let i = NAMES; i < from; i += NAME) {
      const at = part.content[body[i] ?? 256], hash = bytesToHex(body.subarray(i + 1, i + NAME))
      if (at === undefined || hash.length !== 64) throw damaged
      this.#places.set(hash, { at })
      content.push(hash)
    }
    return encodeStateNode({ bytes: body.subarray(from), links: part.links, content })
  }

  /** What the store gets for a new node, and where it lies from then on. */
  #sealed({ node, epoch }: NewNode): StateNode {
    if (this.#keyOf === undefined) return node
    const part = decodeStateNode(node)!, names = part.content, content = [...new Set(names.map(hash => this.#place(hash)))].sort()
    const said = names.map(hash => concatBytes(Uint8Array.of(content.indexOf(this.#place(hash))), hexToBytes(hash)))
    const bytes = sealBody(this.#keyOf(epoch!), concatBytes(Uint8Array.of(names.length & 255, names.length >> 8), ...said, part.bytes))
    const { prepared: { hash }, ...sealed } = encodeStateNode({ bytes, links: part.links.map(link => ({ ...link, hash: this.#place(link.hash) })), content })
    this.#places.set(node.hash, { at: hash })
    return { ...sealed, hash }
  }

  #keep(hash: string, node: CasNode): void {
    if (this.#atHand.has(hash)) return
    this.#atHand.set(hash, node)
    this.#bytes += node.bytes.length
    for (const [old, { bytes }] of this.#atHand) {
      if (this.#bytes <= AT_HAND_BYTES) break
      this.#atHand.delete(old)
      this.#bytes -= bytes.length
    }
  }
  /** The node with this hash is not what it should be. The answer is where it lies. */
  bad(hash: string): string {
    const at = this.#place(hash)
    this.#bytes -= this.#atHand.get(at)?.bytes.length ?? 0
    this.#atHand.delete(at)
    return at
  }

  #top(root: Uint8Array): Top {
    const state = this.#states.get(bytesToHex(root))?.deref()
    if (state === undefined) throw new Error(`TOPIC_STATE_UNKNOWN: ${bytesToHex(root)}`)
    return state.top as Top
  }

  /** The content that new nodes of a private state name, as far as nobody said where it lies (`tell`). Before that there is no `save`. */
  lacking(root: Uint8Array): readonly string[] {
    const out = new Set<string>(), seen = new Set<NewNode>()
    const look = (made: NewNode): void => {
      if (made.written || seen.has(made)) return
      seen.add(made)
      for (const hash of decodeStateNode(made.node)!.content) if (!this.#places.has(hash)) out.add(hash)
      made.below.forEach(look)
    }
    const { made } = this.#top(root)
    if (this.#keyOf !== undefined && made !== undefined) look(made)
    return [...out]
  }

  /** Where the state with this root lies, and what has to be written for it now. */
  save(root: Uint8Array): { readonly part: StatePart; readonly nodes: readonly StateNode[] } {
    const top = this.#top(root), nodes: StateNode[] = []
    const write = (made: NewNode): void => {
      if (made.written) return
      made.below.forEach(write)
      const stored = this.#sealed(made)
      nodes.push(stored)
      made.written = true
      made.below = []
      this.#made.delete(made.node.hash)
      this.#keep(stored.hash, made.node)
    }
    if (top.made !== undefined) write(top.made)
    top.made = undefined
    return { part: { hash: this.#place(top.hash), level: top.level, near: top.near }, nodes }
  }

  /** The hashes in the store that the states here still lead to. */
  needed(): readonly string[] {
    const out = new Set<string>(), seen = new Set<NewNode>()
    const look = (made: NewNode): void => {
      if (seen.has(made)) return
      seen.add(made)
      const below = new Map(made.below.filter(b => !b.written).map(b => [b.node.hash, b]))
      for (const link of made.node.links) { const next = below.get(link); if (next === undefined) out.add(this.#place(link)); else look(next) }
    }
    for (const ref of this.#states.values()) {
      const top = ref.deref()?.top as Top | undefined
      if (top?.made?.written === false) look(top.made)
      else if (top !== undefined) out.add(this.#place(top.hash))
    }
    return [...out]
  }

  /** From here on the store has nothing but what the answer is told: the places of anything else are forgotten, but for those told again since. */
  onlyKept(): (kept: ReadonlySet<string>) => void {
    const before = [...this.#places].filter(([hash, { at }]) => at !== hash)
    return kept => { for (const [hash, place] of before) if (!kept.has(place.at) && this.#places.get(hash) === place) this.#places.delete(hash) }
  }
}

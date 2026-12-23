/** The states of a session's domains as trees (domain-tree.ts), where their parts are kept (kept-parts.ts), and how the keys of private ones are found. */
import type { DomainRows, SharedMap } from '@chronolog/kernel'
import { MemoryBytesStore, type CasNode } from '@chronolog/records'
import { ContentPlaceMissing, DomainTree, stateKeyOf, type StateKey, type StateNode, type StateRef } from './domain-tree.js'
import { KeptParts } from './kept-parts.js'
import { TopicNodes } from './topic-nodes.js'

export interface DomainStatesAccess {
  logId(): string
  /** Where the device keeps this domain's parts; none for a session without a store. */
  keptParts(domain: string): KeptParts | undefined
  /** The epoch of the group that reads `domain`, by the authority as of a time; null for a public one. */
  epochAt(domain: string, atMs: number): number | null
  /** The group's key of this epoch, if it is here. */
  epochKey(domain: string, epoch: number): Uint8Array | undefined
  /** Parts from the service or a linked device, checked against their hashes. It throws when one is not to be had. */
  fetchNodes(hashes: readonly string[]): Promise<readonly CasNode[]>
  /** Where the readers of a private domain find this content: each hash with its place, and the sealed copies made for it. `known`: where others are already. */
  placeContent(key: StateKey, hashes: readonly string[], known: (hash: string) => string | undefined): Promise<{ readonly places: ReadonlyMap<string, string>; readonly nodes: readonly StateNode[] }>
}

const PUBLIC = -1

export class DomainStates {
  readonly #at: DomainStatesAccess
  /** By domain and by the epoch of the key. A private state is written anew under each key: its root says nothing of the keys before. */
  readonly #trees = new Map<string, Map<number, DomainTree>>()
  readonly #memory = new Map<string, KeptParts>()
  readonly #topics = new Map<string, TopicNodes>()

  constructor(access: DomainStatesAccess) { this.#at = access }

  parts(domain: string): KeptParts {
    const kept = this.#at.keptParts(domain) ?? this.#memory.get(domain)
    if (kept !== undefined) return kept
    let last = Promise.resolve()
    const parts = new KeptParts(new MemoryBytesStore(), this.#at.logId(), domain, { write: op => { last = last.then(op) }, written: () => last })
    this.#memory.set(domain, parts)
    return parts
  }

  /** The parts with these hashes, from here or from elsewhere. */
  async nodes(domain: string, hashes: readonly string[]): Promise<readonly CasNode[]> {
    const parts = this.parts(domain), here = await parts.read(hashes)
    const lacking = [...new Set(hashes.filter((_, i) => here[i] === null))]
    if (lacking.length === 0) return here as readonly CasNode[]
    const fetched = new Map((await this.#at.fetchNodes(lacking)).map((node, i) => [lacking[i]!, node]))
    parts.put([...fetched].map(([hash, node]) => ({ ...node, hash })))
    return hashes.map((hash, i) => here[i] ?? fetched.get(hash)!)
  }

  /** The nodes of batch programs' topics in `domain`. One for all its trees: a fold's states outlive a tree that is forgotten. */
  topics(domain: string): TopicNodes {
    let topics = this.#topics.get(domain)
    if (topics === undefined) this.#topics.set(domain, topics = new TopicNodes())
    return topics
  }

  /** The keys of a private domain's state of one epoch. */
  key(domain: string, epoch: number): StateKey {
    const key = this.#at.epochKey(domain, epoch)
    if (key === undefined) throw new Error(`STATE_KEY_MISSING: ${domain} at epoch ${epoch}`)
    return stateKeyOf(key, epoch, this.#at.logId(), domain)
  }

  #tree(domain: string, epoch: number): DomainTree {
    let trees = this.#trees.get(domain)
    if (trees === undefined) this.#trees.set(domain, trees = new Map<number, DomainTree>())
    let tree = trees.get(epoch)
    if (tree === undefined) {
      tree = new DomainTree(epoch === PUBLIC ? undefined : this.key(domain, epoch), { all: hashes => this.nodes(domain, hashes), here: hashes => this.parts(domain).read(hashes), bad: hash => { this.parts(domain).bad(hash) } }, this.topics(domain))
      trees.set(epoch, tree)
      // The final state may still stand under the key before, and the one shown under this
      for (const old of [...trees.keys()].filter(e => e !== epoch).sort((a, b) => a - b).slice(0, -1)) { trees.get(old)!.close(); trees.delete(old) }
    }
    return tree
  }

  /** The epoch whose key writes a state as of `atMs`. A device that does not hold the key reads nothing of the domain: what it has is as good as public to it. */
  #epoch(domain: string, atMs: number): number {
    const epoch = this.#at.epochAt(domain, atMs)
    return epoch === null || this.#at.epochKey(domain, epoch) === undefined ? PUBLIC : epoch
  }

  /** The tree for `rows`. A new key asks for all of the state: while a device cannot load all of it, it goes on under the key before, and has no root to sign. */
  #for(domain: string, rows: DomainRows, atMs: number): DomainTree {
    const epoch = this.#epoch(domain, atMs), trees = this.#trees.get(domain)
    return this.#tree(domain, trees === undefined || trees.has(epoch) || DomainTree.whole(rows) ? epoch : Math.max(...trees.keys()))
  }

  root(domain: string, rows: DomainRows, atMs: number): Uint8Array { return this.#for(domain, rows, atMs).root(rows) }
  topicRoots(domain: string, rows: DomainRows, atMs: number): SharedMap<string> { return this.#for(domain, rows, atMs).topicRoots(rows) }
  /** Loads what is on this device of a state that was opened here. */
  loadHere(domain: string, ref: StateRef, rows: DomainRows): Promise<void> { return this.#tree(domain, ref.epoch ?? PUBLIC).loadHere(rows) }
  open(domain: string, ref: StateRef): Promise<DomainRows> { return this.#tree(domain, ref.epoch ?? PUBLIC).open(ref) }

  /** The state `ref` in a tree of its own, which tells of every part it reads. Whoever asked closes it. */
  alone(domain: string, ref: StateRef, read: (hash: string) => void, proofs = false): DomainTree {
    const nodes = (hashes: readonly string[]) => { hashes.forEach(read); return this.nodes(domain, hashes) }
    return new DomainTree(ref.epoch === undefined ? undefined : this.key(domain, ref.epoch), { all: nodes, here: hashes => this.parts(domain).read(hashes), bad: hash => { this.parts(domain).bad(hash) } }, this.topics(domain), proofs)
  }

  /** Runs `read` on the state `ref`, in a tree that goes again after it. `proofs`: for `proveTopics`. */
  async reading<T>(domain: string, ref: StateRef, read: (tree: DomainTree) => Promise<T>, proofs = false): Promise<T> {
    const tree = this.alone(domain, ref, () => undefined, proofs)
    try { return await read(tree) } finally { tree.close() }
  }

  /** Whether the state as of `atMs` is still to be written under a new key. */
  anew(domain: string, atMs: number): boolean { return this.#trees.get(domain)?.has(this.#epoch(domain, atMs)) === false }

  /** Where the content `hash` lies sealed that a private state names, and the key it takes. Undefined for what is open for anyone, and for what no state here names. */
  sealedAt(hash: string): { readonly domain: string; readonly key: StateKey; readonly at: string } | undefined {
    for (const [domain, trees] of this.#trees) for (const tree of [...trees.values()].reverse()) {
      const at = tree.placeOf(hash)
      if (at !== undefined && at !== hash) return { domain, key: tree.key!, at }
    }
    return undefined
  }

  /** Like `save`, and seals before that what new content a private state names. */
  async saveWithContent(domain: string, rows: DomainRows, atMs: number): Promise<StateRef> {
    for (;;) {
      try { return this.save(domain, rows, atMs) } catch (error) { if (!(error instanceof ContentPlaceMissing)) throw error }
      await this.placeContent(domain)
    }
  }

  /** Seals the content that kept `save` from keeping a state of `domain`. */
  async placeContent(domain: string): Promise<void> {
    for (const tree of this.#trees.get(domain)?.values() ?? []) while (tree.owes) {
      try { tree.encodeOwed(); break } catch (error) {
        if (!(error instanceof ContentPlaceMissing)) throw error
        const { places, nodes } = await this.#at.placeContent(tree.key!, error.hashes, hash => tree.placeOf(hash))
        const lacking = error.hashes.find(hash => !places.has(hash))
        if (lacking !== undefined) throw new Error(`CONTENT_MISSING:${lacking}`, { cause: error })
        // With nothing in between: a copy that no part names yet is one to throw away (`sweep`)
        this.parts(domain).put(nodes)
        tree.tell(places)
      }
    }
  }

  /** Keeps `rows` and says where they lie. It throws `ContentPlaceMissing` where that takes `saveWithContent`. */
  save(domain: string, rows: DomainRows, atMs: number): StateRef {
    const { ref, nodes } = this.#for(domain, rows, atMs).save(rows)
    this.parts(domain).put(nodes)
    return ref
  }

  /** Throws away the parts that nobody names, if there are many (`KeptParts.due`): all but what lies under `tops` and what `more` names, with `final` among it. */
  sweep(domain: string, final: DomainRows, atMs: number, tops: readonly string[], more: () => Promise<readonly string[]>): void {
    const parts = this.parts(domain)
    if (!parts.due) return
    const trees = this.#trees.get(domain), epoch = this.#epoch(domain, atMs)
    // Parts that wait for their content are named by nobody yet
    if ([...trees?.values() ?? []].some(tree => tree.owes)) return
    if (trees?.has(epoch) === true) for (const old of [...trees.keys()]) if (old < epoch) { trees.get(old)!.close(); trees.delete(old) }
    const stayed = this.#for(domain, final, atMs).onlyKept(final)
    parts.keep(tops, async () => [...await more(), ...this.topics(domain).needed()], stayed)
  }

  forget(domain: string): void {
    for (const tree of this.#trees.get(domain)?.values() ?? []) tree.close()
    this.#trees.delete(domain)
  }

  close(): void { for (const domain of [...this.#trees.keys()]) this.forget(domain) }
}

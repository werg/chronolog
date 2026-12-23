/** The states of a session's domains as trees (domain-tree.ts), where their parts are kept (kept-parts.ts), and how the keys of private ones are found. */
import type { DomainRows } from '@chronolog/kernel'
import { MemoryBytesStore, type CasNode } from '@chronolog/records'
import { DomainTree, stateKeyOf, type StateKey, type StateRef } from './domain-tree.js'
import { KeptParts } from './kept-parts.js'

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
}

const PUBLIC = -1

export class DomainStates {
  readonly #at: DomainStatesAccess
  /** By domain and by the epoch of the key. A private state is written anew under each key: its root says nothing of the keys before. */
  readonly #trees = new Map<string, Map<number, DomainTree>>()
  readonly #memory = new Map<string, KeptParts>()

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
      tree = new DomainTree(epoch === PUBLIC ? undefined : this.key(domain, epoch), { all: hashes => this.nodes(domain, hashes), here: hashes => this.parts(domain).read(hashes), bad: hash => { this.parts(domain).bad(hash) } })
      trees.set(epoch, tree)
      // The final state may still stand under the key before, and the one shown under this
      for (const old of [...trees.keys()].sort((a, b) => a - b).slice(0, -2)) { trees.get(old)!.close(); trees.delete(old) }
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
  topicRoot(domain: string, rows: DomainRows, topic: string, atMs: number): string { return this.#for(domain, rows, atMs).topicRoot(rows, topic) }
  /** Loads what is on this device of a state that was opened here. */
  loadHere(domain: string, ref: StateRef, rows: DomainRows): Promise<void> { return this.#tree(domain, ref.epoch ?? PUBLIC).loadHere(rows) }
  open(domain: string, ref: StateRef): Promise<DomainRows> { return this.#tree(domain, ref.epoch ?? PUBLIC).open(ref) }

  /** The state `ref` in a tree of its own, which tells of every part it reads. Whoever asked closes it. */
  alone(domain: string, ref: StateRef, read: (hash: string) => void): DomainTree {
    const nodes = (hashes: readonly string[]) => { hashes.forEach(read); return this.nodes(domain, hashes) }
    return new DomainTree(ref.epoch === undefined ? undefined : this.key(domain, ref.epoch), { all: nodes, here: hashes => this.parts(domain).read(hashes), bad: hash => { this.parts(domain).bad(hash) } })
  }

  /** Whether the state as of `atMs` is still to be written under a new key. */
  anew(domain: string, atMs: number): boolean { return this.#trees.get(domain)?.has(this.#epoch(domain, atMs)) === false }

  /** Keeps `rows` and says where they lie. */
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
    if (trees?.has(epoch) === true) for (const old of [...trees.keys()]) if (old < epoch) { trees.get(old)!.close(); trees.delete(old) }
    const stayed = this.#for(domain, final, atMs).onlyKept(final)
    parts.keep(tops, more, stayed)
  }

  forget(domain: string): void {
    for (const tree of this.#trees.get(domain)?.values() ?? []) tree.close()
    this.#trees.delete(domain)
  }

  close(): void { for (const domain of [...this.#trees.keys()]) this.forget(domain) }
}

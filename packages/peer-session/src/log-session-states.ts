/** The states of a session's domains as trees (domain-tree.ts), where their parts are kept (kept-parts.ts), and how the keys of private ones are found. */
import { bytesToHex, templateOf } from '@chronolog/canonical'
import { FoldInterruptedError, TopicPage, type DomainFoldEngine, type DomainRows, type FactLabel, type LogEntry, type SharedMap } from '@chronolog/kernel'
import type { BatchKey } from '@chronolog/materializer/batch-program'
import { contentResourceHashes, MemoryBytesStore, sealedContentIds, type CasNode, type ContentAddressedStore } from '@chronolog/records'
import { Tree } from '@chronolog/state-tree'
import { ContentPlaceMissing, DomainTree, stateKeyOf, treeTopicPath, treeTopicSkeleton, type StateKey, type StateRef, type TopicStore } from './domain-tree.js'
import type { BindRegister } from './authority-registers.js'
import type { LogProgram } from './log-programs.js'
import type { LogRows } from './log-rows.js'
import type { DomainCut } from './log-session-types.js'
import { KeptParts } from './kept-parts.js'
import { ContentPlaces } from './log-sealed-content.js'
import type { ContentAnswer } from './log-service-runtime.js'
import type { Copies, PrivateContent } from './private-content.js'
import { publicNames, type PublicName } from './public-name.js'
import type { TopicNodes } from './topic-nodes.js'

/** Where the content is that states name. */
export interface ContentAccess {
  /** This device's store, if it has one. */
  cas(): ContentAddressedStore | undefined
  /** Whether the service gives this to anyone, as far as this device knows. */
  hostHolds(hash: string): boolean
  fetchContent(hashes: readonly string[]): Promise<unknown>
  /** All entries that this device has, by domain. */
  entries(): Iterable<readonly [string, ReadonlyMap<string, LogEntry>]>
  /** Under which label a domain's entries lie. */
  labelOf(domain: string): FactLabel | undefined
  /** What is bound, as the log says it: in a private domain with the names of the sealed copies. */
  bindings(): readonly BindRegister[]
  /** The states of the public domains, by topic. */
  openStates(): Iterable<ReadonlyMap<string, unknown>>
  /** Fetches nodes into `cas` that are called so in the clear, such as sealed copies: with `links` also all that they link (optionally capped to one bounded `maxBytes` closure RTT). */
  fetchOpen(cas: ContentAddressedStore, hashes: readonly string[], links: boolean, maxBytes?: number): Promise<unknown>
}

export interface DomainStatesAccess extends ContentAccess {
  logId(): string
  /** All domains of the log, as far as this device knows. */
  domains(): Iterable<string>
  /** Where the device keeps this domain's parts; none for a session without a store. */
  keptParts(domain: string): KeptParts | undefined
  /** The number of the epoch of the group that reads `domain`, by the authority as of a time; null for a public one. */
  epochAt(domain: string, atMs: number): number | null
  /** All epochs of the group that reads `domain`, by name, with their numbers, rising; null for a public one. */
  epochs(domain: string): ReadonlyMap<string, number> | null
  /** The group's key of this epoch, if it is here. */
  epochKey(domain: string, epoch: number): Uint8Array | undefined
  /** Parts from the service or a linked device, checked against their hashes. It throws when one is not to be had. */
  fetchNodes(hashes: readonly string[]): Promise<readonly CasNode[]>
}

const PUBLIC = -1
/** The keys of so many topics stay at hand. */
const TOPIC_KEYS_KEPT = 10_000

/** The keys of the topics of batch programs in a private domain, as one epoch has them. */
export interface TopicKeys {
  /** The epoch whose key it writes with. */
  readonly epoch: number
  /** The keys of a topic's place in the domain's state, of all epochs until then: what stands there may be from any of them. */
  readonly of: (topic: string) => readonly BatchKey[]
}

/** What `engine` holds, as a read view shows it. `program` finds a program by its hash. */
export function domainCut(states: DomainStates, engine: DomainFoldEngine, program: (hash: string) => LogProgram | undefined, atMs = Number.MAX_SAFE_INTEGER): DomainCut {
  const { domain, label } = engine, rows = engine.rows(), topicPrograms = engine.topicPrograms()
  return {
    label, topicPrograms, stateRoot: bytesToHex(states.root(domain, rows, atMs)), states: engine.topicStates(true),
    programOf: topic => {
      const hash = topicPrograms.get(topic) ?? topicPrograms.get(templateOf(topic, domain) ?? '')
      return hash === undefined ? undefined : program(hash)
    },
    topicRoots: states.topicRoots(domain, rows, atMs), foldHeads: engine.foldHeads(), results: engine.topicResults(),
  }
}

export class DomainStates {
  readonly #at: DomainStatesAccess
  /** By domain and by the epoch of the key. A private state is written anew under each key: its root says nothing of the keys before. */
  readonly #trees = new Map<string, Map<number, DomainTree>>()
  readonly #memory = new Map<string, KeptParts>()
  /** Each domain's last two states made for others (`saveWithContent`): who asked for one gives it out in a moment, and nobody else names it yet. */
  readonly #forOthers = new Map<string, readonly string[]>()
  readonly #topics = new Map<string, TopicStore>()
  #topicNodes: typeof TopicNodes | null = null
  readonly #keys = new Map<string, { readonly of: Uint8Array; readonly key: StateKey }>()
  readonly #topicKeys = new Map<string, { readonly all: readonly StateKey[]; readonly keys: TopicKeys; readonly tree: Tree }>()

  constructor(access: DomainStatesAccess) { this.#at = access }

  parts(domain: string): KeptParts {
    const kept = this.#at.keptParts(domain) ?? this.#memory.get(domain)
    if (kept !== undefined) return kept
    let last = Promise.resolve()
    const parts = new KeptParts(new MemoryBytesStore(), this.#at.logId(), domain, { write: op => { last = last.then(op) }, written: () => last })
    this.#memory.set(domain, parts)
    return parts
  }

  /** Those of the parts with these hashes that are on this device. A private domain's may also have come with a write, among the content that anyone may have. */
  async here(domain: string, hashes: readonly string[]): Promise<readonly (CasNode | null)[]> {
    const kept = await this.parts(domain).read(hashes), cas = this.#at.epochs(domain) === null ? undefined : this.#at.cas()
    if (cas === undefined || !kept.includes(null)) return kept
    const others = await cas.getMany(hashes.filter((_, i) => kept[i] === null), 'public')
    let at = 0
    return kept.map(node => node ?? others[at++]!)
  }

  /** The parts with these hashes, from here or from elsewhere. */
  async nodes(domain: string, hashes: readonly string[]): Promise<readonly CasNode[]> {
    const parts = this.parts(domain), here = await this.here(domain, hashes)
    const lacking = [...new Set(hashes.filter((_, i) => here[i] === null))]
    if (lacking.length === 0) return here as readonly CasNode[]
    const fetched = new Map((await this.#at.fetchNodes(lacking)).map((node, i) => [lacking[i]!, node]))
    parts.put([...fetched].map(([hash, node]) => ({ ...node, hash })))
    return hashes.map((hash, i) => here[i] ?? fetched.get(hash)!)
  }

  /** What all trees of `domain` share: a fold's states outlive a tree that is forgotten. */
  #shared(domain: string): TopicStore {
    let shared = this.#topics.get(domain)
    if (shared === undefined) {
      const isPublic = this.#at.epochs(domain) === null, places = new ContentPlaces(), made = () => this.#topicNodes
      let nodes: TopicNodes | null = null
      this.#topics.set(domain, shared = {
        places, ready: () => this.topicsReady(),
        get nodes() { const Nodes = made(); return nodes ??= Nodes && new Nodes(keys, places) },
      })
      const keys = isPublic ? undefined : { of: (epoch: number) => this.key(domain, epoch), named: (epoch: string) => this.keyNamed(domain, epoch) }
      // Whatever comes next needs it
      if (!isPublic) this.content().catch(() => { /* Whoever needs it asks again */ })
    }
    return shared
  }

  /** Loads what `topics` needs. Whoever runs batch programs waits for it first. */
  async topicsReady(): Promise<void> { this.#topicNodes ??= (await import('./topic-nodes.js')).TopicNodes }
  /** The nodes of batch programs' topics in `domain`. */
  topics(domain: string): TopicNodes {
    const { nodes } = this.#shared(domain)
    if (nodes === null) throw new Error('TOPIC_NODES_NOT_LOADED')
    return nodes
  }

  /** The keys of a private domain's state of one epoch. */
  key(domain: string, epoch: number): StateKey {
    const key = this.#at.epochKey(domain, epoch)
    if (key === undefined) throw new FoldInterruptedError({ reason: 'key-missing', detail: `STATE_KEY_MISSING: ${domain} at epoch ${epoch}` })
    const name = `${epoch} ${domain}`, held = this.#keys.get(name)
    if (held?.of === key) return held.key
    const made = stateKeyOf(key, epoch, this.#at.logId(), domain)
    this.#keys.set(name, { of: key, key: made })
    return made
  }

  /** The number of an epoch of the group that reads `domain`, if the log has started one of this name. */
  numberOf(domain: string, name: string): number | undefined { return this.#at.epochs(domain)?.get(name) }
  keyNamed(domain: string, name: string): StateKey {
    const epoch = this.numberOf(domain, name)
    if (epoch === undefined) throw new FoldInterruptedError({ reason: 'key-missing', detail: `STATE_KEY_MISSING: ${domain} has no epoch ${name}` })
    return this.key(domain, epoch)
  }

  /** The keys of a private domain's epochs until `epoch` that this device has. */
  #until(domain: string, epoch: number): readonly StateKey[] {
    return this.epochs(domain)!.filter(e => e <= epoch && this.#at.epochKey(domain, e) !== undefined).map(e => this.key(domain, e))
  }

  /** The epochs of a private domain, rising; null for a public one. */
  epochs(domain: string): readonly number[] | null { const epochs = this.#at.epochs(domain); return epochs && [...epochs.values()] }

  /** The epoch at this place of the log, or the first one if there was none yet; null for a public domain. It throws while a private one has none. */
  epochOf(domain: string, atMs: number): number | null {
    const epochs = this.epochs(domain)
    if (epochs === null) return null
    const epoch = this.#at.epochAt(domain, atMs) ?? epochs[0]
    if (epoch === undefined) throw new FoldInterruptedError({ reason: 'key-missing', detail: `STATE_KEY_MISSING: ${domain} has none yet` })
    return epoch
  }

  /** The keys for the topics of a domain's batch program (`BatchAccess.keys`). */
  topicKeys(domain: string, writes?: number): TopicKeys | null {
    const epochs = this.epochs(domain)
    if (epochs === null) return null
    const epoch = writes ?? epochs.findLast(e => this.#at.epochKey(domain, e) !== undefined) ?? 0
    this.key(domain, epoch)
    const all = this.#until(domain, epoch), name = `${epoch} ${domain}`, held = this.#topicKeys.get(name)
    if (held?.all.length === all.length && held.all.every((key, i) => key === all[i])) return held.keys
    const tree = Tree.of({ tree: {} }, all), made = new Map<string, readonly BatchKey[]>()
    const keys: TopicKeys = { epoch, of: topic => {
      let own = made.get(topic)
      if (own === undefined) {
        if (made.size >= TOPIC_KEYS_KEPT) made.delete(made.keys().next().value!)
        const skel = Tree.of(treeTopicSkeleton(topic), all)
        try { made.set(topic, own = skel.keysAt(treeTopicPath(topic)).map((key, i) => ({ number: all[i]!.epoch, ...key }))) } finally { skel.release() }
      }
      return own
    } }
    this.#topicKeys.set(name, { all, keys, tree })
    return keys
  }

  #tree(domain: string, epoch: number): DomainTree {
    let trees = this.#trees.get(domain)
    if (trees === undefined) this.#trees.set(domain, trees = new Map<number, DomainTree>())
    const key = epoch === PUBLIC ? undefined : this.key(domain, epoch)
    let tree = trees.get(epoch)
    // An epoch that came to be known later may stand before this one, and take its number
    if (tree !== undefined && tree.key !== key) { tree.close(); tree = undefined }
    if (tree === undefined) {
      tree = new DomainTree(key, { all: hashes => this.nodes(domain, hashes), here: hashes => this.parts(domain).read(hashes), bad: hash => { this.parts(domain).bad(hash) } }, this.#shared(domain))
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
  /** The root that somebody signs for `rows` and `log` as of `atMs`. Null where this device can't write it: it lacks the key, or not all of a state is here that a new key asks for. */
  signedRoot(domain: string, rows: DomainRows, atMs: number, log: LogRows): Uint8Array | null {
    const at = this.#at.epochAt(domain, atMs), tree = this.#for(domain, rows, atMs)
    if ((at !== null && this.#epoch(domain, atMs) !== at) || this.#trees.get(domain)?.get(at ?? PUBLIC) !== tree) return null
    return tree.root(rows, log)
  }
  topicRoots(domain: string, rows: DomainRows, atMs: number): SharedMap<string> { return this.#for(domain, rows, atMs).topicRoots(rows) }
  /** Loads what is on this device of a state that was opened here. */
  loadHere(domain: string, ref: StateRef, rows: DomainRows): Promise<void> { return this.#tree(domain, ref.epoch ?? PUBLIC).loadHere(rows) }
  open(domain: string, ref: StateRef): ReturnType<DomainTree['open']> { return this.#tree(domain, ref.epoch ?? PUBLIC).open(ref) }
  /** What the log goes by there. */
  log(domain: string, ref: StateRef): Promise<LogRows> { return this.#tree(domain, ref.epoch ?? PUBLIC).log(ref) }

  /** The state `ref` in a tree of its own, which tells of every part it reads. Whoever asked closes it. */
  alone(domain: string, ref: StateRef, read: (hash: string) => void, proofs = false): DomainTree {
    const nodes = (hashes: readonly string[]) => { hashes.forEach(read); return this.nodes(domain, hashes) }
    return new DomainTree(ref.epoch === undefined ? undefined : this.key(domain, ref.epoch), { all: nodes, here: hashes => this.parts(domain).read(hashes), bad: hash => { this.parts(domain).bad(hash) } }, this.#shared(domain), proofs && (ref.epoch === undefined ? [] : this.#until(domain, ref.epoch)))
  }

  /** Runs `read` on the state `ref`, in a tree that goes again after it. `proofs`: for `proveTopics`. */
  async reading<T>(domain: string, ref: StateRef, read: (tree: DomainTree) => Promise<T>, proofs = false): Promise<T> {
    const tree = this.alone(domain, ref, () => undefined, proofs)
    try { return await read(tree) } finally { tree.close() }
  }

  /** Whether the state as of `atMs` is still to be written under a new key. */
  anew(domain: string, atMs: number): boolean { return this.#trees.get(domain)?.has(this.#epoch(domain, atMs)) === false }

  /** By private domain, the last epoch that a fold came to. */
  readonly #reached = new Map<string, number>()
  /** Content that stood in a private domain's state when a new key came, and that this device never sealed. */
  readonly #older = new Map<string, { readonly epoch: number; readonly names: readonly string[] }[]>()

  /**
   * Before `rows` get what comes at `atMs`. What stands there when a new key comes gets its copies with the key before, as those have it who sealed it in time:
   * nobody sends it again because the key changed. What comes after is sealed with the new one alone.
   */
  comesTo(domain: string, atMs: number, rows: () => DomainRows): void {
    const epoch = this.#at.epochAt(domain, atMs), last = this.#reached.get(domain)
    if (epoch === null || last !== undefined && epoch <= last) return
    this.#reached.set(domain, epoch)
    if (last === undefined) return
    const { states } = rows()
    // What was loaded says where its content lies
    const values = [...states.keys()].map(topic => states.raw(topic)).filter(value => !(value instanceof TopicPage)), sealed = new Set(sealedContentIds(values)), places = this.places(domain)
    const names = contentResourceHashes(values).filter(name => !sealed.has(name) && places.sure(name) === undefined)
    if (names.length > 0) this.#older.set(domain, [...this.#older.get(domain) ?? [], { epoch: last, names }])
  }

  /** Seals what `comesTo` found, one caller after the other. */
  sealOlder(domain: string): Promise<void> {
    const run = (this.#sealing.get(domain) ?? Promise.resolve()).catch(() => undefined).then(() => this.#sealOlder(domain))
    this.#sealing.set(domain, run)
    return run
  }
  readonly #sealing = new Map<string, Promise<void>>()
  async #sealOlder(domain: string): Promise<void> {
    for (const older = this.#older.get(domain); older !== undefined && older.length > 0; older.shift()) {
      const { epoch, names } = older[0]!, cas = this.#at.cas(), own = await Promise.all(names.map(async hash => await cas?.getRaw(hash, 'private') ?? null))
      if (this.#at.epochKey(domain, epoch) === undefined) continue
      const { places, nodes } = await this.sealContent(domain, this.key(domain, epoch), names.filter((_, i) => own[i] !== null))
      this.parts(domain).put(nodes)
      this.places(domain).tell(places, nodes.map(node => node.hash))
    }
    this.#older.delete(domain)
  }

  /** Where the content of `domain` lies that its private states name, and all that lies below. */
  places(domain: string): ContentPlaces { return this.#shared(domain).places }

  /** Loaded with the first private domain. */
  content(): Promise<PrivateContent> {
    this.#contentLoaded ??= import('./private-content.js').then(({ PrivateContent }) => new PrivateContent(this, this.#at))
    this.#contentLoaded.catch(() => { this.#contentLoaded = null })
    return this.#contentLoaded
  }
  #contentLoaded: Promise<PrivateContent> | null = null
  privateDomains(): readonly string[] { return [...this.#at.domains()].filter(domain => this.#at.epochs(domain) !== null) }

  async sealContent(domain: string, key: StateKey, hashes: readonly string[]): Promise<Copies>
  /** Null if that takes copies of more than `most` bytes. */
  async sealContent(domain: string, key: StateKey, hashes: readonly string[], most: number): Promise<Copies | null>
  async sealContent(domain: string, key: StateKey, hashes: readonly string[], most = Infinity): Promise<Copies | null> { return (await this.content()).seal(domain, key, hashes, most) }
  async openClaimed(...asked: Parameters<PrivateContent['openClaimed']>): Promise<void> { return (await this.content()).openClaimed(...asked) }
  /** Opens into `cas` what of `hashes` lies sealed, with `links` also all that is below. The answer is what lies in the clear (`PrivateContent.open`). */
  async openInto(cas: ContentAddressedStore, hashes: readonly string[], links: boolean, maxBytes?: number): Promise<readonly string[]> {
    return this.privateDomains().length === 0 ? hashes : (await this.content()).open(cas, hashes, links, maxBytes)
  }

  /** Those of `hashes` that the service may be asked for (`PrivateContent.askable`). In a log without private domains all are. */
  async askable(hashes: readonly string[]): Promise<readonly PublicName[]> { return hashes.length === 0 || this.privateDomains().length === 0 ? publicNames(hashes) : (await this.content()).askable(hashes) }
  /** Of `hashes` those that the service may not hear of (`PrivateContent.fetchUnknown`). */
  async fetchUnknown(...asked: Parameters<PrivateContent['fetchUnknown']>): Promise<void> { return (await this.content()).fetchUnknown(...asked) }
  /** Asks for those of `hashes` that may be asked for. The others count as absent. */
  async askNamed(hashes: readonly string[], ask: (names: readonly PublicName[]) => Promise<ContentAnswer>): Promise<ContentAnswer> { return this.privateDomains().length === 0 ? ask(publicNames(hashes)) : (await this.content()).askNamed(hashes, ask) }
  /** Throws if a read of a public domain asks for what this device knows from a private one alone (`PrivateContent.refuseForeign`). */
  async refuseForeign(hashes: readonly string[]): Promise<void> { if (this.privateDomains().length > 0) await (await this.content()).refuseForeign(hashes) }
  /** The service gave nodes that name these. */
  async heard(names: readonly string[]): Promise<void> { if (names.length > 0 && this.privateDomains().length > 0) (await this.content()).hear(names) }

  /** Whether a private state, or what it leads to, says where this lies. */
  knows(hash: string): boolean { return [...this.#topics.values()].some(({ places }) => places.find(hash) !== undefined) }

  /** Like `save`, and seals before that what new content a private state names. */
  async saveWithContent(domain: string, rows: DomainRows, atMs: number, log: LogRows | null): Promise<StateRef> {
    for (;;) {
      try {
        const state = this.save(domain, rows, atMs, log)
        this.#forOthers.set(domain, [state.hash, ...(this.#forOthers.get(domain) ?? []).filter(hash => hash !== state.hash).slice(0, 1)])
        return state
      } catch (error) { if (!(error instanceof ContentPlaceMissing)) throw error }
      await this.placeContent(domain)
    }
  }

  /** Seals the content that kept `save` from keeping a state of `domain`. */
  async placeContent(domain: string): Promise<void> {
    await this.sealOlder(domain)
    for (const tree of this.#trees.get(domain)?.values() ?? []) while (tree.owes) {
      try { tree.encodeOwed(); break } catch (error) {
        if (!(error instanceof ContentPlaceMissing)) throw error
        const { places, nodes } = await this.sealContent(domain, tree.key!, error.hashes)
        const lacking = error.hashes.find(hash => !places.has(hash))
        if (lacking !== undefined) throw new Error(`CONTENT_MISSING:${lacking}`, { cause: error })
        // With nothing in between: a copy that no part names yet is one to throw away (`sweep`)
        this.parts(domain).put(nodes)
        this.places(domain).tell(places, nodes.map(node => node.hash))
      }
    }
  }

  /** Keeps `rows` and says where they lie, with what the log goes by there if others are to start from it. It throws `ContentPlaceMissing` where that takes `saveWithContent`. */
  save(domain: string, rows: DomainRows, atMs: number, log: LogRows | null = null): StateRef {
    const { ref, nodes } = this.#for(domain, rows, atMs).save(rows, log)
    this.parts(domain).put(nodes)
    return ref
  }

  /**
   * Throws away the parts that nobody names, if there are many (`KeptParts.due`): all but what lies under `tops` and what `more` names. The final state, as of `atMs`, is among `tops`, and so is every other
   * whose parts may not all be in memory: those can't be made again.
   */
  sweep(domain: string, atMs: number, tops: readonly string[], more: () => Promise<readonly string[]>): void {
    const parts = this.parts(domain)
    if (!parts.due) return
    const trees = this.#trees.get(domain), epoch = this.#epoch(domain, atMs)
    // Parts that wait for their content are named by nobody yet
    if ([...trees?.values() ?? []].some(tree => tree.owes)) return
    if (trees?.has(epoch) === true) for (const old of [...trees.keys()]) if (old < epoch) { trees.get(old)!.close(); trees.delete(old) }
    const all = [...tops, ...this.#forOthers.get(domain) ?? []]
    const stayed = [...[...trees?.values() ?? []].map(tree => tree.onlyKept(all)), this.places(domain).onlyKept()]
    parts.keep(all, async () => [...await more(), ...this.#shared(domain).nodes?.needed() ?? []], kept => { for (const told of stayed) told(kept) })
  }

  forget(domain: string): void { this.renew(domain)() }

  /** What is kept of `domain` from here on is written anew, all of it. The answer lets the trees before go, once no fold reads in them any more. */
  renew(domain: string): () => void {
    const before = [...this.#trees.get(domain)?.values() ?? []]
    this.#trees.delete(domain)
    return () => { for (const tree of before) tree.close() }
  }

  close(): void {
    for (const domain of [...this.#trees.keys()]) this.forget(domain)
    for (const { tree } of this.#topicKeys.values()) tree.release()
    this.#topicKeys.clear()
  }
}

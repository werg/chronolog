/** What a session does with batch programs on request (docs/BATCH_PROGRAMS.md). It is loaded with the first such call: a page whose log has no batch program loads none of it. */
import { decodeKernelCbor, TopicState, TopicTree, type DomainFoldEngine, type TreeState } from '@chronolog/kernel'
import { equalBytes, templateOf } from '@chronolog/canonical'
import { throwHostFault } from '@chronolog/crypto'
import type { BatchChanges } from '@chronolog/materializer/batch-program'
import { CasMissingNodeError, decodeCasNode, hashCasNode, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import type { Path } from '@chronolog/state-tree'
import type { BatchBinding } from './batch-binding.js'
import { isBatch, type BatchQuery } from './batch-config.js'
import { earlierBindings, type AuthorityAssertion, type BindRegister } from './datalog-authority.js'
import { bindingProgramHash } from './named-bytes.js'
import type { StateKey, StateNode, StateRef } from './domain-tree.js'
import { DEFAULT_INTERPRETER } from './program-registry.js'
import type { LogProgram, ModulePrograms } from './log-programs.js'
import type { LogRows } from './log-rows.js'
import { openBody, sealedEpoch } from './log-sealed-content.js'
import type { DomainStates } from './log-session-states.js'
import type { BatchBindRefused, BatchFinalState, BatchPayloadBound, FinalCut, LogSessionSnapshot } from './log-session-types.js'
import { exactNames, syncBinding } from './binding-sync.js'

/** What the calls need of their session. */
export interface BatchCallsAccess {
  readonly states: DomainStates
  readonly programs: ModulePrograms
  has(domain: string): boolean
  /** The engine whose state the session shows, and the one of the final prefix. */
  live(domain: string): DomainFoldEngine | undefined
  settled(domain: string): DomainFoldEngine | undefined
  flushed(domain: string): Promise<void>
  /** Runs `read` on the domain's final state, which stands still meanwhile. */
  atFinal<T>(domain: string, read: (final: { readonly engine: DomainFoldEngine; readonly count: number; readonly position: number; readonly cut: FinalCut }) => Promise<T>): Promise<T | { readonly kind: 'pending'; readonly reason: string }>
  /** The rows of the log's own state over a domain's first `count` entries. */
  logRows(domain: string, count: number): LogRows
  /** All bindings in force. */
  bindings(): readonly BindRegister[]
  interpreterRef(name: string): string
  programFor(binding: BindRegister): Promise<LogProgram>
  placeContent(key: StateKey, hashes: readonly string[]): Promise<{ readonly places: ReadonlyMap<string, string>; readonly nodes: readonly StateNode[] }>
  fetchContent(hashes: readonly string[]): Promise<unknown>
}

/** The states of batch programs' topics among `states`. */
const treesIn = (states: ReadonlyMap<string, unknown>): ((topic: string) => TopicTree | undefined) => topic => {
  const held = states instanceof TopicState ? states.raw(topic) : states.get(topic)
  return held instanceof TopicTree ? held : undefined
}

export class BatchCalls {
  constructor(readonly access: BatchCallsAccess) {}

  /** What `program` answers to the states of a snapshot. */
  ask(program: BatchBinding, input: BatchQuery, states: ReadonlyMap<string, unknown>): Promise<Uint8Array> { return program.ask(input, treesIn(states)) }

  async boundOf(domain: string, topic: string, payload: Uint8Array): Promise<BatchPayloadBound | null> {
    const { program } = await this.#at(domain, topic)
    const [bound] = program.bound([payload])
    if (bound == null) {
      const fault = program.faultOf(payload)
      if (fault !== null) throw new Error(`BATCH_PROGRAM_FAULT: ${fault}`)
      return null
    }
    return { fuel: bound.fuel, topics: bound.uses.map(({ name, how }) => ({ name, how })) }
  }

  async batchTopics(domain: string, template: string, at: 'live' | 'final' = 'live'): Promise<readonly string[]> {
    const { engine } = await this.#at(domain, template, at), prefix = template.split('*', 1)[0]!
    return [...engine.topicStates().keys()].filter(topic => topic.startsWith(prefix) && (topic === template || templateOf(topic) === template)).sort()
  }

  async changes(domain: string, topic: string, name: string, from: LogSessionSnapshot | StateRef | null, to: LogSessionSnapshot | StateRef, take: (topic: string, part: BatchChanges) => void): Promise<void> {
    const now = await this.#states(domain, to), then = from === null ? null : await this.#states(domain, from), program = now.programOf(topic)
    if (!isBatch(program)) throw new Error(`SESSION_TOPIC_NOT_BATCH:${topic}`)
    const before = then?.programOf(topic)
    if (before === undefined ? then?.bound(topic) === true : !isBatch(before) || before.binding.module !== program.binding.module) throw new Error('BATCH_CHANGES_OTHER_PROGRAM')
    const was = then === null || before === undefined ? new TopicState() : then.states, own = program.binding.topics
    for (const changed of [...now.states.changedSince(was)].sort()) {
      if (!own.includes(changed) && !own.includes(templateOf(changed) ?? '')) continue
      const [a, b] = [was, now.states].map(states => treesIn(states)(changed)?.state ?? null) as [TreeState | null, TreeState | null]
      if (a === b || a !== null && b !== null && equalBytes(a.root, b.root)) continue
      for (const part of await program.changes(name, changed, a, b)) take(changed, part)
    }
  }

  /** The topics of a snapshot or of a state that is kept, and their programs. */
  async #states(domain: string, at: LogSessionSnapshot | StateRef): Promise<{ readonly states: TopicState; bound(topic: string): boolean; programOf(topic: string): LogProgram | undefined }> {
    if (!this.access.has(domain)) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    let states: TopicState, programs: { get(topic: string): string | undefined }
    if ('domains' in at) {
      const held = at.domains.get(domain)
      if (held === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
      states = held.states as TopicState
      programs = held.topicPrograms
    } else ({ states, programs } = (await this.access.states.reading(domain, at, tree => tree.open(at))).rows)
    const hashOf = (topic: string) => programs.get(topic) ?? programs.get(templateOf(topic) ?? '')
    return { states, bound: topic => hashOf(topic) !== undefined, programOf: topic => { const hash = hashOf(topic); return hash === undefined ? undefined : this.access.programs.get(hash, domain) } }
  }

  async finalState(domain: string): Promise<BatchFinalState> {
    const final = await this.access.atFinal(domain, async ({ engine, count, position, cut }) => {
      await engine.mergeAdds()
      const state = await this.access.states.saveWithContent(domain, engine.rows(), position, this.access.logRows(domain, count))
      const { root } = await this.access.states.reading(domain, state, tree => tree.proveTopics(state, null), true)
      const binding = [...this.access.programs.ofDomain(domain)].find(p => isBatch(p) && engine.programAt(p.binding.topics[0]!) === p.hash)?.binding
      if (binding === undefined) return { kind: 'pending', reason: 'topic-not-bound' } as const
      return { kind: 'final', state, topicsRoot: root, cut, binding } as const
    })
    if (final.kind === 'pending') throw new Error(`SESSION_NOT_FINAL:${domain}:${final.reason}`)
    const { kind: _, ...rest } = final
    return rest
  }

  async prove(domain: string, path: Path, at: 'final' | StateRef, options?: { readonly neighbours?: boolean }): Promise<{ readonly root: Uint8Array; readonly cut?: FinalCut; readonly witness: Uint8Array }> {
    if (path.length === 0) throw new Error('BATCH_PROOF_PATH: the first step is a topic')
    const final = at === 'final' ? await this.finalState(domain) : null, state = final?.state ?? at as StateRef
    const { root, witness } = await this.access.states.reading(domain, state, tree => tree.proveTopics(state, path, options), true)
    return { root, ...(final === null ? {} : { cut: final.cut }), witness: witness! }
  }

  /** What a fact declares, the service sees. So in a private domain a batch program's content goes sealed for the readers, unless it lies open for anyone anyway. */
  async sealDeclared(domain: string, hashes: readonly string[]): Promise<readonly string[]> {
    const { places, nodes } = await this.access.placeContent(this.access.states.key(domain, this.access.states.epochOf(domain, Number.MAX_SAFE_INTEGER)!), hashes)
    for (const { bytes, links } of nodes) await this.access.programs.options.cas.put(bytes, links, 'public')
    this.access.states.topics(domain).tell(places)
    return hashes.map(hash => places.get(hash)!)
  }

  /** What each fact of a private domain declares came sealed: this opens it into `cas`, and says what it is. */
  async openDeclared(cas: ContentAddressedStore, domain: string, ids: readonly string[], atMs: number): Promise<readonly string[]> {
    const last = this.access.states.epochOf(domain, atMs)!, epochs = this.access.states.epochs(domain)!
    await this.access.fetchContent(ids)
    return Promise.all(ids.map(async id => {
      const hash = await openDeclared(cas, epoch => epoch <= last && epochs.includes(epoch) ? this.access.states.key(domain, epoch) : null, id)
      if (hash !== id) this.access.states.topics(domain).tell([[hash, id]])
      return hash
    }))
  }

  /** The register that `a` makes, or makes of `bound`, as the authority fold does. */
  #next(a: Extract<AuthorityAssertion, { readonly relation: 'bind' | 'rebind' }>, domain: string, bound?: BindRegister): BindRegister {
    const { module, exportName, imports, builtins, topics, config, interpreter = DEFAULT_INTERPRETER } = a, interpreterRef = this.access.interpreterRef(interpreter)
    const program = { module, exportName, imports, builtins, ...(config === undefined || config === null ? {} : { config }), interpreterRef }
    return {
      ...program, topics, domain, interpreter, programHash: bindingProgramHash(program), initialState: a.initialState === undefined ? bound?.initialState : a.initialState,
      revision: bound === undefined ? 0 : bound.revision + 1, boundMs: topics.map(() => 0), sinceMs: Number.MAX_SAFE_INTEGER, ...(bound === undefined ? {} : earlierBindings(bound, { interpreterRef, ...(!('release' in a) || a.release === undefined ? {} : { follows: bound.follows!, takes: a.release }) })),
    }
  }

  /**
   * What stands against binding a batch program as `a` says, in place of `bound` or as the first, to its topics as they are now, or null. In the log its place there
   * decides, and whoever writes it can do nothing about it any more.
   */
  async problem(a: Extract<AuthorityAssertion, { readonly relation: 'bind' | 'rebind' }>, domain: string, bound?: BindRegister): Promise<BatchBindRefused | null> {
    const next = this.#next(a, domain, bound), engine = this.access.live(domain)?.clone(), names = next.topics.join(', '), { programs } = this.access
    // A private domain whose readers have no key yet has no state either
    if (engine === undefined || this.access.states.epochs(domain)?.length === 0) return null
    await syncBinding(engine, next, programs, exactNames(this.access.bindings()), b => this.access.programFor(b))
    const refused = engine.followed.get(next.topics[0]!)?.refused ?? null, program = programs.get(next.programHash, domain)
    if (refused !== null) return { ok: false, code: 'BATCH_PROGRAM_NOT_FOLLOWED', reason: `${names} can't go on with this program: ${refused}` }
    if (!isBatch(program) || (await engine.batchTopics()).some(([topic]) => engine.programAt(topic) === program.hash)) return null
    const first = await program.first(next.initialState, next.sinceMs)
    return 'refused' in first ? { ok: false, code: 'BATCH_GENESIS_REFUSED', reason: `the program of ${names} can't begin: ${first.refused}` } : null
  }

  /** The batch program that runs `topic` now, and the engine that has its states. */
  async #at(domain: string, topic: string, at: 'live' | 'final' = 'live'): Promise<{ readonly program: BatchBinding; readonly engine: DomainFoldEngine }> {
    await this.access.flushed(domain)
    const engine = at === 'live' ? this.access.live(domain) : this.access.settled(domain)
    if (engine === undefined) throw new Error(at === 'final' && this.access.live(domain) !== undefined ? `SESSION_NOT_FINAL:${domain}` : `SESSION_UNKNOWN_DOMAIN:${domain}`)
    const hash = engine.programAt(topic), program = hash === undefined ? undefined : this.access.programs.get(hash, domain)
    if (!isBatch(program)) throw new Error(`SESSION_TOPIC_NOT_BATCH:${topic}`)
    await program.ready()
    return { program, engine }
  }
}

/**
 * What a fact of a private domain declares as `id`: the hash of the content that lies sealed there, with all of it opened into `cas`. Or `id` itself, if that is no
 * copy for the readers, or something in it isn't what it says. That follows from what `id` leads to alone, which `cas` holds already, so all readers find the same.
 * `keyOf`: null for an epoch that wasn't yet.
 */
export async function openDeclared(cas: ContentAddressedStore, keyOf: (epoch: number) => StateKey | null, id: string): Promise<string> {
  const nodes: { hash: string; bytes: Uint8Array; partition: CasPartition }[] = [], seen = new Set<string>()
  let own: string | null = null
  for (const way: { readonly at: string; readonly name: string | null }[] = [{ at: id, name: null }]; way.length > 0;) {
    const { at, name } = way.pop()!, copy = await cas.get(at, 'public')
    if (copy === null) throw new CasMissingNodeError(at, 'public')
    const key = keyOf(sealedEpoch(copy.bytes))
    if (key === null) return id
    try {
      const [bytes, places, partition] = decodeKernelCbor(openBody(key, copy.bytes)) as [Uint8Array, string[], CasPartition], hash = hashCasNode(bytes), names = decodeCasNode(bytes).links
      if (name !== null && name !== hash || names.length !== places.length || places.some(place => !copy.links.includes(place)) || partition !== 'public' && partition !== 'private') return id
      own ??= hash
      if (seen.has(at)) continue
      seen.add(at)
      nodes.push({ hash, bytes, partition })
      names.forEach((link, i) => { way.push({ at: places[i]!, name: link }) })
    } catch (error) { throwHostFault(error); return id }
  }
  await cas.putManyVerified(nodes.reverse())
  return own!
}

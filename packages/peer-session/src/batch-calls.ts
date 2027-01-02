/** What a session does with batch programs on request (docs/BATCH_PROGRAMS.md). It is loaded with the first such call: a page whose log has no batch program loads none of it. */
import { TopicState, TopicTree, type DomainFoldEngine, type TreeState } from '@chronolog/kernel'
import { equalBytes, templateOf } from '@chronolog/canonical'
import type { BatchHeld } from '@chronolog/materializer/batch-program'
import type { Path } from '@chronolog/state-tree'
import type { BatchBinding } from './batch-binding.js'
import { isBatch, type BatchQuery, type PlaceBelow, type TakeChanges } from './batch-config.js'
import { earlierBindings, type BindRegister } from './authority-registers.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { bindingProgramHash } from './named-bytes.js'
import type { StateRef } from './domain-tree.js'
import { DEFAULT_INTERPRETER } from './program-registry.js'
import type { LogProgram, ModulePrograms } from './log-programs.js'
import type { LogRows } from './log-rows.js'
import type { DomainStates } from './log-session-states.js'
import type { BatchBindRefused, BatchFinalState, BatchPayloadBound, FinalCut, LogSessionSnapshot } from './log-session-types.js'
import { exactNames, NOT_SAID, syncBinding } from './binding-sync.js'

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
  interpreterRef(name: string, topic: string): string
  programFor(binding: BindRegister): Promise<LogProgram>
}

/** The states of batch programs' topics among `states`. */
const treesIn = (states: ReadonlyMap<string, unknown>): ((topic: string) => TopicTree | undefined) => topic => {
  const held = states instanceof TopicState ? states.raw(topic) : states.get(topic)
  return held instanceof TopicTree ? held : undefined
}

export class BatchCalls {
  constructor(readonly access: BatchCallsAccess) {}

  /** What `program` answers to the states of a snapshot, routing to a sub-program when `topic` names one. */
  ask(program: BatchBinding, input: BatchQuery, states: ReadonlyMap<string, unknown>, topic?: string, atMs?: number): Promise<Uint8Array> {
    return program.ask(input, treesIn(states), topic, atMs)
  }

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

  async boundBelow(domain: string, topic: string, ask: Parameters<BatchBinding['boundBelow']>[0]): ReturnType<BatchBinding['boundBelow']> { return (await this.#at(domain, topic)).program.boundBelow(ask) }

  async batchTopics(domain: string, template: string, at: 'live' | 'final' = 'live'): Promise<readonly string[]> {
    const { engine } = await this.#at(domain, template, at), prefix = template.split('*', 1)[0]!
    return [...engine.topicStates().keys()].filter(topic => topic.startsWith(prefix) && (topic === template || templateOf(topic, domain) === template)).sort()
  }

  async changes(domain: string, topic: string, name: string, from: LogSessionSnapshot | StateRef | null, to: LogSessionSnapshot | StateRef, take: TakeChanges, below: boolean, atMs: number): Promise<void> {
    const now = await this.#states(domain, to), then = from === null ? null : await this.#states(domain, from), program = now.programOf(topic)
    if (!isBatch(program)) throw new Error(`SESSION_TOPIC_NOT_BATCH:${topic}`)
    const before = then?.programOf(topic)
    if (before === undefined ? then?.bound(topic) === true : !isBatch(before) || before.binding.module !== program.binding.module) throw new Error('BATCH_CHANGES_OTHER_PROGRAM')
    const was = then === null || before === undefined ? new TopicState() : then.states, own = program.binding.topics, stateOf = treesIn(now.states), prevStateOf = treesIn(was)
    const heldNowCache = new Map<string, Promise<BatchHeld | null>>()
    const heldBeforeCache = new Map<string, Promise<BatchHeld | null>>()
    const cachedHeld = (cache: Map<string, Promise<BatchHeld | null>>, binding: BatchBinding, at: PlaceBelow, states: (t: string) => TopicTree | undefined): Promise<BatchHeld | null> => {
      let p = cache.get(at.topic)
      if (p === undefined) cache.set(at.topic, p = binding.held(at, states))
      return p
    }
    const place = await program.resolvePlace(topic, stateOf, atMs)
    if (place !== undefined && isBatch(before)) {
      const prevHeld = await cachedHeld(heldBeforeCache, before, place, prevStateOf)
      const curHeld = await cachedHeld(heldNowCache, program, place, stateOf)
      if (prevHeld !== null && curHeld !== null && prevHeld.program !== curHeld.program) throw new Error('BATCH_CHANGES_OTHER_PROGRAM')
    }
    for (const changed of [...now.states.changedSince(was)].sort()) {
      if (!own.includes(changed) && !own.includes(templateOf(changed, domain) ?? '')) continue
      const isOwn = await program.owns(changed, place, stateOf), at = isOwn ? place : below ? await program.resolvePlace(changed, stateOf, atMs) : undefined
      if (!isOwn && (at === undefined || place !== undefined && !at.topic.startsWith(`${place.topic}/`))) continue
      const [a, b] = [was, now.states].map(states => treesIn(states)(changed)?.state ?? null) as [TreeState | null, TreeState | null]
      if (a === b || a !== null && b !== null && equalBytes(a.root, b.root)) continue
      if (isOwn) { for (const part of await program.changes(name, changed, a, b, place, stateOf)) take(changed, part); continue }
      const held = (await cachedHeld(heldNowCache, program, at!, stateOf))!, earlier = isBatch(before) ? await cachedHeld(heldBeforeCache, before, at!, prevStateOf) : null
      if (earlier !== null && earlier.program !== held.program) throw new Error('BATCH_CHANGES_OTHER_PROGRAM')
      const by = { topic: at!.topic, ...held }, parts = await program.offers(name, at!, stateOf) ? await program.changes(name, changed, a, b, at, stateOf) : []
      if (parts.length === 0) take(changed, { emptied: [], rows: [] }, by)
      for (const part of parts) take(changed, part, by)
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
    const hashOf = (topic: string) => programs.get(topic) ?? programs.get(templateOf(topic, domain) ?? '')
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
    // Its root goes out in what others are told of this state
    await this.access.programs.options.cas.assertStored()
    const { kind: _, ...rest } = final
    return rest
  }

  async prove(domain: string, path: Path, at: 'final' | StateRef, options?: { readonly neighbours?: boolean }): Promise<{ readonly root: Uint8Array; readonly cut?: FinalCut; readonly witness: Uint8Array; readonly path?: Path }> {
    if (path.length === 0) throw new Error('BATCH_PROOF_PATH: the first step is a topic')
    const final = at === 'final' ? await this.finalState(domain) : null, state = final?.state ?? at as StateRef
    const { root, witness, path: relPath } = await this.access.states.reading(domain, state, tree => tree.proveTopics(state, path, options), true)
    return { root, ...(final === null ? {} : { cut: final.cut }), witness: witness!, ...(relPath === undefined ? {} : { path: relPath }) }
  }

  /** Proves a branch root `prefix` inside the domain state root (when `path === null`), or a row under `prefix` directly against `branchRoot`. */
  async proveBranch(domain: string, prefix: string, path: Path | null, at: 'final' | StateRef, options?: { readonly neighbours?: boolean }): Promise<{ readonly domainRoot: Uint8Array; readonly branchRoot: Uint8Array | null; readonly cut?: FinalCut; readonly path: Path; readonly witness: Uint8Array }> {
    const final = at === 'final' ? await this.finalState(domain) : null, state = final?.state ?? at as StateRef
    const res = await this.access.states.reading(domain, state, tree => tree.proveBranch(state, prefix, path, options), true)
    return { ...res, ...(final === null ? {} : { cut: final.cut }) }
  }

  /** What program/config/notice holds at `topic` below a batch program at `atMs`, walking ancestors. */
  async held(domain: string, topic: string, atMs: number, at: 'live' | 'final' = 'live'): Promise<BatchHeld | null> {
    const { program, engine } = await this.#at(domain, topic, at)
    return program.held({ topic, atMs }, name => engine.batchTopic(name))
  }

  /** The register that `a` makes, or makes of `bound`, as the authority fold does. */
  #next(a: Extract<AuthorityAssertion, { readonly relation: 'bind' | 'rebind' }>, domain: string, bound?: BindRegister): BindRegister {
    const { module, exportName, imports, builtins, topics, config, words, interpreter = DEFAULT_INTERPRETER } = a, interpreterRef = this.access.interpreterRef(interpreter, topics[0]!)
    const program = { module, exportName, imports, builtins, ...(config === undefined || config === null ? {} : { config }), interpreterRef }
    return {
      ...program, ...(words === undefined ? {} : { words }), ...(bound === undefined ? NOT_SAID : { owner: bound.owner, made: bound.made }), topics, domain, interpreter, programHash: bindingProgramHash(program), initialState: a.initialState === undefined ? bound?.initialState : a.initialState,
      revision: bound === undefined ? 0 : bound.revision + 1, boundMs: topics.map(() => 0), sinceMs: Number.MAX_SAFE_INTEGER, ...(bound === undefined ? {} : earlierBindings(bound, { interpreterRef, ...(!('release' in a) || a.release === undefined ? {} : { follows: bound.follows!, takes: a.release }) })),
    }
  }

  /** Has `engine`, a copy, go on as if `a` stood at the end of the log, in place of `bound` or as the first: the register it made, or why the program can't take over. */
  async carryOut(engine: DomainFoldEngine, a: Extract<AuthorityAssertion, { readonly relation: 'bind' | 'rebind' }>, domain: string, bound?: BindRegister): Promise<BindRegister | BatchBindRefused> {
    const next = this.#next(a, domain, bound)
    await syncBinding(engine, next, this.access.programs, exactNames([...this.access.bindings(), next]), b => this.access.programFor(b))
    const refused = engine.followed.get(next.topics[0]!)?.refused ?? null
    return refused === null ? next : { ok: false, code: 'BATCH_PROGRAM_NOT_FOLLOWED', reason: `${next.topics.join(', ')} can't go on with this program: ${refused}` }
  }

  /**
   * What stands against binding a batch program as `a` says, in place of `bound` or as the first, to its topics as they are now, or null. In the log its place there
   * decides, and whoever writes it can do nothing about it any more.
   */
  async problem(a: Extract<AuthorityAssertion, { readonly relation: 'bind' | 'rebind' }>, domain: string, bound?: BindRegister): Promise<BatchBindRefused | null> {
    const engine = this.access.live(domain)?.clone(), { programs } = this.access
    // A private domain whose readers have no key yet has no state either
    if (engine === undefined || this.access.states.epochs(domain)?.length === 0) return null
    const next = await this.carryOut(engine, a, domain, bound)
    if ('ok' in next) return next
    const program = programs.get(next.programHash, domain), names = next.topics.join(', ')
    if (!isBatch(program) || (await engine.batchTopics()).some(([topic]) => engine.programAt(topic) === program.hash)) return null
    const first = await program.first(next)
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

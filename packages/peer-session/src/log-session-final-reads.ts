import { perfCount } from '@chronolog/canonical'
import { type DomainFoldEngine, FoldInterruptedError } from '@chronolog/kernel'
import { isBatch } from './batch-config.js'
import type { BindRegister } from './authority-registers.js'
import type { StateRef } from './domain-tree.js'
import type { LogReadViewQueryResult } from './log-application.js'
import type { LogProgram } from './log-programs.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { FirstReads } from './log-session-checkpoint-format.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionReads } from './log-session-reads.js'
import type { SessionSteps } from './log-session-steps.js'
import type { FinalCut } from './log-session-types.js'
import { type PictureQuestion, takePictures } from './picture.js'

/** What `SessionFinalReads` uses of the session. */
export interface SessionFinalReadsParts extends Pick<SessionBase, 'logId' | 'modulePrograms' | 'states'> {
  readonly steps: Pick<SessionSteps, 'verifyForRelease_'>
  readonly programs: Pick<SessionPrograms, 'baseEngine_' | 'caughtUp_' | 'freshEngine_' | 'programFor_' | 'registerStatePrograms_'>
  readonly reads: Pick<SessionReads, 'faultingIn_' | 'programReadContext_' | 'readDomainOf'>
  readonly authority: Pick<SessionAuthority, 'coverAuthority_' | 'view_'>
  readonly bases: Pick<SessionBases, 'arrived'>
  readonly lanes: Pick<SessionBatchLanes, 'finalPosition_' | 'laneRecord_' | 'start_'>
  readonly decisions: Pick<SessionDecisions, 'workedOut_'>
  readonly folding: Pick<SessionFolding, 'settledEngines_' | 'settledHistory_' | 'withDomainLock_'>
  readonly live: Pick<SessionLiveFolds, 'withdrawnNow_'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_'>
}

/** Reads of the final state (`queryFinal`). */
export class SessionFinalReads {
  readonly #parts: SessionFinalReadsParts

  constructor(parts: SessionFinalReadsParts) {
    this.#parts = parts
  }

  /**
   * Ask a topic's program against the domain's final state: the fold of every entry at or before the
   * domain's final cut (docs/FINALITY.md), so every replica holding that prefix answers alike and no
   * later entry can change the answer. `cut.throughMs` is the cut; `binding` is the program that
   * answered. `pending` while nothing is final, the final prefix is not folded whole, or the topic
   * has no program there. On the `settled-sequence` lane the state a program starts with is final
   * before the first batch (`start`).
   */
  async queryFinal(topic: string, input: unknown): Promise<
    | { readonly kind: 'final'; readonly value: unknown; readonly binding: BindRegister; readonly cut: FinalCut }
    | { readonly kind: 'pending'; readonly reason: 'not-folded' | 'prefix-incomplete' | 'topic-not-bound' | 'unverified-claims' }
  > {
    const domain = this.#parts.reads.readDomainOf(topic) ?? this.#parts.domains.domainOf(topic)
    await this.#parts.bases.arrived([domain])
    return this.atFinal_(domain, async ({ engine, position, cut }) => {
      const answer = await this.#answer(engine, domain, topic, input, position)
      return answer === null ? { kind: 'pending', reason: 'topic-not-bound' } as const : { kind: 'final', value: answer.value, binding: answer.program.binding, cut } as const
    })
  }

  /** Runs `read` on the domain's final state, which stands still meanwhile, as `queryFinal` reads it. */
  async atFinal_<T>(domain: string, read: (final: { readonly engine: DomainFoldEngine; readonly count: number; readonly position: number; readonly cut: FinalCut }) => Promise<T>): Promise<T | { readonly kind: 'pending'; readonly reason: 'not-folded' | 'prefix-incomplete' | 'unverified-claims' }> {
    this.#parts.life.assertOpen_()
    // Not under the domain's lock: a wrong checkpoint found on the way folds the domain again
    const final = this.#parts.decisions.workedOut_(domain)?.finalThroughMs ?? null
    if (final !== null) await this.#parts.authority.coverAuthority_([domain], this.#parts.lanes.finalPosition_(domain, final))
    return this.#parts.folding.withDomainLock_(domain, async () => {
      // A final read is what leaves the replica (effects are released from it): nothing in it may
      // rest on a pending step, nor (by default) on a claim this replica has not run. A
      // contradicted one is folded again.
      if (!await this.#parts.steps.verifyForRelease_(domain)) return { kind: 'pending', reason: 'unverified-claims' } as const
      const start = this.#parts.lanes.start_(domain)
      const throughMs = this.#parts.decisions.workedOut_(domain)?.finalThroughMs ?? start?.throughMs ?? null
      if (throughMs === null) return { kind: 'pending', reason: 'prefix-incomplete' } as const
      const lane = this.#parts.lanes.laneRecord_(domain)
      const position = start?.authorityMs ?? this.#parts.lanes.finalPosition_(domain, throughMs)
      if (position < (this.#parts.authority.view_?.startsAtMs ?? Number.NEGATIVE_INFINITY)) return { kind: 'pending', reason: 'prefix-incomplete' } as const
      let base = this.#parts.folding.settledEngines_.get(domain)
      if (base === undefined) {
        if (!this.#parts.domains.specs_.has(domain) || (this.#parts.folding.settledHistory_.get(domain)?.length ?? 0) > 0) return { kind: 'pending', reason: 'not-folded' } as const
        // A domain with no final entry yet: its final prefix is empty (or its checkpoint)
        const withdrawn = this.#parts.live.withdrawnNow_(domain)
        base = { engine: await this.#parts.programs.baseEngine_(domain), applied: 0, withdrawn }
        this.#parts.folding.settledEngines_.set(domain, base)
      }
      if (base.applied < (this.#parts.folding.settledHistory_.get(domain)?.length ?? 0)) return { kind: 'pending', reason: 'not-folded' } as const
      const cut: FinalCut = { throughMs, ...(lane !== undefined && (lane.chain.height > 0 || start !== null) ? { sequence: { height: lane.chain.height, head: lane.chain.head } } : {}) }
      let engine: DomainFoldEngine
      try { engine = await this.#parts.programs.caughtUp_(base.engine, domain, throughMs, position) } catch (error) {
        if (error instanceof FoldInterruptedError) return { kind: 'pending', reason: 'not-folded' } as const
        throw error
      }
      return read({ engine, count: base.applied, position, cut })
    })
  }

  /** What the program of `topic` answers to the state in `engine`, as of `position`; null where none runs it. */
  async #answer(engine: DomainFoldEngine, domain: string, topic: string, input: unknown, position: number): Promise<{ readonly value: unknown; readonly program: LogProgram } | null> {
    const hash = engine.programAt(topic), batch = hash === undefined ? undefined : this.#parts.modulePrograms?.get(hash, domain)
    if (isBatch(batch)) return { value: await batch.ask(input, name => engine.batchTopic(name), topic, position), program: batch }
    return this.answerOfModule_(engine, domain, topic, input, position)
  }

  async answerOfModule_(engine: DomainFoldEngine, domain: string, topic: string, input: unknown, position: number): Promise<{ readonly value: unknown; readonly program: LogProgram } | null> {
    const hash = engine.getBinding(topic)
    // A topic that a template makes has none before its first command: its initial state
    const latest = this.#parts.authority.view_?.atTime(position).registers.bindingOf(topic)
    const program = hash !== undefined ? this.#parts.modulePrograms?.get(hash, domain)
      : latest !== undefined && latest.domain === domain && this.#parts.modulePrograms !== null ? await this.#parts.programs.programFor_(latest) : undefined
    if (program === undefined) return null
    // `caughtUp` has bound every one there is
    if (isBatch(program)) return null
    await engine.hydrateTopics([topic])
    const states = engine.topicStates(), topicPrograms = engine.topicPrograms()
    if (hash === undefined) {
      states.set(topic, structuredClone(latest!.initialState))
      topicPrograms.set(topic, program.hash)
    }
    const read = this.#parts.reads.programReadContext_(engine, topic, { states, topicPrograms, authorityTimeMs: position, finalOnly: true })
    return { value: await this.#parts.reads.faultingIn_(read.source, () => program.query(states.get(topic), input, { ...read, shared: true }), read.read), program }
  }

  /** Asks `questions` of the state `ref` of `domain` as a device does that has nothing yet: the parts it reads for them, in that order, and the answers as a picture. */
  async askFirst_(domain: string, ref: StateRef, { positionMs, throughMs }: { readonly positionMs: number; readonly throughMs: number }, questions: readonly PictureQuestion[]): Promise<FirstReads> {
    const parts = new Set<string>(), bound = this.#parts.authority.view_!.atTime(positionMs).registers
    const tree = this.#parts.states.alone(domain, ref, hash => { parts.add(hash) })
    try {
      const engine = this.#parts.programs.freshEngine_(domain)
      engine.start((await tree.open(ref)).rows)
      await this.#parts.programs.registerStatePrograms_(engine, domain)
      // Another domain's topics are in the picture beside its own state
      const own = questions.filter(({ topic }) => bound.bindingOf(topic)?.domain === domain)
      const without = new Set(questions.flatMap(({ topic }) => bound.bindingOf(topic) !== undefined ? [] : [topic]))
      const states = new Map<string, unknown>()
      for (const { topic, input } of own) if (input === undefined) {
        await engine.hydrateTopics([topic])
        states.set(topic, engine.getTopicState(topic))
      }
      const { pictures, gaps } = await takePictures({
        applicationId: this.#parts.logId,
        topic: <T>(topic: string) => states.get(topic) as T | undefined,
        topicSource: topic => ({
          domain, root: ref.root, throughMs, program: engine.getBinding(topic) ?? bound.bindingOf(topic)?.programHash ?? null, stateRoot: null, lastOpId: engine.getTopicLastOp(topic),
        }),
        queryMany: async requests => {
          const answers: LogReadViewQueryResult[] = []
          for (const { topic, input = null } of requests) {
            try {
              const answer = await this.#answer(engine, domain, topic, input, positionMs)
              answers.push(answer === null ? { ok: false, code: 'PROGRAM_UNAVAILABLE', message: topic } : { ok: true, value: answer.value })
            } catch (error) {
              perfCount('checkpoint.first-query.failed')
              answers.push({ ok: false, code: 'QUERY_FAILED', message: error instanceof Error ? error.message : String(error) })
            }
          }
          return answers
        },
      }, own, [...without].sort())
      return { parts: [...parts], picture: pictures[0] ?? null, gaps }
    } finally { tree.close() }
  }
}

/** What `LogSession` hands on to `SessionFinalReads`. */
export type SessionFinalReadsCalls = Pick<SessionFinalReads, 'queryFinal'>

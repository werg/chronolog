import { bytesToHex, ROOT_TOPIC, sha256Sync } from '@chronolog/canonical'
import { encodeKernelCbor, ProgramRejectedError, SET_REDUCER } from '@chronolog/kernel'
import type { DeclaredWords } from '@chronolog/protocol'
import { contentResourceHashes } from '@chronolog/records'
import { targetOfName } from './authority-acts.js'
import { isBatch } from './batch-config.js'
import { takesOver } from './binding-sync.js'
import type { AuthorityAssertion } from './authority-statements.js'
import type { BindRegister } from './authority-registers.js'
import { isBindConfig } from './authority-values.js'
import { domainLabel } from './domain-records.js'
import type { KeptProgram, ReducerProgram, SetReducerInput } from './introduced-topics.js'
import type { Approver } from './log-approver.js'
import type { AuthoredWrite } from './log-session-authoring.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBatchReads } from './log-session-batch-reads.js'
import { type SessionChanges, withApproval } from './log-session-changes.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionBase } from './log-session-parts.js'
import { bindingOfOwn, type SessionPrograms } from './log-session-programs.js'
import type { SessionReads } from './log-session-reads.js'
import type { BatchBindRefused, BindTopicResult, RebindTopicResult } from './log-session-types.js'
import { LOG_BATCH_BYTES } from './log-session-wire-limits.js'
import type { SessionWriting } from './log-session-writing.js'
import { encodeLogWire } from './log-wire.js'
import type { ModuleProgram } from './log-programs.js'
import { bindingProgramHash, programBytes } from './named-bytes.js'
import { BATCH_INTERPRETER_REF, DEFAULT_INTERPRETER } from './program-registry.js'
import type { FollowedLine } from './release-lines.js'

/** Whether two JSON values are the same (canonical CBOR; absent reads as `null`), as the authority compares initial states. */
const sameJsonValue = (a: unknown, b: unknown): boolean => bytesToHex(encodeKernelCbor(a ?? null)) === bytesToHex(encodeKernelCbor(b ?? null))

/** What `setReducer` takes: the program as `bindTopic` does, and whose the topic is. Without a `module` the program stays. */
export interface SetReducerParams extends Partial<Pick<BindTopicParams, 'module' | 'exportName' | 'imports' | 'builtins' | 'config' | 'interpreter'>>, Pick<SetReducerInput, 'state' | 'sealed' | 'owner' | 'below'> {
  readonly topic: string
}

/** What `bindTopic` and `bindTopics` take for each topic. */
export interface BindTopicParams {
  /**
   * The topic, or several of one domain that run one program and are bound together. `account/*` stands for every
   * topic of that name: a command that `config.instanceCommands` lists makes one.
   */
  readonly topic: string | readonly string[]
  readonly module: string
  readonly exportName?: string
  readonly imports?: Readonly<Record<string, string>>
  readonly builtins?: Readonly<Record<string, string>>
  readonly initialState?: unknown
  /** The program's `ctx.config`: a JSON value signed into the binding and part of its program hash. */
  readonly config?: unknown
  /** The 'interpreter' registry name it runs under; default `DEFAULT_INTERPRETER`. */
  readonly interpreter?: string
  /**
   * The release line it follows (docs/SHOWN.md §3), and which release this is. Left out of a rebind, it stays the same with the same module, and
   * with another one the binding follows none any more.
   */
  readonly follows?: Omit<FollowedLine, 'withdrawn'> | null
  /** Laws that the bound program must be shown to keep (`AuthorityRegisters.shown`). */
  readonly laws?: readonly string[]
  /** The words that the program declares (`describe().words`), which the log is told since its rules run no program. Left out: what it says itself, where this device has it. */
  readonly words?: DeclaredWords
  /** Who is asked about it and signs it, where the log guards the topic (docs/APPROVALS.md). */
  readonly approved?: Approver
}

function assertBindConfig(params: { readonly config?: unknown }): void {
  if (params.config !== undefined && params.config !== null && !isBindConfig(params.config)) {
    throw Object.assign(new Error('BIND_CONFIG_INVALID'), { code: 'BIND_CONFIG_INVALID' })
  }
}

/** The content a binding declares (its module, imports, config and initial state). */
export function bindContent(params: Omit<BindTopicParams, 'topic'>): readonly string[] {
  return contentResourceHashes([params.module, params.imports ?? {}, params.config ?? null, params.initialState ?? null])
}

/** What `params` binds, as a binding lists it. */
const namesOf = (params: Pick<BindTopicParams, 'topic'>): readonly string[] => typeof params.topic === 'string' ? [params.topic] : [...new Set(params.topic)].sort()

/** Words as a binding names them: one that declares none says nothing. */
const wordsSaid = (words: DeclaredWords | undefined): { readonly words?: DeclaredWords } => (words === undefined || Object.keys(words).length === 0 ? {} : { words })

type BindAssertion = Extract<AuthorityAssertion, { readonly relation: 'bind' | 'rebind' }>

function bindAssertion(params: BindTopicParams): Extract<AuthorityAssertion, { readonly relation: 'bind' }> {
  return {
    relation: 'bind',
    topics: namesOf(params),
    module: params.module,
    exportName: params.exportName ?? 'default',
    imports: params.imports ?? {},
    builtins: params.builtins ?? {},
    initialState: params.initialState ?? null,
    ...(params.config === undefined || params.config === null ? {} : { config: params.config }),
    interpreter: params.interpreter ?? DEFAULT_INTERPRETER,
    ...(params.follows ? { follows: params.follows } : {}),
    ...(params.laws && params.laws.length > 0 ? { laws: [...new Set(params.laws)].sort() } : {}),
    ...wordsSaid(params.words),
  }
}

/** What `SessionBinds` uses of the session. */
export interface SessionBindsParts extends Pick<SessionBase, 'identity' | 'modulePrograms' | 'now' | 'states'> {
  readonly programs: Pick<SessionPrograms, 'bindingsAt_' | 'nameable_' | 'ownProgram_' | 'registryOf_' | 'rulesAt_'>
  readonly reads: Pick<SessionReads, 'getEngine'>
  readonly batches: Pick<SessionBatchReads, 'batchCalls_'>
  readonly changes: Pick<SessionChanges, 'contentAhead_' | 'submit_'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly writing: Pick<SessionWriting, 'authorCommand'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'engines_' | 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_'>
}

/** Binding topics to programs. */
export class SessionBinds {
  readonly #parts: SessionBindsParts

  constructor(parts: SessionBindsParts) {
    this.#parts = parts
  }

  /**
   * Bind a topic to a pinned module on-log: puts the module and its imports on the host, then
   * settles a `bind` authority entry (needs `bind`). With no service the entry is authored here and
   * passed to peers, who fetch the content it declares from this device's store.
   *
   * A topic already bound goes through `rebindTopic` (the log refuses a `bind` that
   * would change a bound topic, `AUTHORITY_BIND_EXISTS`): nothing is submitted when it already runs
   * the program with that initial state (`submitted: false`); otherwise a `rebind` entry switches the
   * program and records a different `initialState` if one is given, and is refused
   * (`AUTHORITY_REBIND_STALE`) if another rebind settled first. The topic's live state is kept
   * either way: a binding change never re-seeds a topic.
   */
  async bindTopic(params: BindTopicParams): Promise<BindTopicResult> {
    this.#parts.life.assertOpen_()
    assertBindConfig(params)
    const domain = this.#parts.domains.domainOf(namesOf(params)[0]!)
    params = await this.#withWords(domain, await this.#parts.programs.nameable_(domain, params))
    if (this.#parts.authority.view_?.latest().registers.bindingsOf(namesOf(params))[0] !== undefined) return this.rebindTopic(params)
    const problem = await this.batchProblem_(bindAssertion(params), domain)
    if (problem !== null) return problem
    // The binding declares what it names: the service settles it only once it holds all of it
    await this.#parts.changes.contentAhead_(bindContent(params))
    return this.#parts.changes.submit_([bindAssertion(params)], withApproval(params))
  }

  /**
   * Give a topic a reducer of its own, or change, seal or hand on one that this member introduced (docs/TOPIC_TREE.md). It is an ordinary write in the topic's
   * domain: needs `introduce` and `write` there, nobody is asked, and topics are introduced side by side. A new topic begins with `state`. For one that
   * is there already this names the reducer it has now (`from`), so of two changes at once one is refused (`REDUCER_STALE`).
   */
  async setReducer(params: SetReducerParams): Promise<AuthoredWrite> {
    return this.#parts.writing.authorCommand(await this.reducerCommand(params))
  }

  /** The command of `setReducer`, for a write that has others too. The content it names is on its way to the service. */
  async reducerCommand({ topic, state, sealed, owner, below, ...program }: SetReducerParams): Promise<{ readonly topic: string; readonly command: string; readonly input: SetReducerInput; readonly content: readonly string[] }> {
    this.#parts.life.assertOpen_()
    assertBindConfig(program)
    const was = this.#parts.reads.getEngine(topic).ownTopic(topic), { module } = program
    const input: SetReducerInput = {
      ...(module === undefined ? {} : { program: { module, exportName: program.exportName ?? 'default', imports: program.imports ?? {}, builtins: program.builtins ?? {}, interpreter: program.interpreter ?? DEFAULT_INTERPRETER, ...(program.config === undefined || program.config === null ? {} : { config: program.config }) } }),
      ...(module === undefined || was === undefined ? {} : { from: { programHash: was.programHash, revision: was.revision } }),
      ...(state === undefined ? {} : { state }), ...(sealed === undefined ? {} : { sealed }), ...(owner === undefined ? {} : { owner }), ...(below === undefined ? {} : { below }),
    }
    const content = contentResourceHashes([input]), isPrivate = this.#parts.modulePrograms !== null && this.#parts.states.epochs(this.#parts.domains.domainOf(topic)) !== null
    if (input.program !== undefined) await this.#refuseUnreadableNeeds(topic, input.program)
    // In a private domain it goes out with the write, what is private of it as sealed copies (`authorCommand`)
    if (content.length > 0 && !isPrivate) await this.#parts.changes.contentAhead_(content)
    return { topic, command: SET_REDUCER, input, content }
  }

  /**
   * Refuses a program whose needs nobody could read (`COMMAND_NEEDS_INVALID`) before it is signed: all its commands would be refused, by every device. The log
   * decides that for itself, so what this device can't look at here says nothing.
   */
  async #refuseUnreadableNeeds(topic: string, program: ReducerProgram): Promise<void> {
    const domain = this.#parts.domains.domainOf(topic)
    try { await this.#inspect(domain, program, (made, label) => made.needsOf?.('', null, label)) } catch (error) {
      if (error instanceof ProgramRejectedError) throw error
    }
  }

  /** What `of` reads of a program that `domain` could run, or null where this device runs none, the log names no such interpreter, or it is a batch program, which says nothing of itself. */
  async #inspect<T>(domain: string, program: ReducerProgram, of: (made: ModuleProgram, label: string) => T): Promise<Awaited<T> | null> {
    const ref = this.#parts.programs.rulesAt_(domain, { position: Number.MAX_SAFE_INTEGER, dateMs: this.#parts.now() }).interpreter?.(program.interpreter) ?? null
    if (this.#parts.modulePrograms === null || ref === null || ref === BATCH_INTERPRETER_REF) return null
    const kept: KeptProgram = { ...program, interpreterHash: ref.slice('cas:sha256-'.length) }
    const made = this.#parts.modulePrograms.describing(bindingOfOwn({ programHash: bindingProgramHash({ ...program, interpreterRef: ref }), program: kept, revision: 0 }, domain))
    return isBatch(made) ? null : await of(made, domainLabel(this.#parts.domains.specs_.get(domain)!))
  }

  /**
   * `params` with the words that the program declares. Without them nobody could be given one, and the program would answer nothing (`COMMAND_WORDS_NOT_AS_BOUND`). Words that
   * nobody can read refuse here (`COMMAND_WORDS_INVALID`). A device that hasn't got the program leaves them out, and a rebind to the same one keeps those there are.
   */
  async #withWords<T extends Omit<BindTopicParams, 'topic'>>(domain: string, params: T): Promise<T> {
    if (params.words !== undefined) return params
    const { module, exportName = 'default', imports = {}, builtins = {}, config, interpreter = DEFAULT_INTERPRETER } = params
    try {
      const words = await this.#inspect(domain, { module, exportName, imports, builtins, interpreter, ...(config === undefined || config === null ? {} : { config }) }, (made, label) => made.wordsOf(label))
      return words === null ? params : { ...params, words }
    } catch (error) {
      if (error instanceof ProgramRejectedError && error.code === 'COMMAND_WORDS_INVALID') throw error
      return params
    }
  }

  /**
   * Publish content for new and changed bindings together. Pack assertions in
   * input order into as few authority entries as fit. Each entry succeeds or fails
   * atomically. Unchanged, permitted bindings need no submission.
   */
  async bindTopics(list: readonly BindTopicParams[]): Promise<BindTopicResult[]> {
    this.#parts.life.assertOpen_()
    for (const params of list) assertBindConfig(params)
    list = await Promise.all(list.map(async params => {
      const domain = this.#parts.domains.domainOf(namesOf(params)[0]!)
      return this.#withWords(domain, await this.#parts.programs.nameable_(domain, params))
    }))
    const view = this.#parts.authority.view_
    const registers = view?.latest().registers
    const results: (BindTopicResult | undefined)[] = list.map(() => undefined)
    type PendingBind =
      | { readonly kind: 'bind'; readonly index: number; readonly assertion: AuthorityAssertion; readonly hashes: readonly string[] }
      | { readonly kind: 'rebind'; readonly index: number; readonly assertion: AuthorityAssertion; readonly hashes: readonly string[]; readonly programHash: string }
    const pending: PendingBind[] = []
    for (const [i, params] of list.entries()) {
      const bound = registers?.bindingsOf(namesOf(params))[0]
      if (bound !== undefined) {
        const plan = this.#planRebind(params, bound)
        const problem = 'assertion' in plan ? await this.batchProblem_(plan.assertion, bound.domain, bound) : null
        if (problem !== null || !('assertion' in plan)) results[i] = problem ?? plan as BindTopicResult
        else pending.push({ kind: 'rebind', index: i, ...plan })
      } else {
        const problem = await this.batchProblem_(bindAssertion(params), this.#parts.domains.domainOf(namesOf(params)[0]!))
        if (problem !== null) { results[i] = problem; continue }
        pending.push({
          kind: 'bind',
          index: i,
          assertion: bindAssertion(params),
          hashes: bindContent(params),
        })
      }
    }
    if (pending.length > 0) {
      await this.#parts.changes.contentAhead_([...new Set(pending.flatMap(item => item.hashes))])
      // Entries within a request body: half of it for the assertions leaves room for the signature
      const groups: PendingBind[][] = []
      let bytes = 0
      for (const item of pending) {
        const size = encodeLogWire(item.assertion).length
        if (groups.length === 0 || bytes + size > LOG_BATCH_BYTES / 2) { groups.push([]); bytes = 0 }
        groups.at(-1)!.push(item)
        bytes += size
      }
      for (const group of groups) {
        const res = await this.#parts.changes.submit_(group.map(item => item.assertion))
        for (const item of group) {
          results[item.index] = item.kind === 'rebind' && res.ok
            ? { ok: true, submitted: true, programHash: item.programHash, factId: res.factId }
            : res
        }
      }
    }
    return results as BindTopicResult[]
  }

  /**
   * Rebind a bound topic to another pinned program through the log's authority (a `rebind` entry,
   * needs `bind` on the topic). The topic keeps its domain, `initialState` and state, and runs the
   * new program from the entry's authority position on. Idempotent: when the topic already runs the
   * program (same `bindingProgramHash`) nothing is submitted, for a caller holding `bind` on an
   * unsealed binding (otherwise the entry goes out and the fold refuses it, as it would any rebind). Otherwise the entry names the binding as
   * this device sees it now (`from`: program hash and revision), so a concurrent rebind that settled
   * first makes it a no-op (same program) or refuses it (`AUTHORITY_REBIND_STALE`) instead of
   * flipping the topic back, even when the topic went back to the program in between. Refusals:
   * `AUTHORITY_REBIND_UNBOUND` (no such binding: use `bindTopic`), `AUTHORITY_SEALED`,
   * `AUTHORITY_UNAUTHORIZED`. `initialState`, when given and different, replaces the binding's
   * recorded initial state; the topic's live state is kept (a rebind never re-seeds a topic).
   */
  async rebindTopic(params: BindTopicParams): Promise<RebindTopicResult> {
    this.#parts.life.assertOpen_()
    assertBindConfig(params)
    const bound = this.#parts.authority.view_?.latest().registers.bindingsOf(namesOf(params))[0]
    if (bound === undefined) return { ok: false, code: 'AUTHORITY_REBIND_UNBOUND', reason: `${namesOf(params).join(', ')} is not bound` }
    params = await this.#withWords(bound.domain, await this.#parts.programs.nameable_(bound.domain, params))
    const plan = this.#planRebind(params, bound)
    if (!('assertion' in plan)) return plan
    const problem = await this.batchProblem_(plan.assertion, bound.domain, bound)
    if (problem !== null) return problem
    await this.#parts.changes.contentAhead_(plan.hashes)
    const res = await this.#parts.changes.submit_([plan.assertion], withApproval(params))
    return res.ok ? { ok: true, submitted: true, programHash: plan.programHash, factId: res.factId } : res
  }

  /** What a topic would run that is bound like this in `domain` (by default the page's): `program` is what a law is shown of, and `bound` what that is the hash of, for whoever proves or checks it. */
  programToBind({ domain = ROOT_TOPIC, ...params }: Omit<BindTopicParams, 'topic'> & { readonly domain?: string }): { readonly program: string; readonly bound: Uint8Array } {
    const { module, exportName = 'default', imports = {}, builtins = {}, config, interpreter = DEFAULT_INTERPRETER } = params
    const bound = programBytes({ module, exportName, imports, builtins, ...(config === undefined || config === null ? {} : { config }), interpreterRef: this.#parts.programs.registryOf_(domain)(interpreter, Number.MAX_SAFE_INTEGER)?.ref ?? '' })
    return { program: bytesToHex(sha256Sync(bound)), bound }
  }

  #planRebind(params: BindTopicParams, bound: BindRegister):
    | { ok: true; submitted: false; programHash: string }
    | { assertion: BindAssertion; hashes: readonly string[]; programHash: string } {
    const program = {
      module: params.module,
      exportName: params.exportName ?? 'default',
      imports: params.imports ?? {},
      builtins: params.builtins ?? {},
      ...(params.config === undefined || params.config === null ? {} : { config: params.config }),
      interpreter: params.interpreter ?? DEFAULT_INTERPRETER,
    }
    // The interpreter as the registry names it now (the fold resolves it again where the entry lands)
    const interpreterRef = this.#parts.programs.registryOf_(bound.domain)(program.interpreter, Number.MAX_SAFE_INTEGER)?.ref ?? ''
    const programHash = bindingProgramHash({ ...program, interpreterRef })
    const initialState = params.initialState === undefined || sameJsonValue(params.initialState, bound.initialState) ? {} : { initialState: params.initialState }
    // A no-op answered here only where the fold would call it one: it checks `bind` on the topic and
    // its seal first, so a caller without `bind`, or a sealed binding, submits and gets the fold's refusal
    const view = this.#parts.authority.view_, topics = namesOf(params)
    const mayNoOp = view !== null && topics.join() === bound.topics.join() && topics.every(t =>
      view.can(this.#parts.identity.publicKeyHex, 'bind', targetOfName(t), Number.MAX_SAFE_INTEGER) && !view.isBindSealed(t))
    const { withdrawn: _, ...line } = bound.follows ?? {}, follows = params.follows === undefined && params.module === bound.module && bound.follows ? line as Omit<FollowedLine, 'withdrawn'> : params.follows ?? undefined
    const words = wordsSaid(params.words ?? (bound.programHash === programHash ? bound.words : undefined))
    if (mayNoOp && bound.programHash === programHash && sameJsonValue(words.words, bound.words) && !('initialState' in initialState) && sameJsonValue(follows ?? null, bound.follows ? line : null) && (params.laws ?? []).every(law => bound.laws?.includes(law) === true)) return { ok: true, submitted: false, programHash }
    const assertion = {
      relation: 'rebind', topics, ...program, ...initialState,
      from: { programHash: bound.programHash, revision: bound.revision },
      ...(follows === undefined ? {} : { follows }),
      ...(params.laws && params.laws.length > 0 ? { laws: [...new Set(params.laws)].sort() } : {}),
      ...words,
    } satisfies AuthorityAssertion
    return { assertion, hashes: bindContent(assertion), programHash }
  }

  /** What stands against binding a batch program as `a` says, in place of `bound` or as the first (`BatchCalls.problem`), or null, as for any other. */
  async batchProblem_(a: BindAssertion, domain: string, bound?: BindRegister): Promise<BatchBindRefused | null> {
    const ref = this.#parts.programs.registryOf_(domain)(a.interpreter ?? DEFAULT_INTERPRETER, Number.MAX_SAFE_INTEGER)?.ref
    return ref !== BATCH_INTERPRETER_REF && (bound === undefined || !takesOver(bound)) || this.#parts.modulePrograms === null ? null : (await this.#parts.batches.batchCalls_()).problem(a, domain, bound)
  }

  /** The bindings in force of `domain` whose program couldn't take over from the one before, which runs on (`runs`). Bind another that can. `reason` is `unknown` on a device that started from a state after that. */
  refusedPrograms(name = ROOT_TOPIC): readonly { readonly binding: BindRegister; readonly runs: string; readonly reason: string }[] {
    const domain = this.#parts.domains.domainOf(name)
    const engine = this.#parts.domains.engines_.get(domain)
    return [...this.#parts.programs.bindingsAt_(Number.MAX_SAFE_INTEGER).values()].flatMap(binding => {
      const at = binding.domain === domain ? engine?.followed.get(binding.topics[0]!) : undefined, runs = binding.topics.map(t => engine?.getBinding(t)).find(hash => hash !== undefined)
      return at?.revision === binding.revision && at.refused !== null && runs !== undefined ? [{ binding, runs, reason: at.refused }] : []
    })
  }
}

/** What `LogSession` hands on to `SessionBinds`. */
export type SessionBindsCalls = Pick<SessionBinds, 'bindTopic' | 'setReducer' | 'reducerCommand' | 'bindTopics' | 'rebindTopic' | 'programToBind' | 'refusedPrograms'>

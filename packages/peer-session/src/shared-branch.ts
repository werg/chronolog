/**
 * Branches that several share: a log of their own, forked from what this one shows (`LogApplicationSession.branch({ shared: true })`, `joinBranch`). Loaded with the first one.
 */
import { roleMay } from '@chronolog/authority'
import { isTemplate, principalOf, ROOT_TOPIC, templateOf } from '@chronolog/canonical'
import { SET_REDUCER, type DomainFoldEngine, type OwnTopic } from '@chronolog/kernel'
import { contentResourceHashes } from '@chronolog/records'
import { BranchHistory, branchEntry } from './branch-history.js'
import { branchWrite } from './branch-write.js'
import { placeOfDomain } from './authority-acts.js'
import { domainUsesAt, type BindRegister } from './authority-registers.js'
import { registryAt } from './authority-names.js'
import type { LogAnswer, LogApplicationSession, LogOperation } from './log-application.js'
import { commandOfUpdate, forkStateDigest, type LogBranch, type LogBranchEntry, type LogBranchOutcome, type LogBranchSubmitResult } from './log-branch.js'
import type { KeptProgram, SetReducerInput } from './introduced-topics.js'
import type { DomainLogGenesis } from './log-session-types.js'
import type { LogSession, SetReducerParams } from './log-session.js'
import { SessionError } from './operation-error.js'
import { BATCH_INTERPRETER_REF, DEFAULT_INTERPRETER, DEFAULT_SQLITE_BUILTIN, REDUCER_SANDBOX_PROFILE, SQLITE_BUILTIN_PROFILE } from './program-registry.js'

export interface SharedBranchParent {
  readonly app: LogApplicationSession
  closed(): boolean
  /** Opens the branch's own log as this one was opened, keeping nothing. */
  open(genesis: DomainLogGenesis): Promise<LogApplicationSession>
}

/** A topic that no binding names: somebody introduced it (`own`), or a command made it in the family that `of` binds. */
type Unnamed = { readonly topic: string; readonly own: OwnTopic } | { readonly topic: string; readonly own?: undefined; readonly of: BindRegister }

/** Those of `domain`, each before the ones above it: a topic above may have a say in what is introduced below. Those of a batch program have no state to write down, and stay behind. */
function unnamed(engine: DomainFoldEngine, domain: string, bindings: Iterable<BindRegister>): readonly Unnamed[] {
  const named = new Map([...bindings].flatMap(b => b.domain === domain ? b.topics.map(t => [t, b] as const) : [])), depth = (topic: string) => topic.split('/').length
  return [...engine.topics].flatMap((topic): Unnamed[] => {
    if (named.has(topic)) return []
    const own = engine.ownTopic(topic), of = named.get(templateOf(topic, domain) ?? '')
    return own !== undefined ? [{ topic, own }] : of === undefined || of.interpreterRef === BATCH_INTERPRETER_REF ? [] : [{ topic, of }]
  }).sort((a, b) => depth(b.topic) - depth(a.topic) || (a.topic < b.topic ? -1 : 1))
}

/** `LogApplicationSession.branch`, for a branch that others join. `at`: from a moment of the past. */
export async function openSharedBranch(parent: SharedBranchParent, domain: string, at: Awaited<ReturnType<LogSession['branchBaseAt']>> | undefined): Promise<LogBranch> {
  const { app } = parent
  // What a topic starts from stands in the rules of the branch (`bind`), which the service reads. In a private domain a sealed write says it first (`begin`).
  // A batch program takes over no topic that has a state already
  const sealed = app.session.getEngine(domain).label !== 'public', bindings = app.session.bindings().filter(b => b.domain === domain)
  if (sealed && bindings.some(b => b.interpreterRef === BATCH_INTERPRETER_REF)) throw new SessionError('BRANCH_SHARED_PRIVATE')
  // The branch starts from what this device shows now, its base named in the child's genesis;
  // send this device's writes first, so every participant can fetch the facts it names
  await app.sync()
  const forked = await app.session.fork({
    topic: domain,
    lifetime: 'ephemeral',
    ...(at !== undefined ? { at } : {}),
  })
  if (forked.childGenesis === undefined) throw new SessionError('BRANCH_SHARED_REQUIRES_HOST')
  const child = await parent.open(forked.childGenesis), begun: string[] = []
  try {
    for (const [group, { key, pseudonymSeed }] of forked.groupKeys ?? []) child.session.setGroupKey(group, key, pseudonymSeed)
    await child.sync()
    // One bind for each name, also of those bound together: each topic starts from its own state
    const topics = bindings.flatMap(b => b.topics.map(topic => ({ topic, b, state: isTemplate(topic) ? undefined : forked.engine.getTopicState(topic) })))
    // All of them before any is bound: a bound topic may have a say in those below it
    if (sealed) for (const { topic, b, state } of topics) {
      if (state !== undefined) begun.push(await begin(app, child, { topic, module: b.module, interpreter: await interpreterIn(child.session, b), state: structuredClone(state) }))
    }
    for (const one of unnamed(forked.engine, domain, bindings)) {
      const state: unknown = structuredClone(forked.engine.getTopicState(one.topic))
      begun.push(await begin(app, child, { topic: one.topic, state, ...await programIn(child.session, domain, one) }))
    }
    for (const { topic, b, state } of topics) {
      const res = await child.session.bindTopic({
        topic,
        module: b.module,
        interpreter: await interpreterIn(child.session, b),
        exportName: b.exportName,
        imports: b.imports,
        builtins: await builtinsIn(child.session, b),
        initialState: sealed || state === undefined ? b.initialState : structuredClone(state),
        ...(b.config !== undefined ? { config: b.config } : {}),
        ...(b.words !== undefined ? { words: b.words } : {}),
      })
      if (!res.ok) throw new SessionError('BRANCH_BIND_FAILED', `BRANCH_BIND_FAILED:${topic}:${res.code}`)
    }
    await child.sync()
  } catch (err) {
    await child.close()
    throw err
  }
  return wrapSharedBranch(parent, domain, child, forked.childGenesis, begun)
}

/** The reducer that `one` gets in the branch. An introduced topic stays its owner's. One of a family has the family's program, so that is its own again once it is bound. */
async function programIn(session: LogSession, domain: string, one: Unnamed): Promise<Omit<SetReducerParams, 'topic' | 'state'>> {
  if (one.own === undefined) {
    const { module, exportName, imports, builtins, config } = one.of, interpreter = await interpreterIn(session, one.of)
    // What a binding has for its builtins are their refs already, and those are part of the program's hash
    await builtinsIn(session, one.of)
    return { ...await session.asBound(domain, { module, exportName, imports, builtins, ...(config === undefined ? {} : { config }) }), interpreter }
  }
  const { interpreterHash, interpreter, ...program } = one.own.program as KeptProgram, { owner, below, sealed } = one.own
  return { ...program, interpreter: await interpreterIn(session, { interpreter, interpreterRef: `cas:sha256-${interpreterHash}`, domain }), owner, below, ...(sealed ? { sealed } : {}) }
}

/**
 * Has a topic begin with `state`, by a write that is sealed like any other where the domain is private (`setReducer`). One that a binding names is taken over by
 * the `bind` after it, which keeps its state. Nothing runs until then, so its program is named without its config.
 */
async function begin(app: LogApplicationSession, child: LogApplicationSession, params: Parameters<LogApplicationSession['setReducer']>[0]): Promise<string> {
  // What the state names is sealed anew for the branch, so all of it has to be here
  const named = contentResourceHashes([params.state, params.module ?? null, params.imports ?? {}, params.config ?? null])
  if (named.length > 0) await app.session.fetchContent(named)
  const op = await child.setReducer(params), { outcome, rejectionCode, lacks } = await op.materialized()
  if (outcome !== 'accepted') throw Object.assign(new SessionError('BRANCH_BIND_FAILED', `BRANCH_BIND_FAILED:${params.topic}:${rejectionCode ?? outcome}`), lacks === undefined ? {} : { lacks })
  return op.id
}

/** What each of `topics` began with in the branch, and the writes that said so (`begin`). */
async function beginnings(child: LogApplicationSession, domain: string, topics: ReadonlySet<string>): Promise<{ readonly states: ReadonlyMap<string, string>; readonly begun: readonly string[] }> {
  const states = new Map<string, string>(), begun: string[] = []
  for (let cursor: string | undefined; states.size < topics.size;) {
    const page = await child.history({ topics: [...topics], ...(cursor === undefined ? {} : { cursor }), limit: 256 })
    for (const { factId, parts, domain: of } of page.commands) for (const { topic, command, input, outcome } of of === domain ? parts : []) {
      // A topic is introduced once: whatever says it again changes its reducer alone
      if (command !== SET_REDUCER || outcome !== 'accepted' || !topics.has(topic) || states.has(topic)) continue
      states.set(topic, forkStateDigest((input as SetReducerInput).state ?? {}))
      begun.push(factId)
    }
    if (!page.more) break
    cursor = page.next
  }
  return { states, begun }
}

/** The name that the branch's log has for the interpreter of `b`. Where the parent's stands for another there, it is named first, and allowed. */
async function interpreterIn(session: LogSession, { interpreter, interpreterRef, domain }: Pick<BindRegister, 'interpreter' | 'interpreterRef' | 'domain'>): Promise<string> {
  const now = () => session.authority!.latest().registers, last = Number.MAX_SAFE_INTEGER
  const known = [interpreter, DEFAULT_INTERPRETER].find(name => registryAt(now(), name, last, placeOfDomain(domain))?.ref === interpreterRef)
  if (known !== undefined) return known
  const must = async (...says: Parameters<LogSession['submitAuthority']>[0]) => {
    const said = await session.submitAuthority(says)
    if (!said.ok) throw new SessionError('BRANCH_BIND_FAILED', `BRANCH_BIND_FAILED:${interpreter}:${said.code}`)
  }
  await must({ relation: 'registry_entry', at: '/', registry: 'interpreter', name: interpreter, ref: interpreterRef, profile: REDUCER_SANDBOX_PROFILE })
  for (const topic of new Set([ROOT_TOPIC, domain])) {
    const uses = domainUsesAt(now(), topic, last) ?? []
    if (!uses.includes(interpreter)) await must({ relation: 'settings', topic, allows: [...uses, interpreter].sort() })
  }
  return interpreter
}

/** Ensure any custom `chronolog:sqlite` builtin ref of `b` is registered in the branch's log before binding. */
async function builtinsIn(session: LogSession, { builtins, domain }: BindRegister): Promise<Readonly<Record<string, string>>> {
  const sqliteRef = builtins['chronolog:sqlite']
  if (sqliteRef === undefined || !/^cas:sha256-[0-9a-f]{64}$/u.test(sqliteRef)) return builtins
  const now = () => session.authority!.latest().registers, last = Number.MAX_SAFE_INTEGER
  const existing = [...now().registry.entries()].find(([name, segs]) => !name.includes(' ') && segs.at(-1)?.registry === 'builtin' && segs.at(-1)?.ref === sqliteRef)?.[0]
  if (existing !== undefined) return { ...builtins, 'chronolog:sqlite': existing }
  const name = DEFAULT_SQLITE_BUILTIN
  const must = async (...says: Parameters<LogSession['submitAuthority']>[0]) => {
    const said = await session.submitAuthority(says)
    if (!said.ok) throw new SessionError('BRANCH_BIND_FAILED', `BRANCH_BIND_FAILED:${name}:${said.code}`)
  }
  await must({ relation: 'registry_entry', at: '/', registry: 'builtin', name, ref: sqliteRef, profile: SQLITE_BUILTIN_PROFILE })
  for (const topic of new Set([ROOT_TOPIC, domain])) {
    const uses = domainUsesAt(now(), topic, last) ?? []
    if (!uses.includes(name)) await must({ relation: 'settings', topic, allows: [...uses, name].sort() })
  }
  return { ...builtins, 'chronolog:sqlite': name }
}

/** `LogApplicationSession.joinBranch`. */
export async function joinSharedBranch(parent: SharedBranchParent, domain: string, genesis: DomainLogGenesis): Promise<LogBranch> {
  const child = await parent.open(genesis)
  let begun: readonly string[]
  try {
    await child.sync()
    begun = await checkBranchBase(parent.app, domain, genesis, child)
  } catch (err) {
    await child.close()
    throw err
  }
  return wrapSharedBranch(parent, domain, child, genesis, begun)
}

/**
 * A participant forks from the base the child's genesis names (`ForkBase`), never another: fold
 * it from this log (syncing once if a fact of it is missing here), and require the child to bind
 * every topic the base binds, at the state the base folds to. Refuses with
 * `BRANCH_BASE_MISSING` (no base named, or not a child of this log), `BRANCH_BASE_UNAVAILABLE`
 * (its facts are not all here after a sync), `BRANCH_BASE_INCOMPLETE` (a topic unbound in the
 * child) or `BRANCH_BASE_MISMATCH:<topic>`; `BRANCH_DOMAIN_LOCKED` where this device has no key of
 * the child yet (`LogBranch.admit`). Returns the writes that say what its topics begin with.
 */
async function checkBranchBase(app: LogApplicationSession, domain: string, genesis: DomainLogGenesis, child: LogApplicationSession): Promise<readonly string[]> {
  const base = genesis.origin?.base
  if (base === undefined || genesis.origin?.parentLogId !== app.logId || base.domain !== domain) throw new SessionError('BRANCH_BASE_MISSING')
  const { label } = child.session.getEngine(domain), sealed = label !== 'public'
  if (sealed && child.session.getGroupKey(label) === null) throw new SessionError('BRANCH_DOMAIN_LOCKED')
  const foldBase = async () => {
    try { return await app.session.foldForkBase(base) } catch (err) {
      if (err instanceof Error && err.message.startsWith('FORK_BASE_')) return { kind: 'missing' as const }
      throw err
    }
  }
  let folded = await foldBase()
  if (folded.kind === 'missing') {
    await app.sync()
    folded = await foldBase()
  }
  if (folded.kind === 'missing') throw new SessionError('BRANCH_BASE_UNAVAILABLE')
  const expected = new Map<string, string>(), begins = new Set<string>(), bindings = [...app.session.authority?.latest().registers.bindings.values() ?? []]
  // No binding says of these that they are there
  const others = new Set(unnamed(folded.engine, domain, bindings).map(({ topic }) => topic))
  for (const topic of others) {
    expected.set(topic, forkStateDigest(folded.engine.getTopicState(topic)))
    begins.add(topic)
  }
  for (const b of bindings) {
    if (b.domain === domain) for (const topic of b.topics) {
      const state = isTemplate(topic) ? undefined : folded.engine.getTopicState(topic)
      expected.set(topic, forkStateDigest(state === undefined ? b.initialState : state))
      if (sealed && state !== undefined) begins.add(topic)
    }
  }
  const bound = new Map<string, string>()
  for (const b of child.session.authority?.latest().registers.bindings.values() ?? []) if (b.domain === domain) for (const topic of b.topics) bound.set(topic, forkStateDigest(b.initialState))
  const { states, begun } = begins.size === 0 ? { states: new Map<string, string>(), begun: [] } : await beginnings(child, domain, begins)
  for (const [topic, digest] of expected) {
    const got = begins.has(topic) ? others.has(topic) || bound.has(topic) ? states.get(topic) : undefined : bound.get(topic)
    if (got === undefined) throw new SessionError('BRANCH_BASE_INCOMPLETE', `BRANCH_BASE_INCOMPLETE:${topic}`)
    if (got !== digest) throw new SessionError('BRANCH_BASE_MISMATCH', `BRANCH_BASE_MISMATCH:${topic}`)
  }
  return begun
}

function wrapSharedBranch(parent: SharedBranchParent, domain: string, child: LogApplicationSession, genesis: DomainLogGenesis, begun: readonly string[]): LogBranch {
  const history = new BranchHistory()
  const { pending } = history
  // What is no news to the parent: what went there, and what the topics began with
  const promotedFactIds = new Set<string>(begun)
  let closed = false
  const unsubChild = child.onChange(() => { if (!closed) history.notify() })
  const collectSharedEntries = async (): Promise<readonly LogBranchEntry[]> => {
    const out: LogBranchEntry[] = []
    const seen = new Set<string>()
    let cursor: string | undefined
    for (;;) {
      const page = await child.history({ ...(cursor !== undefined ? { cursor } : {}), limit: 256 })
      for (const cmd of page.commands) {
        if (cmd.domain !== domain || cmd.hidden === true || promotedFactIds.has(cmd.factId) || seen.has(cmd.factId)) continue
        const acceptedParts = cmd.parts.filter(p => p.outcome === 'accepted')
        if (acceptedParts.length === 0 || acceptedParts.length !== cmd.parts.length) continue
        seen.add(cmd.factId)
        out.push({
          factId: cmd.factId,
          submission: {
            updates: acceptedParts.map(p => ({ topic: p.topic, command: p.command, input: p.input })),
            ...(cmd.authorTimeMs !== null ? { authorTimeMs: cmd.authorTimeMs } : {}),
          },
          outcomes: acceptedParts.map(p => ({
            topic: p.topic,
            command: p.command,
            outcome: 'accepted' as const,
            reason: null,
            fuel: 0,
          })),
        })
      }
      if (!page.more) break
      cursor = page.next
    }
    return out
  }
  const branch: LogBranch = {
    domain,
    shared: true,
    persisted: false,
    genesis,
    logId: genesis.logId,
    get pending() { return [...pending] },
    submit: async ({ states: named, ...submission }): Promise<LogBranchSubmitResult> => {
      if (closed || parent.closed()) throw new SessionError('BRANCH_CLOSED')
      // The branch's fold answers, as for any write (submit pushes it on its own); finality on
      // the child log stays the caller's opt-in
      const op = await child.submit(submission) as LogOperation | LogAnswer
      const states = () => Object.fromEntries((named ?? []).map(topic => [topic, child.topic(topic)]))
      if (!op.stored) return { factId: null, accepted: true, stored: false, outcomes: op.outcomes, states: states() }
      const done = await op.materialized()
      const parts = submission.updates.map(u => ({ topic: u.topic, command: commandOfUpdate(u) }))
      const final = child.session.factStatus(domain, op.id) === 'final'
      const engine = child.session.getEngine(domain)
      const outcomes: LogBranchOutcome[] = parts.map((p, i) => {
        const o = final ? child.session.settledOutcome(domain, op.id, i) : engine.getOutcome(op.id, i)
        return {
          topic: p.topic,
          command: p.command,
          outcome: o?.status === 'accepted' || (o === undefined && done.outcome === 'accepted') ? 'accepted' : 'rejected',
          reason: o?.reason ?? done.rejectionCode,
          ...(o?.lacks === undefined ? {} : { lacks: o.lacks }),
          fuel: o?.totalFuel ?? 0,
          ...(o?.result !== undefined ? { result: o.result } : {}),
        }
      })
      const accepted = done.outcome === 'accepted'
      if (accepted) {
        pending.push(branchEntry(submission, { factId: op.id, outcomes }))
        history.notify()
      }
      return { factId: op.id, accepted, stored: accepted, outcomes, states: states() }
    },
    write: branchWrite(submission => branch.submit(submission)),
    query: (topic, input) => child.query(topic, input),
    topic: name => child.topic(name),
    readView: () => child.readView(),
    content: child.content,
    simulate: submission => child.simulate(submission),
    onChange: history.subscribe,
    rebase: async () => {
      if (closed || parent.closed()) throw new SessionError('BRANCH_CLOSED')
      await child.sync()
      history.notify()
      return { rebased: 0, conflicts: [] }
    },
    admit: async (principalHex, role = 'writer') => {
      if (closed || parent.closed()) throw new SessionError('BRANCH_CLOSED')
      const registers = parent.app.session.authority?.latest().registers, id = principalOf(principalHex), wrapKeyHex = registers?.wrapKeys.get(id), accountId = registers?.accounts.get(id)
      await child.admit({ key: id, gives: [{ may: [roleMay(role)] }], ...(accountId === undefined ? {} : { as: { account: accountId } }), ...(wrapKeyHex === undefined ? {} : { wrapKeyHex }) })
    },
    rollback: async () => {
      throw new SessionError('BRANCH_SHARED_ROLLBACK_UNSUPPORTED')
    },
    reset: async () => {
      throw new SessionError('BRANCH_SHARED_RESET_UNSUPPORTED')
    },
    publish: async (pubOpts = {}) => {
      if (closed || parent.closed()) throw new SessionError('BRANCH_CLOSED')
      await child.sync()
      const allEntries = pubOpts.indices !== undefined
        ? pending
        : await (async () => {
            const fromHistory = await collectSharedEntries()
            const seen = new Set(fromHistory.map(e => e.factId))
            const merged = [...fromHistory]
            for (const local of pending) {
              if (!seen.has(local.factId) && !promotedFactIds.has(local.factId)) merged.push(local)
            }
            return merged
          })()
      return history.publish(pubOpts, {
        prefix: `sbranch.${genesis.logId.slice(0, 16)}`,
        entries: allEntries,
        submit: submission => parent.app.submit(submission),
        committed: ids => {
          for (const id of ids) promotedFactIds.add(id)
          history.notify()
        },
      })
    },
    close: async () => {
      if (closed) return
      closed = true
      unsubChild()
      history.close()
      await child.close()
    },
    destroy: async () => {
      await branch.close()
    },
  }
  return branch
}

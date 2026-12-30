/**
 * Branches that several share: a log of their own, forked from what this one shows (`LogApplicationSession.branch({ shared: true })`, `joinBranch`). Loaded with the first one.
 */
import { isTemplate, ROOT_TOPIC } from '@chronolog/canonical'
import { BranchHistory, branchEntry } from './branch-history.js'
import { branchWrite } from './branch-write.js'
import { domainUsesAt, registryAt, type BindRegister } from './datalog-authority.js'
import type { LogAnswer, LogApplicationSession, LogOperation } from './log-application.js'
import { commandOfUpdate, forkStateDigest, type LogBranch, type LogBranchEntry, type LogBranchOutcome, type LogBranchSubmitResult } from './log-branch.js'
import type { DomainLogGenesis } from './log-session-types.js'
import type { LogSession } from './log-session.js'
import { SessionError } from './operation-error.js'
import { DEFAULT_INTERPRETER, DEFAULT_SQLITE_BUILTIN, REDUCER_SANDBOX_PROFILE, SQLITE_BUILTIN_PROFILE } from './program-registry.js'

export interface SharedBranchParent {
  readonly app: LogApplicationSession
  closed(): boolean
  /** Opens the branch's own log as this one was opened, keeping nothing. */
  open(genesis: DomainLogGenesis): Promise<LogApplicationSession>
}

/** `LogApplicationSession.branch`, for a branch that others join. `at`: from a moment of the past. */
export async function openSharedBranch(parent: SharedBranchParent, domain: string, at: Awaited<ReturnType<LogSession['branchBaseAt']>> | undefined): Promise<LogBranch> {
  const { app } = parent
  // The branch starts from what this device shows now, its base named in the child's genesis;
  // send this device's writes first, so every participant can fetch the facts it names
  await app.sync()
  const forked = await app.session.fork({
    topic: domain,
    lifetime: 'ephemeral',
    ...(at !== undefined ? { at } : {}),
  })
  if (forked.childGenesis === undefined) throw new SessionError('BRANCH_SHARED_REQUIRES_HOST')
  const child = await parent.open(forked.childGenesis)
  await child.sync()
  const bindings = app.session.authority?.latest().registers.bindings
  if (bindings !== undefined) {
    // One bind for each name, also of those bound together: each topic starts from its own state
    for (const [topic, b] of [...bindings.values()].flatMap(b => b.domain === domain ? b.topics.map(t => [t, b] as const) : [])) {
      const state = isTemplate(topic) ? undefined : forked.engine.getTopicState(topic)
      const res = await child.session.bindTopic({
        topic,
        module: b.module,
        interpreter: await interpreterIn(child.session, b),
        exportName: b.exportName,
        imports: b.imports,
        builtins: await builtinsIn(child.session, b),
        initialState: state === undefined ? b.initialState : structuredClone(state),
        ...(b.config !== undefined ? { config: b.config } : {}),
      })
      if (!res.ok) {
        await child.close()
        throw new SessionError('BRANCH_BIND_FAILED', `BRANCH_BIND_FAILED:${topic}:${res.code}`)
      }
    }
    await child.sync()
  }
  return wrapSharedBranch(parent, domain, child, forked.childGenesis)
}

/** The name that the branch's log has for the interpreter of `b`. Where the parent's stands for another there, it is named first, and allowed. */
async function interpreterIn(session: LogSession, { interpreter, interpreterRef, domain }: BindRegister): Promise<string> {
  const now = () => session.authority!.latest().registers, last = Number.MAX_SAFE_INTEGER
  const known = [interpreter, DEFAULT_INTERPRETER].find(name => registryAt(now(), name, last)?.ref === interpreterRef)
  if (known !== undefined) return known
  const must = async (...says: Parameters<LogSession['submitAuthority']>[0]) => {
    const said = await session.submitAuthority(says)
    if (!said.ok) throw new SessionError('BRANCH_BIND_FAILED', `BRANCH_BIND_FAILED:${interpreter}:${said.code}`)
  }
  await must({ relation: 'registry_entry', registry: 'interpreter', name: interpreter, ref: interpreterRef, profile: REDUCER_SANDBOX_PROFILE })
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
  const existing = [...now().registry.entries()].find(([, segs]) => segs.at(-1)?.registry === 'builtin' && segs.at(-1)?.ref === sqliteRef)?.[0]
  if (existing !== undefined) return { ...builtins, 'chronolog:sqlite': existing }
  const name = DEFAULT_SQLITE_BUILTIN
  const must = async (...says: Parameters<LogSession['submitAuthority']>[0]) => {
    const said = await session.submitAuthority(says)
    if (!said.ok) throw new SessionError('BRANCH_BIND_FAILED', `BRANCH_BIND_FAILED:${name}:${said.code}`)
  }
  await must({ relation: 'registry_entry', registry: 'builtin', name, ref: sqliteRef, profile: SQLITE_BUILTIN_PROFILE })
  for (const topic of new Set([ROOT_TOPIC, domain])) {
    const uses = domainUsesAt(now(), topic, last) ?? []
    if (!uses.includes(name)) await must({ relation: 'settings', topic, allows: [...uses, name].sort() })
  }
  return { ...builtins, 'chronolog:sqlite': name }
}

/** `LogApplicationSession.joinBranch`. */
export async function joinSharedBranch(parent: SharedBranchParent, domain: string, genesis: DomainLogGenesis): Promise<LogBranch> {
  const child = await parent.open(genesis)
  try {
    await child.sync()
    await checkBranchBase(parent.app, domain, genesis, child)
  } catch (err) {
    await child.close()
    throw err
  }
  return wrapSharedBranch(parent, domain, child, genesis)
}

/**
 * A participant forks from the base the child's genesis names (`ForkBase`), never another: fold
 * it from this log (syncing once if a fact of it is missing here), and require the child to bind
 * every topic the base binds, at the state the base folds to. Refuses with
 * `BRANCH_BASE_MISSING` (no base named, or not a child of this log), `BRANCH_BASE_UNAVAILABLE`
 * (its facts are not all here after a sync), `BRANCH_BASE_INCOMPLETE` (a topic unbound in the
 * child) or `BRANCH_BASE_MISMATCH:<topic>`.
 */
async function checkBranchBase(app: LogApplicationSession, domain: string, genesis: DomainLogGenesis, child: LogApplicationSession): Promise<void> {
  const base = genesis.origin?.base
  if (base === undefined || genesis.origin?.parentLogId !== app.logId || base.domain !== domain) throw new SessionError('BRANCH_BASE_MISSING')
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
  const expected = new Map<string, string>()
  for (const b of app.session.authority?.latest().registers.bindings.values() ?? []) {
    if (b.domain === domain) for (const topic of b.topics) {
      const state = isTemplate(topic) ? undefined : folded.engine.getTopicState(topic)
      expected.set(topic, forkStateDigest(state === undefined ? b.initialState : state))
    }
  }
  const bound = new Map<string, string>()
  for (const b of child.session.authority?.latest().registers.bindings.values() ?? []) if (b.domain === domain) for (const topic of b.topics) bound.set(topic, forkStateDigest(b.initialState))
  for (const [topic, digest] of expected) {
    const got = bound.get(topic)
    if (got === undefined) throw new SessionError('BRANCH_BASE_INCOMPLETE', `BRANCH_BASE_INCOMPLETE:${topic}`)
    if (got !== digest) throw new SessionError('BRANCH_BASE_MISMATCH', `BRANCH_BASE_MISMATCH:${topic}`)
  }
}

function wrapSharedBranch(parent: SharedBranchParent, domain: string, child: LogApplicationSession, genesis: DomainLogGenesis): LogBranch {
  const history = new BranchHistory()
  const { pending } = history
  const promotedFactIds = new Set<string>()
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

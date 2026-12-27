import { assertKnownOptions, optionKeys, ROOT_TOPIC } from '@chronolog/canonical'
import type { BytesStore } from '@chronolog/records'
import { SessionError } from './operation-error.js'
import { BranchHistory, branchEntry } from './branch-history.js'
import { branchWrite } from './branch-write.js'
import type { BranchJournal } from './branch-journal.js'
import type { BranchBase } from './past-reads.js'
import type { LogApplicationSession, LogSimulation, LogSubmission } from './log-application.js'
import {
  commandOfUpdate, mapBranchOutcomes,
  type LogBranch, type LogBranchConflict, type LogBranchOptions, type LogBranchRebaseResult, type SessionBranchEngine,
} from './log-branch.js'

interface LocalBranchParent {
  readonly journal: BranchJournal | undefined
  readonly follow: boolean
  readonly onRebase: LogBranchOptions['onRebase']
  readonly submit: LogApplicationSession['submit'] | undefined
  domainOf(topic: string): string
  checkExpectations(expects: LogSubmission['expects']): void
  onChange(listener: () => void): () => void
  closed(): boolean
  release(handle: LogBranch): void
}

const LOG_BRANCH_OPTIONS = optionKeys<LogBranchOptions>()(['topic', 'shared', 'scratchpad', 'persist', 'follow', 'at', 'onRebase'])

/** `LogApplicationSession.branch`. */
export async function branchOf(app: LogApplicationSession, options: LogBranchOptions, { store, opened, closed, shared, checkExpectations }: {
  readonly store: BytesStore
  /** The local branches that are open. */
  readonly opened: Set<LogBranch>
  readonly closed: () => boolean
  readonly shared: (domain: string, at: BranchBase | undefined) => Promise<LogBranch>
  readonly checkExpectations: (domain: string, expects: LogSubmission['expects']) => void
}): Promise<LogBranch> {
  assertKnownOptions(options, LOG_BRANCH_OPTIONS, 'LogApplicationSession.branch')
  const { session, logId } = app, domain = session.domainOf(options.topic ?? ROOT_TOPIC)
  // A branch from a past moment starts from that moment and stays there: following the log
  // would rebase it onto now
  if (options.at !== undefined && options.follow === true) throw new SessionError('BRANCH_AT_FOLLOW_UNSUPPORTED')
  const at = options.at === undefined ? undefined : await session.branchBaseAt(domain, options.at)
  if (options.shared === true) {
    if (options.scratchpad === true) throw new SessionError('BRANCH_SCRATCHPAD_LOCAL_ONLY')
    if (options.persist !== undefined) throw new SessionError('BRANCH_PERSIST_LOCAL_ONLY')
    return shared(domain, at)
  }
  const journal = options.persist === undefined ? undefined : new (await import('./branch-journal.js')).BranchJournal(store, logId, domain, options.persist)
  if (journal && options.scratchpad) throw new SessionError('BRANCH_PERSIST_CONFLICTS_SCRATCHPAD')
  if (journal && at) throw new SessionError('BRANCH_PERSIST_AT_UNSUPPORTED')
  const engine = await session.openBranch(domain, {
    scratchpad: options.scratchpad === true,
    isolateCas: true,
    guestElevate: journal !== undefined,
    ...(journal && { casPrefix: journal.casPrefix }),
    ...(at && { base: at.engine }),
  })
  const branch = await openLocalBranch(engine, {
    journal, follow: options.follow ?? (!options.scratchpad && !journal && !at), onRebase: options.onRebase,
    submit: options.scratchpad ? undefined : submission => app.submit(submission),
    domainOf: topic => session.domainOf(topic),
    checkExpectations: expects => checkExpectations(domain, expects),
    onChange: listener => app.onChange(listener),
    closed,
    release: handle => opened.delete(handle),
  })
  if (closed()) { await branch.close(); throw new Error('SESSION_CLOSED') }
  opened.add(branch)
  return branch
}

/** One local branch lifecycle. A journal adds durability and a submit
 * capability allows publication. Neither changes how a command folds. */
async function openLocalBranch(engine: SessionBranchEngine, parent: LocalBranchParent): Promise<LogBranch> {
  const { domain } = engine
  const { journal, follow } = parent
  const persistId = journal?.id
  const history = new BranchHistory()
  const { pending } = history
  let closed = false
  let closing: Promise<void> | undefined
  let destroying: Promise<void> | undefined
  // The fold sees the same command, assumptions and author time whether
  // it advances the live head, a preview, or a head rebuilt from history.
  const run = async (apply: SessionBranchEngine['apply'], submission: Parameters<LogBranch['submit']>[0]) => {
    submission.signal?.throwIfAborted()
    parent.checkExpectations(submission.expects)
    if (!submission.updates.length) throw new Error('SUBMIT_EMPTY')
    const parts = submission.updates.map(update => {
      if (parent.domainOf(update.topic) !== domain) throw new Error(`CROSS_DOMAIN_WRITE:${domain},${update.topic}`)
      return { topic: update.topic, command: commandOfUpdate(update), input: update.input }
    })
    const res = await apply(parts, submission)
    return {
      factId: res.factId, accepted: res.accepted,
      outcomes: mapBranchOutcomes(parts, res.outcomes), states: res.topicStates,
    }
  }
  let invalid: Error | null = null
  const invalidate = (error: unknown): never => {
    invalid = error instanceof Error ? error : new SessionError('BRANCH_PERSIST_FAILED', undefined, { cause: error })
    throw invalid
  }
  const persistState = async (): Promise<void> => {
    // A failed save must never expose an uncommitted fold as the branch head.
    try { await journal?.save(pending, engine.exportState()) }
    catch (error) { invalidate(error) }
  }
  const doRebase = async (): Promise<LogBranchRebaseResult> => {
    await engine.resetToParent()
    const previous = pending.splice(0, pending.length)
    const conflicts: LogBranchConflict[] = []
    for (const entry of previous) {
      const result = await run((parts, options) => engine.apply(parts, options), entry.submission)
      if (result.accepted) pending.push(branchEntry(entry.submission, result, entry))
      else conflicts.push({ entry, outcomes: result.outcomes })
    }
    await persistState()
    const result: LogBranchRebaseResult = { rebased: pending.length, conflicts }
    try { parent.onRebase?.(result) } catch (error) { console.warn('Branch rebase listener failed', error) }
    history.notify()
    return result
  }

  if (journal) {
    try {
      const saved = await journal.load()
      if (!saved) await persistState()
      else {
        for (const entry of saved.entries) pending.push(entry)
        if (follow || !engine.importState(saved.state())) await doRebase()
      }
    } catch (error) {
      engine.close()
      throw error
    }
  }

  // Applying a write clones the current fold. Serialize changes through journal
  // publication so concurrent calls cannot clone and overwrite the same head.
  let publishing = false
  let tail: Promise<void> = Promise.resolve()
  const active = (): void => {
    if (closed || parent.closed()) throw new SessionError('BRANCH_CLOSED')
    if (invalid) throw invalid
  }
  const mutate = <T>(work: () => Promise<T>): Promise<T> => {
    const result = tail.then(() => { active(); return work() })
    tail = result.then(() => undefined, () => undefined)
    return result
  }
  const replay = () => doRebase().catch(invalidate)
  const unsubParent = follow
    ? parent.onChange(() => {
        if (closed || publishing) return
        void mutate(replay).catch(error => { if (!closed) console.warn('Branch rebase failed', error) })
      })
    : () => {}

  const branch: LogBranch = {
    domain,
    shared: false,
    persisted: journal !== undefined,
    ...(persistId !== undefined ? { persistId } : {}),
    get pending() { return [...pending] },
    openPreview: async () => {
      await tail
      active()
      let apply: SessionBranchEngine['apply'] | undefined = engine.openPreview()
      return {
        submit: submission => mutate(() => {
          if (!apply) throw new SessionError('BRANCH_PREVIEW_CLOSED')
          return run(apply, submission)
        }),
        close: async () => { apply = undefined },
      }
    },
    submit: (submission) => mutate(async () => {
      const res = await run((parts, options) => engine.apply(parts, options), submission)
      if (res.accepted) {
        pending.push(branchEntry(submission, res))
        await persistState()
        history.notify()
      }
      return res
    }),
    write: branchWrite(submission => branch.submit(submission)),
    query: async (topic, input) => {
      await tail
      active()
      return engine.query(topic, input)
    },
    topicState: topic => { active(); return engine.topicState(topic) },
    simulate: async (submission): Promise<LogSimulation> => {
      submission.signal?.throwIfAborted()
      await tail
      active()
      const authorTimeMs = submission.authorTimeMs ?? Date.now()
      const { outcomes, states } = await run(engine.simulate, { ...submission, authorTimeMs })
      return { outcomes, states, authorTimeMs }
    },
    subscribe: history.subscribe,
    rebase: () => mutate(replay),
    rollback: (toIndex: number) => mutate(async () => {
      if (!Number.isSafeInteger(toIndex) || toIndex < 0 || toIndex > pending.length) {
        throw new SessionError('BRANCH_ROLLBACK_OUT_OF_RANGE')
      }
      if (toIndex === pending.length) return
      pending.splice(toIndex)
      await replay()
    }),
    reset: () => mutate(async () => {
      pending.length = 0
      await engine.resetToParent().catch(invalidate)
      await persistState()
      await engine.clearOverlay()
      history.notify()
    }),
    publish: (pubOpts = {}) => mutate(async () => {
      if (!parent.submit) throw new SessionError('BRANCH_SCRATCHPAD_LOCAL_ONLY')
      publishing = true
      try {
        return await history.publish(pubOpts, {
          prefix: `branch.${(persistId ?? 'eph').slice(0, 32)}`,
          prepare: () => engine.promoteCasToParent(),
          submit: parent.submit,
          committed: replay,
        })
      } finally { publishing = false }
    }),
    exportCas: async (roots, exportOpts = {}) => {
      await tail
      active()
      if (typeof engine.exportCas !== 'function') throw new SessionError('BRANCH_EXPORT_UNSUPPORTED')
      return engine.exportCas(roots, exportOpts)
    },
    close: () => closing ??= (async () => {
      closed = true
      unsubParent()
      // Cancel disposable work promptly. Durable writes must finish journaling first.
      if (journal) await tail
      engine.close()
      history.close()
      parent.release(branch)
    })(),
    destroy: () => destroying ??= (async () => {
      await branch.close()
      await journal?.remove()
      await engine.clearOverlay()
    })(),
  }
  return branch
}

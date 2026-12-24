import type { LogOperation, LogSubmission } from './log-application.js'
import type { LogBranch, LogBranchEntry, LogBranchSubmitResult } from './log-branch.js'

export function branchWrite(submit: LogBranch['submit']): LogBranch['write'] {
  return (topic, command, input, options) => submit({
    updates: [{ topic, command, input }],
    ...(options?.attest !== undefined ? { attest: options.attest } : {}),
    ...(options?.authorTimeMs !== undefined ? { authorTimeMs: options.authorTimeMs } : {}),
  })
}

/** Only replayable fields belong to the history. Signals and publication
 * policy belong to the individual attempt. */
export function branchEntry(
  submission: Parameters<LogBranch['submit']>[0],
  result: Pick<LogBranchSubmitResult, 'factId' | 'outcomes'>,
  previous?: LogBranchEntry,
): LogBranchEntry {
  return {
    factId: result.factId,
    ...(previous && { originalFactId: previous.originalFactId ?? previous.factId }),
    submission: {
      updates: submission.updates,
      ...(submission.authorTimeMs !== undefined ? { authorTimeMs: submission.authorTimeMs } : {}),
      ...(submission.expects !== undefined ? { expects: submission.expects } : {}),
      // A rebase and a publish declare what the write declared
      ...(submission.content !== undefined && submission.content.length > 0 ? { content: [...submission.content] } : {}),
    },
    outcomes: result.outcomes.map(({ applies: _sent, ...outcome }) => outcome),
  }
}

/** Local folds and child logs discover entries differently. Both publish an
 * ordered selection and retire exactly the submissions acknowledged so far. */
export class BranchHistory {
  readonly pending: LogBranchEntry[] = []
  readonly #listeners = new Set<() => void>()

  readonly subscribe: LogBranch['subscribe'] = listener => {
    this.#listeners.add(listener)
    return () => { this.#listeners.delete(listener) }
  }

  notify(): void {
    for (const listener of this.#listeners) {
      try { listener() } catch (error) { console.warn('Branch listener failed', error) }
    }
  }

  close(): void {
    this.#listeners.clear()
    this.pending.length = 0
  }

  async publish(
    options: NonNullable<Parameters<LogBranch['publish']>[0]>,
    target: {
      prefix: string
      submit: (submission: LogSubmission) => Promise<LogOperation>
      entries?: readonly LogBranchEntry[]
      prepare?: () => Promise<unknown>
      committed: (ids: ReadonlySet<string>) => void | Promise<unknown>
    },
  ): Promise<readonly LogOperation[]> {
    const selected = options.indices === undefined ? [...(target.entries ?? this.pending)]
      : [...new Set(options.indices)].map(i => this.pending[i]).filter((e): e is LogBranchEntry => e !== undefined)
    if (!selected.length) return []
    await target.prepare?.()
    const ops: LogOperation[] = []
    const promoted = new Set<string>()
    let failure: Error | undefined
    try {
      for (const entry of selected) {
        const id = entry.originalFactId ?? entry.factId
        ops.push(await target.submit({
          ...entry.submission,
          operationId: `${target.prefix}.${id.slice(0, 32)}`,
          ...(options.attest !== undefined ? { attest: options.attest } : {}),
        }))
        promoted.add(entry.factId)
      }
    } catch (error) {
      failure = error instanceof Error ? error : new Error('BRANCH_PUBLISH_FAILED', { cause: error })
    }
    if (promoted.size) {
      let kept = 0
      for (const entry of this.pending) if (!promoted.has(entry.factId)) this.pending[kept++] = entry
      this.pending.length = kept
      try { await target.committed(promoted) }
      catch (error) {
        if (failure) throw new AggregateError([failure, error], 'Branch publication and recovery failed', { cause: error })
        throw error
      }
    }
    if (failure) throw failure
    return ops
  }
}

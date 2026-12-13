import type { ApplicationChange } from './session-types.js'

/** The part of an application session that merged change feeds read. */
export interface MergeableSession {
  readonly applicationId: string
  readonly signal?: AbortSignal
  changes(options?: { readonly signal?: AbortSignal }): AsyncIterable<ApplicationChange>
}
export interface MergedSessionChange extends ApplicationChange {
  readonly applicationId: string
}
/** Sessions as a fixed collection, or a registry that yields sessions as they open. */
export type SessionSource<Session> = Iterable<Session> | AsyncIterable<Session>
export interface MergedSessionChanges extends AsyncIterable<MergedSessionChange> {
  /** Start following a session; adding the same session twice is a no-op. */
  add(session: MergeableSession): void
  /** Stop following a session. A session whose own change feed ends is removed automatically. */
  remove(session: MergeableSession): void
  readonly size: number
  /** End the merged stream and every per-session subscription. */
  close(): void
}

/**
 * One invalidation stream over many sessions in a process. Each session keeps at most
 * one undelivered change: its own feed is not read again until the consumer takes the
 * previous one, so the per-session coalescing of `changes()` bounds memory.
 * A session feed that fails is removed and reported to `onError`; without `onError`
 * the merged stream fails with that error.
 */
export function mergeSessionChanges(source: SessionSource<MergeableSession> = [], options: {
  readonly signal?: AbortSignal
  readonly onError?: (error: unknown, session: MergeableSession) => void
} = {}): MergedSessionChanges {
  const owner = new AbortController()
  const lifetime = options.signal === undefined ? owner.signal : AbortSignal.any([owner.signal, options.signal])
  const members = new Map<MergeableSession, AbortController>()
  const ready: { readonly session: MergeableSession; readonly change: MergedSessionChange; readonly taken: () => void }[] = []
  let failure: { readonly error: unknown } | undefined
  let wake: () => void = () => undefined
  let iterating = false
  const notify = (): void => { const resolve = wake; wake = () => undefined; resolve() }
  lifetime.addEventListener('abort', () => { for (const member of members.values()) member.abort(); members.clear(); notify() }, { once: true })

  async function follow(session: MergeableSession, member: AbortController): Promise<void> {
    const signal = AbortSignal.any([member.signal, ...(session.signal === undefined ? [] : [session.signal])])
    try {
      for await (const change of session.changes({ signal })) {
        if (signal.aborted) return
        await new Promise<void>(resolve => {
          const taken = (): void => { signal.removeEventListener('abort', taken); resolve() }
          signal.addEventListener('abort', taken, { once: true })
          ready.push({ session, taken, change: Object.freeze({ applicationId: session.applicationId, kind: change.kind, revision: change.revision, revisedOpIds: change.revisedOpIds }) })
          notify()
        })
        if (signal.aborted) return
      }
    } catch (error) {
      if (signal.aborted) return
      if (options.onError !== undefined) options.onError(error, session)
      else { failure ??= { error }; notify() }
    } finally {
      if (members.get(session) === member) members.delete(session)
    }
  }
  function add(session: MergeableSession): void {
    if (lifetime.aborted || members.has(session)) return
    const member = new AbortController()
    members.set(session, member)
    void follow(session, member)
  }
  function remove(session: MergeableSession): void {
    const member = members.get(session)
    if (member === undefined) return
    members.delete(session)
    member.abort()
    for (let index = ready.length - 1; index >= 0; index--) if (ready[index]!.session === session) ready.splice(index, 1)
  }
  if (Symbol.asyncIterator in source) {
    void (async () => {
      try { for await (const session of source) { if (lifetime.aborted) return; add(session) } }
      catch (error) { failure ??= { error }; notify() }
    })()
  } else for (const session of source) add(session)

  return {
    add, remove,
    get size() { return members.size },
    close() { owner.abort() },
    [Symbol.asyncIterator](): AsyncIterator<MergedSessionChange> {
      if (iterating) throw new Error('SESSION_CHANGES_SINGLE_CONSUMER')
      iterating = true
      return {
        async next(): Promise<IteratorResult<MergedSessionChange>> {
          for (;;) {
            if (failure !== undefined) { const { error } = failure; failure = undefined; owner.abort(); throw error }
            if (lifetime.aborted) return { done: true, value: undefined }
            const entry = ready.shift()
            if (entry !== undefined) { entry.taken(); return { done: false, value: entry.change } }
            await new Promise<void>(resolve => { wake = resolve })
          }
        },
        async return(): Promise<IteratorResult<MergedSessionChange>> {
          owner.abort()
          return { done: true, value: undefined }
        },
      }
    },
  }
}

import type { CommandOptions as InlineCommandOptions } from './session-types.js'
import { normalizeJsonValue } from '@chronolog/protocol'

/** The part of an application session a host adapter uses: any session that has these. */
export interface BackendSession {
  readonly applicationId: string
  readonly identity?: unknown
  readonly definition?: unknown
  readonly status: unknown
  readonly signal: AbortSignal
  readonly operations: unknown
  onStatus(listener: (status: never) => void): () => void
  submit(input: never): Promise<unknown>
  query(name: string, input?: unknown, options?: never): Promise<unknown>
  readView(options?: never): Promise<unknown>
  command?(name: string, input?: unknown, options?: never): Promise<unknown>
  topic?(name: string): unknown
  describe?(): Promise<unknown>
  changes?(options?: never): unknown
  readEvents?(options?: never): unknown
}

/**
 * Host adapter is structurally typed, portable and carries no host ordering authority. Methods
 * the session does not have (an unbound log session has no `command`, `describe`, `changes` or
 * `readEvents`) are absent from the adapter too.
 */
export function createApplicationBackend(session: BackendSession) {
  const optional = <K extends 'command' | 'topic' | 'describe' | 'changes' | 'readEvents'>(name: K) => {
    const fn = session[name]
    return typeof fn === 'function' ? (fn.bind(session) as NonNullable<BackendSession[K]>) : undefined
  }
  const readEvents = optional('readEvents')
  return {
    applicationId: session.applicationId,
    identity: session.identity,
    get definition() { return session.definition },
    get status() { return session.status },
    signal: session.signal,
    onStatus: session.onStatus.bind(session),
    submit: session.submit.bind(session),
    command: optional('command'),
    query: session.query.bind(session),
    topic: optional('topic'),
    describe: optional('describe'),
    changes: optional('changes'),
    readView: session.readView.bind(session),
    operations: session.operations,
    events: {
      publish: (topic: string, payload: unknown, options: InlineCommandOptions = {}) =>
        session.submit({ ...options, updates: [{ topic, input: normalizeJsonValue(payload) }] } as never),
      ...(readEvents !== undefined ? { read: readEvents } : {}),
    },
  }
}

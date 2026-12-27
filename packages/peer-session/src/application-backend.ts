import { normalizeJsonValue } from '@chronolog/protocol'
import type { LogCommandOptions } from './application-binding.js'
import type { ApplicationDefinition, ApplicationDescription } from './definition.js'
import type { LogApplicationSession, LogChange, LogOperation, LogReadEventsOptions, LogReadView, LogRevision, ReadViewOptions } from './log-application.js'

export type BackendSession = Pick<LogApplicationSession,
  'applicationId' | 'publicKeyHex' | 'status' | 'signal' | 'operations' | 'onStatus' | 'onChange' |
  'submit' | 'topic' | 'readView' | 'revision'> & {
  readonly definition?: ApplicationDefinition
  command?(name: string, input?: unknown, options?: LogCommandOptions): Promise<LogOperation>
  describe?(): Promise<ApplicationDescription>
  changes?(options?: { readonly signal?: AbortSignal }): AsyncIterable<LogChange>
  query(name: string, input?: unknown): Promise<unknown>
  queryFinal?(topic: string, input?: unknown): ReturnType<LogApplicationSession['queryFinal']>
}

/** Bind local or message-port log methods to their owner without exposing a signing key. */
export function createApplicationBackend(session: BackendSession) {
  return {
    applicationId: session.applicationId,
    identity: { publicKey: session.publicKeyHex },
    get definition() { return session.definition },
    get status() { return session.status },
    get revision(): LogRevision { return session.revision },
    signal: session.signal,
    onStatus: session.onStatus.bind(session),
    onChange: session.onChange.bind(session),
    changes: session.changes?.bind(session),
    submit: session.submit.bind(session),
    command: session.command?.bind(session),
    query: session.query.bind(session),
    queryFinal: session.queryFinal?.bind(session),
    topic: session.topic.bind(session),
    describe: session.describe?.bind(session),
    readView: (options?: ReadViewOptions): Promise<LogReadView> => session.readView(options),
    operations: session.operations,
    events: {
      publish: (topic: string, payload: unknown, options: LogCommandOptions = {}) =>
        session.submit({ ...options, updates: [{ topic, input: normalizeJsonValue(payload) }] }),
      async read(options?: LogReadEventsOptions) {
        const view = await session.readView()
        try { return await view.readEvents(options) }
        finally { view.release() }
      },
    },
  }
}

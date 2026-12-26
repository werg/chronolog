import {
  createLog,
  LogApplicationSession,
  LogService,
  MemoryBytesStore,
  notaryPolicy,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
} from '@chronolog/peer-session'

/** What the examples with several logs share: one service in this process, and devices that hear of news by themselves. */
export const service = new LogService()
const open = new Set<LogApplicationSession>()

/** A new log with these topics. The service says when something is final, soon after it was written. */
export const newLog = (creator: LogPrincipalIdentity, topics: string[]): Promise<DomainLogGenesis> => createLog(service, {
  creator,
  finality: notaryPolicy(service.info().voterId),
  domains: [{ domain: 'app', isDefaultDomain: true, topics }],
})

/** `identity`'s device opens a log. */
export async function openLog(genesis: DomainLogGenesis, identity: LogPrincipalIdentity): Promise<LogApplicationSession> {
  const app = await LogApplicationSession.open({ host: service, genesis, identity, store: new MemoryBytesStore() })
  open.add(app)
  await app.sync()
  return app
}

/** Bind `topic` to a module given as text. */
export async function bind(
  app: LogApplicationSession,
  topic: string,
  code: string,
  more: Partial<Parameters<LogApplicationSession['bindTopic']>[0]> = {},
): Promise<void> {
  const module = await publish(app, code)
  await app.bindTopic({ topic, module, initialState: {}, ...more })
}

/** The reference of a module, which everybody who has the log can load from then on. */
export async function publish(app: LogApplicationSession, code: string): Promise<string> {
  const hash = await app.cas.put(new globalThis.TextEncoder().encode(code), [], 'public')
  await app.session.publishContent([hash])
  return 'cas:sha256-' + hash
}

/** What `ask` gives as soon as it gives something. */
export async function soon<T>(ask: () => T | Promise<T>, what = String(ask)): Promise<NonNullable<T>> {
  for (const end = Date.now() + 30_000; Date.now() < end; await new Promise<void>(next => { globalThis.setTimeout(next, 100) })) {
    const is = await ask()
    if (is) return is
  }
  throw new Error('Not in half a minute: ' + what)
}

export const closeAll = (): Promise<void[]> => Promise.all([...open].map(app => app.close()))

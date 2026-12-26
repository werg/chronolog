import {
  admitAs,
  createLog,
  createLogIdentity,
  LogApplicationSession,
  LogService,
  MemoryBytesStore,
} from '@chronolog/peer-session'
import { seedStandardModules } from '@chronolog/peer-session/kernel'

export interface LocalLogOptions {
  readonly topics: Readonly<Record<string, { readonly module: string; readonly initialState?: unknown }>>
  readonly imports?: Readonly<Record<string, string>>
  readonly host?: LogService
  readonly finality?: Parameters<typeof createLog>[1]['finality']
  readonly now?: () => number
}

/** One shared log, one independent store per writer. Go offline before experimenting with delivery. */
export async function openLocalLog(
  { topics, imports = {}, host = new LogService(), finality, now }: LocalLogOptions,
  count = 2,
): Promise<LogApplicationSession[]> {
  const identities = Array.from({ length: count }, () => createLogIdentity())
  const creator = identities[0]
  if (!creator) throw new Error('openLocalLog requires count >= 1')
  const genesis = await createLog(host, {
    creator,
    ...(finality !== undefined ? { finality } : {}),
    domains: [{ domain: 'app', isDefaultDomain: true, topics: Object.keys(topics) }],
    initialAuthority: identities.slice(1).flatMap(peer => admitAs(peer.publicKeyHex, 'writer')),
  })
  const peers: LogApplicationSession[] = []
  try {
    for (const identity of identities) {
      const app = await LogApplicationSession.open({
        host,
        genesis,
        identity,
        ...(now !== undefined ? { now } : {}),
        store: new MemoryBytesStore(),
        syncIntervalMs: 0,
      })
      peers.push(app)
      await app.sync()
      if (identity === creator) {
        const pins = await seedStandardModules(app.cas)
        for (const [name, source] of Object.entries(imports)) {
          pins[name] = 'cas:sha256-' + await app.cas.put(new globalThis.TextEncoder().encode(source), [], 'public')
        }
        for (const [topic, binding] of Object.entries(topics)) {
          const moduleRef = pins[binding.module]
          if (!moduleRef) throw new Error(`Missing module pin for ${binding.module}`)
          await app.bindTopic({ ...binding, topic, module: moduleRef, imports: pins })
        }
      }
      app.setOnline(false)
    }
    return peers
  } catch (error) {
    await Promise.all(peers.map(peer => peer.close()))
    throw error
  }
}

/** Deliver only the requested public entries, with their authors' keys. The receiving session verifies each signature. */
export async function deliver(
  from: LogApplicationSession,
  to: LogApplicationSession,
  ...operations: readonly { readonly id: string }[]
): Promise<void> {
  const ids = operations.map(op => op.id)
  const { entries, keys } = await from.session.peerEntries('app', ids)
  const { accepted } = await to.session.ingestPeerEntries('app', entries.map(({ entry }) => entry), { keys })
  if (ids.some(id => !accepted.includes(id))) throw new Error('Incomplete fact exchange')
}

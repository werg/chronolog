import { admitAs, createLog, createLogIdentity, LogApplicationSession, LogService, MemoryBytesStore } from '@chronolog/peer-session'
import { seedStandardModules } from '@chronolog/peer-session/kernel'

/** One shared log, one independent store per writer. Go offline before experimenting with delivery. */
/**
 * @param {{ topics: Record<string, { module: string, initialState?: unknown }>, imports?: Record<string, string>,
 *   host?: LogService, finality?: Parameters<typeof createLog>[1]['finality'], now?: () => number }} options
 */
export async function openLocalLog({ topics, imports = {}, host = new LogService(), finality, now }, count = 2) {
  const identities = Array.from({ length: count }, () => createLogIdentity())
  const genesis = await createLog(host, {
    creator: identities[0], finality: /** @type {NonNullable<typeof finality>} */ (finality),
    domains: [{ domain: 'app', isDefaultDomain: true, topics: Object.keys(topics) }],
    initialAuthority: identities.slice(1).flatMap(peer => admitAs(peer.publicKeyHex, 'writer')),
  })
  const peers = []
  try {
    for (const identity of identities) {
      const app = await LogApplicationSession.open({ host, genesis, identity, now: /** @type {NonNullable<typeof now>} */ (now), store: new MemoryBytesStore(), syncIntervalMs: 0 })
      peers.push(app)
      await app.sync()
      if (identity === identities[0]) {
        const pins = await seedStandardModules(app.cas)
        for (const [name, source] of Object.entries(imports)) {
          pins[name] = 'cas:sha256-' + await app.cas.put(new globalThis.TextEncoder().encode(source), [], 'public')
        }
        for (const [topic, binding] of Object.entries(topics)) {
          await app.bindTopic({ ...binding, topic, module: pins[binding.module], imports: pins })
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
export async function deliver(from, to, ...operations) {
  const ids = operations.map(op => op.id)
  const { entries, keys } = await from.session.peerEntries('app', ids)
  const { accepted } = await to.session.ingestPeerEntries('app', entries.map(({ entry }) => entry), { keys })
  if (ids.some(id => !accepted.includes(id))) throw new Error('Incomplete fact exchange')
}

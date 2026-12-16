import { expect, it } from 'vitest'
import { admitPrincipal, createLog, createLogIdentity, LogApplicationSession, LogService, MemoryBytesStore,
  signExportedViewCutQuorum, signHostRequest } from '@chronolog/peer-session'

it('a scoped release executor can export only its two channels and cannot administer the page', async () => {
  const owner = createLogIdentity(), ci = createLogIdentity()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, { creator: owner,
    finality: { signers: { keys: [ci.publicKeyHex] }, quorum: 1, slackMs: 5000, intervalMs: 0 },
    domains: [{ domain: 'release', isDefaultDomain: true, topics: ['releases'] }] })
  const { logId } = genesis
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  try {
    await app.defineRole('release-export', { label: 'Publish release cuts', caps: ['bind'] })
    const publish = async (viewName: string) => {
      const body = { domain: 'release', viewName, keyMode: 'order-keyed' as const, entries: [['a', new Uint8Array([1])]] as [string, Uint8Array][] }
      const { viewRoot } = await host.draftExportedView(logId, signHostRequest({ logId, action: 'publish_export', body, signer: owner, issuedAtMs: Date.now() }))
      const cut = signExportedViewCutQuorum([ci], { logId, viewName, domain: 'release', viewRoot, authoritySeq: 0, cutTimeMs: Date.now() })
      return host.publishExportedView(logId, signHostRequest({ logId, action: 'publish_export', body: { ...body, cut }, signer: ci, issuedAtMs: Date.now() }))
    }
    await admitPrincipal(host, logId, { admitter: owner, principalHex: ci.publicKeyHex, role: 'writer' })
    await expect(publish('channel/staging')).rejects.toThrow('REQUEST_UNAUTHORIZED')
    await app.sync()
    await admitPrincipal(host, logId, { admitter: owner, principalHex: ci.publicKeyHex, role: 'writer', also: [{ role: 'release-export', target: 'topic:release-export' }] })
    await app.sync()
    expect(app.can('administrator', ci.publicKeyHex)).toBe(false)
    await publish('channel/staging')
    await publish('channel/production')
    await expect(publish('channel/production/other')).rejects.toThrow('REQUEST_UNAUTHORIZED')
    await expect(publish('channel/other')).rejects.toThrow('REQUEST_UNAUTHORIZED')
  } finally { await app.close() }
})

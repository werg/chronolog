import { expect, it } from 'vitest'
import { admitPrincipal, createLog, createLogIdentity, LogService, MemoryBytesStore,
  signExportedViewCutQuorum, signHostRequest } from '@chronolog/peer-session'

it('a valid release signature still requires publication authority', async () => {
  const owner = createLogIdentity(), signer = createLogIdentity()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const { logId } = await createLog(host, { creator: owner,
    finality: { signers: { keys: [signer.publicKeyHex] }, quorum: 1, slackMs: 5000, intervalMs: 0 },
    domains: [{ domain: 'release', isDefaultDomain: true, topics: ['releases'] }] })
  await admitPrincipal(host, logId, { admitter: owner, principalHex: signer.publicKeyHex, role: 'writer' })
  const viewName = 'channel/production'
  const body = { domain: 'release', viewName, keyMode: 'order-keyed' as const, entries: [['a', new Uint8Array([1])]] as [string, Uint8Array][] }
  const { viewRoot } = await host.draftExportedView(logId, signHostRequest({ to: host.address, logId, action: 'publish_export', body, signer: owner, issuedAtMs: Date.now() }))
  const cut = signExportedViewCutQuorum([signer], { logId, viewName, domain: 'release', viewRoot, authoritySeq: 0, cutTimeMs: Date.now() })
  const publish = (principal: typeof owner) => host.publishExportedView(logId, signHostRequest({
    to: host.address,
    logId, action: 'publish_export', body: { ...body, cut }, signer: principal, issuedAtMs: Date.now(),
  }))
  await expect(publish(signer)).rejects.toThrow('REQUEST_UNAUTHORIZED')
  await publish(owner)
  expect((await host.readExportedView(logId, viewName, { limit: 1 })).cut?.viewRoot).toBe(viewRoot)
})

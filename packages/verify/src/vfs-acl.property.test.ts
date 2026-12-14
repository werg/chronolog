import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { seedStandardModules } from '@chronolog/materializer'
import { LogApplicationSession, notaryPolicy } from '@chronolog/peer-session'
import { createLog, createLogIdentity, LogService } from '@chronolog/peer-session/log-service'
import { MemoryBytesStore, casRef } from '@chronolog/records'
import fc from 'fast-check'
import { expect, it } from 'vitest'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

it('public VFS writes agree with a segment-based ACL oracle for members and guests', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  // The service signs the anchors: writes are final SLACK_MS after their author time
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }), creator: owner, domains: [
    { domain: 'fs', isDefaultDomain: true, topics: ['vfs', 'accounts', 'flags'] },
  ] })
  const open = async (identity: typeof owner) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const admin = await open(owner)
  const std = await seedStandardModules(admin.cas)
  const constant = casRef(await admin.cas.put(utf8('export default {query(state) {return state}}'), [], 'public'))
  const accountId = 'idp:alice'
  const principal = 'sha256-' + bytesToHex(sha256Sync(utf8(accountId)))
  expect(await admin.session.bindTopic({ domain: 'fs', topic: 'accounts', module: constant, initialState: { accounts: { [principal]: { user: 'alice', uid: 1000 } } } })).toMatchObject({ ok: true })
  expect(await admin.session.bindTopic({ domain: 'fs', topic: 'flags', module: constant, initialState: { locked: true } })).toMatchObject({ ok: true })
  expect(await admin.session.bindTopic({ domain: 'fs', topic: 'vfs', module: std['chronolog/vfs']!, imports: std, config: { policy: {
    accountsTopic: 'accounts', homePrefix: '/home', adminPaths: ['/system'], lockedPaths: [{ prefix: '/demo', topic: 'flags', flag: 'locked' }], maxFileBytes: 4,
  } } })).toMatchObject({ ok: true })
  // Anyone writes the VFS as a guest, without joining: a write grant to @anyone on its topic
  await admin.grant({ subject: '@anyone', role: 'writer', target: 'topic:vfs' })
  await admin.setGuestLimits({ perAccount: 256, perKey: 256 })
  const guestId = createLogIdentity()
  const guest = await open(guestId)
  guest.writeAsGuest({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: guestId.publicKeyHex, accountId, issuedAtMs: Date.now() }) })
  const stranger = await open(createLogIdentity())

  await fc.assert(fc.asyncProperty(
    fc.constantFrom('system', 'systematic', 'demo', 'demo2', 'home/alice', 'home/alice-x', 'home/bob', 'home/alice/..', 'home/alice/.'),
    fc.constantFrom('', 'a', 'éé', 'ééa', '😀', '😀a'),
    fc.constantFrom('signed-in', 'anonymous', 'admin'),
    async (dir, text, actor) => {
      const app = actor === 'admin' ? admin : actor === 'signed-in' ? guest : stranger
      const path = '/' + dir + '/note'
      const parts = dir.split('/')
      const refusal = parts.includes('.') || parts.includes('..') ? 'vfs:invalid_path'
        : actor !== 'admin' && parts[0] === 'system' ? 'vfs:admin_only'
        : actor !== 'admin' && parts[0] === 'demo' ? 'vfs:path_locked'
        : actor !== 'admin' && parts[0] === 'home' && !(actor === 'signed-in' && parts[1] === 'alice') ? 'vfs:home_denied'
        : new TextEncoder().encode(text).byteLength > 4 ? 'vfs:file_too_large' : null
      const op = await app.write('vfs', 'writeFile', { command: 'writeFile', arguments: { path, text } })
      expect(await op.finalized()).toMatchObject({ outcome: refusal === null ? 'accepted' : 'rejected', rejectionCode: refusal })
      if (refusal === null) expect(await app.query('vfs', { query: 'readRange', arguments: { path, encoding: 'utf8' } })).toMatchObject({ text })
    },
  ), { seed: 78255183, numRuns: 32 })
  // Each of the 32 writes waits about a second for its window to close
}, 120_000)

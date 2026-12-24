import { MemoryBytesStore } from '@chronolog/records'
import { ANYONE, SIGNED_IN, accountSubject } from '@chronolog/authority'
import { describe, expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LogService, createLog, createLogIdentity, generateEpochKey, groupEpoch } from './log-session.js'
import { sealGroupLockbox } from './log-session-identity.js'
import { notaryPolicy } from './log-anchors.js'

/**
 * A device joins a page and writes with no other device online: the host admits it (the log's own
 * rules decide, `selfAdmit`), and nothing waits for a peer or for finality.
 */

const SLACK_MS = 2_500
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

/** The host, with every request a device makes counted by name. */
function countedHost(host: LogService) {
  const calls: string[] = []
  const proxy = new Proxy(host, {
    get(target, key) {
      const value = Reflect.get(target, key, target)
      if (typeof value !== 'function') return value
      return (...args: unknown[]) => { calls.push(String(key)); return value.apply(target, args) }
    },
  })
  return { proxy, calls }
}

type Grants = Parameters<typeof createLog>[1]['grants']

/** A page its owner made and then closed: the host is the only other party. */
async function ownerGone(grants: Grants) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { finality: quickFinality(host), creator: owner,
    domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
    trustedIssuers: [host.identity.publicKeyHex], ...(grants !== undefined ? { grants } : {}) })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  await app.sync()
  const module = `cas:sha256-${await app.cas.put(new TextEncoder().encode('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
  expect((await app.session.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
  await app.sync()
  await app.close()
  return { host, genesis }
}

/** The same with its notes under a group's key, and one written in it. */
async function sealedPage(grants: Grants) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity(), key = generateEpochKey(), group = 'b2'.repeat(32)
  const genesis = await createLog(host, { finality: quickFinality(host), creator: owner,
    domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
    trustedIssuers: [host.identity.publicKeyHex], ...(grants !== undefined ? { grants } : {}),
    initialGroups: [groupEpoch(group, key)] })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  app.session.setGroupKey(group, 1, key)
  await app.sync()
  const module = `cas:sha256-${await app.cas.put(new TextEncoder().encode('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
  expect((await app.session.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
  expect((await (await app.write('notes', 'add', { text: 'before you came' })).materialized()).outcome).toBe('accepted')
  await app.sync()
  await app.close()
  return { host, genesis, key, group }
}

describe('a device joins and writes with no other device online', () => {
  it('an open page: the join resolves and the first write is accepted and reaches the host', async () => {
    const page = await ownerGone([{ subject: ANYONE, role: 'writer', target: 'page' }])
    const device = await LogApplicationSession.open({ genesis: page.genesis, identity: createLogIdentity(), host: page.host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      expect(device.isWriter()).toBe(false)
      await device.join({ open: true })
      expect(device.isWriter()).toBe(true)
      const op = await device.write('notes', 'add', { text: 'alone' })
      // Accepted by the device's own fold at once: no peer, no finality waited for
      expect((await op.materialized()).outcome).toBe('accepted')
      expect(device.topic('notes')).toEqual([{ text: 'alone' }])
      await device.sync()
      expect((await page.host.pullAfter(page.genesis.logId, 'notes', '')).entries).toHaveLength(1)
    } finally {
      await device.close()
    }
  }, 60_000)

  it('a private page whose host seals the joiner the keys in its join\'s answer: it reads at once and asks for no lockbox', async () => {
    // A host that keeps a key courier (Tendriller's central access) answers the join with the page
    // keys sealed to the new device; the device opens them before it pulls on, so nothing it reads
    // stops for a key and it fetches none
    const { host, genesis, key, group } = await sealedPage([{ subject: SIGNED_IN, role: 'writer', target: 'page' }])
    const identity = createLogIdentity()
    const { proxy, calls } = countedHost(host)
    const courier = new Proxy(proxy, {
      get(target, name) {
        if (name !== 'selfAdmit') return Reflect.get(target, name, target)
        return async (...args: Parameters<LogService['selfAdmit']>) => {
          const answer = await target.selfAdmit(...args)
          if (!answer.ok) return answer
          // A sync that runs while the answer is on its way (its timer fired) sees the device a
          // member without the key yet: it leaves the key to the answer and asks for none
          await device.sync()
          const sealed = await sealGroupLockbox({ logId: genesis.logId, group, epoch: 1, epochKey: key, recipientPublicKeyHex: identity.publicKeyHex, recipientWrapPublicKey: identity.wrapPublicKey })
          return { ...answer, lockboxes: [...answer.lockboxes, sealed] }
        }
      },
    })
    // The courier's answer syncs this device (it is open by the time it joins)
    const device = await LogApplicationSession.open({ genesis, identity, host: courier, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      // Not a member yet: nothing is sealed to it, and its syncs ask for nothing
      await device.sync()
      expect(calls.filter(c => c === 'fetchLockbox'), calls.join(' ')).toEqual([])
      await device.join({ accountId: 'acct:solo', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId: 'acct:solo', issuedAtMs: Date.now() }) })
      expect(device.status.awaitingKeys).toBe(false)
      expect(device.topic('notes')).toEqual([{ text: 'before you came' }])
      expect(calls.filter(c => c === 'fetchLockbox'), calls.join(' ')).toEqual([])
    } finally {
      await device.close()
    }
  }, 60_000)

  it('waits for no request it does not need: what opens beside the join adds none to it', async context => {
    // The owner's own new device on a private page. Each answer takes a while, so whatever starts
    // meanwhile (the signal stream opens once the device is a member, and catches up) shows
    const { host, genesis, key, group } = await sealedPage([{ subject: accountSubject('acct:solo'), role: 'owner', target: 'page' }])
    const identity = createLogIdentity()
    const { proxy, calls } = countedHost(host)
    const slow = new Proxy(proxy, {
      get(target, name) {
        const value = Reflect.get(target, name, target)
        if (typeof value !== 'function' || name === 'watchSignals') return value
        if (name === 'selfAdmit') return async (...args: Parameters<LogService['selfAdmit']>) => {
          const answer = await target.selfAdmit(...args)
          await new Promise(resolve => { setTimeout(resolve, 30) })
          if (!answer.ok) return answer
          return { ...answer, lockboxes: [...answer.lockboxes, await sealGroupLockbox({ logId: genesis.logId, group, epoch: 1, epochKey: key, recipientPublicKeyHex: identity.publicKeyHex, recipientWrapPublicKey: identity.wrapPublicKey })] }
        }
        return (...args: unknown[]) => {
          const answer: unknown = value.apply(target, args)
          return answer instanceof Promise ? answer.then(async result => { await new Promise(resolve => { setTimeout(resolve, 30) }); return result as unknown }) : answer
        }
      },
    })
    const device = await LogApplicationSession.open({ genesis, identity, host: slow, store: new MemoryBytesStore(), syncIntervalMs: 3_000 })
    context.onTestFinished(() => device.close())
    await device.sync()
    calls.length = 0
    await device.join({ accountId: 'acct:solo', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId: 'acct:solo', issuedAtMs: Date.now() }) })
    expect(device.isAdministrator()).toBe(true)
    // The log's authority after the admission, then the topics: two pulls, in that order
    const waited = calls.filter(name => ['selfAdmit', 'pullAfter', 'boot'].includes(name))
    expect(waited, calls.join(' ')).toEqual(['selfAdmit', 'pullAfter', 'boot', 'pullAfter'])
    // The stream opens all the same, and at once
    await expect.poll(() => device.status.signalStream, { timeout: 5_000 }).toBe(true)
  }, 60_000)

  it('a page with a checkpoint, its read held: the join resolves, the first write is accepted and reaches the host, and the data comes from the checkpoint once read', async context => {
    // A host that anchors on demand, its clock moved past the settlement window, so the owner's
    // writes are final and its checkpoint covers them
    const clock = { offsetMs: 0 }
    const now = () => Date.now() + clock.offsetMs
    const hostIdentity = createLogIdentity()
    const host = new LogService({ identity: hostIdentity, store: new MemoryBytesStore(), now, autoAnchor: false })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: notaryPolicy(hostIdentity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }), creator: owner,
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }], grants: [{ subject: ANYONE, role: 'writer', target: 'page' }] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 20 } })
    context.onTestFinished(() => app.close())
    await app.sync()
    const module = `cas:sha256-${await app.cas.put(new TextEncoder().encode('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
    expect((await app.session.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    for (let i = 0; i < 45; i++) await app.write('notes', 'add', { i })
    await app.caughtUp()
    await host.anchor()
    clock.offsetMs += SLACK_MS + 1
    await host.anchor()
    await app.caughtUp()
    await app.caughtUp()
    expect((await host.getLatestCheckpoint(genesis.logId, 'notes'))?.bundle).toBeDefined()
    await app.close()

    const device = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    context.onTestFinished(() => device.close())
    // The checkpoint's bundle comes through the device's content store: every read of it waits
    let release!: () => void
    const held = new Promise<void>(resolve => { release = resolve })
    const get = device.content.get.bind(device.content)
    vi.spyOn(device.content, 'get').mockImplementation(async (...args) => { await held; return get(...args) })
    let timer: ReturnType<typeof setTimeout> | undefined
    await Promise.race([device.join({ open: true }), new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('the join waited for the checkpoint')), 10_000) })])
    clearTimeout(timer)
    expect(device.isWriter()).toBe(true)
    expect(device.session.heldForCheckpoint('notes')).toBe(true)
    const op = await device.write('notes', 'add', { text: 'alone' })
    expect((await op.materialized()).outcome).toBe('accepted')
    await device.sync()
    expect((await host.pullAfter(genesis.logId, 'notes', '', { limit: 1000 })).entries.some(entry => entry.factId === op.id)).toBe(true)
    expect(device.session.heldForCheckpoint('notes')).toBe(true)
    // Once read: the checkpoint's 45 notes and the device's own
    release()
    await device.caughtUp()
    expect(device.session.heldForCheckpoint('notes')).toBe(false)
    expect(device.session.checkpointBaseOf('notes')).toBeDefined()
    expect(device.topic('notes') as unknown[]).toHaveLength(46)
  }, 120_000)
})

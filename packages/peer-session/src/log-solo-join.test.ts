import { MemoryBytesStore } from '@chronolog/records'
import { ANYONE, SIGNED_IN } from '@chronolog/authority'
import { describe, expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LogService, createLog, createLogIdentity, generateEpochKey, groupEpoch } from './log-session.js'
import { sealGroupLockbox } from './log-session-identity.js'
import { notaryPolicy } from './log-anchors.js'

/**
 * A device joins a page and writes with no other device online: the host admits it (the log's own
 * rules decide, `selfAdmit`), and nothing waits for a peer or for finality. Each way in (an open
 * page, the host's sign-in attestation, an invitation) is a few host requests, counted here.
 */

const SLACK_MS = 2_500
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

/**
 * Host requests a fresh device makes from opening the page until its first write is accepted: each
 * way in measured 8 (boot, a pull, the bound program's content, a pull, selfAdmit, three pulls of
 * the sync after it). The write itself goes to the host in the background (the outbox), after it is
 * accepted. A change that adds a round trip to joining must raise this, on purpose.
 */
const SOLO_JOIN_HOST_REQUESTS = 8
/**
 * Host requests a fresh device makes for its join on a private page whose host answers the join with
 * its keys: measured 5 (selfAdmit, the three pulls of its sync and a boot as a member, which reads the domain it
 * could not before). None asks for a lockbox.
 */
const SOLO_JOIN_PRIVATE_REQUESTS = 5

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
async function ownerGone(grants: Grants, prepare?: (owner: LogApplicationSession) => Promise<unknown>) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { finality: quickFinality(host), creator: owner,
    domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
    trustedIssuers: [host.identity.publicKeyHex], ...(grants !== undefined ? { grants } : {}) })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  await app.sync()
  const module = `cas:sha256-${await app.cas.put(new TextEncoder().encode('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
  expect((await app.session.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
  const prepared = await prepare?.(app)
  await app.sync()
  await app.close()
  return { host, genesis, prepared }
}

/** A fresh device joins `how` and writes once; what it asked the host, and how the write went. */
async function joinAlone(page: Awaited<ReturnType<typeof ownerGone>>, how: (identity: ReturnType<typeof createLogIdentity>) => Parameters<LogApplicationSession['join']>[0]) {
  const { proxy, calls } = countedHost(page.host)
  const identity = createLogIdentity()
  const device = await LogApplicationSession.open({ genesis: page.genesis, identity, host: proxy, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  try {
    expect(device.isWriter()).toBe(false)
    await device.join(how(identity))
    expect(device.isWriter()).toBe(true)
    const op = await device.write('notes', 'add', { text: 'alone' })
    // Accepted by the device's own fold at once, and stored on the host: no peer, no finality waited for
    expect((await op.materialized()).outcome).toBe('accepted')
    expect(device.topic('notes')).toEqual([{ text: 'alone' }])
    const counted = [...calls]
    await device.sync()
    const heldOnHost = (await page.host.pullAfter(page.genesis.logId, 'notes', '')).entries.length
    return { calls: counted, heldOnHost }
  } finally {
    await device.close()
  }
}

describe('a device joins and writes with no other device online', () => {
  it('an open page: the join resolves and the first write is accepted, in a few host requests', async () => {
    const page = await ownerGone([{ subject: ANYONE, role: 'writer', target: 'page' }])
    const { calls, heldOnHost } = await joinAlone(page, () => ({ open: true }))
    expect(heldOnHost).toBe(1)
    expect(calls.filter(c => c === 'selfAdmit')).toHaveLength(1)
    expect(calls.length, calls.join(' ')).toBeLessThanOrEqual(SOLO_JOIN_HOST_REQUESTS)
  }, 60_000)

  it('the host\'s sign-in attestation: the join resolves and the first write is accepted, in a few host requests', async () => {
    const page = await ownerGone([{ subject: SIGNED_IN, role: 'writer', target: 'page' }])
    const { calls, heldOnHost } = await joinAlone(page, identity => ({
      accountId: 'acct:solo', attestation: page.host.issueJoinAttestation(page.genesis.logId, { deviceHex: identity.publicKeyHex, accountId: 'acct:solo', issuedAtMs: Date.now() }),
    }))
    expect(heldOnHost).toBe(1)
    expect(calls.length, calls.join(' ')).toBeLessThanOrEqual(SOLO_JOIN_HOST_REQUESTS)
  }, 60_000)

  it('an invitation made before its maker closed: the join resolves and the first write is accepted, in a few host requests', async () => {
    const page = await ownerGone(undefined, owner => owner.createInvite({ role: 'writer', maxUses: 1 }))
    const invite = page.prepared as { readonly token: string }
    const { calls, heldOnHost } = await joinAlone(page, () => ({ inviteToken: invite.token }))
    expect(heldOnHost).toBe(1)
    expect(calls.length, calls.join(' ')).toBeLessThanOrEqual(SOLO_JOIN_HOST_REQUESTS)
  }, 60_000)

  it('an invitation accepted by an account: its next device comes in by signing in, with the invitation\'s role, though everybody signed in may write', async () => {
    for (const role of ['reader', 'writer', 'admin'] as const) {
      const page = await ownerGone([{ subject: SIGNED_IN, role: 'writer', target: 'page' }], owner => owner.createInvite({ role, maxUses: 1 }))
      const { token, inviteId } = page.prepared as { readonly token: string; readonly inviteId: string }
      const attested = (deviceHex: string, forInvite?: string) => ({
        accountId: 'acct:ann',
        attestation: page.host.issueJoinAttestation(page.genesis.logId, { deviceHex, accountId: 'acct:ann', issuedAtMs: Date.now(), ...(forInvite !== undefined ? { inviteId: forInvite } : {}) }),
      })
      for (const [device, how] of [
        ['first', (hex: string) => ({ inviteToken: token, ...attested(hex, inviteId) })],
        ['second', (hex: string) => attested(hex)],
      ] as const) {
        const { proxy, calls } = countedHost(page.host)
        const identity = createLogIdentity()
        // Closed again before the next one comes: at no time is another device there
        const app = await LogApplicationSession.open({ genesis: page.genesis, identity, host: proxy, store: new MemoryBytesStore(), syncIntervalMs: 0 })
        try {
          await app.join(how(identity.publicKeyHex))
          expect([app.can('read'), app.can('write'), app.can('admit')], `${role}, ${device} device`).toEqual([true, role !== 'reader', role === 'admin'])
          expect(calls.length, calls.join(' ')).toBeLessThanOrEqual(SOLO_JOIN_HOST_REQUESTS)
        } finally {
          await app.close()
        }
      }
    }
  }, 60_000)

  it.each([[false], [true]])('a private page that approves who comes in: %s. An invited account\'s next device has the role and reads, with everybody else gone', async approval => {
    for (const role of ['reader', 'writer'] as const) {
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const owner = createLogIdentity(), key = generateEpochKey(), group = 'b2'.repeat(32)
      const genesis = await createLog(host, { finality: quickFinality(host), creator: owner,
        domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
        trustedIssuers: [host.identity.publicKeyHex], grants: [{ subject: SIGNED_IN, role: 'writer', target: 'page' }],
        initialGroups: [groupEpoch(group, key)] })
      const open = (identity: ReturnType<typeof createLogIdentity>, at: LogService) => LogApplicationSession.open({ genesis, identity, host: at, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      const app = await open(owner, host)
      app.session.setGroupKey(group, 1, key)
      await app.sync()
      const module = `cas:sha256-${await app.cas.put(new TextEncoder().encode('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
      expect((await app.session.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
      expect((await (await app.write('notes', 'add', { text: 'before you came' })).materialized()).outcome).toBe('accepted')
      if (approval) await app.session.submitAuthority([{ relation: 'admission_mode', mode: 'approval' }])
      const { token, inviteId } = await app.createInvite({ role, maxUses: 1 })
      await app.sync()

      // The service seals the keys to whoever is let in at once, as Tendriller's does
      const comes = async (letIn: boolean, forInvite?: string) => {
        const identity = createLogIdentity()
        const service = new Proxy(host, {
          get: (target, name) => {
            const value = Reflect.get(target, name, target)
            if (typeof value !== 'function') return value
            if (name !== 'selfAdmit') return value.bind(target)
            return async (...args: Parameters<LogService['selfAdmit']>) => {
              const answer = await target.selfAdmit(...args)
              if (!answer.ok || !letIn) return answer
              return { ...answer, lockboxes: [...answer.lockboxes, await sealGroupLockbox({ logId: genesis.logId, group, epoch: 1, epochKey: key, recipientPublicKeyHex: identity.publicKeyHex, recipientWrapPublicKey: identity.wrapPublicKey })] }
            }
          },
        })
        const device = await open(identity, service)
        await device.join({ accountId: 'acct:ann', ...(forInvite !== undefined ? { inviteToken: token } : {}),
          attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId: 'acct:ann', issuedAtMs: Date.now(), ...(forInvite !== undefined ? { inviteId: forInvite } : {}) }) })
        return { device, identity }
      }
      const has = (device: LogApplicationSession) => [device.can('read'), device.can('write'), device.topic('notes')]
      const all = [true, role === 'writer', [{ text: 'before you came' }]]
      const first = await comes(!approval, inviteId)
      if (approval) {
        expect(first.device.can('read')).toBe(false)
        await app.sync()
        await app.approveJoin(first.identity.publicKeyHex)
        await app.sync()
      } else expect(has(first.device), role).toEqual(all)
      await first.device.close()
      await app.close()

      const second = await comes(true)
      expect(has(second.device), `${role}, second device`).toEqual(all)
      await second.device.close()
    }
  }, 60_000)

  it('a private page whose host seals the joiner the keys in its join\'s answer: it reads at once and asks for no lockbox', async () => {
    // A host that keeps a key courier (Tendriller's central access) answers the join with the page
    // keys sealed to the new device; the device opens them before it pulls on, so nothing it reads
    // stops for a key and it fetches none
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity(), key = generateEpochKey(), group = 'b2'.repeat(32)
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner,
      domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
      trustedIssuers: [host.identity.publicKeyHex], grants: [{ subject: SIGNED_IN, role: 'writer', target: 'page' }],
      initialGroups: [groupEpoch(group, key)] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    app.session.setGroupKey(group, 1, key)
    await app.sync()
    const module = `cas:sha256-${await app.cas.put(new TextEncoder().encode('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
    expect((await app.session.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    expect((await (await app.write('notes', 'add', { text: 'before you came' })).materialized()).outcome).toBe('accepted')
    await app.sync()
    await app.close()

    const identity = createLogIdentity()
    const { proxy, calls } = countedHost(host)
    let midJoin: string[] = []
    const courier = new Proxy(proxy, {
      get(target, name) {
        if (name !== 'selfAdmit') return Reflect.get(target, name, target)
        return async (...args: Parameters<LogService['selfAdmit']>) => {
          const answer = await target.selfAdmit(...args)
          if (!answer.ok) return answer
          // A sync that runs while the answer is on its way (its timer fired) sees the device a
          // member without the key yet: it leaves the key to the answer and asks for none
          const at = calls.length
          await device.sync()
          midJoin = calls.slice(at)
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
      const before = calls.length
      await device.join({ accountId: 'acct:solo', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId: 'acct:solo', issuedAtMs: Date.now() }) })
      expect(device.status.awaitingKeys).toBe(false)
      expect(device.topic('notes')).toEqual([{ text: 'before you came' }])
      expect(calls.filter(c => c === 'fetchLockbox'), calls.join(' ')).toEqual([])
      // The join: selfAdmit, the pulls of its sync and a boot as a member, which reads the private domain
      expect(midJoin.length).toBeGreaterThan(0)
      expect(calls.length - before - midJoin.length, calls.slice(before).join(' ')).toBeLessThanOrEqual(SOLO_JOIN_PRIVATE_REQUESTS)
    } finally {
      await device.close()
    }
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
    const bundle = (await host.getLatestCheckpoint(genesis.logId, 'notes'))!.bundle!.refs[0]
    await app.close()

    const { proxy, calls } = countedHost(host)
    const device = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: proxy, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    context.onTestFinished(() => device.close())
    // The bundle of the notes comes through the device's content store: every read of it waits
    let release!: () => void
    const held = new Promise<void>(resolve => { release = resolve })
    const get = device.content.get.bind(device.content)
    vi.spyOn(device.content, 'get').mockImplementation(async (...args) => { if (JSON.stringify(args[0]) === JSON.stringify(bundle)) await held; return get(...args) })
    let timer: ReturnType<typeof setTimeout> | undefined
    await Promise.race([device.join({ open: true }), new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('the join waited for the checkpoint')), 10_000) })])
    clearTimeout(timer)
    expect(device.isWriter()).toBe(true)
    expect(device.session.heldForCheckpoint('notes')).toBe(true)
    const op = await device.write('notes', 'add', { text: 'alone' })
    expect((await op.materialized()).outcome).toBe('accepted')
    const counted = [...calls]
    await device.sync()
    expect((await host.pullAfter(genesis.logId, 'notes', '', { limit: 1000 })).entries.some(entry => entry.factId === op.id)).toBe(true)
    expect(device.session.heldForCheckpoint('notes')).toBe(true)
    // Once read: the checkpoint's 45 notes and the device's own
    release()
    await device.caughtUp()
    expect(device.session.heldForCheckpoint('notes')).toBe(false)
    expect(device.session.checkpointBaseOf('notes')).toBeDefined()
    expect(device.topic('notes') as unknown[]).toHaveLength(46)
    expect(counted.length, counted.join(' ')).toBeLessThanOrEqual(SOLO_JOIN_HOST_REQUESTS)
  }, 120_000)
})

import { MemoryBytesStore } from '@chronolog/records'
import { ANYONE, SIGNED_IN } from '@chronolog/authority'
import { describe, expect, it } from 'vitest'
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
})

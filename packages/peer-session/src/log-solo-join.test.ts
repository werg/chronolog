import { MemoryBytesStore } from '@chronolog/records'
import { ANYONE, SIGNED_IN } from '@chronolog/authority'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LogService, createLog, createLogIdentity } from './log-session.js'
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
})

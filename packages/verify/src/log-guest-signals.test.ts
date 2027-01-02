import { expect, it } from 'vitest'
import { rowIdOf } from '@chronolog/authority'
import { KEY_SCHEME, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  createAuthorityEntry, LogApplicationSession, LogService, LogSession, signLogSignalFrame, type LogPrincipalIdentity,
} from '@chronolog/peer-session'
import {
  admitPrincipal, connectLogService, createLog, createLogIdentity, createLogServiceHandler, openLogServiceHost, signHostRequest,
} from '@chronolog/peer-session/log-service'
import { handIn } from '../../peer-session/src/entries.fixture.js'
import { createInProcessSandbox } from '@chronolog/materializer'
import { endGiven } from '../../peer-session/src/authority-page.fixture.js'

it('public guest signal writes, but not watches, follow policy changes made over HTTP, on the relay and on a cold one, without granting membership; a guest that never signed in stays refused where only signed-in guests write', async () => {
  const options = { origins: ['https://signals.test'], identity: createLogIdentity(), store: new MemoryBytesStore() }
  const host = openLogServiceHost(options)
  const handler = createLogServiceHandler(host)
  const client = connectLogService('https://signals.test/log', {
    signals: false, fetch: async (url, init) => (await handler(new Request(url, init)))!,
  })
  const owner = createLogIdentity()
  const guest = createLogIdentity()
  const { logId } = await createLog(client, { creator: owner, powers: [] })
  let seq = 0
  // Who writes without joining has `write` by a power of `@anyone` or `grp:accounts`; each goes as the next one comes
  let held: string | null = null
  for (const [who, allowed] of [['@anyone', true], ['grp:accounts', false], ['@anyone', true], [null, false]] as const) {
    const entry = createAuthorityEntry({
      logId, author: owner, authorTimeMs: Date.now(),
      assertions: [
        ...(held !== null ? [{ relation: 'end' as const, id: held }] : []),
        ...(who !== null ? [{ relation: 'power' as const, who: who, may: ['role:writer'], at: '/' }] : []),
      ],
    })
    const result = await handIn(client, logId, { domain: 'authority', ...entry })
    // The id of a power is made of its entry and of its place among the statements there
    held = who === null ? null : rowIdOf(entry.said.id, held === null ? 0 : 1)
    expect(result.ok).toBe(true)
    const poll = () => signHostRequest({ to: host.address, action: 'signal_poll', logId, signer: guest, issuedAtMs: Date.now(), body: {} })
    const cold = openLogServiceHost(options).service
    expect(await host.service.canReadLog(logId, guest.id)).toBe(true)
    expect(await cold.canReadLog(logId, owner.id)).toBe(true)
    await expect(host.service.authorizeSignalWatch(poll())).resolves.toMatchObject({ signals: [] })
    await expect(cold.authorizeSignalWatch(poll())).resolves.toMatchObject({ signerHex: guest.id })
    const issuedAtMs = Date.now()
    // Frames go on the signal stream, which the host serves (a connection by request has none)
    expect(client.relaySignalFrame).toBeUndefined()
    const send = host.relaySignalFrame(logId, signLogSignalFrame(guest.signingSeed, {
      logId, author: guest.id, session: 'ab'.repeat(16), seq: ++seq, issuedAtMs, expiresAtMs: issuedAtMs + 30_000,
      topic: 'ping', to: null, body: { kind: 'clear', text: '0' },
    }).bytes, null, [[KEY_SCHEME, guest.publicKey]])
    if (allowed) await expect(send).resolves.toHaveProperty('seq')
    else await expect(send).rejects.toThrow('SIGNAL_UNAUTHORIZED')
  }
})

const BOOK = `export default {
  reduce(state) { return { ok: true, state: { n: ((state && state.n) || 0) + 1 } } },
  query(state) { return state }
}`

it('a signed-in guest whose accepted fact carried a valid sign-in uses signals for that sign-in\'s window, on the relay and on a member\'s device', async context => {
  const clock = { t: Date.now() }
  const now = () => clock.t
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const owner = createLogIdentity(), visitor = createLogIdentity(), stranger = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, powers: [] })
  const logId = genesis.logId
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId, identity: owner, host, now, genesis, modules: { cas, sandbox: createInProcessSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(BOOK), [], 'public')}`
  expect((await setup.bindTopic({ topic: 'book', module, initialState: { n: 0 } })).ok).toBe(true)
  const open = async (identity: LogPrincipalIdentity) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), now, syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const owned = await open(owner)
  // Guest writes: `write` on the topic for keys that have not joined (the page itself stays closed)
  await owned.give({ who: 'grp:accounts', may: ['role:writer'], at: 'book' })
  const guest = await open(visitor)
  let seq = 0
  const relay = (who: LogPrincipalIdentity) => host.relaySignalFrame(logId, signLogSignalFrame(who.signingSeed, {
    logId, author: who.id, session: 'cd'.repeat(16), seq: ++seq, issuedAtMs: clock.t, expiresAtMs: clock.t + 30_000,
    topic: 'probe', to: null, body: { kind: 'clear', text: '0' },
  }).bytes, null, [[KEY_SCHEME, who.publicKey]])
  const signIn = (ttlMs: number) => guest.writeAsGuest({ accountId: 'acct:visitor',
    attestation: host.issueJoinAttestation(logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: clock.t, ttlMs }) })

  // Holding a sign-in is not enough: no fact of the guest carried it yet
  signIn(60_000)
  expect(guest.signals.canSend).toBe(false)
  await expect(relay(visitor)).rejects.toThrow('SIGNAL_UNAUTHORIZED')
  // Its first guest fact does: the relay and the guest's own device admit its signals
  await guest.write('book', 'sign', { hi: 1 })
  await guest.sync()
  expect(guest.signals.canSend).toBe(true)
  await expect(relay(visitor)).resolves.toHaveProperty('seq')
  await expect(relay(stranger)).rejects.toThrow('SIGNAL_UNAUTHORIZED')
  // A member's device that folded the fact hears the guest's signals (a window group)
  await owned.sync()
  const heard: unknown[] = []
  const stop = new AbortController()
  context.onTestFinished(() => stop.abort())
  void (async () => { for await (const s of owned.signals.subscribe({ topics: ['book'], signal: stop.signal })) heard.push(s.payload) })()
  await new Promise(resolve => setTimeout(resolve, 200))
  await guest.signals.send('book', 'move')
  await expect.poll(() => heard, { timeout: 10_000 }).toEqual(['move'])
  expect(owned.signals.diagnostics().dropped.unauthorized).toBe(0)

  // The sign-in expires: refused again, on the relay and on the device
  clock.t += 61_000
  expect(guest.signals.canSend).toBe(false)
  await expect(relay(visitor)).rejects.toThrow('SIGNAL_UNAUTHORIZED')
  // A fresh sign-in on its next fact; then the page closes guest writes
  signIn(60_000)
  await guest.write('book', 'sign', { hi: 2 })
  await guest.sync()
  await expect(relay(visitor)).resolves.toHaveProperty('seq')
  await endGiven(owned, { who: 'grp:accounts', may: ['role:writer'], at: 'book' })
  await guest.sync()
  expect(guest.signals.canSend).toBe(false)
  await expect(relay(visitor)).rejects.toThrow('SIGNAL_UNAUTHORIZED')
}, 60_000)

it('a banned key sends no signals on a page anyone may write: the relay refuses it, its own device stops, and a member\'s device drops its presence', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), autoVote: false })
  const owner = createLogIdentity(), visitor = createLogIdentity(), other = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, powers: [] })
  const logId = genesis.logId
  const open = async (identity: LogPrincipalIdentity) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const owned = await open(owner)
  await owned.give({ who: '@anyone', may: ['role:writer'], at: 'book' })
  const guest = await open(visitor)
  let seq = 0
  const relay = (who: LogPrincipalIdentity) => host.relaySignalFrame(logId, signLogSignalFrame(who.signingSeed, {
    logId, author: who.id, session: 'ef'.repeat(16), seq: ++seq, issuedAtMs: Date.now(), expiresAtMs: Date.now() + 30_000,
    topic: 'probe', to: null, body: { kind: 'clear', text: '0' },
  }).bytes, null, [[KEY_SCHEME, who.publicKey]])
  const poll = (who: LogPrincipalIdentity) => host.authorizeSignalWatch(signHostRequest({ to: host.address, action: 'signal_poll', logId, signer: who, issuedAtMs: Date.now(), body: {} }))

  // Anyone may write, so an anonymous key signals, and a member's device holds its presence
  expect(guest.signals.canSend).toBe(true)
  await expect(relay(visitor)).resolves.toHaveProperty('seq')
  owned.presence.start()
  await guest.presence.set({ name: 'vandal' })
  await expect.poll(() => owned.presence.get(visitor.id)?.state, { timeout: 10_000 }).toEqual({ name: 'vandal' })

  // Banned: refused by the relay (sending and listening), on its own device, and dropped by the member's device
  await owned.ban(visitor.publicKeyHex)
  await guest.sync()
  expect(guest.signals.canSend).toBe(false)
  await expect(relay(visitor)).rejects.toThrow('SIGNAL_UNAUTHORIZED')
  await expect(poll(visitor)).rejects.toThrow('SIGNAL_UNAUTHORIZED')
  expect(owned.presence.get(visitor.id)).toBeUndefined()
  // Nearest allowed: another anonymous key still signals, and the ban lifted lets the first back
  await expect(relay(other)).resolves.toHaveProperty('seq')
  await owned.ban(visitor.publicKeyHex, false)
  await guest.sync()
  expect(guest.signals.canSend).toBe(true)
  await expect(relay(visitor)).resolves.toHaveProperty('seq')
}, 60_000)

it.each([false, true])('batched push matches individual checks before and after revocation on warm and cold services (private=%s)', async privateLog => {
  const options = { identity: createLogIdentity(), store: new MemoryBytesStore() }
  const host = new LogService(options)
  const owner = createLogIdentity(), member = createLogIdentity(), guest = createLogIdentity()
  const { logId } = await createLog(host, { creator: owner, powers: [], settings: { '/': { ...(privateLog ? { readers: { group: 'default' } } : {}) } } })
  await admitPrincipal(host, logId, { admitter: owner, principalHex: member.id, role: 'reader' })
  const listeners = [member.id, guest.id, owner.id, member.id]
  const signal = { topic: 'ping', from: 'sender', to: null, seq: 1, sentAtMs: 1, payload: 'hello' }
  for (const revoked of [false, true]) {
    if (revoked) {
      const result = await handIn(host, logId, { domain: 'authority', ...createAuthorityEntry({
        logId, author: owner, authorTimeMs: Date.now(), assertions: [{ relation: 'revoke_device', principalHex: member.id }],
      }) })
      expect(result.ok).toBe(true)
    }
    for (const relay of [host, new LogService(options)]) {
      const views = await relay.signalForMany(logId, listeners, signal)
      expect(views).toEqual(await Promise.all(listeners.map(key => relay.signalFor(logId, key, signal))))
      const forMember = revoked && privateLog ? null : signal
      expect(views).toEqual([forMember, privateLog ? null : signal, signal, forMember])
    }
  }
})

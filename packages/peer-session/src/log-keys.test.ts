import { KEY_SCHEME, bytesToHex, hexToBytes, principalIdHexSync, type PrincipalId } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { AUTHORITY_DOMAIN, signHostRequest } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { LogKeys, MAX_KEYS_ASKED, idOfKey, type WholeKey } from './log-keys.js'
import { LogService, createLog, createLogIdentity } from './log-session.js'
import { signLogSignalFrame } from './log-signal-frame.js'

const keyOf = (fill: number, last = 0): Uint8Array => { const key = new Uint8Array(1952).fill(fill); key[1951] = last; return key }
const idOf = (key: Uint8Array): PrincipalId => principalIdHexSync(key)
const whole = (key: Uint8Array): WholeKey => [KEY_SCHEME, key]

describe('the keys a log keeps by their ids', () => {
  it('keeps each once, and says which are missing', () => {
    const kept: PrincipalId[] = [], keys = new LogKeys(id => { kept.push(id) })
    // The same first bytes, so that whoever is recognized by them is still told apart
    const [a, b, c] = [keyOf(1, 1), keyOf(1, 2), keyOf(3)]
    for (const key of [a, b, a, a, b]) keys.learn(key)
    expect(keys.add(bytesToHex(a))).toBe(idOf(a))
    expect(kept).toEqual([idOf(a), idOf(b)])
    expect([a, b, c].map(key => keys.get(idOf(key)))).toEqual([bytesToHex(a), bytesToHex(b), null])
    expect(keys.lacks([idOf(a), idOf(c), idOf(c)])).toEqual([idOf(c)])
    // An id is no key, and neither is anything of another length
    keys.learn(new Uint8Array(32)); keys.add(idOf(c)); keys.add('00')
    expect(kept).toHaveLength(2)
    // Restored without being written again
    const again = new LogKeys(id => { kept.push(id) })
    again.restore([whole(a), ['other', b], [KEY_SCHEME, new Uint8Array(5)]] as readonly WholeKey[])
    expect([again.get(idOf(a)), again.get(idOf(b)), kept.length]).toEqual([bytesToHex(a), null, 2])
  })

  it('takes from an answer only what it asked for, by the hash of what came', () => {
    const keys = new LogKeys(), [a, b, c] = [keyOf(1), keyOf(2), keyOf(3)]
    expect(keys.takeAnswer([idOf(a), idOf(b)], [whole(c), ['ml-dsa-44', a], whole(b), whole(b)] as readonly WholeKey[])).toBe(1)
    expect([a, b, c].map(key => keys.get(idOf(key)) !== null)).toEqual([false, true, false])
    expect(keys.takeAnswer([idOf(b)], [whole(b)])).toBe(0)
    for (const none of [null, [], [KEY_SCHEME], [KEY_SCHEME, a, 1], ['', a], [KEY_SCHEME, bytesToHex(a)], [KEY_SCHEME, a.slice(1)]]) expect(idOfKey(none)).toBeNull()
  })

  it('has keys that came beside something for that alone', () => {
    const keys = new LogKeys(), [a, b] = [keyOf(1), keyOf(2)]
    keys.add(bytesToHex(a))
    const beside = keys.beside([whole(b)])
    expect([beside.get(idOf(a)), beside.get(idOf(b)), beside.get(idOf(keyOf(3)))]).toEqual([bytesToHex(a), bytesToHex(b), null])
    expect(keys.get(idOf(b))).toBeNull()
  })
})

const quickFinality = (service: LogService) => notaryPolicy(service.info().anchorKeyHex, { slackMs: 1_000, intervalMs: 0 })
const PRIVATE = [{ domain: 'notes', privacy: { content: { group: 'c'.repeat(64) } }, isDefaultDomain: true, topics: ['notes'] }]

describe('asking the service for keys', () => {
  it('gives those it has to whoever may read who is on the log', async () => {
    const store = new MemoryBytesStore(), identity = createLogIdentity(), host = new LogService({ identity, store })
    const [owner, member, stranger] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const genesis = await createLog(host, { creator: owner, finality: quickFinality(host) }), { logId } = genesis
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    await app.admitMember({ principalHex: member.id, role: 'writer' })
    const ask = async (service: LogService, ids: readonly string[]) => (await service.keys(logId, ids)).map(([scheme, key]) => [scheme, idOf(key)])
    // Somebody admitted by their id alone has shown no key yet
    expect(await ask(host, [owner.id, member.id, stranger.id])).toEqual([[KEY_SCHEME, owner.id]])
    const b = await LogApplicationSession.open({ genesis, identity: member, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await b.sync()
    await b.setDisplayName('Bea')
    expect(await ask(host, [member.id, owner.id])).toEqual([[KEY_SCHEME, member.id], [KEY_SCHEME, owner.id]])
    // A stranger's signal is refused, and its key is not remembered
    const issuedAtMs = Date.now()
    const frame = signLogSignalFrame(stranger.signingSeed, { logId, author: stranger.id, session: 'ab'.repeat(16), seq: 1, issuedAtMs, expiresAtMs: issuedAtMs + 30_000, topic: 'x', to: null, body: { kind: 'clear', text: '1' } }, stranger.publicKeyHex)
    await expect(host.relaySignalFrame(logId, frame.bytes)).rejects.toThrow('SIGNAL_UNAUTHORIZED')
    expect(await ask(host, [stranger.id])).toEqual([])
    // They are stored: a service started anew has them
    expect(await ask(new LogService({ identity, store }), [member.id])).toEqual([[KEY_SCHEME, member.id]])
    for (const bad of [[member.publicKeyHex], ['x'], member.id, Array.from({ length: MAX_KEYS_ASKED + 1 }, () => member.id)] as readonly (readonly string[])[]) await expect(host.keys(logId, bad)).rejects.toThrow('KEYS_INVALID')
    await app.close(); await b.close()
  })

  it('answers a request signed by a reader, and none signed by somebody else', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), [owner, stranger] = [createLogIdentity(), createLogIdentity()]
    const { logId } = await createLog(host, { creator: owner, domains: PRIVATE })
    const by = (signer: typeof owner) => ({ reader: signHostRequest({ action: 'pull', logId, body: { domain: AUTHORITY_DOMAIN }, issuedAtMs: Date.now(), signer }) })
    expect(await host.keys(logId, [owner.id], by(owner))).toHaveLength(1)
    await expect(host.keys(logId, [owner.id], by(stranger))).rejects.toThrow('PULL_UNAUTHORIZED')
  })
})

describe('a device that lacks a key', () => {
  it('asks for it when somebody it knows only by id speaks, and keeps it', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), [owner, member, late] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const genesis = await createLog(host, { creator: owner, finality: quickFinality(host) })
    const open = async (identity: typeof owner, store = new MemoryBytesStore(), api = host) => {
      const app = await LogApplicationSession.open({ genesis, identity, host: api, store, syncIntervalMs: 0 })
      context.onTestFinished(() => app.close())
      await app.sync()
      return app
    }
    const a = await open(owner)
    for (const who of [member, late]) await a.admitMember({ principalHex: who.id, role: 'writer' })
    const asked = vi.fn((...args: Parameters<LogService['keys']>) => host.keys(...args))
    const api = new Proxy(host, { get: (target, name) => { const v: unknown = Reflect.get(target, name, target); return name === 'keys' ? asked : typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(target) : v } })
    const store = new MemoryBytesStore(), c = await open(late, store, api)
    // The member has written nothing: the others know the id they were admitted by, and nothing more
    expect([a, c].map(x => x.session.keys.get(member.id))).toEqual([null, null])
    const heard: { readonly payload: unknown; readonly authorId: string }[] = [], stop = new AbortController()
    context.onTestFinished(() => stop.abort())
    void (async () => { for await (const s of c.signals.subscribe({ topics: ['hello'], signal: stop.signal })) heard.push({ payload: s.payload, authorId: s.authorId }) })()
    const b = await open(member)
    await b.signals.send('hello', 'here I am')
    await vi.waitFor(() => expect(heard).toEqual([{ payload: 'here I am', authorId: member.id }]), { timeout: 10_000 })
    expect(c.session.keys.get(member.id)).toBe(member.publicKeyHex)
    const [, ids] = asked.mock.calls.at(-1)!
    expect(ids).toEqual([member.id])
    // Nobody makes it ask for, or keep, the key of somebody who isn't on the log
    const calls = asked.mock.calls.length, nobody = createLogIdentity()
    await c.session.wantKeys([nobody.id])
    c.session.takeKeys([whole(hexToBytes(nobody.publicKeyHex))])
    expect([asked.mock.calls.length, c.session.keys.get(nobody.id)]).toEqual([calls, null])
    // It is there after a restart, with no service
    await c.close()
    const offline = await LogApplicationSession.open({ genesis, identity: late, store, syncIntervalMs: 0 })
    context.onTestFinished(() => offline.close())
    expect(offline.session.keys.get(member.id)).toBe(member.publicKeyHex)
  }, 60_000)
})

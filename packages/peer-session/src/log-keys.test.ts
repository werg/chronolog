import { KEY_SCHEME, bytesToHex, principalIdHexSync, type PrincipalId } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { signHostRequest } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { LogKeys, MAX_KEYS_ASKED, idOfKey, keysBeside, wholeKeys, type WholeKey } from './log-keys.js'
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
    for (const key of [a, b, a, a, b]) expect(keys.add(key)).toBe(idOf(key))
    expect(kept).toEqual([idOf(a), idOf(b)])
    expect([a, b, c].map(key => keys.get(idOf(key)))).toEqual([a, b, null])
    expect(keys.lacks([idOf(a), idOf(c), idOf(c)])).toEqual([idOf(c)])
    // An id is no key, and neither is anything of another length
    keys.add(new Uint8Array(32)); keys.pass(new Uint8Array(32))
    expect(kept).toHaveLength(2)
    // Restored without being written again
    const again = new LogKeys(id => { kept.push(id) })
    again.restore([whole(a), ['other', b], [KEY_SCHEME, new Uint8Array(5)]] as readonly WholeKey[])
    expect([again.get(idOf(a)), again.get(idOf(b)), kept.length]).toEqual([a, null, 2])
  })

  it('takes from an answer only what it asked for, by the hash of what came', () => {
    const keys = new LogKeys(), [a, b, c] = [keyOf(1), keyOf(2), keyOf(3)]
    expect(keys.takeAnswer([idOf(a), idOf(b)], [whole(c), ['ml-dsa-44', a], whole(b), whole(b)] as readonly WholeKey[])).toEqual([idOf(b)])
    expect([a, b, c].map(key => keys.get(idOf(key)) !== null)).toEqual([false, true, false])
    expect(keys.takeAnswer([idOf(b)], [whole(b)])).toEqual([idOf(b)])
    expect(keys.takeAnswer([], [whole(a)])).toEqual([])
    for (const none of [null, [], [KEY_SCHEME], [KEY_SCHEME, a, 1], ['', a], [KEY_SCHEME, bytesToHex(a)], [KEY_SCHEME, a.slice(1)]]) expect(idOfKey(none)).toBeNull()
  })

  it('has keys that came beside something for that alone', () => {
    const keys = new LogKeys(), [a, b] = [keyOf(1), keyOf(2)]
    keys.add(a)
    const beside = keysBeside([whole(b)], keys.get)
    expect([beside(idOf(a)), beside(idOf(b)), beside(idOf(keyOf(3)))]).toEqual([a, b, null])
    expect(keys.get(idOf(b))).toBeNull()
    expect(wholeKeys([idOf(b), idOf(a), idOf(b), idOf(keyOf(3))], beside)).toEqual([whole(b), whole(a)])
  })

  it('keeps those of what is gone in a moment only for a while, and stores none of them', () => {
    const stored: PrincipalId[] = [], keys = new LogKeys(id => { stored.push(id) }), nth = (i: number) => { const key = keyOf(4); key[0] = i & 255; key[1] = i >> 8; return key }
    keys.add(keyOf(1))
    for (let i = 0; i <= 4096; i++) keys.pass(nth(i))
    expect([keys.get(idOf(nth(0))), keys.get(idOf(nth(1))), keys.get(idOf(nth(4096)))]).toEqual([null, nth(1), nth(4096)])
    expect([keys.stays(idOf(nth(1))), keys.stays(idOf(keyOf(1)))]).toEqual([false, true])
    // One that something kept was signed with stays after all
    keys.add(nth(1))
    for (let i = 5000; i < 9200; i++) keys.pass(nth(i))
    expect(keys.get(idOf(nth(1)))).toEqual(nth(1))
    expect(stored).toEqual([idOf(keyOf(1)), idOf(nth(1))])
  })
})

const quickFinality = (service: LogService) => notaryPolicy(service.info().voterKeyHex, { slackMs: 1_000, intervalMs: 0 })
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
    const frame = signLogSignalFrame(stranger.signingSeed, { logId, author: stranger.id, session: 'ab'.repeat(16), seq: 1, issuedAtMs, expiresAtMs: issuedAtMs + 30_000, topic: 'x', to: null, body: { kind: 'clear', text: '1' } })
    await expect(host.relaySignalFrame(logId, frame.bytes, null, [whole(stranger.publicKey)])).rejects.toThrow('SIGNAL_UNAUTHORIZED')
    expect(await ask(host, [stranger.id])).toEqual([])
    // They are stored: a service started anew has them
    expect(await ask(new LogService({ identity, store }), [member.id])).toEqual([[KEY_SCHEME, member.id]])
    for (const bad of [[member.publicKeyHex], ['x'], member.id, Array.from({ length: MAX_KEYS_ASKED + 1 }, () => member.id)] as readonly (readonly string[])[]) await expect(host.keys(logId, bad)).rejects.toThrow('KEYS_INVALID')
    await app.close(); await b.close()
  })

  it('answers a request signed by a reader, and none signed by somebody else', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), [owner, stranger] = [createLogIdentity(), createLogIdentity()]
    const { logId } = await createLog(host, { creator: owner, domains: PRIVATE })
    const by = (signer: typeof owner) => ({ reader: signHostRequest({ action: 'read', to: host.address, logId, body: null, issuedAtMs: Date.now(), signer }) })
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
    expect(c.session.keys.get(member.id)).toEqual(member.publicKey)
    const [, ids] = asked.mock.calls.at(-1)!
    expect(ids).toEqual([member.id])
    // The key of somebody who isn't on the log, such as a guest whose signal it heard, isn't stored
    const nobody = createLogIdentity()
    await c.session.wantKeys([nobody.id])
    c.session.takeKeys([whole(nobody.publicKey)])
    expect([c.session.keys.get(nobody.id), c.session.keys.stays(nobody.id), c.session.keys.stays(member.id)]).toEqual([nobody.publicKey, false, true])
    // It is there after a restart, with no service
    await c.close()
    const offline = await LogApplicationSession.open({ genesis, identity: late, store, syncIntervalMs: 0 })
    context.onTestFinished(() => offline.close())
    expect([member.id, nobody.id].map(id => offline.session.keys.get(id))).toEqual([member.publicKey, null])
  }, 60_000)
})

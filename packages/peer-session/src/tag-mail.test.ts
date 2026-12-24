import { bytesToHex, concatBytes, hexToBytes, utf8, type PrincipalId } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it, vi } from 'vitest'
import { admitAs } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
import { committeePolicy } from './log-anchors.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'
import type { RelayedSignal } from './log-session-types.js'
import { loadCommitteeEngine } from './native.js'
import { isTagMail, ONE_TAG, openTagMail, packTagMail, sortTagMail, TagMailer, type TagMail } from './tag-mail.js'

const LIST = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'

/** A log whose `n` voters settle each topic by itself, on a service. */
async function log(n: number) {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity(), voters = Array.from({ length: n }, () => createLogIdentity()), ids = voters.map(v => v.publicKeyHex)
  const genesis = await createLog(service, {
    creator: owner,
    domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['one'], finality: committeePolicy(ids, 'majority', { settles: 'topics' }) }],
    initialAuthority: voters.flatMap((v, i) => [...admitAs(v.publicKeyHex, 'writer', `voter-${i}`), { relation: 'member_wrap_key' as const, principalHex: v.publicKeyHex, wrapKeyHex: bytesToHex(v.wrapPublicKey) }]),
    finality: committeePolicy(ids, 'majority', { quietMs: 100, intervalMs: 500 }),
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  expect((await setup.bindTopic({ domain: 'notes', topic: 'one', module: `cas:sha256-${await cas.put(utf8(LIST), [], 'public')}`, initialState: [] })).ok).toBe(true)
  await setup.close()
  return { service, genesis, voters }
}

it('gives each its own part of what the relay carries, and takes a frame only by its author\'s chain', async () => {
  const { service, genesis, voters: [ann, bob, eve] } = await log(3), { logId } = genesis, heard = new Map([ann!, bob!, eve!].map(v => [v.id, [] as TagMail[][]]))
  service.signalListener = (_log, signal: RelayedSignal) => { for (const [id, got] of heard) void service.signalFor(logId, id, signal).then(seen => { if (seen?.topic === 'chronolog:votes' && seen.to === null) got.push([...openTagMail((seen.payload as { m: unknown }).m)]) }) }
  const frames: Uint8Array[] = [], mailer = new TagMailer({ logId, identity: ann!, now: () => Date.now(), relay: async (frame, to) => { frames.push(frame); await service.relaySignalFrame(logId, frame, to, [['ml-dsa-65', ann!.publicKey]]) } })
  const tag = (id: string, byte: number) => concatBytes(hexToBytes(id).subarray(0, 8), new Uint8Array(16).fill(byte)), entry = utf8('a vote')
  mailer.send([{ domain: 'notes', entry, tags: concatBytes(tag(bob!.id, 1), tag(eve!.id, 2)) }, { from: ann!.id, to: eve!.id, box: utf8('half'), confirms: null, waits: true }])
  await mailer.settled()
  await vi.waitFor(() => { expect(heard.get(eve!.id)).toHaveLength(1) })
  expect(heard.get(ann!.id)).toEqual([])
  expect(heard.get(bob!.id)).toEqual([[{ domain: 'notes', entry, tags: tag(bob!.id, 1) }]])
  expect(heard.get(eve!.id)).toEqual([[{ domain: 'notes', entry, tags: tag(eve!.id, 2) }, { from: ann!.id, to: eve!.id, box: utf8('half'), confirms: null, waits: true }]])

  // One signature, for the chain. The next frame is far smaller, and neither goes twice
  mailer.send([{ domain: 'notes', entry, tags: tag(bob!.id, 3) }])
  await mailer.settled()
  expect(frames.map(f => f.length > 3_309)).toEqual([true, false, false])
  await expect(service.relaySignalFrame(logId, frames[2]!)).rejects.toThrow('SIGNAL_REQUEST_REPLAYED')
  // Nobody else goes on in its name: the step has to hash back
  const forged = frames[2]!.slice(), step = forged.findIndex((_, i) => i > 100 && forged[i] === 0x02 && forged[i + 1] === 0x58)
  expect(step).toBeGreaterThan(0)
  forged[step] = 0x03
  await expect(service.relaySignalFrame(logId, forged)).rejects.toThrow('SIGNAL_REQUEST_INVALID')
  // A service that forgot the chain gets another one
  const again = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  await expect(again.relaySignalFrame(logId, frames[2]!)).rejects.toThrow()
})

it('sorts what one frame holds by recipient', () => {
  const [a, b] = ['aa'.repeat(8), 'bb'.repeat(8)], tags = concatBytes(hexToBytes(a), new Uint8Array(16), hexToBytes(b), new Uint8Array(16).fill(1)), entry = utf8('v')
  const sorted = sortTagMail([{ domain: 'd', entry, tags }, { domain: 'd', entry, tags: tags.subarray(ONE_TAG) }])
  expect([...sorted].map(([place, mail]) => [place, mail.length])).toEqual([[a, 1], [b, 2]])
  const from = '11'.repeat(32) as PrincipalId, to = '22'.repeat(32) as PrincipalId, fact = new Uint8Array(32).fill(7), tag = new Uint8Array(16).fill(9)
  const ask: TagMail = { domain: 'notes', from, to, fact, reply: null }
  const reply: TagMail = { domain: 'notes', from: to, to: from, fact, reply: { status: 'final', tag } }
  const packed = openTagMail(packTagMail([ask, reply]))
  expect(packed).toEqual([ask, reply])
  expect(packTagMail([ask]).byteLength).toBeLessThan(120)
  expect(packTagMail([reply]).byteLength).toBeLessThan(140)
})

it('settles by tag among voters whom only the service connects', async () => {
  const { service, genesis, voters } = await log(4), mail = { sent: 0 }, relay = service.relaySignalFrame.bind(service)
  service.relaySignalFrame = (...args) => { if (isTagMail(args[1])) mail.sent++; return relay(...args) }
  const apps = await Promise.all(voters.map(identity => LogApplicationSession.open({
    genesis, identity, host: service, store: new MemoryBytesStore(), engine: loadCommitteeEngine, tagsFrom: 4, presence: { ttlMs: 3_000 },
  })))
  try {
    const settled = async (text: string): Promise<void> => {
      const { id: factId } = await apps[0]!.submit({ updates: [{ topic: 'one', command: 'add', input: text }] })
      await vi.waitFor(() => { for (const { session } of apps) expect(session.factStatus('notes', factId)).toMatch(/accepted|final/u) }, { timeout: 20_000, interval: 20 })
    }
    // Who settles nothing makes no keys: they come with the first writes, which are settled by signatures
    for (let n = 0; n < 20 && apps.some(({ session }) => session.tags?.reaches('notes').length !== 3); n++) { await settled(`early ${n}`); await new Promise(resolve => setTimeout(resolve, 500)) }
    expect(apps.map(({ session }) => session.tags?.reaches('notes').length)).toEqual([3, 3, 3, 3])
    mail.sent = 0
    await settled('by tag')
    expect(mail.sent).toBeGreaterThanOrEqual(3)
  } finally { await Promise.all(apps.map(app => app.close())) }
}, 60_000)

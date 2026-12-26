// A committee's batch reaches the service, and so everybody who is on no link with a member, also when
// it settles no entry and so nothing else would sync.
import { readFile } from 'node:fs/promises'
import { utf8 } from '@chronolog/canonical'
import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
import { MemoryBytesStore } from '@chronolog/records'
import { expect, it, vi } from 'vitest'
import { journalIn } from './committee-network.fixture.js'
import { admitAs } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
import { memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { joinCommittee } from './sequence-member.js'
import { bftPolicy } from './settled-sequence.js'
import { votedOn } from './entry-log.js'

const LIST = `export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state } }`

it.for([
  ['a batch that only closes a window reaches a device on no link within seconds, and a quiet hour syncs nothing', false, 0],
  ['the next member brings it when the first one reaches no service', true, 0],
  // As a computer's timers do now and then, by a millisecond. Here all members' do at once, so none hears of it from another
  ['the closing batch comes also when every timer goes off early', false, 5],
] as const)('%s', { timeout: 180_000 }, async ([, away, early], context) => {
  const engine = await createWasiProtocolEngine({ bytes: await readFile(new URL('../../materializer/wasm/engine.wasm', import.meta.url)), manifest: PROTOCOL_ENGINE_MANIFESTS.bft })
  const clock = { ahead: 0 }, now = () => Date.now() + clock.ahead
  const ids = Array.from({ length: 4 }, () => createLogIdentity()), members = [ids[1]!, ids[0]!, ids[2]!]
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
  const genesis = await createLog(host, {
    creator: ids[0]!, finality: { signers: { roles: ['owner'] }, quietMs: 200, intervalMs: 0 },
    domains: [{ domain: 'pay', isDefaultDomain: true, privacy: { content: 'public' }, topics: ['pay'], finality: bftPolicy(members.map(i => orderingKeyOf(i).publicKeyHex), { windowMs: 1_500, intervalMs: 0 }) }],
    initialAuthority: ids.slice(1).flatMap(i => admitAs(i.publicKeyHex, 'writer')),
  })
  const apps: LogApplicationSession[] = []
  let cut = false
  const unreachable = new Proxy(host, { get(target, name) {
    const value = Reflect.get(target, name) as unknown
    return typeof value !== 'function' ? value : (...args: unknown[]) => cut ? Promise.reject(new Error('fetch failed')) : (value as (...a: unknown[]) => unknown).apply(target, args)
  } })
  for (const [i, identity] of ids.entries()) {
    // The owner's checkpoint, due some time after the last batch, would be a sync of its own
    const app = await LogApplicationSession.open({ genesis, identity, checkpoints: { publishEvery: 0 }, orderingKey: orderingKeyOf(identity), signing: await journalIn(new MemoryBytesStore(), orderingKeyOf(identity).publicKeyHex, true, genesis.logId), host: away && i === 1 ? unreachable : host, store: new MemoryBytesStore(), now })
    context.onTestFinished(() => app.close())
    await app.caughtUp()
    apps.push(app)
  }
  const module = await apps[0]!.cas.put(utf8(LIST), [], 'public')
  await apps[0]!.session.bindTopic({ domain: 'pay', topic: 'pay', module: `cas:sha256-${module}` })
  for (const [i, a] of apps.slice(0, 3).entries()) for (const b of apps.slice(i + 1, 3)) {
    const [left, right] = memoryFrameLanePair(), stop = new AbortController(), first = a.publicKeyHex < b.publicKeyHex
    context.onTestFinished(() => { stop.abort() })
    // Everything here is public, the authority domain with it
    const reads = (app: LogApplicationSession) => (domain: string) => app.session.peerDomain(domain) !== undefined
    for (const [session, link] of [
      [a.session, new PeerFactLink({ session: a.session, lane: left, peerMayRead: reads(b), selfReads: reads(a), initiator: first, signal: stop.signal, peer: b.id })],
      [b.session, new PeerFactLink({ session: b.session, lane: right, peerMayRead: reads(a), selfReads: reads(b), initiator: !first, signal: stop.signal, peer: a.id })],
    ] as const) {
      link.start()
      // As the mesh does: votes go on over the other links
      context.onTestFinished(session.onPeerFacts(({ domain, copies, from }) => { const on = votedOn(domain); if (on !== null && from !== link) link.pushVotes(on, copies) }))
    }
  }
  for (const app of apps.slice(0, 3)) {
    const member = await joinCommittee(app.session, {
      domain: 'pay', engine,
      clock: { now, after: (ms, run) => { const timer = setTimeout(run, Math.max(0, ms - early)); return () => { clearTimeout(timer) } } },
    })
    context.onTestFinished(() => member.close())
  }
  const height = (app: LogApplicationSession) => app.session.finality('pay').sequence!.height
  const quiet = async () => { for (let calm = 0, last = -1; calm < 6;) { const h = height(apps[0]!); calm = h === last && apps.every(a => height(a) === h) ? calm + 1 : 0; last = h; await new Promise(done => setTimeout(done, 500)) } }
  await quiet()
  const before = height(apps[0]!)
  // Not the owner, whose statements the authority domain waits for
  cut = away

  await apps[2]!.submit({ updates: [{ topic: 'pay', input: 'one' }] })
  // The batch with the entry, and then the one that closes the window behind it
  const closing = () => apps[0]!.session.sequenceCertificates('pay').filter(c => c.batch.height > before + 1 && c.batch.ids.length === 0).at(-1)
  await vi.waitUntil(() => closing() !== undefined, { timeout: 30_000, interval: 20 })
  const at = Date.now()
  await vi.waitUntil(() => apps.every(a => height(a) >= closing()!.batch.height), { timeout: 30_000, interval: 20 })
  expect(Date.now() - at).toBeLessThan(3_000)

  await quiet()
  const pushed = vi.spyOn(host, 'putCertificates'), pulled = vi.spyOn(host, 'certificatesAfter'), last = height(apps[3]!)
  clock.ahead = 3_600_000
  await new Promise(done => setTimeout(done, 4_000))
  expect([height(apps[0]!), height(apps[3]!)]).toEqual([last, last])
  expect([pushed.mock.calls.length, pulled.mock.calls.length]).toEqual([0, 0])
})

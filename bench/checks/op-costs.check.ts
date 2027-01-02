/**
 * Signatures, verifications and bytes per page-log operation (Track Q, 2026-12-13).
 *
 * A page of three members over a metered service in process (`page-harness.ts`): the owner (0), a
 * writer (1) and a reader (2); a public `feed` domain and a private `secret` domain held by writers.
 * For each operation it records, per operation and averaged over `REPS` repetitions:
 *  - ML-DSA-65 signatures and their bytes, verification requests, arithmetic verifications in this
 *    process, the verifications a deployment does (one per actor and signature) and same-actor
 *    repeats, by call site (`sig-trace.ts`),
 *  - service requests and their HTTP-wire bytes, pushed-stream batches, link frames and bytes,
 *  - device and service store writes (bytes) and reads, SHA-256 bytes, change-notice tags, QuickJS calls.
 * Operations: author a public / private fact (local), its upload (`sync`), its receipt by another
 * member through the service, a presence update, a signal frame, an admission; with the peer mesh,
 * the receipt of a fact over a link while the receiver cannot pull from the service.
 *
 * Every number gated is a counter (`BUDGET` below); wall times are printed only. Prints one
 * `OP_COSTS` JSON line and a Markdown call-site table per operation (`BENCH_TABLES=1`).
 */
import { perfCounters, utf8 } from '../../packages/canonical/src/index.js'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag } from '../../packages/records/src/index.js'
import { afterAll, describe, expect, it } from 'vitest'
import { deviceSubjectOf } from '../../packages/peer-session/src/authority-values.js'
import { sharedPolicy } from '../../packages/peer-session/src/log-anchors.js'
import { LogApplicationSession } from '../../packages/peer-session/src/log-application.js'
import { onlyHere, ruleStatement } from '../../packages/peer-session/src/log-session-rules.js'
import { LogSession, admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch } from '../../packages/peer-session/src/log-session.js'
import { LogService } from '../../packages/peer-session/src/log-service-runtime.js'
import { CountingBytesStore, meteredHost, meteredRtcNetwork, meterTotals, newMeter, pushHub, resetLinks, resetMeter, type Gate, type Meter } from './page-harness.js'
import { claimsIn } from '../../packages/derivations/src/derivations.js'
import { page as programPage, writes } from '../../packages/peer-session/src/runs.fixture.js'
import { SigTrace, siteTable, type SigSummary } from './sig-trace.js'
import { BUDGET } from './budgets.js'
import { createInProcessSandbox } from '../../packages/materializer/src/reducer-host-local.js'

const REPS = Number(process.env.BENCH_OP_REPS ?? 4)
/** The data channel of a link's fact lane (`linkLanes`). */
const DATA_LANE = 'chronolog.data'
const SECRET = 'c3'.repeat(32)
const PROGRAM = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
const trace = new SigTrace()
afterAll(() => trace.stop())

interface Costs {
  readonly sig: SigSummary
  readonly requests: number
  readonly wireSent: number
  /** Bytes up the signal stream: relayed frames with their recipients. */
  readonly relayedBytes: number
  readonly wireReceived: number
  readonly pushedBytes: number
  readonly linkFrames: number
  readonly linkBytes: number
  /** Link bytes by data channel (lane): `linkBytes` split. */
  readonly linkLanes: Record<string, number>
  /** Link bytes on the fact lane (`chronolog.data`) alone: facts, votes, reconciliation; presence and signals go on `chronolog.live`. */
  readonly dataLaneBytes: number
  readonly deviceStoreWriteBytes: number
  readonly deviceStoreWrites: number
  readonly serviceStoreWriteBytes: number
  readonly serviceStoreReads: number
  readonly shaBytes: number
  /** Change-notice tags computed (`noticeTag`): one SHA-256 block each, by the service and by each device as it takes an entry. */
  readonly noticeTags: number
  readonly vmCalls: number
  readonly ms: number
  readonly byMethod: Record<string, number>
}

async function makePage(n: number, options: { readonly mesh?: boolean; readonly presenceTtlMs?: number } = {}) {
  const serviceStore = new CountingBytesStore()
  const service = new LogService({ identity: createLogIdentity(), store: serviceStore, autoVote: false })
  const identities = Array.from({ length: n }, () => createLogIdentity())
  const owner = identities[0]!
  const secretKey = generateEpochKey()
  const genesis = await createLog(service, {
    creator: owner,
    // Votes follow every entry half a second later, whatever is measured then. They have a budget of their own (`server-load.check.ts`), so none is due here, and the service doesn't look
    finality: sharedPolicy(service.info().voterId, { quietMs: 3_600_000, intervalMs: 3_600_000 }),
    settings: { notes: { readers: { group: SECRET } } },
    // The secret group is the writer's (1): a rule keeps page readers out of its keys
    initialAuthority: [
      ruleStatement(onlyHere(`keys ${SECRET}`)),
      { relation: 'power', who: deviceSubjectOf(identities[1]!.publicKeyHex), may: ['role:writer'], at: `keys ${SECRET}` },
    ],
    initialGroups: [groupEpoch(SECRET, secretKey)],
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, genesis, modules: { cas, sandbox: createInProcessSandbox() } })
  setup.setGroupKey(SECRET, secretKey)
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(PROGRAM), [], 'public')}`
  for (const [domain, topic] of [['/', 'feed'], ['notes', 'notes']] as const) {
    expect((await setup.bindTopic({ topic, module, initialState: [] })).ok).toBe(true)
  }
  // 0 owner, 1 writer (holds the secret group), the rest readers
  for (let i = 1; i < n; i++) await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: identities[i]!.publicKeyHex, role: i === 1 ? 'writer' : 'reader' })
  const watchers = pushHub(service)
  const meters: Meter[] = identities.map(() => newMeter())
  const gates = identities.map((): Gate => ({ paused: false }))
  const stores = identities.map(() => new CountingBytesStore())
  const rtc = meteredRtcNetwork()
  const apps: LogApplicationSession[] = []
  for (let i = 0; i < n; i++) {
    const app = await LogApplicationSession.open({
      genesis, identity: identities[i]!, host: meteredHost(service, watchers, meters[i]!, { gate: gates[i]! }), store: stores[i]!, syncIntervalMs: 0,
      ...(options.presenceTtlMs !== undefined ? { presence: { ttlMs: options.presenceTtlMs } } : {}),
      ...(options.mesh === true ? { peers: { createPeerConnection: rtc.network.createPeerConnection(String(i)), ice: { iceServers: [{ urls: 'stun:stun.example.test' }] }, retry: { baseMs: 1_000, maxMs: 8_000 }, lingerMs: 500, timeoutMs: 30_000 } } : {}),
    })
    if (i <= 1) app.session.setGroupKey(SECRET, secretKey)
    await app.sync()
    apps.push(app)
  }
  for (const app of apps) await app.sync()

  /** Measure `fn` (run `reps` times, each its own operation): counters per operation. */
  const measure = async (reps: number, fn: (rep: number) => Promise<void>): Promise<Costs> => {
    for (const m of meters) resetMeter(m)
    for (const s of [serviceStore, ...stores]) s.resetCounts()
    resetLinks(rtc.links)
    const c0 = perfCounters()
    const t0 = performance.now()
    const { sig } = await trace.measure(async () => { for (let r = 0; r < reps; r++) await fn(r) })
    const ms = performance.now() - t0
    const c1 = perfCounters()
    const d = (k: string) => ((c1[k] ?? 0) - (c0[k] ?? 0))
    const vmCalls = Object.keys(c1).filter(k => /^vm\.[a-zA-Z]+$/u.test(k) && !k.startsWith('vm.newContext') && !k.startsWith('vm.image')).reduce((n, k) => n + d(k), 0)
    const t = meterTotals(meters)
    const per = (x: number) => Math.round((x / reps) * 100) / 100
    const scale = (s: SigSummary): SigSummary => ({
      ...s,
      signs: per(s.signs), signedBytes: per(s.signedBytes), verifyRequests: per(s.verifyRequests), verifiesFull: per(s.verifiesFull),
      verifiesMemo: per(s.verifiesMemo), verifiesDeployed: per(s.verifiesDeployed), redundant: per(s.redundant),
      byActor: Object.fromEntries(Object.entries(s.byActor).map(([k, v]) => [k, { signs: per(v.signs), verifiesDeployed: per(v.verifiesDeployed), redundant: per(v.redundant) }])) as SigSummary['byActor'],
      sites: s.sites.map(r => ({ ...r, calls: per(r.calls), full: per(r.full), memo: per(r.memo), redundant: per(r.redundant), bytes: per(r.bytes) })),
    })
    return {
      sig: scale(sig),
      requests: per(t.requests), wireSent: per(t.sentBytes), relayedBytes: per(t.relayedBytes), wireReceived: per(t.receivedBytes), pushedBytes: per(t.pushedBytes),
      linkFrames: per(rtc.links.frames), linkBytes: per(rtc.links.bytes), linkLanes: Object.fromEntries([...rtc.links.byLabel].map(([k, v]) => [k, per(v.bytes)])), dataLaneBytes: per(rtc.links.byLabel.get(DATA_LANE)?.bytes ?? 0),
      deviceStoreWrites: per(stores.reduce((n, s) => n + s.writes, 0)), deviceStoreWriteBytes: per(stores.reduce((n, s) => n + s.writeBytes, 0)),
      serviceStoreWriteBytes: per(serviceStore.writeBytes), serviceStoreReads: per(serviceStore.reads),
      shaBytes: per(d('sha256Sync.bytes')), noticeTags: per(d('noticeTag')), vmCalls: per(vmCalls), ms: Math.round(ms / reps),
      byMethod: Object.fromEntries(Object.entries(t.byMethod).map(([k, v]) => [k, per(v)])),
    }
  }
  return { service, identities, apps, meters, gates, stores, rtc, measure, secretKey, genesis, close: async () => { for (const a of apps) await a.close().catch(() => undefined) } }
}

/** Ten keystrokes into a program, each folded before the next, and the quiet after them: what their author makes and hands in. `there`: somebody else is online and runs them too. */
async function keystrokes(there: boolean) {
  const programs = Array.from({ length: 11 }, (_, key) => writes(`/src/${key}`, 'a new file')), derive = { policy: { mode: 'execute' } } as const, day = 86_400_000
  const p = await programPage(derive, programs, false, { open: true, quietMs: day }), meter = newMeter()
  await p.a.close()
  const author = await p.open(p.owner, 1, derive, {}, meteredHost(p.host, pushHub(p.host), meter)), other = await p.open(p.member)
  for (const [app, sees] of [[author, p.member.id], [other, p.owner.id]] as const) {
    app.session.claimPeers = { online: () => new Set(there ? [sees] : []), ask: () => undefined }
    await app.session.fetchContent(await Promise.all(programs.map(async bytes => (await putBlobDag(new ContentAddressedStore({ store: new MemoryBytesStore() }), bytes, 'public')).hash)))
  }
  const type = async (program: number) => {
    p.clock.t += 200
    expect(await (await author.submit({ updates: [{ topic: 'tool', command: 'run', input: { program, commit: false } }] })).materialized()).toMatchObject({ outcome: 'accepted' })
    await waitFor(() => author.session.pendingCount === 0)
  }
  // What a device does once after it opened is over by then
  await type(10)
  await new Promise(resolve => { setTimeout(resolve, 1_000) })
  resetMeter(meter)
  const entries = () => author.session.heldEntries('/')!, claiming = () => entries().filter(({ said }) => claimsIn(said).length > 0).length, before = entries().length
  const { sig } = await trace.measure(async () => {
    for (let key = 0; key < 10; key++) await type(key)
    p.clock.t += 3_600_000
    author.session.claimPeersChanged()
    if (there) await new Promise(resolve => { setTimeout(resolve, 1_000) })
    else await waitFor(() => claiming() === 1 && author.session.pendingCount === 0)
  })
  if (there) { await other.sync(); expect(other.session.costs().executedSteps).toBe(11) }
  return { entries: entries().length - before, claims: claiming(), entriesSigned: sig.sites.filter(s => s.kind === 'sign' && s.site.startsWith('kernel/src/entry.ts')).reduce((n, s) => n + s.calls, 0), handedIn: meter.requests.get('submitEntries') ?? 0, bytesHandedIn: meter.sent.get('submitEntries') ?? 0 }
}

const results: Record<string, Costs> = {}
const record = (name: string, c: Costs) => {
  results[name] = c
  const { sig, byMethod, ...rest } = c
  console.log(`OP_COST ${name} ${JSON.stringify({ ...rest, signs: sig.signs, signedBytes: sig.signedBytes, verifyRequests: sig.verifyRequests, verifiesFull: sig.verifiesFull, verifiesDeployed: sig.verifiesDeployed, redundant: sig.redundant, byActor: sig.byActor, byMethod })}`)
  if (process.env.BENCH_TABLES === '1') console.log(`\n#### ${name}\n\n${siteTable(sig)}\n`)
}

/** Gate a measured operation against its budget: every listed counter at most its ceiling. */
function gate(name: string): void {
  const budget = BUDGET.opCosts[name]
  if (budget === undefined) throw new Error(`no budget for ${name} in bench/checks/budgets.ts`)
  const c = results[name]!
  const value = (k: string): number => {
    if (k in c.sig) return (c.sig as unknown as Record<string, number>)[k]!
    return (c as unknown as Record<string, number>)[k]!
  }
  const over = Object.entries(budget).filter(([k, max]) => value(k) > max).map(([k, max]) => `${k}=${value(k)} > ${max}`)
  expect(over, `${name} over budget (bench/checks/budgets.ts)`).toEqual([])
}

describe('signatures and bytes per page-log operation', () => {
  it('service path: author, upload, receive, presence, signal, admission', async () => {
    const page = await makePage(3)
    const [owner, writer, reader] = page.apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession]
    try {
      // Warm up the write path (module loads, first votes) before measuring
      await owner.write('feed', 'add', 'warm')
      await owner.sync()
      await writer.sync()
      await reader.sync()

      /** What a write itself costs, `REPS` of them: it waits for no request, and what goes out behind it counts with the upload. */
      const author = async (name: string, write: (rep: number) => Promise<unknown>) => {
        let release!: () => void
        page.gates[1]!.hold = new Promise(resolve => { release = resolve })
        record(name, await page.measure(REPS, async r => { await write(r) }))
        delete page.gates[1]!.hold
        return release
      }
      const sendPublic = await author('authorPublic', r => writer.write('feed', 'add', `public ${r}`))
      // Per fact: one upload and one receipt carry the REPS facts
      record('uploadPublic', perFact(await page.measure(1, async () => { sendPublic(); await writer.sync() }), REPS))
      record('receivePublicViaService', perFact(await page.measure(1, async () => { await reader.sync() }), REPS))
      expect((await reader.query<unknown[]>('feed', null)).length).toBe(1 + REPS)

      // Another device reads the private ones: what came before them isn't theirs
      await owner.sync()
      const sendPrivate = await author('authorPrivate', r => writer.write('notes', 'add', { text: `private ${r}` }))
      record('uploadPrivate', perFact(await page.measure(1, async () => { sendPrivate(); await writer.sync() }), REPS))
      record('receivePrivateViaService', perFact(await page.measure(1, async () => { await owner.sync() }), REPS))
      expect((await owner.query<unknown[]>('notes', null)).length).toBe(REPS)

      // Presence: one update seen by both other members (relay only: no mesh here)
      for (const app of page.apps) app.presence.start()
      await new Promise(resolve => setTimeout(resolve, 500))
      let seen = 0
      const off = [owner, reader].map(app => app.presence.onChange(() => { seen += 1 }))
      record('presenceUpdate', await page.measure(REPS, async r => {
        const before = seen
        await writer.presence.set({ cursor: r })
        await waitFor(() => owner.presence.get(writer.publicKeyHex) !== undefined && reader.presence.get(writer.publicKeyHex) !== undefined && seen >= before + 2)
      }))
      for (const o of off) o()

      // A signal frame to a topic both other members joined
      const got: number[] = [0, 0]
      const stop = new AbortController()
      for (const [i, app] of [owner, reader].entries()) void (async () => { for await (const _ of app.signals.subscribe({ topics: ['feed'], signal: stop.signal })) got[i]! += 1 })()
      await new Promise(resolve => setTimeout(resolve, 200))
      record('signalFrame', await page.measure(REPS, async r => {
        const target = r + 1
        await writer.signals.send('feed', { r })
        await waitFor(() => got[0]! >= target && got[1]! >= target)
      }))
      // The same, addressed to one member
      record('signalFrameAddressed', await page.measure(REPS, async r => {
        const target = REPS + r + 1
        await writer.signals.send('feed', { r }, { to: owner.publicKeyHex })
        await waitFor(() => got[0]! >= target)
      }))
      stop.abort()
      // Leaving a topic is published: let that frame go before the next operation is counted
      await new Promise(resolve => setTimeout(resolve, 200))

      // Admission of a new reader (the owner's authority fact; lockboxes go out once final)
      record('admitMember', await page.measure(REPS, async () => {
        await owner.admit({ key: createLogIdentity().publicKeyHex, gives: [{ may: ['role:reader'] }] })
      }))
      // The same admission on a log of 40 more members: an O(1) admission costs the same
      for (let i = 0; i < 40; i++) await admitPrincipal(page.service, page.genesis.logId, { admitter: page.identities[0]!, principalHex: createLogIdentity().publicKeyHex, role: 'reader' })
      await owner.sync()
      record('admitMemberAt50', await page.measure(REPS, async () => {
        await owner.admit({ key: createLogIdentity().publicKeyHex, gives: [{ may: ['role:reader'] }] })
      }))
      for (const name of ['admitMemberAt50', 'authorPublic', 'uploadPublic', 'receivePublicViaService', 'authorPrivate', 'uploadPrivate', 'receivePrivateViaService', 'presenceUpdate', 'signalFrame', 'signalFrameAddressed', 'admitMember']) gate(name)
    } finally {
      await page.close()
    }
  })

  it('ten keystrokes into a program: an entry each, and one of claims more only where nobody else computes them', async () => {
    for (const [name, there] of [['computed', true], ['alone', false]] as const) {
      const { bytesHandedIn, ...counts } = await keystrokes(there), { bytesHandedIn: most, ...exact } = BUDGET.keystrokes[name]
      console.log(`KEYSTROKES ${name} ${JSON.stringify({ ...counts, bytesHandedIn })}`)
      expect(counts, name).toEqual(exact)
      expect(bytesHandedIn, name).toBeLessThanOrEqual(most)
    }
  })

  it('write bursts: N writes in one turn, uploaded and received, under one batch signature', async () => {
    const page = await makePage(3)
    const [owner, writer, reader] = page.apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession]
    try {
      await owner.write('feed', 'add', 'warm')
      for (const app of page.apps) await app.sync()
      for (const n of [1, 8, 64]) {
        // The whole burst: written in one turn, uploaded, received by a reader
        record(`writeBurst${n}`, await page.measure(1, async () => {
          await Promise.all(Array.from({ length: n }, (_, i) => writer.write('feed', 'add', `burst ${n}.${i}`)))
          await writer.sync()
          await reader.sync()
        }))
        gate(`writeBurst${n}`)
      }
      expect((await reader.query<unknown[]>('feed', null)).length).toBe(1 + 1 + 8 + 64)
    } finally {
      await page.close()
    }
  })

  it('presence refreshes through the relay: hash-chain ticks, not signatures', async () => {
    // A short time to live so refreshes come every 500 ms; nothing changes between them
    const page = await makePage(3, { presenceTtlMs: 1_500 })
    const [owner, writer, reader] = page.apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession]
    try {
      for (const app of page.apps) app.presence.start()
      await waitFor(() => [owner, reader].every(app => app.presence.get(writer.publicKeyHex)?.online === true) && writer.presence.online().length === 2)
      await new Promise(resolve => setTimeout(resolve, 1_000))
      // Per refresh of the writer's (the others refresh alongside: three members' worth per operation)
      record('presenceRefresh', await page.measure(REPS, async () => {
        const ticks = writer.signals.diagnostics().ticks + writer.signals.diagnostics().signed
        await waitFor(() => writer.signals.diagnostics().ticks + writer.signals.diagnostics().signed > ticks, 5_000)
      }))
      expect([owner, reader].every(app => app.presence.get(writer.publicKeyHex)?.online === true)).toBe(true)
      gate('presenceRefresh')
    } finally {
      await page.close()
    }
  })

  it('peer path: a fact received over a link while the receiver cannot pull; presence and a signal over the link', async () => {
    const rtc0 = perfCounters()
    const page = await makePage(2, { mesh: true })
    const [owner, writer] = page.apps as [LogApplicationSession, LogApplicationSession]
    try {
      await waitFor(() => page.rtc.network.links().length === 1 && owner.peers.list().length === 1 && writer.peers.list().length === 1, 30_000)
      // The rendezvous that formed the link: signed frames through the relay (hellos, the offer and the answer)
      const rtc1 = perfCounters()
      const rtcFrames = (rtc1['signal.sign:rtc'] ?? 0) - (rtc0['signal.sign:rtc'] ?? 0)
      const rtcBytes = (rtc1['signal.bytes:rtc'] ?? 0) - (rtc0['signal.bytes:rtc'] ?? 0)
      console.log(`RTC_RENDEZVOUS ${JSON.stringify({ frames: rtcFrames, bytes: rtcBytes, bytesPerFrame: Math.round(rtcBytes / Math.max(1, rtcFrames)), kem: { keygen: (rtc1['link.kem.keygen'] ?? 0) - (rtc0['link.kem.keygen'] ?? 0), encapsulate: (rtc1['link.kem.encapsulate'] ?? 0) - (rtc0['link.kem.encapsulate'] ?? 0) } })}`)
      // Each signed rendezvous frame names its listed author by key id and carries the link KEM:
      // 4,091 bytes (6,012 with the whole key; 5,629 before the KEM)
      expect(rtcFrames).toBeGreaterThan(0)
      expect(rtcBytes / rtcFrames).toBeLessThanOrEqual(4_900)
      // Each exchange is measured settled, so a window holds what its write caused and nothing of
      // the one before: neither end has a frame left to send when a write is measured, nor when it
      // is done
      const settledLinks = async () => { await Promise.all([owner.peers.settled(), writer.peers.settled()]) }
      const votes = () => owner.session.peerVoteItems('/').map(i => i.id).join()
      await writer.write('feed', 'add', 'warm')
      await waitFor(() => owner.session.peerItems('/').length === 1, 20_000)
      await settledLinks()
      const signed = votes()
      // As deployed: the link carries the fact and the service's change notice still reaches the owner
      record('receivePublicViaPeer', await page.measure(REPS, async r => {
        await writer.write('feed', 'add', `peer ${r}`)
        await waitFor(() => owner.session.peerItems('/').length === 2 + r, 20_000)
        await settledLinks()
      }))
      // The owner reads only what the link carries: its pulls are refused meanwhile
      page.gates[0]!.paused = true
      record('receivePublicViaPeerOnly', await page.measure(REPS, async r => {
        await writer.write('feed', 'add', `peer only ${r}`)
        await waitFor(() => owner.session.peerItems('/').length === 2 + REPS + r, 20_000)
        await settledLinks()
      }))
      // No vote was signed meanwhile: the windows held facts and their reconciliation alone
      expect(votes()).toBe(signed)
      page.gates[0]!.paused = false

      // Presence over the link: each member links the other directly, so no frame needs a forwarder or the relay
      for (const app of page.apps) app.presence.start()
      await waitFor(() => owner.presence.get(writer.publicKeyHex)?.online === true && writer.presence.get(owner.publicKeyHex)?.online === true, 20_000)
      await new Promise(resolve => setTimeout(resolve, 2_500))
      const cursor = () => (owner.presence.get(writer.publicKeyHex)?.state as { cursor?: number } | null)?.cursor
      record('presenceUpdateViaLink', await page.measure(REPS, async r => {
        await writer.presence.set({ cursor: r })
        await waitFor(() => cursor() === r)
      }))
      // A signal frame to a topic the other member joined
      let got = 0
      const stop = new AbortController()
      void (async () => { for await (const _ of owner.signals.subscribe({ topics: ['feed'], signal: stop.signal })) got += 1 })()
      await waitFor(() => writer.presence.get(owner.publicKeyHex)?.topics.includes('feed') === true, 20_000)
      record('signalFrameViaLink', await page.measure(REPS, async r => {
        await writer.signals.send('feed', { r })
        await waitFor(() => got >= r + 1)
      }))
      stop.abort()
      gate('receivePublicViaPeer')
      gate('receivePublicViaPeerOnly')
      gate('presenceUpdateViaLink')
      gate('signalFrameViaLink')
    } finally {
      await page.close()
    }
  })

  afterAll(() => {
    if (process.env.BENCH_JSON !== undefined) {
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      void import('node:fs').then(fs => fs.writeFileSync(process.env.BENCH_JSON!, JSON.stringify(results, null, 2)))
    }
  })
})

function perFact(c: Costs, n: number): Costs {
  const per = (x: number) => Math.round((x / n) * 100) / 100
  const s = c.sig
  return {
    ...c,
    sig: {
      ...s, signs: per(s.signs), signedBytes: per(s.signedBytes), verifyRequests: per(s.verifyRequests), verifiesFull: per(s.verifiesFull),
      verifiesMemo: per(s.verifiesMemo), verifiesDeployed: per(s.verifiesDeployed), redundant: per(s.redundant),
      byActor: Object.fromEntries(Object.entries(s.byActor).map(([k, v]) => [k, { signs: per(v.signs), verifiesDeployed: per(v.verifiesDeployed), redundant: per(v.redundant) }])) as SigSummary['byActor'],
      sites: s.sites.map(r => ({ ...r, calls: per(r.calls), full: per(r.full), memo: per(r.memo), redundant: per(r.redundant), bytes: per(r.bytes) })),
    },
    byMethod: Object.fromEntries(Object.entries(c.byMethod).map(([k, v]) => [k, per(v)])),
    requests: per(c.requests), wireSent: per(c.wireSent), relayedBytes: per(c.relayedBytes), wireReceived: per(c.wireReceived), pushedBytes: per(c.pushedBytes),
    linkFrames: per(c.linkFrames), linkBytes: per(c.linkBytes), linkLanes: Object.fromEntries(Object.entries(c.linkLanes).map(([k, v]) => [k, per(v)])), dataLaneBytes: per(c.dataLaneBytes), deviceStoreWrites: per(c.deviceStoreWrites), deviceStoreWriteBytes: per(c.deviceStoreWriteBytes),
    serviceStoreWriteBytes: per(c.serviceStoreWriteBytes), serviceStoreReads: per(c.serviceStoreReads), shaBytes: per(c.shaBytes), noticeTags: per(c.noticeTags), vmCalls: per(c.vmCalls), ms: Math.round(c.ms / n),
  }
}

async function waitFor(cond: () => boolean, timeoutMs = 10_000): Promise<void> {
  const until = Date.now() + timeoutMs
  while (!cond()) {
    if (Date.now() > until) throw new Error('WAIT_TIMEOUT')
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}

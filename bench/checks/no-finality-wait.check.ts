/**
 * No normal flow waits for finality (Track Q, 2026-12-13).
 *
 * The page's settlement policy names one signer key nobody holds (a committee of one absent key):
 * no vote ever exists, so no fact ever becomes final. Every ordinary flow must still
 * finish within a bound: a write shows in the writer's own view at once; an upload, a receipt
 * through the service, a receipt over a peer link, a presence update and a reopen all complete and
 * show the write. The checks count `whenFinal` calls (a finality wait) made by those flows: 0.
 *
 * Flows that do wait for finality today are measured and listed in `KNOWN_FINALITY_WAITS`
 * (docs/PERFORMANCE.md, Track Q findings); the check fails when a new flow starts waiting, and
 * when a listed one stops (so the list is kept true).
 */
import { afterAll, describe, expect, it } from 'vitest'
import { utf8 } from '../../packages/canonical/src/index.js'
import { ContentAddressedStore, MemoryBytesStore } from '../../packages/records/src/index.js'
import { LogApplicationSession } from '../../packages/peer-session/src/log-application.js'
import { LogOperations } from '../../packages/peer-session/src/log-application-operations.js'
import { onlyHere, ruleStatement } from '../../packages/peer-session/src/log-session-rules.js'
import { deviceSubjectOf } from '../../packages/peer-session/src/datalog-authority.js'
import { committeePolicy } from '../../packages/peer-session/src/log-anchors.js'
import { LogSession, admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch } from '../../packages/peer-session/src/log-session.js'
import { LogService } from '../../packages/peer-session/src/log-service-runtime.js'
import { meteredHost, meteredRtcNetwork, newMeter, pushHub, resetMeter, type Meter } from './page-harness.js'
import { createInProcessSandbox } from '../../packages/materializer/src/reducer-host-local.js'

const SECRET = 'c3'.repeat(32)
const PROGRAM = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
/** Bound on each flow (wall time on a loaded shared machine: generous, the failure mode is "never"). */
const BOUND_MS = 20_000

/**
 * Flows that wait for finality: none since batch4. On main 2207779f two did, a newly admitted member
 * reading a private domain (keys went out on the final authority only) and `history()` listing the
 * own write (final commands only); batch3/4 made both finish without finality.
 */
const KNOWN_FINALITY_WAITS = new Set<string>([])

let whenFinalCalls = 0
// Where the application's calls and the session's own both end
const original = LogOperations.prototype.whenFinal
LogOperations.prototype.whenFinal = function whenFinal(this: LogOperations, ...args: Parameters<typeof original>) {
  whenFinalCalls += 1
  return original.apply(this, args)
}
afterAll(() => { LogOperations.prototype.whenFinal = original })

async function waitFor(cond: () => boolean | Promise<boolean>, timeoutMs = BOUND_MS): Promise<number | null> {
  const t0 = performance.now()
  while (!(await cond())) {
    if (performance.now() - t0 > timeoutMs) return null
    await new Promise(resolve => setTimeout(resolve, 10))
  }
  return Math.round(performance.now() - t0)
}

describe('no normal flow waits for finality', () => {
  it('a log that never becomes final: author, upload, receive (service and link), presence, reopen', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const identities = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const absentSigner = createLogIdentity()
    const secretKey = generateEpochKey()
    const genesis = await createLog(service, {
      creator: identities[0]!,
      finality: committeePolicy([absentSigner.publicKeyHex], 1),
      settings: { notes: { readers: { group: SECRET } } },
      // The secret group is the writers' (1 and 2): a rule keeps page readers out of its keys
      initialAuthority: [
        ruleStatement(onlyHere(`keys ${SECRET}`)),
        ...[1, 2].map(i => ({ relation: 'grant' as const, subject: deviceSubjectOf(identities[i]!.publicKeyHex), role: 'writer', target: `keys:${SECRET}` })),
      ],
      initialGroups: [groupEpoch(SECRET, secretKey)],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: identities[0]!, host: service, genesis, modules: { cas, sandbox: createInProcessSandbox() } })
    setup.setGroupKey(SECRET, secretKey)
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8(PROGRAM), [], 'public')}`
    for (const [domain, topic] of [['/', 'feed'], ['notes', 'notes']] as const) expect((await setup.bindTopic({ topic, module, initialState: [] })).ok).toBe(true)
    for (const i of [1, 2]) await admitPrincipal(service, genesis.logId, { admitter: identities[0]!, principalHex: identities[i]!.publicKeyHex, role: 'writer' })
    const watchers = pushHub(service)
    const meters: Meter[] = [newMeter(), newMeter(), newMeter(), newMeter()]
    const stores = [new MemoryBytesStore(), new MemoryBytesStore(), new MemoryBytesStore(), new MemoryBytesStore()]
    const gates = meters.map(() => ({ paused: false }))
    const { network } = meteredRtcNetwork()
    const open = async (i: number, identity = identities[i]!, mesh = i !== 2) => {
      const app = await LogApplicationSession.open({
        genesis, identity, host: meteredHost(service, watchers, meters[i]!, { gate: gates[i]! }), store: stores[i]!, syncIntervalMs: 0,
        ...(mesh ? { peers: { createPeerConnection: network.createPeerConnection(String(i)), ice: { iceServers: [{ urls: 'stun:stun.example.test' }] }, retry: { baseMs: 1_000, maxMs: 8_000 }, lingerMs: 500, timeoutMs: 30_000 } } : {}),
      })
      if (i <= 2) app.session.setGroupKey(SECRET, secretKey)
      return app
    }
    // 0 and 1 link (mesh); 2 has no mesh and reads through the service only
    const apps = [await open(0), await open(1), await open(2)]
    for (const app of apps) await app.sync()
    const results: Record<string, number | null> = {}
    const finalWaitsBefore = whenFinalCalls
    try {
      expect(await waitFor(() => network.links().length === 1, 60_000)).not.toBeNull()
      const [a, b, c] = apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession]

      // Author -> own materialized view: no network at all
      const t0 = performance.now()
      const op = await a.write('feed', 'add', 'one')
      const local = await a.query<unknown[]>('feed', null)
      results['author sees the own write'] = local.includes('one') ? Math.round(performance.now() - t0) : null
      expect(a.session.finality().finalThroughMs ?? null).toBeNull()
      // Upload
      results['upload completes'] = await waitFor(async () => { await a.sync(); return a.session.pendingCount === 0 })
      // Receipt over the link: member 1 cannot pull meanwhile
      gates[1]!.paused = true
      await a.write('feed', 'add', 'two')
      results['linked peer sees the write'] = await waitFor(async () => (await b.query<unknown[]>('feed', null)).includes('two'))
      gates[1]!.paused = false
      // Receipt through the service
      results['service reader sees the write'] = await waitFor(async () => { await c.sync(); return (await c.query<unknown[]>('feed', null)).includes('two') })
      // A private write, read by another key holder through the service
      await a.write('notes', 'add', 'secret one')
      await a.sync()
      results['private write reaches a key holder'] = await waitFor(async () => { await c.sync(); return (await c.query<unknown[]>('notes', null)).includes('secret one') })
      // Presence (over the link and through the relay)
      a.presence.start(); b.presence.start(); c.presence.start()
      await a.presence.set({ at: 'x' })
      const t2 = performance.now()
      const sees = (app: LogApplicationSession) => (app.presence.get(a.publicKeyHex)?.state as { at?: string } | undefined)?.at === 'x'
      results['presence reaches the linked member'] = await waitFor(() => sees(b))
      results['presence reaches the relay member'] = await waitFor(() => sees(c)) === null ? null : Math.round(performance.now() - t2)
      // The operation handle answers at once, as provisional
      results['operation status is provisional, not waited for'] = op.id.length > 0 ? 0 : null
      // History of the own write
      results['history lists the own write'] = await waitFor(async () => (await a.history()).commands.length > 0, 2_000)
      // Reopen: what was folded provisionally is there after reopening
      await c.close()
      const t1 = performance.now()
      const c2 = await open(2)
      apps[2] = c2
      results['reopen shows provisional facts'] = (await c2.query<unknown[]>('feed', null)).includes('two') ? Math.round(performance.now() - t1) : null

      // Admission: a new writer joins and should read the private domain
      const newcomer = createLogIdentity()
      await a.admitMember({ principalHex: newcomer.publicKeyHex, role: 'writer' })
      // The secret group's keys sit under a cut: a writer reads them only through its grant there, as writers 1 and 2 do
      await a.grant({ subject: newcomer.publicKeyHex, role: 'writer', target: `keys:${SECRET}` })
      const n = await LogApplicationSession.open({ genesis, identity: newcomer, host: meteredHost(service, watchers, meters[3]!), store: stores[3]!, syncIntervalMs: 0 })
      apps.push(n)
      await n.sync()
      // While its key has not come: what each sync re-pulls (reported, see the Track Q findings)
      resetMeter(meters[3]!)
      for (let i = 0; i < 5; i++) await n.sync()
      const lockedPulls = { pullAfter: meters[3]!.requests.get('pullAfter') ?? 0, pullAfterBytes: meters[3]!.received.get('pullAfter') ?? 0, fetchLockbox: meters[3]!.requests.get('fetchLockbox') ?? 0 }
      console.log(`LOCKED_DOMAIN_SYNCS ${JSON.stringify({ syncs: 5, ...lockedPulls })}`)
      results['admitted member reads the private domain'] = await waitFor(async () => { await a.sync(); await n.sync(); return (await n.query<unknown[]>('notes', null)).includes('secret one') }, 5_000)
    } finally {
      for (const app of apps) await app.close().catch(() => undefined)
    }
    console.log(`NO_FINALITY_WAIT ${JSON.stringify({ results, whenFinalCalls: whenFinalCalls - finalWaitsBefore })}`)
    expect(whenFinalCalls - finalWaitsBefore).toBe(0)
    const waiting = Object.entries(results).filter(([, v]) => v === null).map(([k]) => k).sort()
    expect(waiting, 'flows that did not finish without finality (null = waited past the bound)').toEqual([...KNOWN_FINALITY_WAITS].sort())
  }, 300_000)
})

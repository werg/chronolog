import { hostOf } from '../../materializer/src/sandbox.fixture.js'
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import type { ReducerInvocationInput, ReducerSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  createLog,
  createLogIdentity,
  LogApplicationSession,
  LogService,
  LogSession,
  notaryPolicy,
  type LogServiceApi,
  stateRootOf,
  publicNames,
} from '@chronolog/peer-session'
import { createInProcessSandbox } from '@chronolog/materializer'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/**
 * Layer 3: a fault of one device never decides a page-log fact. Random writes (reading content
 * nodes or not, some refused by the program for what a node holds) are folded by a fault-free
 * reader and by a reader with random host faults: content nodes it cannot fetch (a failing
 * network), and a sandbox that throws on some writes (a crashed runtime). Healed in random steps,
 * the faulty reader never holds an outcome the fault-free one does not hold alike (a fact refused
 * on one is never accepted on the other, and no fault becomes a refusal), it reports what it waits
 * for meanwhile, and once healed it ends with the same outcomes and state root.
 */
const READER = `import { get } from 'chronolog:cas';
export default {
  reduce(state, tx) {
    const seen = (state && state.seen) || [];
    const node = tx.payload.ref === null ? null : JSON.parse(get(tx.payload.ref)).bytesHex;
    if (node !== null && node.startsWith('6e6f')) return { ok: false, code: 'app:no' };
    return { ok: true, state: { seen: [...seen, [tx.payload.n, node]] } };
  },
  query(state) { return state },
};`

/** Content nodes: "no…" ones make the program refuse the write that reads them. */
const NODES = ['ok-0', 'ok-1', 'no-2', 'ok-3', 'no-4'] as const
const utf8 = (s: string) => new TextEncoder().encode(s)

interface Write {
  /** The node the write reads (an index into NODES), or none. */
  readonly node: number | null
}

interface Faults {
  /** Nodes the faulty reader cannot fetch until healed. */
  readonly blocked: readonly number[]
  /** Writes (by index) on which its sandbox throws until healed. */
  readonly crashes: readonly number[]
  /** Heal rounds: each sync heals these nodes and writes first (whatever is left heals last). */
  readonly rounds: readonly { readonly nodes: readonly number[]; readonly crashes: readonly number[] }[]
}

const writesArb: fc.Arbitrary<Write[]> = fc.array(fc.record({ node: fc.option(fc.nat(NODES.length - 1), { nil: null }) }), { minLength: 1, maxLength: 7 })
const faultsArb = (writes: number): fc.Arbitrary<Faults> => fc.record({
  blocked: fc.uniqueArray(fc.nat(NODES.length - 1), { maxLength: NODES.length }),
  crashes: fc.uniqueArray(fc.nat(writes - 1), { maxLength: writes }),
  rounds: fc.array(fc.record({
    nodes: fc.uniqueArray(fc.nat(NODES.length - 1), { maxLength: 2 }),
    crashes: fc.uniqueArray(fc.nat(writes - 1), { maxLength: 2 }),
  }), { maxLength: 3 }),
})

/** The service, with content answers failing for `blocked` hashes (a network error). */
function flakyContent(host: LogServiceApi, blocked: ReadonlySet<string>): LogServiceApi {
  return new Proxy(host, {
    get(target, prop, receiver) {
      if (prop === 'getContent') {
        return async (logId: string, hashes: readonly string[]) => {
          if (hashes.some(h => blocked.has(h))) throw new Error('NETWORK_DOWN')
          return target.getContent(logId, publicNames(hashes))
        }
      }
      const value = Reflect.get(target, prop, receiver) as unknown
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    },
  })
}

/** A sandbox whose runtime fails (as on a host out of memory) on the writes in `crashing`. */
function crashingSandbox(crashing: ReadonlySet<number>): ReducerSandbox {
  const real = createInProcessSandbox()
  return {
    get sqliteBuiltinId() { return real.sqliteBuiltinId },
    get disposed() { return real.disposed },
    runJob: (job, env) => real.runJob(job, env),
    async invoke(input: ReducerInvocationInput) {
      const n = (input.payload as { n?: unknown } | null)?.n
      if (input.method === 'reduce' && typeof n === 'number' && crashing.has(n)) throw new RangeError('INJECTED_HOST_FAULT')
      return real.invoke(input)
    },
    dispose: () => real.dispose(),
  }
}

describe('page-log fold: host faults on one replica never decide a fact', () => {
  it('a faulty replica, healed in steps, agrees with a fault-free one at every step and ends at its state root', async () => {
    await fc.assert(
      fc.asyncProperty(writesArb.chain(writes => fc.tuple(fc.constant(writes), faultsArb(writes.length))), async ([writes, faults]) => {
        const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
        const owner = createLogIdentity()
        const genesis = await createLog(host, {
          creator: owner,
          // The service signs the anchors: writes are final SLACK_MS after their author time
          finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK_MS, intervalMs: 0 }),
        })
        const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas: setupCas, sandbox: createInProcessSandbox() } })
        await setup.bootFromHost()
        const module = `cas:sha256-${await setupCas.put(utf8(READER), [], 'public')}`
        expect((await setup.bindTopic({ topic: 'doc', module, initialState: null })).ok).toBe(true)

        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        const writer = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), cas, syncIntervalMs: 0 })
        await writer.sync()
        const hashes = await Promise.all(NODES.map(n => cas.put(utf8(n), [], 'public')))
        await writer.session.publishContent(hashes)
        const ops = []
        for (const [n, w] of writes.entries()) ops.push(await writer.write('doc', 'see', { n, ref: w.node === null ? null : `cas:sha256-${hashes[w.node]}` }))
        await writer.sync()
        const ids = ops.map(op => op.id)
        for (const [i, w] of writes.entries()) {
          expect(await ops[i]!.finalized()).toMatchObject({ outcome: w.node !== null && NODES[w.node]!.startsWith('no') ? 'rejected' : 'accepted' })
        }

        const clean = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
        await clean.sync()
        const reference = clean.session.getEngine()
        expect(stateRootOf(reference)).toBe(stateRootOf(writer.session.getEngine()))

        const blocked = new Set(faults.blocked.map(i => hashes[i]!))
        const crashing = new Set(faults.crashes)
        const faulty = await LogApplicationSession.open({
          genesis, identity: createLogIdentity(), host: flakyContent(host, blocked), store: new MemoryBytesStore(),
          reducerHost: hostOf(crashingSandbox(crashing)), syncIntervalMs: 0,
        })
        const agrees = () => {
          const engine = faulty.session.getEngine()
          let folded = 0
          for (const id of ids) {
            const mine = engine.getOutcome(id, 0)
            // Never an outcome the fault-free replica does not hold alike, in either the settled
            // fold or the live one on top of it
            if (mine !== undefined) {
              folded += 1
              expect({ status: mine.status, reason: mine.reason }).toEqual({ status: reference.getOutcome(id, 0)!.status, reason: reference.getOutcome(id, 0)!.reason })
            }
          }
          const waiting = faulty.status.interruptedFolds
          // Short of every fact: the fold stopped before one and says why
          if (folded < ids.length) {
            expect(waiting).toHaveLength(1)
            expect(ids).toContain(waiting[0]!.factId)
            expect(engine.getOutcome(waiting[0]!.factId!, 0)).toBeUndefined()
            if (waiting[0]!.reason === 'missing-content') expect(waiting[0]!.missing.every(h => blocked.has(h))).toBe(true)
          } else {
            expect(waiting).toEqual([])
          }
        }
        await faulty.sync()
        agrees()
        for (const round of faults.rounds) {
          for (const i of round.nodes) blocked.delete(hashes[i]!)
          for (const i of round.crashes) crashing.delete(i)
          // A step that crashed three times rests until somebody asks for it
          await faulty.session.retryFold()
          await faulty.sync()
          agrees()
        }
        blocked.clear()
        crashing.clear()
        await faulty.session.retryFold()
        await faulty.sync()
        agrees()
        expect(faulty.status.interruptedFolds).toEqual([])
        const healed = faulty.session.getEngine()
        expect(stateRootOf(healed)).toBe(stateRootOf(reference))
        expect(healed.exportState()).toEqual(reference.exportState())
        for (const id of ids) expect(healed.getOutcome(id, 0)).toEqual(reference.getOutcome(id, 0))
        for (const s of [writer, clean, faulty]) await s.close()
      }),
      { numRuns: 12 },
    )
  }, 600_000)
})

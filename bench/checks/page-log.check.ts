/**
 * Page-log open budgets (`pnpm bench:check`): what a device does to show a page, cold and warm.
 *
 * A page with a public `app` domain (a QuickJS counter) on a service in process whose notary
 * anchors when told to. The owner writes `before` facts, they turn final, the owner publishes a
 * checkpoint, then writes `TAIL` more facts that turn final too. A reader's new device then:
 *  - cold join: opens with an empty store and syncs until it shows every fact. It starts from the
 *    checkpoint, so its reducer calls and fact verifications are bounded by the facts after the
 *    checkpoint (`TAIL`), the same at every `before`;
 *  - cold read: the same open, timed to its first answer (wall time, a coarse ceiling) and counted in
 *    service requests;
 *  - warm open: reopens the store it holds now, the log unchanged: no reducer call and no fact
 *    verification (its own fold is kept across reopen), timed to its first answer.
 * The cold join runs at two sizes of `before`; the warm open after the cold join of the larger.
 *
 * Counters gate (`BUDGET.pageLog`); the two wall times gate only as order-of-magnitude ceilings.
 * Prints one `PAGE_LOG` JSON line per measurement.
 */
import { perfCounters, utf8 } from '../../packages/canonical/src/index.js'
import { clearMLDSA65Memo } from '../../packages/protocol/src/primitives.js'
import { QuickJsSandbox } from '../../packages/materializer/src/index.js'
import { ContentAddressedStore, MemoryBytesStore } from '../../packages/records/src/index.js'
import { describe, expect, it } from 'vitest'
import { notaryPolicy } from '../../packages/peer-session/src/log-anchors.js'
import { LogApplicationSession } from '../../packages/peer-session/src/log-application.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from '../../packages/peer-session/src/log-session.js'
import { meteredHost, newMeter, pushHub, meterTotals } from './page-harness.js'
import { BUDGET } from './budgets.js'

const COUNTER = 'export default { reduce(state, tx) { const n = (state && state.n) || 0; return { ok: true, state: { n: n + 1, last: tx.payload } } }, query(state) { return state } }'
const SIZES = (process.env.BENCH_PAGE_LOG_SIZES ?? '24,48').split(',').map(Number)
const TAIL = Number(process.env.BENCH_PAGE_LOG_TAIL ?? 6)
const SLACK = 1_000

interface Measured {
  readonly reduces: number
  readonly verifies: number
  readonly factVerifies: number
  readonly requests: number
  readonly ms: number
  readonly byMethod: Record<string, number>
}

async function makePage(before: number) {
  const identity = createLogIdentity()
  const clock = { offsetMs: 0 }
  const now = () => Date.now() + clock.offsetMs
  const service = new LogService({ identity, store: new MemoryBytesStore(), now, autoAnchor: false })
  const owner = createLogIdentity()
  const reader = createLogIdentity()
  const genesis = await createLog(service, {
    creator: owner,
    finality: notaryPolicy(identity.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }),
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }],
  })
  await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: reader.publicKeyHex, role: 'reader' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(COUNTER), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
  await setup.close()
  const app = await LogApplicationSession.open({ genesis, identity: owner, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
  /** Let the open windows pass and close them: what the service holds turns final. */
  const settle = async () => {
    await app.sync()
    await service.anchor()
    clock.offsetMs += SLACK + 1
    await service.anchor()
    await app.sync(); await app.sync()
  }
  for (let i = 0; i < before; i++) await app.write('counter', 'inc', { i })
  await settle()
  expect((await app.publishCheckpoint('app')).length).toBe(1)
  for (let i = 0; i < TAIL; i++) await app.write('counter', 'inc', { i: before + i })
  await settle()
  expect(app.session.unfinalFacts('app')).toBe(0)
  const watchers = pushHub(service)
  /** Open the reader's device on `store` and sync until it shows every fact; counters of that open. */
  const open = async (store: MemoryBytesStore): Promise<{ readonly app: LogApplicationSession; readonly measured: Measured }> => {
    const meter = newMeter()
    // Every device is its own process: no signature another device here checked is taken as checked
    clearMLDSA65Memo()
    const c0 = perfCounters()
    const t0 = performance.now()
    const device = await LogApplicationSession.open({ genesis, identity: reader, host: meteredHost(service, watchers, meter), store, syncIntervalMs: 0, now })
    for (let i = 0; i < 20 && (await device.query<{ n: number }>('counter', null).catch(() => null))?.n !== before + TAIL; i++) await device.sync()
    const ms = performance.now() - t0
    expect((await device.query<{ n: number }>('counter', null)).n).toBe(before + TAIL)
    const c1 = perfCounters()
    const d = (k: string) => (c1[k] ?? 0) - (c0[k] ?? 0)
    const t = meterTotals([meter])
    return { app: device, measured: { reduces: d('vm.reduce'), verifies: d('mldsa65.verify'), factVerifies: d('mldsa65.verify:chronolog/fact/v1'), requests: t.requests, ms: Math.round(ms), byMethod: t.byMethod } }
  }
  return { open, close: () => app.close() }
}

function gate(name: string, measured: Readonly<Record<string, unknown>>, budget: Readonly<Record<string, number>>): void {
  console.log(`PAGE_LOG ${name} ${JSON.stringify(measured)}`)
  const over: string[] = []
  for (const [k, limit] of Object.entries(budget)) {
    const v = measured[k]
    if (typeof v !== 'number') over.push(`${k}: not measured`)
    else if (v > limit) over.push(`${k}: ${v} > ${limit}`)
  }
  expect(over, `${name} over budget (bench/checks/budgets.ts)`).toEqual([])
}

describe('page-log opens: cold join from the checkpoint, warm open with nothing to fold', () => {
  it('cold join and cold read cost what came after the checkpoint; a warm open of an unchanged log folds nothing', async () => {
    const budget = BUDGET.pageLog
    const joins: Measured[] = []
    for (const before of SIZES) {
      const page = await makePage(before)
      try {
        const store = new MemoryBytesStore()
        const cold = await page.open(store)
        await cold.app.close()
        joins.push(cold.measured)
        // Bounded by the facts after the checkpoint, at every size before it
        gate(`coldJoin@${before}+${TAIL}`, { ...cold.measured, reducesPerTailFact: cold.measured.reduces / TAIL }, budget.coldJoin!)
        gate(`coldRead@${before}+${TAIL}`, { readMs: cold.measured.ms, requests: cold.measured.requests }, budget.coldRead!)
        if (before === SIZES[SIZES.length - 1]) {
          const warm = await page.open(store)
          await warm.app.close()
          gate(`warmOpen@${before}+${TAIL}`, { reduces: warm.measured.reduces, verifies: warm.measured.verifies, reopenMs: warm.measured.ms, requests: warm.measured.requests }, budget.warmOpen!)
        }
      } finally { await page.close() }
    }
    // The checkpoint makes a cold join's work independent of the history before it
    expect(new Set(joins.map(j => j.reduces)).size, JSON.stringify(joins)).toBe(1)
    expect(new Set(joins.map(j => j.factVerifies)).size, JSON.stringify(joins)).toBe(1)
  })
})

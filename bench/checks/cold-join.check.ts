/**
 * A peers-only cold join (2026-12-14): a device that cannot reach the service joins a page of
 * `BENCH_COLD_FACTS` facts (default 2,400) from a linked peer's checkpoint and folds only the tail
 * (`BENCH_COLD_TAIL`, default 100) over the link. Before checkpoints came over links, such a device
 * held its domains forever, or (with no hold) replayed every fact from the genesis: the audit
 * measured 49.3 s from the genesis against 3.4 s from a checkpoint at 2,400 facts.
 *
 * Gated counters (`BUDGET.coldJoin.peersOnly`), per tail fact unless named otherwise: reducer calls
 * (a tail fact folds provisionally as the link brings it and again once its statement follows),
 * fact signature checks (the authority's own facts aside) and checkpoint claims checked. Wall time is printed only. `BENCH_COLD_GENESIS=1` also measures the same device
 * replaying from the genesis over the link (`checkpoints: { trust: 'none' }`), printed only.
 */
import { perfCounters, resetPerfCounters } from '../../packages/canonical/src/index.js'
import { clearMLDSA65Memo } from '../../packages/protocol/src/primitives.js'
import { MemoryBytesStore } from '../../packages/records/src/index.js'
import { describe, expect, it } from 'vitest'
import type { LogApplicationSession } from '../../packages/peer-session/src/log-application.js'
import { notaryPolicy } from '../../packages/peer-session/src/log-anchors.js'
import { closePagesAfterEach, meshPage, query, type Page } from '../../packages/peer-session/src/log-peer-mesh-fixture.js'
import { stateRootOf } from '../../packages/peer-session/src/domain-tree.js'
import { BUDGET } from './budgets.js'

const FACTS = Number(process.env.BENCH_COLD_FACTS ?? 2_400)
const TAIL = Number(process.env.BENCH_COLD_TAIL ?? 100)
closePagesAfterEach()

async function write(app: LogApplicationSession, n: number, tag: string): Promise<void> {
  // Uploaded as it goes: a write that reaches the service after its window closed is refused as late
  for (let i = 0; i < n; i++) {
    await app.write('feed', 'add', `${tag} ${i}`)
    if (i % 10 === 9) await app.sync()
  }
  await app.sync()
}

async function finalAt(app: LogApplicationSession, count: number): Promise<void> {
  await expect.poll(async () => { await app.sync(); return app.session.finality('feed').finalCount }, { timeout: 120_000, interval: 250 }).toBe(count)
}

/** Device 1 cold (a new store), its service pulls refused: what it reads comes over its link. */
async function join(page: Page, trust?: 'none') {
  if (page.apps[1] !== undefined) await page.apps[1].close()
  page.stores[1] = new MemoryBytesStore()
  page.gates[1]!.paused = true
  page.gates[1]!.refused = 0
  clearMLDSA65Memo()
  resetPerfCounters()
  const t0 = performance.now()
  const app = await page.open(1, true, trust !== undefined ? { trust } : undefined)
  await expect.poll(async () => (await query(app, 'feed')).length, { timeout: 600_000, interval: 50 }).toBe(FACTS)
  const ms = performance.now() - t0
  const c = perfCounters()
  return {
    app, ms: Math.round(ms),
    reduces: c['vm.reduce'] ?? 0,
    factVerifies: c['mldsa65.verify:chronolog/fact/v1'] ?? 0,
    claimVerifies: c['mldsa65.verify:chronolog/log-checkpoint/v1'] ?? 0,
    checkpointBytes: app.peers.list().reduce((n, p) => n + p.facts.checkpointBytesReceived, 0),
    authorityFacts: app.session.authority?.size ?? 0,
  }
}

describe('a peers-only cold join', () => {
  it(`starts from a linked peer's checkpoint and folds only the tail (${FACTS} facts, tail ${TAIL})`, async () => {
    const page = await meshPage(2, { finality: service => notaryPolicy(service.info().anchorKeyHex, { slackMs: 1_500, intervalMs: 0 }) })
    const owner = page.apps[0]!
    await write(owner, FACTS - TAIL, 'before')
    await finalAt(owner, FACTS - TAIL)
    expect((await owner.publishCheckpoint('feed')).length).toBe(1)
    await write(owner, TAIL, 'after')
    await finalAt(owner, FACTS)
    const root = stateRootOf(owner.session.getEngine('feed'))

    const fromCheckpoint = await join(page)
    expect(fromCheckpoint.app.session.checkpointBaseOf('feed')?.entryCount).toBe(FACTS - TAIL)
    expect(stateRootOf(fromCheckpoint.app.session.getEngine('feed'))).toBe(root)
    const measured = {
      reducesPerTailFact: fromCheckpoint.reduces / TAIL,
      // The authority's own facts are checked once each, whatever the domain's size
      factVerifiesPerTailFact: Math.max(0, fromCheckpoint.factVerifies - fromCheckpoint.authorityFacts) / TAIL,
      claimVerifies: fromCheckpoint.claimVerifies,
    }
    // The service answered nothing: its boot was tried and refused
    expect(page.gates[1]!.refused).toBeGreaterThan(0)
    let genesis: Awaited<ReturnType<typeof join>> | null = null
    if (process.env.BENCH_COLD_GENESIS === '1') {
      genesis = await join(page, 'none')
      expect(stateRootOf(genesis.app.session.getEngine('feed'))).toBe(root)
    }
    console.log(`COLD_JOIN ${JSON.stringify({
      facts: FACTS, tail: TAIL,
      checkpoint: { ms: fromCheckpoint.ms, reduces: fromCheckpoint.reduces, factVerifies: fromCheckpoint.factVerifies, claimVerifies: fromCheckpoint.claimVerifies, checkpointBytes: fromCheckpoint.checkpointBytes },
      ...(genesis !== null ? { genesis: { ms: genesis.ms, reduces: genesis.reduces, factVerifies: genesis.factVerifies } } : {}),
      measured,
    })}`)
    const over = Object.entries(BUDGET.coldJoin.peersOnly).filter(([k, max]) => measured[k as keyof typeof measured] > max).map(([k, max]) => `${k}=${measured[k as keyof typeof measured]} > ${max}`)
    expect(over, 'peers-only cold join over budget (bench/checks/budgets.ts)').toEqual([])
  })
})

import { expect, it, vi } from 'vitest'
import { committeePolicy } from './log-anchors.js'
import type { LogApplicationSession } from './log-application.js'
import { closePagesAfterEach, meshPage, query, type Page } from './log-peer-mesh-fixture.js'

/**
 * Four linked devices that all vote, with real clocks: how soon what somebody writes is final, on a quiet page and while others
 * write without a pause, over a slow line and with clocks that are wrong. The service has no vote.
 */
closePagesAfterEach()

const QUIET = 500, INTERVAL = 10_000
const wait = (ms: number): Promise<void> => new Promise(done => setTimeout(done, ms))

/** Device `i` has a line on which everything takes so long, to the others and to the service. */
function slow(page: Page, i: number, ms: number): void {
  page.network.delay(String(i), ms)
  page.gates[i]!.delayMs = ms
}

async function four(clockOffsetsMs?: readonly number[]): Promise<Page> {
  const page = await meshPage(4, {
    finality: (_, devices) => ({ signers: { keys: devices.map(d => d.id) }, quorum: 3, quietMs: QUIET, intervalMs: INTERVAL }),
    syncIntervalMs: 30_000, ...(clockOffsetsMs === undefined ? {} : { clockOffsetsMs }),
  })
  await vi.waitFor(() => { expect(page.apps.map(app => app.peers.list().length)).toEqual([3, 3, 3, 3]) }, { timeout: 40_000, interval: 100 })
  await finalOn(page, 0, 'first')
  return page
}

/** Device `i` writes `value`: how often it was written, and how long until that device had it final. */
async function finalOn(page: Page, i: number, value: string, timeout = 60_000): Promise<{ readonly tries: number; readonly ms: number }> {
  const app = page.apps[i]!, from = performance.now(), op = await app.write('feed', 'add', value)
  const outcome = await op.finalized({ signal: AbortSignal.timeout(timeout) }), ms = performance.now() - from
  expect(outcome.outcome).toBe('accepted')
  let tries = 1
  for (let id: string | undefined = op.id; (id = app.session.revisedWrite(id)) !== undefined;) tries++
  return { tries, ms }
}

/** `app` writes every 200 ms until the returned function is called, which gives how many it wrote. */
function typing(app: LogApplicationSession): () => Promise<string[]> {
  let on = true
  const wrote: string[] = []
  const done = (async () => {
    for (let n = 0; on; n++) { await app.write('feed', 'add', `typed ${n}`); wrote.push(`typed ${n}`); await wait(200) }
  })()
  return async () => { on = false; await done; return wrote }
}

const everywhere = async (page: Page, values: readonly string[]): Promise<void> => {
  await vi.waitFor(async () => {
    for (const app of page.apps) expect([...await query(app, 'feed')].filter(v => values.includes(v as string)).sort()).toEqual([...values].sort())
  }, { timeout: 60_000, interval: 200 })
}

it('on a quiet page a write is final in about a second, and nothing is sent after it', async () => {
  const page = await four()
  const took = []
  for (let n = 0; n < 5; n++) { await wait(1_500); took.push(await finalOn(page, n % 4, `one ${n}`)) }
  console.info('quiet page', took)
  expect(took.map(t => t.tries)).toEqual([1, 1, 1, 1, 1])
  await wait(3_000)
  const before = page.apps.map(app => app.session.votesTaken)
  await wait(12_000)
  expect(page.apps.map(app => app.session.votesTaken)).toEqual(before)
}, 180_000)

it('whoever waits for a write is not held up by one who types without a pause', async () => {
  const page = await four(), stop = typing(page.apps[1]!)
  await wait(3_000)
  const took = []
  for (let n = 0; n < 5; n++) { took.push(await finalOn(page, 0, `asked ${n}`)); await wait(1_000) }
  console.info('beside one who types', took)
  await everywhere(page, [...await stop(), ...took.map((_, n) => `asked ${n}`)])
  expect(Math.max(...took.map(t => t.ms))).toBeLessThan(5_000)
}, 180_000)

it('where one of four voters may lie and one is away, those that reach each other through the service alone agree in seconds', async () => {
  // Then no entry is in by votes alone: they agree on each closing, in one vote after another, and nobody waits for a sync with any of them
  const page = await meshPage(4, { mesh: false, syncIntervalMs: 60_000, finality: (_, devices) => committeePolicy(devices.map(d => d.id), 3, { quietMs: QUIET, intervalMs: INTERVAL }) })
  await finalOn(page, 0, 'first')
  await page.apps[3]!.close()
  const took = []
  for (let n = 0; n < 3; n++) took.push(await finalOn(page, n, `without the fourth ${n}`))
  console.info('one may lie, one away', took)
  expect(took.map(t => t.tries)).toEqual([1, 1, 1])
  expect(Math.max(...took.map(t => t.ms))).toBeLessThan(25_000)
}, 180_000)

it('a device with a slow line gets its writes in after few tries, while others write all the time', async () => {
  const page = await four()
  slow(page, 3, 3_000)
  // One who types, and one who waits for each of theirs: the voters close every half second
  const stop = typing(page.apps[1]!), took = []
  let on = true
  const waiting = (async () => { for (let n = 0; on; n++) await finalOn(page, 0, `waited ${n}`) })()
  for (let n = 0; n < 6; n++) took.push(await finalOn(page, 3, `slow ${n}`, 100_000))
  on = false
  await waiting
  console.info('3 s late', took)
  await everywhere(page, [...await stop(), ...took.map((_, n) => `slow ${n}`)])
  expect(Math.max(...took.map(t => t.tries))).toBeLessThanOrEqual(3)
  // It has learnt by how much
  expect(took.at(-1)!.tries).toBe(1)
}, 400_000)

it('neither a clock that is behind nor one that is ahead keeps a device from getting in', async () => {
  const page = await four([0, 0, -30_000, 30_000]), stop = typing(page.apps[1]!), took = []
  for (let n = 0; n < 6; n++) took.push({ device: n % 2 === 0 ? 'behind' : 'ahead', ...await finalOn(page, 2 + n % 2, `off ${n}`, 100_000) })
  console.info('30 s behind and 30 s ahead', took)
  await everywhere(page, [...await stop(), ...took.map((_, n) => `off ${n}`)])
  expect(Math.max(...took.map(t => t.tries))).toBeLessThanOrEqual(3)
  expect(took.slice(-2).map(t => t.tries)).toEqual([1, 1])
  expect(Math.max(...took.slice(2).map(t => t.ms))).toBeLessThan(5_000)
}, 400_000)

it('one of four voters whose clock is 50 s ahead moves nobody\'s dates', async () => {
  const page = await four([0, 0, 0, 50_000]), took = []
  for (let n = 0; n < 6; n++) took.push(await finalOn(page, n % 3, `right ${n}`))
  console.info('one voter 50 s ahead', took)
  expect(took.map(t => t.tries)).toEqual([1, 1, 1, 1, 1, 1])
  for (const app of page.apps.slice(0, 3)) for (const { said } of app.session.heldEntries('feed') ?? []) if (said.by !== page.identities[3]!.id) expect(said.head.at! - Date.now()).toBeLessThan(1_000)
}, 180_000)

it('what is written offline gets in by itself when the device is back, and waits visibly until then', async () => {
  const page = await four(), away = page.apps[3]!, stop = typing(page.apps[1]!)
  page.network.delay('3', 3_600_000)
  page.gates[3]!.off = true
  const op = await away.write('feed', 'add', 'offline')
  await wait(12_000)
  expect((await op.inspect()).finalized).toBe(false)
  expect(await query(away, 'feed')).toContain('offline')
  page.network.delay('3', 0)
  page.gates[3]!.off = false
  await away.close()
  page.apps[3] = await page.open(3)
  await everywhere(page, [...await stop(), 'offline'])
  await vi.waitFor(() => { expect(page.apps[3]!.session.unfinalFacts('feed')).toBe(0) }, { timeout: 60_000, interval: 200 })
}, 300_000)

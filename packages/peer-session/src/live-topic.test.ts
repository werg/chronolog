import { afterEach, describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import type { LogApplicationSession } from './log-application.js'
import { closePagesAfterEach, meshPage, type Page } from './log-peer-mesh-fixture.js'
import { openLiveTopic, serveLiveTopic, type LiveTopic } from './live-topic.js'
import type { LiveAsk, LiveOut, LiveProgram, LiveRows } from './live-topic-program.js'
import { LiveClock, LiveRun, type LiveFrame, type LiveMay, type LiveReport, type LiveRunOptions, type LiveSealing } from './live-topic-run.js'

/** Live runs of a topic (live-topic.ts), checked by what was run, saved, sent and written, never by how long it took. */
const WRITES: LiveMay = { write: true, read: true }, READS: LiveMay = { write: false, read: true }
const A = 'a'.repeat(64), B = 'b'.repeat(64), W = 'c'.repeat(64)

/** A game whose state depends on the order of everything: with each tick it notes what it was asked for. */
interface Game { tick: number; sum: number; seats: (string | null)[] }
const play = (game: Game, row: readonly unknown[]): Game => ({ ...game, tick: game.tick + 1, sum: row.reduce<number>((sum, v, s) => (Math.imul(sum, 31) + (Number.isSafeInteger(v) ? v as number : 0) * (s + 1) + game.tick) | 0, game.sum) })
const digestOf = (game: Game): string => JSON.stringify(game)
class Machine implements LiveProgram<Game> {
  game: Game = { tick: 0, sum: 1, seats: [] }
  held = 0
  readonly beside = true
  readonly calls: { from: number; ticks: number; ask: LiveAsk | null }[] = []
  readonly saved: number[] = []
  restores = 0
  sums = 0
  size = 0
  load(state: unknown): void { this.game = state as Game }
  logged(state: unknown) { return { tick: (state as Game).tick, digest: digestOf(state as Game), seats: (state as Game).seats } }
  run(from: number, runs: LiveRows, ask: LiveAsk | null): LiveOut | undefined {
    expect(from).toBe(this.game.tick)
    let ticks = 0
    const events: string[] = []
    for (const [count, row] of runs) for (let i = 0; i < count; i++, ticks++) {
      if (ask !== null && this.game.tick >= ask.from) events.push(`tick ${this.game.tick}`)
      this.game = play(this.game, row)
    }
    this.calls.push({ from, ticks, ask })
    return ask === null ? undefined : { events, ...(ask.picture ? { picture: this.game } : {}) }
  }
  save(): Game { this.saved.push(this.game.tick); this.held += this.size; return this.game }
  restore(saved: Game): void { this.restores += 1; this.game = saved }
  drop(): void { this.held -= this.size }
  sum(saved: Game) { this.sums += 1; return this.logged(saved) }
}
const start = (seats: (string | null)[]): Game => ({ tick: 0, sum: 1, seats })
const inOrder = (from: Game, runs: LiveRows): Game => runs.reduce((game, [count, row]) => { for (let i = 0; i < count; i++) game = play(game, row); return game }, from)

interface Side { readonly id: string; readonly run: LiveRun; readonly machine: Machine; report: LiveReport }
async function side(id: string, seats: (string | null)[], options: Partial<LiveRunOptions> = {}, state = start(seats)): Promise<Side> {
  const machine = new Machine(), run = await LiveRun.open(machine, { self: id, neutral: 0, segment: 60, ...options }, state)
  return { id, run, machine, report: await run.step({ now: 0, ticks: 0, input: 0 }) }
}
const frameOf = (s: Side): LiveFrame => s.report.frames!.all as LiveFrame

describe('the core of a live run', () => {
  it('two peers whose frames come late and out of order end in the state of a run in order, on both sides', async () => {
    const a = await side(A, [A, B]), b = await side(B, [A, B])
    let seed = 7
    const random = (n: number): number => { seed = Math.imul(seed, 1103515245) + 12345 >>> 1; return seed % n }
    const way: { at: number; to: Side; from: string; frame: unknown }[] = []
    for (let t = 0; t < 400; t++) for (const [me, other] of [[a, b], [b, a]] as const) {
      const here = way.filter(w => w.to === me && w.at <= t)
      for (const w of here) way.splice(way.indexOf(w), 1)
      // The last ticks are for what is still on its way
      me.report = await me.run.step({ now: t * 30, ticks: t < 380 ? 1 : 0, input: t < 370 ? random(4) : 0, heard: here.map(w => [w.from, w.frame, WRITES] as const), tell: true })
      if (random(10) > 0) way.push({ at: t + 1 + random(6), to: other, from: me.id, frame: structuredClone(frameOf(me)) })
    }
    expect(a.report.counts.corrections).toBeGreaterThan(10)
    expect(b.report.counts.corrections).toBeGreaterThan(10)
    const [sa, sb] = [await a.run.sealing(true), await b.run.sealing(true)] as [LiveSealing, LiveSealing]
    expect(sa.runs.reduce((n, [count]) => n + count, 0)).toBe(380)
    const right = inOrder(start([A, B]), sa.runs)
    expect(sa.digest).toBe(digestOf(right))
    expect(b.report.closed).toBeGreaterThan(360)
    const known = inOrder(start([A, B]), sb.runs)
    expect(sb.digest).toBe(digestOf(known))
    // What b has of the record is what a has of it
    const flat = (runs: LiveRows): string[] => runs.flatMap(([count, row]) => Array.from({ length: count }, () => JSON.stringify(row)))
    expect(flat(sa.runs).slice(0, flat(sb.runs).length)).toEqual(flat(sb.runs))
  })

  it('runs nothing again for an input that was predicted, and goes back no further than the save before the first that differs', async () => {
    const b = await side(B, [A, B], { every: 5 })
    const say = (from: number, runs: [number, number][]) => [A, { v: 1, k: [0, 0, 0], n: 20, c: 0, i: [from, runs] }, WRITES] as const
    await b.run.step({ now: 1, ticks: 1, input: 0, heard: [say(0, [[1, 3]])] })
    // (As far as one input is assumed to go on)
    for (let t = 2; t <= 15; t++) await b.run.step({ now: t, ticks: 1, input: 0 })
    const before = b.machine.calls.length
    const same = await b.run.step({ now: 16, ticks: 0, input: 0, heard: [say(1, [[10, 3]])] })
    expect([same.counts.corrections, same.counts.again, b.machine.restores, b.machine.calls.length, same.out]).toEqual([0, 0, 0, before, undefined])
    // Tick 11 is another one: the save before it is that of tick 10
    const other = await b.run.step({ now: 17, ticks: 0, input: 0, heard: [say(1, [[10, 3], [1, 2]])] })
    expect([other.counts.corrections, other.counts.again, b.machine.restores]).toEqual([1, 5, 1])
    expect(b.machine.calls.slice(before).map(c => [c.from, c.ticks])).toEqual([[10, 5]])
  })

  it('predicts by the last input or none, as the program says, and an empty seat always does nothing', async () => {
    const heard = [[A, { v: 1, k: [0, 0, 0], n: 5, c: 0, i: [0, [[1, 3]]] }, WRITES]] as const
    for (const [predict, sum] of [['repeat', 3], ['neutral', 0]] as const) {
      const w = await side(W, [A, B, null], { predict })
      await w.run.step({ now: 1, ticks: 1, input: 9, heard })
      const { out } = await w.run.step({ now: 2, ticks: 1, input: 9 })
      expect(out!.picture).toEqual(inOrder(start([A, B, null]), [[1, [3, 0, 0]], [1, [sum, 0, 0]]]))
    }
  })

  it('ticks run again give nothing out: one picture for a step, and what happened in a tick once', async () => {
    const b = await side(B, [A, B], { every: 5 }), events: unknown[] = []
    let pictures = 0
    for (let t = 1; t <= 40; t++) {
      // Every few ticks something of a comes that nobody predicted
      const heard = t % 4 === 0 ? [[A, { v: 1, k: [0, 0, 0], n: t, c: 0, i: [t - 3, [[1, t]]] }, WRITES] as const] : []
      const calls = b.machine.calls.length, { out } = await b.run.step({ now: t, ticks: t % 7 === 0 ? 3 : 1, input: 0, heard })
      events.push(...out!.events)
      expect(b.machine.calls.slice(calls).filter(c => c.ask?.picture).length).toBe(1)
      pictures += 1
    }
    expect((await b.run.step({ now: 41, ticks: 0, input: 0 })).out).toBeUndefined()
    expect(b.run.view().counts.again).toBeGreaterThan(20)
    expect(events).toEqual(Array.from({ length: b.run.view().tick }, (_, t) => `tick ${t}`))
    expect(pictures).toBe(40)
  })

  it('saves every few ticks within a budget, and asks for a digest at the end of a segment alone', async () => {
    const b = await side(B, [A, B], { every: 5, saveBytes: 1000 })
    b.machine.size = 100
    // Nobody closes anything, so every save could still be needed
    for (let t = 1; t <= 200; t++) await b.run.step({ now: t, ticks: 1, input: 1 })
    expect(b.machine.saved.slice(1)).toEqual(Array.from({ length: 40 }, (_, i) => (i + 1) * 5))
    expect(b.machine.held).toBeLessThanOrEqual(1000)
    expect(b.machine.sums).toBe(0)
    // The record comes: the newest whole segment goes to the log with one digest
    const report = await b.run.step({ now: 201, ticks: 0, input: 0, alone: true })
    expect([report.keeps, report.sealable]).toEqual([true, true])
    const sealing = await b.run.sealing(false)
    expect(sealing!.digest).toBe(digestOf(inOrder(start([A, B]), sealing!.runs)))
    expect(b.machine.sums).toBe(1)
  })

  it('sends inputs alone, each until it is in the record: a lost frame costs nothing', async () => {
    const a = await side(A, [A, B]), b = await side(B, [A, B])
    for (let t = 1; t <= 6; t++) b.report = await b.run.step({ now: t, ticks: 1, input: t > 3 ? 1 : 0, tell: true })
    // Only the last of six frames comes
    expect(frameOf(b)).toEqual({ v: 1, k: [0, 0, 0], n: 6, c: 0, i: [0, [[5, 0], [3, 1]]] })
    a.report = await a.run.step({ now: 7, ticks: 6, input: 0, heard: [[B, frameOf(b), WRITES]], tell: true })
    expect([a.report.closed, frameOf(a).r]).toEqual([8, [0, [[5, [0, 0]], [3, [0, 1]]]]])
    b.report = await b.run.step({ now: 8, ticks: 1, input: 0, heard: [[A, frameOf(a), WRITES]], tell: true })
    // Nothing that a has is said again
    expect(frameOf(b)).toEqual({ v: 1, k: [0, 0, 0], n: 7, c: 8, i: [8, [[1, 0]]] })
  })

  it('who watches says only that, and gets the whole record from the keeper once', async () => {
    const a = await side(A, [A, null]), w = await side(W, [A, null])
    for (let t = 1; t <= 100; t++) a.report = await a.run.step({ now: t, ticks: 1, input: t, tell: true })
    w.report = await w.run.step({ now: 100, ticks: 0, input: 5, heard: [[A, frameOf(a), WRITES]], tell: true })
    expect([w.report.frames, w.report.lacks]).toEqual([{ all: { v: 1, w: 1 }, to: [] }, true])
    a.report = await a.run.step({ now: 101, ticks: 0, input: 0, heard: [[W, w.report.frames!.all, READS]], tell: true })
    expect(a.report.frames!.to.map(([to]) => to)).toEqual([W])
    w.report = await w.run.step({ now: 102, ticks: 100, input: 5, heard: [[A, a.report.frames!.to[0]![1], WRITES]] })
    expect(w.report.out!.picture).toEqual(a.machine.game)
  })

  it('a frame of whoever may not write is dropped, and what they said before is taken back', async () => {
    const a = await side(A, [A, B]), b = await side(B, [A, B])
    b.report = await b.run.step({ now: 1, ticks: 3, input: 5, tell: true })
    a.report = await a.run.step({ now: 1, ticks: 1, input: 1, heard: [[B, frameOf(b), READS]] })
    expect([a.report.closed, a.report.counts.dropped.unauthorized, a.machine.game]).toEqual([0, 1, inOrder(start([A, B]), [[1, [1, 0]]])])
    // Somebody without a seat has no say either
    a.report = await a.run.step({ now: 2, ticks: 0, input: 0, heard: [[W, frameOf(b), WRITES]] })
    expect([a.report.closed, a.report.counts.dropped.unauthorized]).toEqual([0, 2])
    b.report = await b.run.step({ now: 3, ticks: 3, input: 5, heard: [[A, { v: 1, k: [0, 0, 0], n: 5, c: 0, i: [0, [[9, 4]]] }, WRITES]] })
    b.report = await b.run.step({ now: 4, ticks: 0, input: 5, silenced: [A] })
    expect(b.machine.game).toEqual(inOrder(start([A, B]), [[6, [0, 5]]]))
  })

  it('an input past the window counts for neither side, also where it had been taken', async () => {
    const a = await side(A, [A, B], { window: 5 }), b = await side(B, [A, B], { window: 5 })
    b.report = await b.run.step({ now: 1, ticks: 4, input: 7, tell: true })
    const late = structuredClone(frameOf(b))
    for (let t = 1; t <= 20; t++) a.report = await a.run.step({ now: t, ticks: 1, input: 1, tell: true })
    expect(a.report.closed).toBe(15)
    a.report = await a.run.step({ now: 21, ticks: 0, input: 1, heard: [[B, late, WRITES]], tell: true })
    expect([a.report.closed, a.report.counts.dropped.late, a.report.counts.corrections]).toEqual([15, 1, 0])
    // b had run with what it said: the record says it said nothing, and it goes by that too
    b.report = await b.run.step({ now: 22, ticks: 11, input: 0, heard: [[A, frameOf(a), WRITES]] })
    expect([b.report.counts.corrections, b.machine.game]).toEqual([1, inOrder(start([A, B]), [[15, [1, 0]]])])
  })

  it('a record that says this device said what it never did counts for nothing here', async () => {
    const b = await side(B, [A, B])
    await b.run.step({ now: 1, ticks: 3, input: 2 })
    const report = await b.run.step({ now: 2, ticks: 0, input: 2, heard: [[A, { v: 1, k: [0, 0, 0], n: 3, c: 3, r: [0, [[3, [0, 9]]]] }, WRITES]] })
    expect([report.counts.dropped.forged, report.closed, report.keeps]).toEqual([1, 0, true])
  })

  it('the next seat keeps the record when the keeper falls silent, and the first comes back to it', async () => {
    const a = await side(A, [A, B]), b = await side(B, [A, B])
    a.report = await a.run.step({ now: 0, ticks: 1, input: 1, tell: true })
    for (let t = 1; t <= 60; t++) b.report = await b.run.step({ now: t * 30, ticks: 1, input: 2, tell: true })
    expect([b.report.keeps, b.report.closed]).toEqual([true, 46])
    a.report = await a.run.step({ now: 1801, ticks: 59, input: 0, heard: [[B, frameOf(b), WRITES]], tell: true })
    // It says how far it has the record, and is given the rest
    expect([a.report.keeps, a.report.closed]).toEqual([false, 0])
    b.report = await b.run.step({ now: 1802, ticks: 0, input: 0, heard: [[A, frameOf(a), WRITES]], tell: true })
    a.report = await a.run.step({ now: 1803, ticks: 0, input: 0, heard: [[B, frameOf(b), WRITES]] })
    expect([b.report.keeps, a.report.closed]).toEqual([true, b.report.closed])
    expect(a.machine.game).toEqual(b.machine.game)
  })

  it('the log gets a segment only if somebody did something in it, and then all the idle time before it in one', async () => {
    const a = await side(A, [A], { segment: 60 })
    a.report = await a.run.step({ now: 1, ticks: 100_000, input: 0 })
    while (a.report.tick < 100_000) a.report = await a.run.step({ now: 1, ticks: 100_000 - a.report.tick, input: 0 })
    expect(a.report.sealable).toBe(false)
    expect(await a.run.sealing(false)).toBeNull()
    a.report = await a.run.step({ now: 2, ticks: 1, input: 1 })
    a.report = await a.run.step({ now: 3, ticks: 200, input: 0 })
    const sealing = (await a.run.sealing(false))!
    expect(sealing.runs).toEqual([[100_002, [0]], [1, [1]], [17, [0]]])
    expect(sealing.digest).toBe(digestOf(inOrder(start([A]), sealing.runs)))
    // As much of it as fits in one command
    expect((await a.run.sealing(false, 1000))!.runs).toEqual([[960, [0]]])
  })

  it('goes on beside a log that agrees, and from the log where that says something else', async () => {
    const a = await side(A, [A, null])
    for (let t = 1; t <= 70; t++) a.report = await a.run.step({ now: t, ticks: 1, input: t % 3 })
    const { runs } = (await a.run.sealing(false))!, state = inOrder(start([A, null]), runs), { ran } = a.run.view().counts
    expect(await a.run.logged(state)).toMatchObject({ sealed: 60, tick: 70, counts: { rebased: 0, ran } })
    // Somebody took a seat meanwhile, by an ordinary command
    const joined: Game = { ...state, seats: [A, B] }
    expect(await a.run.logged(joined)).toMatchObject({ sealed: 60, tick: 70, seats: [A, B], counts: { rebased: 1, ran: ran + 10 } })
    const rest = (await a.run.sealing(true))!
    expect(rest.digest).toBe(digestOf(inOrder(joined, rest.runs)))
  })

  it('all that is sealed holds what was given last, before its tick is due, and what happened there is told with the next step', async () => {
    const a = await side(A, [A, null], { delay: 2 }), events: unknown[] = []
    for (let t = 1; t <= 10; t++) events.push(...(await a.run.step({ now: t, ticks: 1, input: 0, alone: true })).out!.events)
    // The last thing done, then the tab closes: it counts for ticks that have not come
    events.push(...(await a.run.step({ now: 11, ticks: 1, input: 7, alone: true })).out!.events)
    const sealed = (await a.run.sealing(true))!
    expect(sealed.runs).toEqual([[12, [0, 0]], [1, [7, 0]]])
    expect(sealed.digest).toBe(digestOf(inOrder(start([A, null]), sealed.runs)))
    const { out } = await a.run.step({ now: 12, ticks: 0, input: 0, alone: true })
    expect(out!.picture).toEqual(inOrder(start([A, null]), sealed.runs))
    expect([...events, ...out!.events]).toEqual(Array.from({ length: 13 }, (_, t) => `tick ${t}`))
  })
  it('says up to where all of it was asked for, also where one command takes only a part', async () => {
    const a = await side(A, [A, null], { delay: 2 })
    for (let t = 1; t <= 30; t++) await a.run.step({ now: t, ticks: 1, input: t === 30 ? 7 : 0, alone: true })
    const part = (await a.run.sealing(true, 10))!
    // Thirty ticks ran, and what was done last counts for the second after them
    expect([part.from, part.runs.reduce((n, [count]) => n + count, 0), part.until]).toEqual([0, 10, 32])
  })
})

describe('a page that is loaded again', () => {
  const again = async (id: string, seats: (string | null)[], state: Game, kept: LiveReport['kept']): Promise<Side> => {
    const machine = new Machine(), run = await LiveRun.open(machine, { self: id, neutral: 0, segment: 60 }, state, structuredClone(kept))
    return { id, run, machine, report: { ...run.view(), sealable: false, lacks: false } }
  }

  it('goes on from what was played since the log, and the log gets all of it', async () => {
    const a = await side(A, [A, null])
    let kept: LiveReport['kept'], given = 0
    for (let t = 1; t <= 100; t++) {
      const report = await a.run.step({ now: t, ticks: 1, input: t <= 50 ? t % 3 : 0, alone: true, keep: true })
      if (report.kept !== undefined) { ({ kept } = report); given += 1 }
    }
    // Nobody did anything in the last half: nothing new to keep
    expect(given).toBeLessThanOrEqual(54)
    const before = await a.run.sealing(true), b = await again(A, [A, null], start([A, null]), kept)
    // (The input of step 50 is the last one that isn't 0, and it counts for tick 51 too)
    expect([b.run.view().tick, b.run.view().closed]).toEqual([52, 52])
    expect(b.machine.game).toEqual(inOrder(start([A, null]), kept!.rows))
    // What happened there isn't told again
    const { out, keeps } = await b.run.step({ now: 0, ticks: 1, input: 0, alone: true })
    expect([keeps, out!.events]).toEqual([true, ['tick 52']])
    for (let t = 1; t <= 47; t++) await b.run.step({ now: t, ticks: 1, input: 0, alone: true })
    expect(await b.run.sealing(true)).toMatchObject({ from: 0, runs: before!.runs, digest: before!.digest })
  })

  it('goes on also where its last command came into the log meanwhile, and not from another state', async () => {
    const a = await side(A, [A, null])
    for (let t = 1; t <= 100; t++) await a.run.step({ now: t, ticks: 1, input: t % 5, alone: true })
    const { kept, runs, digest } = (await a.run.sealing(false))!, whole = await a.run.sealing(true)
    const logged = inOrder(start([A, null]), runs)
    expect([logged.tick, digestOf(logged)]).toEqual([60, digest])
    const b = await again(A, [A, null], logged, kept)
    expect([b.run.view().sealed, digestOf(b.machine.game)]).toEqual([60, digestOf(inOrder(start([A, null]), kept.rows))])
    expect(b.run.view().tick).toBe(whole!.kept.rows.reduce((n, [count]) => n + count, 0))
    // Somebody else's command came first
    const c = await again(A, [A, null], { ...logged, sum: 5 }, kept)
    expect([c.run.view().tick, c.machine.game.sum]).toEqual([60, 5])
    // What it can't run is no reason not to open
    const d = await again(A, [A, null], logged, { ...kept, rows: [[1, [0]]] })
    expect(d.run.view().tick).toBe(60)
    expect((await d.run.step({ now: 0, ticks: 1, input: 0, alone: true })).tick).toBe(61)
  })

  it('takes the record of whoever went on meanwhile, and keeps it again itself only when nobody does', async () => {
    const a = await side(A, [A, B]), b = await side(B, [A, B])
    let kept: LiveReport['kept']
    for (let t = 1; t <= 40; t++) {
      a.report = await a.run.step({ now: t * 30, ticks: 1, input: 1, heard: t > 1 ? [[B, frameOf(b), WRITES]] : [], tell: true, keep: true })
      if (t <= 30 && a.report.kept !== undefined) ({ kept } = a.report)
      b.report = await b.run.step({ now: t * 30, ticks: 1, input: 2, heard: [[A, structuredClone(frameOf(a)), WRITES]], tell: true })
    }
    // a's page is gone for a while: b keeps the record from where it has it
    for (let t = 41; t <= 200; t++) b.report = await b.run.step({ now: t * 30, ticks: 1, input: 3, tell: true })
    expect(b.report.keeps).toBe(true)
    const c = await again(A, [A, B], start([A, B]), kept)
    expect(c.run.view()).toMatchObject({ keeps: false, closed: 31 })
    c.report = await c.run.step({ now: 0, ticks: 0, input: 0, tell: true })
    for (let t = 201; t <= 240; t++) {
      b.report = await b.run.step({ now: t * 30, ticks: 1, input: 3, heard: [[A, structuredClone(frameOf(c)), WRITES]], tell: true })
      const frames = [b.report.frames!.all, ...b.report.frames!.to.map(([, frame]) => frame)]
      c.report = await c.run.step({ now: (t - 200) * 30, ticks: b.report.tick - c.run.view().tick, input: 0, heard: frames.map(frame => [B, structuredClone(frame), WRITES]), tell: true })
    }
    expect([b.report.keeps, c.report.keeps, c.report.counts.dropped.forged]).toEqual([true, false, 0])
    const mine = (await b.run.sealing(true))!, its = (await c.run.sealing(true))!, flat = (runs: LiveRows): string[] => runs.flatMap(([count, row]) => Array.from({ length: count }, () => JSON.stringify(row)))
    expect(flat(its.runs).length).toBeGreaterThan(200)
    expect(flat(mine.runs).slice(0, flat(its.runs).length)).toEqual(flat(its.runs))
    // With nobody else there it keeps the record at once
    const d = await again(A, [A, B], start([A, B]), kept)
    expect((await d.run.step({ now: 0, ticks: 1, input: 0, alone: true })).keeps).toBe(true)
  })
})

describe('the clock of a live run', () => {
  const hear = (clock: LiveClock, tick: number, last: number, now: number) => { clock.hear(B, { n: tick, c: 0, i: [last, [[1, 0]]] }, now) }
  it('jumps to who is furthest, holds past the slowest, follows for who watches, and has nothing due in between', () => {
    const clock = new LiveClock({ hz: 100, delay: 2, window: 14 }, 0, 0)
    expect([clock.due(0, 9, true), clock.due(0, 10, true), clock.due(1, 11, true)]).toEqual([0, 1, 0])
    hear(clock, 50, 52, 20)
    expect(clock.due(2, 20, true)).toBe(48)
    // It says nothing more: at most 14 ticks past its last input
    expect([clock.due(60, 120, true), clock.due(64, 140, true), clock.due(65, 160, true)]).toEqual([0, 0, 0])
    const watching = new LiveClock({ hz: 100, delay: 2, window: 14 }, 0, 0)
    expect(watching.due(0, 500, false)).toBe(0)
    hear(watching, 30, 32, 500)
    expect(watching.due(0, 510, false)).toBe(31)
    // Asleep alone for an hour: nobody plays that
    expect(new LiveClock({ hz: 100, delay: 2, window: 14 }, 0, 0).due(5, 3_600_000, true)).toBe(1)
  })
})

/** The same game as a reducer. */
const REDUCER = `
const digestOf = state => JSON.stringify([state.tick, state.sum, state.seats])
export default {
  reduce(before, tx, ctx) {
    // (The page's topic was bound to a list before)
    const state = Array.isArray(before) ? { tick: 0, sum: 1, seats: [null, null] } : before
    if (tx.payload.sit !== undefined) return { ok: true, state: { ...state, seats: state.seats.map((id, s) => s === tx.payload.sit ? tx.author : id) } }
    const { from, runs, digest, out, sum } = tx.payload
    if (sum) return { ok: true, keep: true, result: { tick: state.tick, digest: digestOf(state), seats: state.seats } }
    if (from !== state.tick) return { ok: false, code: 'live_tick' }
    let { tick, sum: total } = state
    for (const [count, row] of runs) for (let i = 0; i < count; i++) {
      row.forEach((v, s) => { total = (Math.imul(total, 31) + (Number.isSafeInteger(v) ? v : 0) * (s + 1) + tick) | 0 })
      tick += 1
    }
    const next = { ...state, tick, sum: total }
    if (digest !== undefined && digest !== digestOf(next)) return { ok: false, code: 'live_digest' }
    return { ok: true, state: next, ...(out ? { result: { picture: next } } : {}) }
  },
  query(state) { return state },
}`
closePagesAfterEach()
const lives: LiveTopic<Game>[] = []
afterEach(() => { for (const live of lives.splice(0)) live.close() })

async function gamePage(n: number): Promise<{ page: Page; apps: LogApplicationSession[] }> {
  const page = await meshPage(n), [owner] = page.apps as [LogApplicationSession]
  // (A topic bound anew before its first write starts otherwise on a cold device than where the first binding was seen)
  await (await owner.write('feed', 'add', 1)).materialized()
  const module = `cas:sha256-${await owner.cas.put(utf8(REDUCER), [], 'public')}`
  expect((await owner.session.bindTopic({ topic: 'feed', module, initialState: null })).ok).toBe(true)
  for (const app of page.apps) await app.sync()
  return { page, apps: page.apps }
}
const stateOf = (app: LogApplicationSession): Game => app.session.getEngine().getTopicState('feed') as Game
/** What a write came to, once the service has it too: whoever syncs after that has it. */
const accepted = async (app: LogApplicationSession, input: unknown) => {
  const came = await (await app.write('feed', 'live', input)).materialized()
  await app.sync()
  return came
}

describe('a live run on a log', () => {
  it('goes over links unsigned, puts one command in the log for a segment, and a cold device comes to the same state', async () => {
    const { page, apps } = await gamePage(2), [a, b] = apps as [LogApplicationSession, LogApplicationSession]
    expect((await accepted(a, { sit: 0 })).outcome).toBe('accepted')
    await b.sync()
    expect((await accepted(b, { sit: 1 })).outcome).toBe('accepted')
    await a.sync()
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 50 }).toEqual(['0|1'])
    const faults: string[] = [], options = { topic: 'feed', neutral: 0, hz: 100, segment: 50, onFault: (e: Error) => { faults.push(e.message) } }
    // b runs in a worker's place, over a port
    const { port1, port2 } = new MessageChannel()
    let messages = 0
    port2.addEventListener('message', ({ data }) => { if ((data as { live?: string }).live === 'step') messages += 1 })
    serveLiveTopic(port2)
    const la = await openLiveTopic<Game>(a, options), lb = await openLiveTopic<Game>(b, { ...options, worker: port1 })
    lives.push(la, lb)
    await expect.poll(() => [a, b].map(app => app.presence.list().some(e => e.device !== app.id && e.online && e.topics.includes('feed'))), { timeout: 15_000 }).toEqual([true, true])
    const signed = [a, b].map(app => app.signals.diagnostics().signed)
    const began = performance.now()
    let n = 0
    for (const end = Date.now() + 20_000; Date.now() < end && (stateOf(a).tick < 100 || stateOf(b).tick < 100);) {
      n += 1
      await Promise.all([la.step(n % 5 === 0 ? 3 : 1), lb.step(n % 7)])
      await new Promise(done => setTimeout(done, 5))
      if (n % 50 === 0) await b.sync()
    }
    expect(stateOf(a).tick % 50).toBe(0)
    expect(stateOf(a).tick).toBeGreaterThanOrEqual(100)
    expect(la.keeps).toBe(true)
    expect(lb.counts.dropped).toEqual({ unauthorized: 0, invalid: 0, late: 0, forged: 0 })
    // Presence is signed now and then; no frame of the game is
    expect([a, b].map((app, i) => app.signals.diagnostics().signed - signed[i]!).every(more => more <= 6)).toBe(true)
    expect(la.counts.frames).toBeGreaterThan(5)
    // At most 18 in a second, and one more for each who lacks more
    expect(la.counts.frames).toBeLessThanOrEqual((performance.now() - began) / 1000 * 18 + 5)
    expect([la.counts.commands * 50 >= stateOf(a).tick, lb.counts.commands]).toEqual([true, 0])
    expect(messages).toBe(lb.counts.steps)
    expect(lb.counts.corrections).toBeGreaterThan(0)
    expect(faults).toEqual([])
    // b may only read from now on: its frames still come, and count for nothing
    await a.grant({ subject: b.id, role: 'reader' })
    for (const { subject, role, target } of a.grants()) if (role === 'writer') await a.revokeGrant({ subject, role, target })
    expect([a.can('write', { who: b.id }), a.can('read', { who: b.id })]).toEqual([false, true])
    const { dropped } = la.counts
    for (let i = 0; i < 60; i++) { await Promise.all([la.step(1), lb.step(5)]); await new Promise(done => setTimeout(done, 5)) }
    expect(la.counts.dropped.unauthorized).toBeGreaterThan(dropped.unauthorized)
    expect(la.counts.dropped.invalid + la.counts.dropped.forged).toBe(0)
    la.close(); lb.close(); port1.close(); port2.close()
    await a.sync(); await b.sync()
    page.stores[1] = new MemoryBytesStore()
    await b.close()
    const cold = await page.open(1, false)
    // It shows its checkpoint first, and then what came after it
    await cold.caughtUp()
    expect(await cold.query('feed', null)).toEqual(stateOf(a))
    // It starts from what the log has, and runs nothing of it again
    const late = await openLiveTopic<Game>(cold, options)
    lives.push(late)
    expect([late.tick, late.sealed, late.counts.ran]).toEqual([stateOf(a).tick, stateOf(a).tick, 0])
  }, 55_000)

  it('whoever watches is shown what the log says though nobody plays any more', async () => {
    const { apps } = await gamePage(2), [a, b] = apps as [LogApplicationSession, LogApplicationSession]
    await accepted(a, { sit: 0 })
    await b.sync()
    const { port1, port2 } = new MessageChannel()
    serveLiveTopic(port2)
    const options = { topic: 'feed', neutral: 0, hz: 100, segment: 1000 }, la = await openLiveTopic<Game>(a, options)
    lives.push(la)
    for (const more of [{}, { worker: port1 }]) {
      await expect.poll(async () => { await la.step(2); return la.tick }, { interval: 5 }).toBeGreaterThan(stateOf(a).tick + 5)
      // From here on the player does no step. A frame of one would have whoever watches run ahead of the log, as they should while somebody plays
      const { frames } = la.counts
      const lb = await openLiveTopic<Game>(b, { ...options, ...more })
      lives.push(lb)
      expect((await lb.step(0))!.picture).toEqual(stateOf(b))
      await la.seal()
      expect(la.counts.frames).toBe(frames)
      const end = stateOf(a).tick
      expect(end).toBeGreaterThan(lb.sealed)
      await expect.poll(async () => { await b.sync(); return lb.sealed }, { timeout: 15_000 }).toBe(end)
      const { steps } = lb.counts
      expect((await lb.step(0))?.picture).toEqual(stateOf(a))
      expect([await lb.step(0), lb.counts.steps]).toEqual([null, steps + 1])
      lb.close()
    }
    port1.close(); port2.close()
  }, 55_000)

  it('what the log takes while a run opens is in it', async () => {
    const { apps } = await gamePage(2), [a, b] = apps as [LogApplicationSession, LogApplicationSession]
    const { port1, port2 } = new MessageChannel()
    serveLiveTopic(port2)
    // The worker has the state as it was, and answers only after somebody sat down
    let sat: Promise<unknown> = Promise.resolve()
    const worker = {
      postMessage(message: unknown) {
        if ((message as { live?: string }).live === 'open') sat = accepted(a, { sit: 0 }).then(() => b.sync())
        void sat.then(() => { port1.postMessage(message) })
      },
      addEventListener: port1.addEventListener.bind(port1), removeEventListener: port1.removeEventListener.bind(port1), start: () => { port1.start() },
    }
    const live = await openLiveTopic<Game>(b, { topic: 'feed', neutral: 0, worker })
    lives.push(live)
    expect(stateOf(b).seats[0]).toBe(a.id)
    await expect.poll(async () => { await live.step(0); return live.seats[0] }, { interval: 5 }).toBe(a.id)
    port1.close(); port2.close()
  }, 55_000)

  it('what a player does goes out with the step that takes it, though a frame went just before: the tab may be gone after it', async () => {
    const { apps } = await gamePage(2), [a, b] = apps as [LogApplicationSession, LogApplicationSession]
    await accepted(a, { sit: 0 })
    await b.sync()
    const options = { topic: 'feed', neutral: 0, hz: 100, segment: 10_000, predict: 'neutral' as const }
    const la = await openLiveTopic<Game>(a, options), lb = await openLiveTopic<Game>(b, options)
    lives.push(la, lb)
    const took = async (input: number): Promise<number> => {
      const { ran } = la.counts
      for (;;) { await la.step(input); if (la.counts.ran > ran) return la.counts.frames; await new Promise(done => setTimeout(done, 1)) }
    }
    await expect.poll(async () => { await took(0); await lb.step(0); return la.counts.frames }, { interval: 5 }).toBeGreaterThan(5)
    /** A frame for what was so far has just gone. */
    const told = async (): Promise<number> => {
      await new Promise(done => setTimeout(done, 200))
      const { frames } = la.counts
      expect(await took(0) - frames).toBe(1)
      return la.counts.frames
    }
    for (let i = 0; i < 5; i++) {
      const frames = await told()
      expect(await took(5) - frames).toBe(1)
    }
    // Killed as the tick took it, with nothing in the log: who watched has it
    await told()
    await took(9)
    const { tick } = la
    la.close()
    await expect.poll(async () => { await lb.step(0); return lb.tick }, { interval: 5 }).toBeGreaterThanOrEqual(tick)
    expect(stateOf(b).tick).toBe(0)
  }, 55_000)

  it('a sealed segment with another input is refused, and alone nothing is sent', async () => {
    const { apps } = await gamePage(1), [a] = apps as [LogApplicationSession]
    await accepted(a, { sit: 0 })
    const { port1, port2 } = new MessageChannel()
    serveLiveTopic(port2)
    const live = await openLiveTopic<Game>(a, { topic: 'feed', neutral: 0, hz: 100, segment: 1000, worker: port1 })
    lives.push(live)
    for (let i = 0; i < 40; i++) { await live.step(2); await new Promise(done => setTimeout(done, 5)) }
    expect([live.counts.frames, live.tick > 10]).toEqual([0, true])
    // Nothing due: nothing done
    const { steps } = live.counts
    await Promise.all([live.step(2), live.step(2), live.step(2)])
    expect(live.counts.steps - steps).toBeLessThanOrEqual(1)
    const from = stateOf(a), runs: LiveRows = [[4, [1, 0]], [2, [0, 0]]]
    const state = inOrder(from, runs), digest = JSON.stringify([state.tick, state.sum, state.seats])
    expect(await accepted(a, { from: 0, runs: [[3, [1, 0]], [3, [0, 0]]], digest })).toMatchObject({ outcome: 'rejected', rejectionCode: 'live_digest' })
    expect(stateOf(a)).toEqual(from)
    expect(await accepted(a, { from: 0, runs, digest })).toMatchObject({ outcome: 'accepted' })
    // The run had something else there: it goes on from the log
    await expect.poll(() => live.counts.rebased).toBe(1)
    await live.seal()
    expect(stateOf(a).tick).toBeGreaterThan(6)
    port1.close(); port2.close()
  }, 55_000)

  /** A run of one player on a log, whose every step can be made to go on by at least a tick. */
  const playing = async () => {
    const { apps } = await gamePage(1), [a] = apps as [LogApplicationSession], faults: string[] = []
    await accepted(a, { sit: 0 })
    const live = await openLiveTopic<Game>(a, { topic: 'feed', neutral: 0, hz: 1000, segment: 1_000_000, onFault: e => { faults.push(e.message) } })
    lives.push(live)
    const tickOn = async (): Promise<void> => {
      const from = live.tick
      await expect.poll(async () => { await live.step(1); return live.tick }, { interval: 1 }).toBeGreaterThan(from)
    }
    while (live.tick < 10) await tickOn()
    return { a, live, faults, tickOn, write: a.write.bind(a) }
  }

  it('seal comes back with what was played when it was called, though the run ticks on meanwhile', async () => {
    const { a, live, tickOn, write } = await playing()
    // The run goes on while a command is written, as it does while another peer plays
    let writes = 0
    vi.spyOn(a, 'write').mockImplementation(async (...args) => { if (++writes <= 5) await tickOn(); return write(...args) })
    const { tick } = live
    await live.seal()
    expect([writes, live.counts.commands]).toEqual([1, 1])
    expect(stateOf(a).tick).toBeGreaterThanOrEqual(tick)
    expect(live.tick).toBeGreaterThan(stateOf(a).tick)
  }, 55_000)

  it('seal comes back when the log refuses its command, though the run ticks on meanwhile', async () => {
    const { a, live, faults, tickOn, write } = await playing()
    vi.spyOn(a, 'write').mockImplementation(async (topic, command, input) => { await tickOn(); return write(topic, command, { ...input as object, digest: 'another' }) })
    await live.seal()
    expect([live.counts.commands, live.counts.refused, faults.filter(f => f.startsWith('LIVE_SEAL')), stateOf(a).tick]).toEqual([0, 1, ['LIVE_SEAL_REFUSED:live_digest'], 0])
  }, 55_000)

  it('nothing that was played is lost when the page ends before the log has it', async () => {
    const { page, apps } = await gamePage(1), [a] = apps as [LogApplicationSession]
    await accepted(a, { sit: 0 })
    const options = { topic: 'feed', neutral: 0, hz: 100, segment: 100_000 }
    const live = await openLiveTopic<Game>(a, options)
    let shown: Game | undefined
    for (let i = 0; i < 80; i++) { shown = (await live.step(i % 3))?.picture ?? shown; await new Promise(done => setTimeout(done, 5)) }
    // (What is done in the last quarter of a second may not be there)
    for (const end = Date.now() + 2000; Date.now() < end && (await a.session.keptLive('feed'))!.rows.reduce((n, [count]) => n + count, 0) < shown!.tick;) { await live.step(0); await new Promise(done => setTimeout(done, 20)) }
    const { tick } = shown!
    expect([tick > 20, live.counts.commands, stateOf(a).tick]).toEqual([true, 0, 0])
    // No seal, no goodbye
    live.close()
    await a.close()
    const next = await page.open(0, false), on = await openLiveTopic<Game>(next, options)
    lives.push(on)
    expect(stateOf(next).tick).toBe(0)
    expect(on.tick).toBeGreaterThanOrEqual(tick)
    await on.step(0)
    await on.seal()
    expect(stateOf(next).tick).toBeGreaterThanOrEqual(tick)
  }, 55_000)

  it('drives a reducer that declares its commands, here and in a worker', async () => {
    const { apps } = await gamePage(1), [a] = apps as [LogApplicationSession]
    const named = REDUCER.replace('reduce(before, tx, ctx) {', "reduce(before, { payload, ...rest }, ctx) {\n    if (payload.command !== 'live') return { ok: false, code: 'command:unknown' }\n    const tx = { ...rest, payload: payload.arguments }")
    expect((await a.session.bindTopic({ topic: 'feed', module: `cas:sha256-${await a.cas.put(utf8(named), [], 'public')}` })).ok).toBe(true)
    expect((await accepted(a, { sit: 0 })).outcome).toBe('rejected')
    expect((await accepted(a, { command: 'live', arguments: { sit: 0 } })).outcome).toBe('accepted')
    const { port1, port2 } = new MessageChannel()
    serveLiveTopic(port2)
    for (const more of [{}, { worker: port1 }]) {
      const live = await openLiveTopic<Game>(a, { topic: 'feed', named: true, neutral: 0, hz: 100, ...more }), from = live.tick
      lives.push(live)
      await expect.poll(async () => { await live.step(2); return live.tick }, { interval: 5 }).toBeGreaterThan(from + 5)
      await live.seal()
      expect([stateOf(a).tick > from, live.counts.refused]).toEqual([true, 0])
      live.close()
    }
    port1.close(); port2.close()
  }, 55_000)

  it('a program the worker has by name gets what it needs from the page\'s content and can write its own, and none of another name runs', async () => {
    const { apps } = await gamePage(1), [a] = apps as [LogApplicationSession]
    await accepted(a, { sit: 0 })
    const big = new TextEncoder().encode('big and only read'), hash = await a.cas.put(big, [], 'public'), { port1, port2 } = new MessageChannel()
    let got: Uint8Array | undefined
    serveLiveTopic(port2, { game: async (args, cas) => { got = (await cas.get(args as string, 'public'))?.bytes; await cas.put(new TextEncoder().encode('its own'), [], 'public'); return new Machine() } })
    let asks = 0
    port1.addEventListener('message', ({ data }) => { if ((data as { contentAsk?: number }).contentAsk !== undefined) asks += 1 })
    await expect(openLiveTopic(a, { topic: 'feed', neutral: 0, worker: port1, program: { name: 'other' } })).rejects.toThrow('LIVE_PROGRAM_UNKNOWN:other')
    lives.push(await openLiveTopic(a, { topic: 'feed', neutral: 0, worker: port1, program: { name: 'game', args: hash } }))
    expect([got, asks]).toEqual([big, 1])
    port1.close(); port2.close()
  }, 55_000)

  it('a program in a worker gets what this device lacks from the host, all it asks for at once in one question', async () => {
    const { apps } = await gamePage(2), [a, b] = apps as [LogApplicationSession, LogApplicationSession]
    await accepted(a, { sit: 0 })
    await b.sync()
    const files = Array.from({ length: 40 }, (_, i) => utf8(`file ${i}`)), hashes = await Promise.all(files.map(file => a.cas.put(file, [], 'public')))
    await a.session.publishContent([await a.cas.put(utf8('all of them'), hashes, 'public')])
    const here = await b.cas.put(utf8('here already'), [], 'public'), nowhere = 'ab'.repeat(32)
    const { port1, port2 } = new MessageChannel(), questions = vi.spyOn(b.session, 'fetchForTopic')
    let got: (string | null)[] = []
    serveLiveTopic(port2, { game: async (_, cas) => { got = (await cas.getMany([here, ...hashes], 'public')).map(node => node && new TextDecoder().decode(node.bytes)); got.push(await cas.get(nowhere, 'public') === null ? null : 'found'); return new Machine() } })
    lives.push(await openLiveTopic(b, { topic: 'feed', neutral: 0, worker: port1, program: { name: 'game' } }))
    expect(got).toEqual(['here already', ...files.map(file => new TextDecoder().decode(file)), null])
    expect(questions.mock.calls.map(([, nodes]) => nodes.length)).toEqual([40, 1])
    expect((await b.cas.getMany(hashes, 'public')).every(node => node !== null)).toBe(true)
    questions.mockRestore()
    port1.close(); port2.close()
  }, 55_000)
})

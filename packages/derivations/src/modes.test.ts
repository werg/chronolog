import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { readRunRequest } from './runs.js'
import {
  claimCounts, mayFollow, meetsMinimum, noWeaker, offerFor, readersOf, readRuns, readTaskRuns, RunsFormError, SealContext, sealFor, shapeOf, type DrawnRuns, type KeyedRuns, type NamedRuns, type StandingRuns,
  type StrictRuns, type TrustedRuns,
} from './modes.js'

const vectors = JSON.parse(readFileSync(new URL('./trusted.vectors.json', import.meta.url), 'utf8')) as { readonly takes: readonly unknown[]; readonly refuses: readonly unknown[] }
const [A, B, C, D] = ['a', 'b', 'c', 'd'].map(c => c.repeat(64)) as [string, string, string, string]
const split = { mode: 'split', redos: 1, owners: [A], opens: [{ name: 'sum', to: 'reply' }] } as const
const trusted: TrustedRuns = { mode: 'trusted', executor: A }
const standing: StandingRuns = { mode: 'trusted', executor: A, standby: [B] }
const named: NamedRuns = { ...split, scheme: 'rep3-v1', group: { named: [A, B, C] } }
const drawn: DrawnRuns = { ...split, scheme: 'gr32-v1', group: { drawn: { n: 31, c: 13, d: 4, class: 'steady', when: 'next' } } }
const own: KeyedRuns = { mode: 'keyed', scheme: 'bgv-b12', key: 'own' }
const task: KeyedRuns = { mode: 'keyed', scheme: 'bgv-b12', key: { task: { epoch: D, f: 2 } } }
const strict: StrictRuns = { mode: 'strict', epoch: D, f: 2 }

/** Whether a reader takes it. Anything thrown but its own refusal is a fault of the test. */
const mine = (value: unknown): boolean => {
  try { readRuns(value); return true } catch (error) { if (error instanceof RunsFormError) return false; throw error }
}
const theirs = (runs: unknown): boolean => {
  const around = { format: 'chronolog-run-request/v1', run: A, work: `cas:sha256-${B}`, sealed: false, maxFuel: 1 }
  try { readRunRequest({ ...around, runs }); return true } catch (error) { if ((error as { code?: unknown }).code === 'invalid_request') return false; throw error }
}

describe('the form of runs', () => {
  it('takes and refuses the same trusted ones as the reader of run requests', () => {
    expect(vectors.takes.length).toBeGreaterThan(0)
    for (const value of vectors.takes) expect([mine(value), theirs(value)], JSON.stringify(value)).toEqual([true, true])
    for (const value of vectors.refuses) expect([mine(value), theirs(value)], JSON.stringify(value)).toEqual([false, false])
  })
  it('takes every mode, and no field that is missing, new or changed', () => {
    for (const runs of [trusted, named, drawn, own, task, strict]) {
      expect(readRuns(runs)).toEqual(runs)
      for (const key of Object.keys(runs)) {
        expect(mine(Object.fromEntries(Object.entries(runs).filter(([k]) => k !== key))), `without ${key}`).toBe(false)
        expect(mine({ ...runs, [key]: 'else' }), `another ${key}`).toBe(false)
      }
      expect(mine({ ...runs, leak: [] })).toBe(false)
    }
  })
  it('has who stands by in a task, and only there', () => {
    expect(readTaskRuns(standing)).toEqual(standing)
    expect(readTaskRuns(drawn)).toEqual(drawn)
    expect(mine(standing)).toBe(false)
    for (const wrong of [trusted, { ...standing, standby: [A] }, { ...standing, standby: [B, B] }, { ...standing, standby: [B, C, D, 'e'.repeat(64)] }]) expect(() => readTaskRuns(wrong)).toThrow(RunsFormError)
  })
  it('has no group of this hour for the data of several', () => {
    const now = { ...drawn, group: { drawn: { ...drawn.group.drawn, when: 'now' } } }
    expect(mine(now)).toBe(true)
    expect(mine({ ...now, owners: [A, B] })).toBe(false)
    expect(mine({ ...drawn, owners: [A, B] })).toBe(true)
  })
})

describe('who can read', () => {
  it('says it for each mode', () => {
    expect(readersOf(trusted)).toEqual({ k: 1, who: [A] })
    expect(readersOf(standing)).toEqual({ k: 1, who: [A, B] })
    expect(readersOf(named)).toEqual({ k: 2, who: [A, B, C] })
    expect(readersOf(drawn)).toEqual({ k: 14, n: 31, of: 'steady', redos: 1 })
    expect(readersOf(own)).toBeNull()
    for (const runs of [task, strict]) expect(readersOf(runs)).toEqual({ k: 3, n: 7, of: { epoch: D }, redos: 0 })
  })
  it('compares people and not modes', () => {
    expect([noWeaker(trusted, standing), noWeaker(standing, trusted)]).toEqual([true, false])
    expect([noWeaker(named, standing), noWeaker(standing, named)]).toEqual([true, false])
    expect([noWeaker(named, drawn), noWeaker(drawn, named)]).toEqual([false, false])
    expect([noWeaker(task, strict), noWeaker(strict, task)]).toEqual([true, true])
  })
  it('lets nothing go on with fewer spares or more tries', () => {
    expect(mayFollow(drawn, { ...drawn, redos: 0 })).toBe(true)
    expect(mayFollow(drawn, { ...drawn, redos: 2 })).toBe(false)
    expect(mayFollow(drawn, { ...drawn, group: { drawn: { ...drawn.group.drawn, n: 30, d: 3 } } })).toBe(false)
    expect(mayFollow(named, trusted)).toBe(false)
  })
  it('gives something to seal with only within the floor', () => {
    expect(sealFor([own, standing], trusted, C)?.draft).toBe(C)
    expect(sealFor([own, drawn], trusted, C)).toBeNull()
    expect(sealFor([], own, C)).toBeNull()
    expect(() => new SealContext(Symbol('else') as never, C)).toThrow(TypeError)
  })
  it('counts a claim in its mode alone', () => {
    expect([claimCounts(named, 'split'), claimCounts(named, 'trusted')]).toEqual([true, false])
  })
})

describe('shapes and minimums', () => {
  it('has the shapes of the documents', () => {
    expect(shapeOf({ colluders: 13, dropouts: 4 })).toEqual({ n: 31, c: 13, d: 4, k: 14, cap: 6, providers: 6 })
    expect(shapeOf({ colluders: 1, dropouts: 0 })).toEqual({ n: 3, c: 1, d: 0, k: 2, cap: 0, providers: null })
    for (const none of [{ colluders: 0, dropouts: 3 }, { colluders: 15, dropouts: 1 }]) expect(shapeOf(none)).toBeNull()
  })
  it('takes the first offer that is enough', () => {
    const offers = [{ colluders: 5, dropouts: 2, redos: 1 }, { colluders: 13, dropouts: 4, redos: 2 }]
    expect([[2, 0], [5, 2], [6, 0], [2, 3], [14, 0]].map(([colluders, dropouts]) => offerFor(offers, { colluders: colluders!, dropouts: dropouts! }))).toEqual([offers[0], offers[0], offers[1], offers[1], null])
    expect(offerFor([], { colluders: 0, dropouts: 0 })).toBeNull()
    for (const wrong of [-1, 0.5, 2 ** 32]) expect(() => offerFor(offers, { colluders: wrong, dropouts: 0 })).toThrow(RunsFormError)
  })
  it('asks what a domain asks', () => {
    const min = { modes: ['split', 'keyed'], c: 5, risk5: 1n << 90n, named: false, providers: 6 } as const, seen = { risk5: 1n << 90n, providers: 6 }
    expect(meetsMinimum(min, drawn, seen)).toBe(true)
    expect(meetsMinimum(min, drawn, { ...seen, risk5: seen.risk5 + 1n })).toBe(false)
    expect(meetsMinimum(min, drawn, { ...seen, providers: 5 })).toBe(false)
    for (const runs of [trusted, named, task, strict]) expect(meetsMinimum(min, runs, seen)).toBe(false)
  })
})

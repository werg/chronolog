import { describe, expect, it } from 'vitest'
import { bytesToHex, principalIdHexSync, principalIdSync } from '@chronolog/canonical'
import { entryBy } from './entry.fixture.js'
import type { LogEntry } from './log-entry.js'
import {
  authorHeadKey,
  DomainFoldEngine,
  type AuthorityOracle,
  type DomainProgram,
} from './domain-fold.js'

describe('principal ids (chronolog-ledger spec 00 §2.2)', () => {
  it('principalId matches the ledger golden vector GV-01', () => {
    const key = new Uint8Array(1952).fill(1)
    const expected = 'e9a056b9ebe414217f5cbff8f32bb0ef0ac2fbeb152143976fc028c8f6b636f8'
    expect(bytesToHex(principalIdSync(key))).toBe(expected)
    expect(principalIdHexSync(key)).toBe(expected)
  })
})

describe('an exported state', () => {
  it('leaves a topic nothing was bound to without a state, so its first binding still brings the initial one', () => {
    const fresh = () => {
      const fold = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['a'], logId: 'a'.repeat(64) })
      fold.registerProgram({ hash: '8'.repeat(64), reduce: state => ({ state }) })
      return fold
    }
    const fold = fresh(), restored = fresh()
    restored.importState(fold.exportState())
    expect(restored.exportState()).toEqual(fold.exportState())
    for (const engine of [fold, restored]) engine.rebind('a', '8'.repeat(64), { n: 5 })
    expect([fold.getTopicState('a'), restored.getTopicState('a')]).toEqual([{ n: 5 }, { n: 5 }])
    expect(restored.exportState()).toEqual(fold.exportState())
  })
})

describe('the author register is keyed by the author\'s id', () => {
  const seed = new Uint8Array(32).fill(11)
  const authority: AuthorityOracle = { can: () => true, isSealed: () => false, fuelBudget: () => ({ mode: 'metered', max: 10_000 }) }
  const fact = (time: number, topic: string): LogEntry => entryBy(seed, time, { commands: [{ topic, command: 'append', input: time }] })
  const first = fact(1, 'a'), second = fact(2, 'b'), { by } = first
  const seen: unknown[] = []
  const program: DomainProgram = {
    hash: '8'.repeat(64),
    reduce(state, _command, input, ctx) {
      const heads = ctx.foldHeads()
      seen.push({ by: ctx.authorHex, previous: heads.authors.get(ctx.authorHex)?.opId ?? null })
      return { state: [...(state as unknown[]), input] }
    },
  }
  const engine = () => {
    const fold = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['a', 'b'], logId: 'a'.repeat(64) })
    fold.registerProgram(program)
    for (const topic of ['a', 'b']) fold.bindInitial(topic, program.hash, [])
    return fold
  }

  it('keeps one head per author through commit, export, import and clone', async () => {
    seen.length = 0
    const fold = engine()
    await fold.fold([first, second].map(entry => ({ entry, authority, authorityPosition: 0 })))
    expect(seen).toEqual([{ by, previous: null }, { by, previous: first.id }])
    const state = fold.exportState()
    expect(state.authorLastOps).toEqual([[by, second.id, 2]])
    const restored = engine()
    restored.importState(state)
    for (const copy of [fold, restored, fold.clone()]) {
      const heads = copy.foldHeads()
      expect([...heads.authors.keys()]).toEqual([by])
      expect(heads.authors.get(authorHeadKey(by)!)).toEqual({ opId: second.id, authorTimestampMs: 2 })
    }
  })

  it('hands a program its state with every key the state has', async () => {
    const kept: unknown[] = [], state = JSON.parse('{"__proto__":"owner","constructor":1}') as Record<string, unknown>
    const fold = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['a'], logId: 'a'.repeat(64) })
    fold.registerProgram({ hash: '8'.repeat(64), reduce(state) { kept.push(state); return { state } } })
    fold.bindInitial('a', '8'.repeat(64), state)
    await fold.fold([{ entry: first, authority, authorityPosition: 0 }])
    expect(kept.map(v => JSON.stringify(v))).toEqual([JSON.stringify(state)])
    expect(JSON.stringify(fold.getTopicState('a'))).toBe(JSON.stringify(state))
  })

  it('takes an author\'s id, and nothing else', () => {
    expect(authorHeadKey(by)).toBe(by)
    for (const other of [by.repeat(61), by.toUpperCase(), by.slice(2), '']) expect(authorHeadKey(other), other.slice(0, 80)).toBeNull()
  })

  it('refuses a state whose author register is keyed by anything longer than an id', async () => {
    const fold = engine()
    await fold.fold([{ entry: first, authority, authorityPosition: 0 }])
    const state = fold.exportState()
    const byKey = { ...state, authorLastOps: [[by.repeat(61), first.id, 1] as const] }
    expect(() => engine().importState(byKey)).toThrow('FOLD_STATE_INVALID')
  })
})

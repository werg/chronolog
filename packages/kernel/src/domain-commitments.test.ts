import { describe, expect, it } from 'vitest'
import { bytesToHex, principalIdHexSync, principalIdSync } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { computeFactId, signFact, type SignedFact } from './codec.js'
import {
  authorHeadKey,
  DomainFoldEngine,
  type AuthorityOracle,
  type DomainProgram,
} from './domain-fold.js'

describe('the id of a key (docs/ENTRY_FORMAT.md §4)', () => {
  it('is what other code computes from the same bytes', () => {
    const key = new Uint8Array(1952).fill(1)
    const expected = 'd62b7134cb87a07df894b728ab10d07988b6c996b5cb8b7ac4ef2caaf8143971'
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
    expect(restored.computeStateRoot()).toBe(fold.computeStateRoot())
    for (const engine of [fold, restored]) engine.rebind('a', '8'.repeat(64), { n: 5 })
    expect([fold.getTopicState('a'), restored.getTopicState('a')]).toEqual([{ n: 5 }, { n: 5 }])
    expect(restored.computeStateRoot()).toBe(fold.computeStateRoot())
  })
})

describe('the author register is keyed by principal id', () => {
  const seed = new Uint8Array(32).fill(11)
  const author = mldsa65PublicKeyFromSeedSync(seed)
  const authorHex = bytesToHex(author)
  const principal = principalIdHexSync(author)
  const authority: AuthorityOracle = { can: () => true, isSealed: () => false, fuelBudget: () => ({ mode: 'metered', max: 10_000 }) }
  const fact = (time: number, topic: string): SignedFact => signFact({
    v: 1, author, authorTime: time, label: 'public', target: { kind: 'log', logId: 'a'.repeat(64) },
    parts: [{ kind: 'command', topic, command: 'append', input: time }],
  }, seed)
  const seen: unknown[] = []
  const program: DomainProgram = {
    hash: '8'.repeat(64),
    reduce(state, _command, input, ctx) {
      const heads = ctx.foldHeads()
      seen.push({ principal: ctx.authorHex, previous: heads.authors.get(ctx.authorHex)?.opId ?? null })
      return { state: [...(state as unknown[]), input] }
    },
  }
  const engine = () => {
    const fold = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['a', 'b'], logId: 'a'.repeat(64) })
    fold.registerProgram(program)
    for (const topic of ['a', 'b']) fold.bindInitial(topic, program.hash, [])
    return fold
  }
  const first = fact(1, 'a')
  const second = fact(2, 'b')

  it('keeps one head per principal through commit, export, import and clone', async () => {
    seen.length = 0
    const fold = engine()
    await fold.fold([first, second].map(fact => ({ fact, authority, authorityPosition: 0, timeMs: 0 })))
    expect(seen).toEqual([{ principal, previous: null }, { principal, previous: computeFactId(first) }])
    const state = fold.exportState()
    expect(state.authorLastOps).toEqual([[principal, computeFactId(second), 2]])
    const restored = engine()
    restored.importState(state)
    for (const copy of [fold, restored, fold.clone()]) {
      const heads = copy.foldHeads()
      expect([...heads.authors.keys()]).toEqual([principal])
      expect(heads.authors.get(principal)).toEqual({ opId: computeFactId(second), authorTimestampMs: 2 })
    }
  })

  it('hands a program its state with every key the state has', async () => {
    const kept: unknown[] = [], state = JSON.parse('{"__proto__":"owner","constructor":1}') as Record<string, unknown>
    const fold = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['a'], logId: 'a'.repeat(64) })
    fold.registerProgram({ hash: '8'.repeat(64), reduce(state) { kept.push(state); return { state } } })
    fold.bindInitial('a', '8'.repeat(64), state)
    await fold.fold([{ fact: first, authority, authorityPosition: 0, timeMs: 0 }])
    expect(kept.map(v => JSON.stringify(v))).toEqual([JSON.stringify(state)])
    expect(JSON.stringify(fold.getTopicState('a'))).toBe(JSON.stringify(state))
  })

  it('looks an author up by the id of their key, and by nothing else', () => {
    expect(authorHeadKey(principal)).toBe(principal)
    expect(authorHeadKey(authorHex)).toBeNull()
    expect(authorHeadKey(principal.toUpperCase())).toBeNull()
    expect(authorHeadKey(principal.slice(2))).toBeNull()
    expect(authorHeadKey('')).toBeNull()
  })

  it('refuses a state whose author register is keyed by public key', async () => {
    const fold = engine()
    await fold.fold([{ fact: first, authority, authorityPosition: 0, timeMs: 0 }])
    const state = fold.exportState()
    const byKey = { ...state, authorLastOps: [[authorHex, computeFactId(first), 1] as const] }
    expect(() => engine().importState(byKey)).toThrow('FOLD_STATE_INVALID')
  })
})

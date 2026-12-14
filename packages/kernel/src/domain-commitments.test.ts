import { describe, expect, it } from 'vitest'
import { bytesToHex, principalIdHexSync, principalIdSync } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { computeFactId, signFact, type SignedFact } from './codec.js'
import {
  authorHeadKey,
  computeDomainStateRoot,
  DomainFoldEngine,
  encodeDomainHeader,
  type AuthorityOracle,
  type DomainHeader,
  type DomainProgram,
} from './domain-fold.js'

const digest = (byte: number) => new Uint8Array(32).fill(byte)

describe('principal ids and domain headers (chronolog-ledger spec 00 §2.2, spec 02 §2.3)', () => {
  it('principalId matches the ledger golden vector GV-01', () => {
    const key = new Uint8Array(1952).fill(1)
    const expected = 'e9a056b9ebe414217f5cbff8f32bb0ef0ac2fbeb152143976fc028c8f6b636f8'
    expect(bytesToHex(principalIdSync(key))).toBe(expected)
    expect(principalIdHexSync(key)).toBe(expected)
  })

  it('encodes the nine-slot header and frames its root; a change to one domain leaves another root alone', () => {
    const a: DomainHeader = {
      logId: digest(0), domainId: 'app', paramsRoot: null, topicsRoot: digest(2), prefixBindingsRoot: digest(3),
      headsRoot: digest(4), sealsRoot: null, requestRoot: null, receiptsRoot: null,
    }
    const b: DomainHeader = { ...a, domainId: 'other', topicsRoot: digest(2) }
    const before = computeDomainStateRoot(b)
    const bstr = (byte: string) => '5820' + byte.repeat(32)
    // Hand-framed: array(9), bstr(32), text "app", null, three bstr(32), three nulls.
    expect(bytesToHex(encodeDomainHeader(a))).toBe('89' + bstr('00') + '63617070f6' + bstr('02') + bstr('03') + bstr('04') + 'f6f6f6')
    const root = computeDomainStateRoot(a)
    expect(bytesToHex(root)).toBe('fdefdbb26bd9586998646820b1f03aba7eb4b6a4b74b78f837687bf8abd677a5')
    expect(bytesToHex(computeDomainStateRoot({ ...a, sealsRoot: digest(5), requestRoot: digest(6), receiptsRoot: digest(7) })))
      .toBe('c99c210d568888b9cc95970c4c9deb83f2ebf8e378b13970396953a169eaa6fc')
    a.topicsRoot!.fill(9)
    expect(computeDomainStateRoot(a)).not.toEqual(root)
    expect(computeDomainStateRoot(b)).toEqual(before)
  })

  it('refuses a header with a short log id, a root that is not 32 bytes, or an empty domain id', () => {
    const ok: DomainHeader = {
      logId: digest(0), domainId: 'app', paramsRoot: null, topicsRoot: null, prefixBindingsRoot: null,
      headsRoot: null, sealsRoot: null, requestRoot: null, receiptsRoot: null,
    }
    expect(() => encodeDomainHeader(ok)).not.toThrow()
    expect(() => encodeDomainHeader({ ...ok, logId: new Uint8Array(31) })).toThrow('DOMAIN_HEADER_INVALID:logId')
    expect(() => encodeDomainHeader({ ...ok, headsRoot: new Uint8Array(0) })).toThrow('DOMAIN_HEADER_INVALID:headsRoot')
    expect(() => encodeDomainHeader({ ...ok, receiptsRoot: new Uint8Array(33) })).toThrow('DOMAIN_HEADER_INVALID:receiptsRoot')
    expect(() => encodeDomainHeader({ ...ok, domainId: '' })).toThrow('DOMAIN_HEADER_INVALID:domainId')
  })
})

describe('the author register is keyed by principal id', () => {
  const seed = digest(11)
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
      seen.push({ principal: ctx.authorPrincipalIdHex, previous: heads.authors.get(ctx.authorPrincipalIdHex)?.opId ?? null })
      return { state: [...(state as unknown[]), input] }
    },
  }
  const engine = () => {
    const fold = new DomainFoldEngine({ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['a', 'b'], logId: 'a'.repeat(64) })
    fold.registerProgram(program)
    for (const topic of ['a', 'b']) fold.bindInitial(topic, program.hash, [])
    return fold
  }
  const first = fact(1, 'a')
  const second = fact(2, 'b')

  it('keeps one head per principal through commit, export, import, clone and fork', async () => {
    seen.length = 0
    const fold = engine()
    await fold.applyBatch({ facts: [first, second], authorityPosition: 0, authority, statementTimeMs: 0, isSettled: true, height: 1 })
    expect(seen).toEqual([{ principal, previous: null }, { principal, previous: computeFactId(first) }])
    const state = fold.exportState()
    expect(state.authorLastOps).toEqual([[principal, computeFactId(second), 2]])
    const restored = engine()
    restored.importState(state)
    const fork = fold.fork({ parentLogId: 'a'.repeat(64), lifetime: 'in-memory', scope: 'log', baseCut: 'current', following: 'none' })
    for (const copy of [fold, restored, fold.clone(), fork.engine]) {
      const heads = copy.foldHeads()
      expect([...heads.authors.keys()]).toEqual([principal])
      expect(heads.authors.get(authorHeadKey(authorHex)!)).toEqual({ opId: computeFactId(second), authorTimestampMs: 2 })
    }
  })

  it('looks an author up by public key or by principal id, and nothing else', () => {
    expect(authorHeadKey(authorHex)).toBe(principal)
    expect(authorHeadKey(principal)).toBe(principal)
    expect(authorHeadKey(authorHex.toUpperCase())).toBeNull()
    expect(authorHeadKey(authorHex.slice(2))).toBeNull()
    expect(authorHeadKey('')).toBeNull()
  })

  it('refuses a state whose author register is keyed by public key', async () => {
    const fold = engine()
    await fold.applyBatch({ facts: [first], authorityPosition: 0, authority, statementTimeMs: 0, isSettled: true, height: 1 })
    const state = fold.exportState()
    const legacy = { ...state, authorLastOps: [[authorHex, computeFactId(first), 1] as const] }
    expect(() => engine().importState(legacy)).toThrow('FOLD_STATE_INVALID')
  })
})

import { readFile } from 'node:fs/promises'
import { encodeUnsignedFactPayload, signFact, type FactTarget, type SignedFact } from '@chronolog/kernel'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/protocol'
import { sha256Sync } from '@chronolog/canonical'
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import type { PageSequenceProgram } from '../../materializer/src/page-sequence-proof.js'
import { replayPageSequence } from '../../materializer/src/page-sequence-replay.js'
import { referencePageSequence, RefRefusal, type RefProgram, type RefValue } from './page-sequence-reference.js'

/**
 * The page core against an independent reference (`page-sequence-reference.ts`): the replay module
 * (`page-replay.wasm`, the guests' own code) and the TypeScript reference must state the same
 * coverage and output, or refuse with the same code, for generated signed facts: retries, removals,
 * prototype-like keys, invalid commands, outsiders, family targets, overflow, missing fields and
 * forged, foreign or duplicated facts. The seed is fixed; a failure prints it and the first case.
 */
const SEED = 420_091
const SOURCE = 'ab'.repeat(32)
const OTHER = 'cd'.repeat(32)
const LABEL = 'public'
const seeds = [1, 2, 3].map(n => new Uint8Array(32).fill(n))
const keys = seeds.map(s => mldsa65PublicKeyFromSeedSync(s))
const authorHash = keys.map(k => [...sha256Sync(k)].map(b => b.toString(16).padStart(2, '0')).join(''))

const T = { op: 'literal', value: true } as const
const field = (...path: string[]) => ({ op: 'field', path }) as const
const PROGRAMS: readonly RefProgram[] = [
  { profile: { kind: 'records', topic: 'records' }, filter: T, output: { kind: 'snapshot' } },
  { profile: { kind: 'records', topic: 'records' }, filter: T, output: { kind: 'sum', value: field('value', 'amount') } },
  { profile: { kind: 'records', topic: 'records' }, filter: T, output: { kind: 'sum', value: field('value', 'amount') },
    result: { op: 'le', left: { op: 'literal', value: 30 }, right: field('value') } },
  { profile: { kind: 'records', topic: 'records' }, filter: { op: 'and', args: [{ op: 'exists', path: ['value', 'amount'] }, { op: 'lt', left: field('value', 'amount'), right: { op: 'literal', value: 10 } }] }, output: { kind: 'count' } },
  { profile: { kind: 'signed-updates' }, filter: { op: 'eq', left: field('topic'), right: { op: 'literal', value: 'ballots' } }, output: { kind: 'tally', key: field('input', 'choice') } },
  { profile: { kind: 'signed-updates' }, authors: [...authorHash.slice(0, 2)].sort(), filter: { op: 'eq', left: field('command'), right: { op: 'literal', value: 'vote' } },
    distinct: field('author'), output: { kind: 'tally', key: field('input', 'choice') } },
  { profile: { kind: 'signed-updates' }, filter: { op: 'eq', left: field('command'), right: { op: 'literal', value: 'vote' } }, output: { kind: 'sum', value: field('input', 'amount') } },
  { profile: { kind: 'signed-updates' }, filter: { op: 'eq', left: field('topic'), right: { op: 'literal', value: 'ballots' } }, output: { kind: 'sum', value: field('input', 'amount') } },
  { profile: { kind: 'signed-updates' }, filter: T, output: { kind: 'last', value: field('command') } },
  { profile: { kind: 'signed-updates' }, filter: T, output: { kind: 'max', value: { op: 'add', left: field('time'), right: field('part') } } },
  // A filter that is no boolean: refused when a row reaches it
  { profile: { kind: 'records', topic: 'records' }, filter: field('value', 'amount'), output: { kind: 'count' } },
  { profile: { kind: 'signed-updates' }, filter: { op: 'contains', text: field('command'), part: { op: 'literal', value: 'o' } }, output: { kind: 'all' } },
]

interface Action { author: number; time: number; command: 'put' | 'remove' | 'vote' | 'note'; key: string; amount: number; handle: number; invalid: boolean; family: boolean }
type Fault = 'none' | 'signature' | 'source' | 'family' | 'label' | 'duplicate'
interface Case { actions: Action[]; program: number; fault: Fault }

function sign(a: Action, i: number, fault: Fault, last: boolean): SignedFact {
  const forged = last && (fault === 'source' || fault === 'family')
  const target: FactTarget = a.family || (forged && fault === 'family')
    ? { kind: 'family', rootLogId: forged ? OTHER : SOURCE } : { kind: 'log', logId: forged ? OTHER : SOURCE }
  const topic = a.command === 'put' || a.command === 'remove' ? 'records' : 'ballots'
  const input = a.command === 'put' ? { key: a.invalid ? 'bad key' : a.key, value: a.invalid ? { amount: a.amount, nested: { x: 1 } } : { amount: a.amount } }
    : a.command === 'remove' ? { key: a.key }
      : a.command === 'vote' ? { choice: a.key, amount: a.amount } : { choice: a.key }
  const fact = signFact({ v: 1, author: keys[a.author]!, authorTime: a.time, target, label: last && fault === 'label' ? 'default' : LABEL,
    ...(a.handle > 0 ? { commandId: `h-${a.handle}` } : {}), nonce: new Uint8Array(16).fill(i % 256),
    parts: [{ kind: 'command', topic, command: a.command, input }] }, seeds[a.author]!)
  if (!(last && fault === 'signature')) return fact
  const signature = Uint8Array.from(fact.signature)
  signature[11]! ^= 1
  return { ...fact, signature }
}

let cases = 0
const refused = new Set<string>()
async function check(c: Case): Promise<void> {
  const facts = c.actions.map((a, i) => sign(a, i, c.fault, i === c.actions.length - 1))
  if (c.fault === 'duplicate' && facts.length > 0) facts.push(facts[0]!)
  const program = PROGRAMS[c.program]!
  const salt = program.output.kind === 'snapshot' ? new Uint8Array(32).fill(91) : undefined
  let expected: { refused: string } | { coverage: string[]; output: RefValue }
  try { expected = referencePageSequence({ source: SOURCE, label: LABEL, program, facts, ...(salt ? { snapshotSalt: salt } : {}) }) } catch (error) {
    if (!(error instanceof RefRefusal)) throw error
    expected = { refused: error.code }
  }
  let actual: typeof expected
  try {
    const p = await replayPageSequence({ source: SOURCE, label: LABEL, program: program as unknown as PageSequenceProgram,
      facts: facts.map(f => ({ payload: encodeUnsignedFactPayload(f), signature: f.signature })), ...(salt ? { snapshotSalt: salt } : {}) })
    actual = { coverage: [...p.coverage], output: p.output as RefValue }
  } catch (error) {
    const m = /^PAGE_SEQUENCE_REPLAY_REFUSED:(.+)$/u.exec(String((error as Error).message))
    if (m === null) throw error
    actual = { refused: m[1]! }
  }
  if (JSON.stringify(sortKeys(actual)) !== JSON.stringify(sortKeys(expected))) {
    throw new Error(`page core and reference differ (seed ${SEED}, case ${cases}): ${JSON.stringify(c)}\n core: ${JSON.stringify(actual)}\n reference: ${JSON.stringify(expected)}`)
  }
  if ('refused' in expected) refused.add(expected.refused)
  cases++
}
const sortKeys = (v: unknown): unknown => Array.isArray(v) ? v.map(sortKeys)
  : v !== null && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map(k => [k, sortKeys((v as Record<string, unknown>)[k])])) : v

const act = (over: Partial<Action> = {}): Action => ({ author: 0, time: 1, command: 'put', key: 'a', amount: 5, handle: 0, invalid: false, family: false, ...over })

describe('page core against the independent reference', () => {
  it('states the same coverage and output, or the same refusal, for generated signed facts', { timeout: 600_000 }, async () => {
    // Fixed cases first: every refusal the generator can reach, and the edges
    await check({ actions: [], program: 1, fault: 'none' })
    await check({ actions: [act({ key: '__proto__', amount: 19 }), act({ key: 'constructor', time: 2, handle: 1, amount: 5 })], program: 0, fault: 'none' })
    await check({ actions: [act({ invalid: true, handle: 1 }), act({ time: 2, handle: 1, amount: 9 })], program: 1, fault: 'none' })
    await check({ actions: [act({ amount: 19 }), act({ command: 'remove', time: 2, handle: 1 })], program: 2, fault: 'none' })
    await check({ actions: [act({ family: true }), act({ author: 2, time: 0 })], program: 0, fault: 'none' })
    await check({ actions: [act({ command: 'vote', amount: 2 ** 52 }), act({ command: 'vote', time: 2, amount: 2 ** 52 })], program: 6, fault: 'none' })
    await check({ actions: [act({ command: 'vote' }), act({ command: 'note', time: 2 })], program: 7, fault: 'none' })
    await check({ actions: [act()], program: 10, fault: 'none' })
    for (const fault of ['signature', 'source', 'family', 'label', 'duplicate'] as const) await check({ actions: [act(), act({ author: 1, time: 2 })], program: 4, fault })
    await check({ actions: Array.from({ length: 40 }, (_, i) => act({ time: i, handle: i + 1, key: `r_${i}`, amount: i })), program: 0, fault: 'none' })
    await fc.assert(fc.asyncProperty(fc.record({
      actions: fc.array(fc.record({
        author: fc.integer({ min: 0, max: 2 }), time: fc.integer({ min: 0, max: 5 }),
        command: fc.constantFrom('put', 'remove', 'vote', 'note'), key: fc.constantFrom('a', 'b', '__proto__', 'constructor'),
        amount: fc.oneof(fc.integer({ min: -100, max: 100 }), fc.constant(2 ** 52)), handle: fc.integer({ min: 0, max: 3 }),
        invalid: fc.boolean(), family: fc.boolean(),
      }), { maxLength: 10 }),
      program: fc.integer({ min: 0, max: PROGRAMS.length - 1 }),
      fault: fc.constantFrom<Fault>('none', 'none', 'none', 'none', 'signature', 'source', 'family', 'label', 'duplicate'),
    }), check), { numRuns: 48, seed: SEED, endOnFailure: true })
    expect(cases).toBeGreaterThanOrEqual(45)
    for (const code of ['invalid_signature', 'source_mismatch', 'label_mismatch', 'duplicate_fact', 'field_missing', 'integer_overflow', 'boolean_required']) {
      expect(refused, `refusal ${code} exercised`).toContain(code)
    }
  })

  it('the reference shares no code with the page core or the replay module', async () => {
    const source = await readFile(new URL('./page-sequence-reference.ts', import.meta.url), 'utf8')
    const imports = [...source.matchAll(/^import[^'"]*['"]([^'"]+)['"]/gmu)].map(m => m[1])
    expect(imports.length).toBeGreaterThan(0)
    for (const specifier of imports) expect(['@chronolog/canonical', '@chronolog/kernel']).toContain(specifier)
    expect(source).not.toMatch(/\bimport\s*\(/u)
  })
})

import { readFile, writeFile } from 'node:fs/promises'
import { decodeKernelCbor, encodeKernelCbor, encodeUnsignedFactPayload, importedFactOf, signFact, signFactBatch, type FactTarget, type SignedFact } from '@chronolog/kernel'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/protocol'
import { base64ToBytes, bytesToHex, hexToBytes, sha256Sync } from '@chronolog/canonical'
import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import type { PageSequenceProgram } from '../../materializer/src/page-sequence-proof.js'
import { replayPageSequence } from '../../materializer/src/page-sequence-replay.js'
import { genesisLogId } from '../../peer-session/src/datalog-authority.js'
import { referencePageSequence, RefRefusal, type RefProgram, type RefValue } from './page-sequence-reference.js'

/**
 * The page core against an independent reference (`page-sequence-reference.ts`): the replay module
 * (`page-replay.wasm`, the guests' own code) and the TypeScript reference must state the same
 * coverage and output, or refuse with the same code, for generated signed facts: retries, removals,
 * prototype-like keys, invalid commands, outsiders, family targets, overflow, missing fields and
 * forged, foreign or duplicated facts; and family commands imported from another log of the family
 * (docs/FORKS.md): merged back, imported twice, by an importer the program does not take, into a
 * root and a copy, with or without the genesis node, and every refused import. The seed is fixed; a failure prints it and the first case.
 *
 * The import cases are also committed as vectors (`proofs/sequence/page/core/tests/fixtures/
 * page-imports.json`, rewritten with `CHRONOLOG_UPDATE_PAGE_IMPORT_VECTORS=1`): the reference must
 * state them here, and the page core's own tests check the core against them.
 */
const SEED = 420_091
const OTHER = 'cd'.repeat(32)
/** A copy of the family no case observes: the home of commands imported from elsewhere. */
const SIBLING = 'ef'.repeat(32)
const LABEL = 'public'
const seeds = [1, 2, 3].map(n => new Uint8Array(32).fill(n))
const keys = seeds.map(s => mldsa65PublicKeyFromSeedSync(s))
const authorHash = keys.map(k => [...sha256Sync(k)].map(b => b.toString(16).padStart(2, '0')).join(''))

/** The observed log: a family root or a copy. */
type Page = 'root' | 'copy'
const rootBody = { v: 1, nonce: 'page-sequence-root', createdAtMs: 1 }
const ROOT = genesisLogId(rootBody)
const copyBody = { v: 1, nonce: 'page-sequence-copy', createdAtMs: 1, origin: { parentLogId: ROOT, familyRootLogId: ROOT } }
const bodies: Record<Page, Record<string, unknown>> = { root: rootBody, copy: copyBody }
const PAGES = Object.fromEntries(Object.entries(bodies).map(([page, body]) => {
  const logId = genesisLogId(body)
  return [page, { logId, genesis: encodeKernelCbor({ ...body, logId }) }]
})) as Record<Page, { logId: string; genesis: Uint8Array }>
/** How a page writes a family command (`familyTarget`). */
const homeTarget = (page: Page): FactTarget => page === 'root' ? { kind: 'family', rootLogId: ROOT } : { kind: 'family', rootLogId: ROOT, logId: PAGES[page].logId }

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
  // 12: imports count only by the first key, whoever wrote the command
  { profile: { kind: 'signed-updates' }, importers: [authorHash[0]!], filter: T, output: { kind: 'count' } },
  // 13: imported rows per importer
  { profile: { kind: 'signed-updates' }, filter: { op: 'exists', path: ['imported'] }, output: { kind: 'tally', key: field('imported', 'importer') } },
  // 14: the original author times of what was imported
  { profile: { kind: 'signed-updates' }, filter: { op: 'exists', path: ['imported'] }, output: { kind: 'sum', value: field('imported', 'time') } },
]

/**
 * One fact of a case. `imported`: an import by `importer` of the command (written in another log of
 * the family: the sibling copy when `away`, else the root's copy or the copy's root); `again` with
 * `imported`: an import of the previous family command (imported or taken as itself), without: the
 * previous imported command taken as itself.
 */
interface Action {
  author: number; time: number; command: 'put' | 'remove' | 'vote' | 'note'; key: string; amount: number; handle: number; invalid: boolean; family: boolean
  imported: boolean; importer: number; away: boolean; again: boolean
}
type Fault = 'none' | 'signature' | 'source' | 'family' | 'label' | 'duplicate' | 'inner' | 'own' | 'target' | 'early' | 'home'
/** `batched`: each author's own commands (`own`), or the commands imported (`inner`), signed as one batch (`signFactBatch`). */
interface Case { actions: Action[]; program: number; fault: Fault; page: Page; genesis: boolean; batched?: 'own' | 'inner' | undefined }
const IMPORT_FAULTS: readonly Fault[] = ['inner', 'own', 'target', 'early']

function commandOf(a: Action): { kind: 'command'; topic: string; command: string; input: unknown } {
  const topic = a.command === 'put' || a.command === 'remove' ? 'records' : 'ballots'
  const input = a.command === 'put' ? { key: a.invalid ? 'bad key' : a.key, value: a.invalid ? { amount: a.amount, nested: { x: 1 } } : { amount: a.amount } }
    : a.command === 'remove' ? { key: a.key }
      : a.command === 'vote' ? { choice: a.key, amount: a.amount } : { choice: a.key }
  return { kind: 'command', topic, command: a.command, input }
}
const corrupt = (fact: SignedFact): SignedFact => {
  const signature = Uint8Array.from(fact.signature)
  signature[11]! ^= 1
  return { ...fact, signature }
}

// Signatures are hedged: one payload is signed once, so a command imported twice is one signed fact
const signed = new Map<string, SignedFact>()
function sign(fact: Omit<SignedFact, 'signature'>, by: number): SignedFact {
  const payload = bytesToHex(encodeUnsignedFactPayload(fact))
  let s = signed.get(payload)
  if (s === undefined) signed.set(payload, s = signFact(fact, seeds[by]!))
  return s
}
const familyCommand = (a: Action, target: FactTarget, authorTime: number): SignedFact =>
  sign({ v: 1, author: keys[a.author]!, authorTime, target, label: LABEL, ...(a.handle > 0 ? { commandId: `h-${a.handle}` } : {}),
    nonce: new Uint8Array(16).fill(200), parts: [commandOf(a)] }, a.author)

function build(c: Case): SignedFact[] {
  const source = PAGES[c.page].logId
  let previous: SignedFact | null = null
  const facts = c.actions.map((a, i) => {
    const fault = i === c.actions.length - 1 ? c.fault : 'none'
    const importing = (a.imported || IMPORT_FAULTS.includes(fault)) && !['source', 'family', 'label', 'home'].includes(fault)
    if (importing) {
      const target: FactTarget = fault === 'own' ? homeTarget(c.page)
        : fault === 'target' ? { kind: 'family', rootLogId: OTHER, logId: SIBLING }
          : a.away ? { kind: 'family', rootLogId: ROOT, logId: SIBLING }
            : c.page === 'root' ? homeTarget('copy') : { kind: 'family', rootLogId: ROOT }
      // Written after the import's own time, so its place there decides the order
      const inner = a.again && previous !== null ? previous : familyCommand(a, target, fault === 'early' ? 0 : a.time + 2)
      previous = inner
      const fact = sign({ v: 1, author: keys[a.importer]!, authorTime: a.time, target: { kind: 'log', logId: source }, label: 'public',
        nonce: new Uint8Array(16).fill(i % 256), parts: [{ kind: 'import', fact: inner }] }, a.importer)
      return fact
    }
    if (a.again && previous !== null) return previous
    const target: FactTarget = fault === 'source' ? { kind: 'log', logId: OTHER } : fault === 'family' ? { kind: 'family', rootLogId: OTHER }
      : fault === 'home' ? { kind: 'family', rootLogId: ROOT, logId: SIBLING }
        : !a.family ? { kind: 'log', logId: source } : homeTarget(c.page)
    const fact = sign({ v: 1, author: keys[a.author]!, authorTime: a.time, target, label: fault === 'label' ? 'default' : LABEL,
      ...(a.handle > 0 ? { commandId: `h-${a.handle}` } : {}), nonce: new Uint8Array(16).fill(i % 256), parts: [commandOf(a)] }, a.author)
    // A family command written here: a later import of it is one of this log's own commands
    if (target.kind === 'family' && fault === 'none') previous = fact
    return fact
  })
  if (c.batched !== undefined) batch(facts, c.batched)
  const last = facts.at(-1)
  const inner = last === undefined ? null : importedFactOf(last)
  if (c.fault === 'inner' && inner !== null) {
    const { signature: _, ...outer } = last!
    facts[facts.length - 1] = sign({ ...outer, parts: [{ kind: 'import', fact: corrupt(inner) }] }, keys.findIndex(k => bytesToHex(k) === bytesToHex(outer.author)))
  }
  if (c.fault === 'signature' && facts.length > 0) facts[facts.length - 1] = corrupt(facts[facts.length - 1]!)
  if (c.fault === 'duplicate' && facts.length > 0) facts.push(facts[0]!)
  return facts
}

/** Re-sign each author's own commands, or the imported commands, as one batch per author (in place). */
const batches = new Map<string, SignedFact[]>()
function batch(facts: SignedFact[], which: 'own' | 'inner'): void {
  const unsigned = ({ signature: _, ...f }: SignedFact) => f
  const groups = new Map<number, Map<string, SignedFact>>()
  for (const f of facts) {
    const inner = importedFactOf(f)
    const target = which === 'own' ? (inner === null ? f : null) : inner
    if (target === null) continue
    const by = keys.findIndex(k => bytesToHex(k) === bytesToHex(target.author))
    const group = groups.get(by) ?? new Map<string, SignedFact>()
    groups.set(by, group.set(bytesToHex(encodeUnsignedFactPayload(target)), target))
  }
  const resigned = new Map<string, SignedFact>()
  for (const [by, group] of groups) {
    // Signed once, as `sign` signs a payload once: a case builds the same facts each time
    const key = [...group.keys()].join()
    let batch = batches.get(key)
    if (batch === undefined) batches.set(key, batch = signFactBatch([...group.values()].map(unsigned), seeds[by]!))
    ;[...group.keys()].forEach((payload, i) => resigned.set(payload, batch[i]!))
  }
  const of = (f: SignedFact) => resigned.get(bytesToHex(encodeUnsignedFactPayload(f)))
  facts.forEach((f, i) => {
    const inner = importedFactOf(f)
    if (which === 'own' && inner === null) facts[i] = of(f) ?? f
    else if (which === 'inner' && inner !== null) {
      const importer = keys.findIndex(k => bytesToHex(k) === bytesToHex(f.author))
      facts[i] = sign({ ...unsigned(f), parts: [{ kind: 'import', fact: of(inner)! }] }, importer)
    }
  })
}

type Statement = { refused: string } | { coverage: string[]; output: RefValue }
const saltOf = (program: RefProgram) => program.output.kind === 'snapshot' ? new Uint8Array(32).fill(91) : undefined
function reference(c: Case, facts: readonly SignedFact[]): Statement {
  const program = PROGRAMS[c.program]!
  const salt = saltOf(program)
  try {
    return referencePageSequence({ source: PAGES[c.page].logId, label: LABEL, program, facts,
      ...(salt ? { snapshotSalt: salt } : {}), ...(c.genesis ? { genesis: PAGES[c.page].genesis } : {}) })
  } catch (error) {
    if (!(error instanceof RefRefusal)) throw error
    return { refused: error.code }
  }
}

let cases = 0
const refused = new Set<string>()
async function check(c: Case): Promise<void> {
  const facts = build(c)
  const program = PROGRAMS[c.program]!
  const salt = saltOf(program)
  const expected = reference(c, facts)
  let actual: Statement
  try {
    const p = await replayPageSequence({ source: PAGES[c.page].logId, label: LABEL, program: program as unknown as PageSequenceProgram,
      facts: facts.map(f => ({ payload: encodeUnsignedFactPayload(f), signature: f.signature })), ...(salt ? { snapshotSalt: salt } : {}),
      ...(c.genesis ? { genesis: PAGES[c.page].genesis } : {}) })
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

const act = (over: Partial<Action> = {}): Action => ({ author: 0, time: 1, command: 'put', key: 'a', amount: 5, handle: 0, invalid: false, family: false,
  imported: false, importer: 0, away: false, again: false, ...over })
const at = (actions: Action[], program: number, over: Partial<Case> = {}): Case => ({ actions, program, fault: 'none', page: 'root', genesis: true, ...over })
const vote = (over: Partial<Action> = {}) => act({ command: 'vote', ...over })

/**
 * Imports with their outcomes as the log folds them (log-session-foreign.ts, `DomainFoldEngine`):
 * the reference must state these, and the committed vectors carry them to the page core's tests.
 */
const IMPORT_CASES: readonly { readonly name: string; readonly c: Case; readonly output?: RefValue; readonly refused?: string }[] = [
  // A copy's command merged back into the root counts, at the import's place, as its author's
  { name: 'merged back', c: at([vote({ key: 'yes' }), vote({ author: 1, key: 'no', time: 2, imported: true })], 4), output: { yes: 1, no: 1 } },
  { name: 'merged back, by importer', c: at([vote({ key: 'yes' }), vote({ author: 1, key: 'no', time: 2, imported: true })], 13), output: { [authorHash[0]!]: 1 } },
  { name: 'merged back, at its own time', c: at([vote({ author: 1, key: 'no', time: 4, imported: true })], 14), output: 6 },
  // It folds at the import's place: before this log's own later write of the record
  { name: 'merged back, at the import\'s place', c: at([act({ amount: 9, time: 2 }), act({ author: 1, amount: 7, time: 1, imported: true })], 1), output: 9 },
  // Imported twice (two importers): applied once
  { name: 'imported twice', c: at([vote({ author: 1, key: 'no', time: 2, imported: true }), vote({ time: 3, imported: true, importer: 1, again: true })], 4), output: { no: 1 } },
  { name: 'imported twice, records', c: at([act({ author: 1, amount: 7, time: 2, imported: true }), act({ command: 'remove', time: 3 }), act({ time: 4, imported: true, importer: 1, again: true })], 1), output: 0 },
  // An importer the program does not take changes nothing; a later import by one it takes applies
  { name: 'unlisted importer', c: at([vote({ author: 1, key: 'no', time: 2, imported: true, importer: 2 })], 5), output: {} },
  // An imported command is its author's: one the program does not take changes nothing, whoever imports it
  { name: 'unlisted author', c: at([vote({ author: 2, key: 'no', time: 2, imported: true })], 5), output: {} },
  { name: 'unlisted importer, then a listed one', c: at([vote({ author: 1, key: 'no', time: 2, imported: true, importer: 2 }), vote({ time: 3, imported: true, again: true })], 5), output: { no: 1 } },
  { name: 'importers', c: at([vote({ author: 2 }), vote({ author: 1, time: 2, imported: true, importer: 1 }), vote({ author: 2, time: 3, imported: true, importer: 0, away: true })], 12), output: 2 },
  // A copy takes its own family commands and imports the root's
  { name: 'copy', c: at([vote({ key: 'own', family: true }), vote({ author: 1, key: 'parent', time: 2, imported: true })], 4, { page: 'copy' }), output: { own: 1, parent: 1 } },
  // Refused runs: no such fact enters the log
  { name: 'no genesis', c: at([vote({ author: 1, time: 2, imported: true })], 4, { genesis: false }), refused: 'genesis_required' },
  { name: 'no genesis, copy', c: at([vote({ family: true })], 4, { page: 'copy', genesis: false }), refused: 'genesis_required' },
  { name: 'own command', c: at([vote()], 4, { fault: 'own' }), refused: 'import_own' },
  { name: 'other family', c: at([vote()], 4, { fault: 'target' }), refused: 'import_target' },
  { name: 'before genesis', c: at([vote()], 4, { fault: 'early' }), refused: 'import_before_genesis' },
  { name: 'forged command', c: at([vote()], 4, { fault: 'inner' }), refused: 'invalid_signature' },
  { name: 'not its home', c: at([vote()], 4, { fault: 'home' }), refused: 'family_not_home' },
  { name: 'taken as itself outside its home', c: at([vote({ author: 1, time: 2, imported: true }), vote({ again: true })], 4), refused: 'family_not_home' },
  // A command this log holds as itself, then a hand-signed import of it: its own command, never applied again
  { name: 'held as itself, then imported', c: at([vote({ key: 'own', family: true }), vote({ time: 2, imported: true, importer: 1, again: true })], 4), refused: 'import_own' },
  { name: 'held as itself, then imported, copy', c: at([vote({ key: 'own', family: true }), vote({ time: 2, imported: true, importer: 1, again: true })], 4, { page: 'copy' }), refused: 'import_own' },
  // Batch-signed facts (one signature over a Merkle root of an author's facts): each verifies alone
  { name: 'batch-signed', c: at([vote({ key: 'yes' }), vote({ key: 'no', time: 2 }), vote({ key: 'yes', time: 3, handle: 1 }), vote({ author: 1, key: 'no', time: 4 })], 4, { batched: 'own' }), output: { yes: 2, no: 2 } },
  { name: 'batch-signed, family commands', c: at([vote({ key: 'own', family: true }), vote({ key: 'own', time: 2, family: true })], 4, { page: 'copy', batched: 'own' }), output: { own: 2 } },
  { name: 'batch-signed, imported', c: at([vote({ author: 1, key: 'no', time: 2, imported: true }), vote({ author: 1, key: 'yes', time: 3, imported: true, importer: 2 })], 4, { batched: 'inner' }), output: { yes: 1, no: 1 } },
  { name: 'batch-signed, a path changed', c: at([vote({ key: 'yes' }), vote({ key: 'no', time: 2 })], 4, { batched: 'own', fault: 'signature' }), refused: 'invalid_signature' },
  { name: 'batch-signed, an imported path changed', c: at([vote({ author: 1, key: 'no', time: 2, imported: true }), vote({ author: 1, key: 'yes', time: 3, imported: true })], 4, { batched: 'inner', fault: 'inner' }), refused: 'invalid_signature' },
]
const VECTORS = new URL('../../../proofs/sequence/page/core/tests/fixtures/page-imports.json', import.meta.url)

describe('page core against the independent reference', () => {
  it('states the same coverage and output, or the same refusal, for generated signed facts', { timeout: 600_000 }, async () => {
    // Fixed cases first: every refusal the generator can reach, and the edges
    await check(at([], 1))
    await check(at([act({ key: '__proto__', amount: 19 }), act({ key: 'constructor', time: 2, handle: 1, amount: 5 })], 0))
    await check(at([act({ invalid: true, handle: 1 }), act({ time: 2, handle: 1, amount: 9 })], 1))
    await check(at([act({ amount: 19 }), act({ command: 'remove', time: 2, handle: 1 })], 2))
    await check(at([act({ family: true }), act({ author: 2, time: 0 })], 0, { genesis: false }))
    await check(at([act({ command: 'vote', amount: 2 ** 52 }), act({ command: 'vote', time: 2, amount: 2 ** 52 })], 6))
    await check(at([act({ command: 'vote' }), act({ command: 'note', time: 2 })], 7))
    await check(at([act()], 10))
    for (const fault of ['signature', 'source', 'family', 'label', 'duplicate'] as const) await check(at([act(), act({ author: 1, time: 2 })], 4, { fault }))
    await check(at(Array.from({ length: 40 }, (_, i) => act({ time: i, handle: i + 1, key: `r_${i}`, amount: i })), 0))
    for (const { c } of IMPORT_CASES) await check(c)
    await fc.assert(fc.asyncProperty(fc.record({
      actions: fc.array(fc.record({
        author: fc.integer({ min: 0, max: 2 }), time: fc.integer({ min: 0, max: 5 }),
        command: fc.constantFrom('put', 'remove', 'vote', 'note'), key: fc.constantFrom('a', 'b', '__proto__', 'constructor'),
        amount: fc.oneof(fc.integer({ min: -100, max: 100 }), fc.constant(2 ** 52)), handle: fc.integer({ min: 0, max: 3 }),
        invalid: fc.boolean(), family: fc.boolean(),
        imported: fc.boolean(), importer: fc.integer({ min: 0, max: 2 }), away: fc.boolean(), again: fc.constantFrom(false, false, false, true),
      }), { maxLength: 10 }),
      program: fc.integer({ min: 0, max: PROGRAMS.length - 1 }),
      fault: fc.constantFrom<Fault>('none', 'none', 'none', 'none', 'none', 'none', 'signature', 'source', 'family', 'label', 'duplicate', 'inner', 'own', 'target', 'early', 'home'),
      page: fc.constantFrom<Page>('root', 'root', 'copy'),
      genesis: fc.constantFrom(true, true, true, true, true, false),
      batched: fc.constantFrom(undefined, undefined, 'own' as const, 'inner' as const),
      // A command taken as itself after its import is refused (family_not_home), as the fixed cases show
    }).map(c => ({ ...c, actions: c.actions.map(a => a.imported ? a : { ...a, again: false }) })), check), { numRuns: 96, seed: SEED, endOnFailure: true })
    expect(cases).toBeGreaterThanOrEqual(80)
    for (const code of ['invalid_signature', 'source_mismatch', 'label_mismatch', 'duplicate_fact', 'field_missing', 'integer_overflow', 'boolean_required',
      'genesis_required', 'import_own', 'import_target', 'import_before_genesis', 'family_not_home']) {
      expect(refused, `refusal ${code} exercised`).toContain(code)
    }
  })

  it('the reference folds imported family commands as the log does', () => {
    for (const { name, c, output, refused: code } of IMPORT_CASES) {
      const s = reference(c, build(c))
      if (code !== undefined) expect(s, name).toEqual({ refused: code })
      else {
        expect(s, name).toEqual({ coverage: expect.any(Array), output })
        // Every fact stays in coverage, whether or not it makes rows
        expect((s as { coverage: string[] }).coverage, name).toHaveLength(c.actions.length)
      }
    }
  })

  it('the committed import vectors are what the reference states', async () => {
    const pool = new Map<string, { payload: string; signature: string }>()
    const vectorOf = ({ name, c }: (typeof IMPORT_CASES)[number]) => {
      const facts = build(c).map(f => {
        const fact = { payload: bytesToHex(encodeUnsignedFactPayload(f)), signature: bytesToHex(f.signature) }
        const id = bytesToHex(sha256Sync(hexToBytes(fact.payload + fact.signature)))
        pool.set(id, fact)
        return id
      })
      return { name, source: PAGES[c.page].logId, label: LABEL, program: PROGRAMS[c.program], genesis: c.genesis ? bytesToHex(PAGES[c.page].genesis) : '', facts, expected: reference(c, build(c)) }
    }
    // A real page's genesis node (the proof fixture's): the core and the reference read it alike
    const source = JSON.parse(await readFile(new URL('../../../proofs/sequence/page/fixtures/page-source.json', import.meta.url), 'utf8')) as { genesis: string; logId: string }
    const node = { source: source.logId, genesis: bytesToHex(base64ToBytes(source.genesis)) }
    expect(referencePageSequence({ source: node.source, label: LABEL, program: PROGRAMS[4]!, facts: [], genesis: hexToBytes(node.genesis) })).toEqual({ coverage: [], output: {} })
    if (process.env.CHRONOLOG_UPDATE_PAGE_IMPORT_VECTORS === '1') {
      const vectors = IMPORT_CASES.map(vectorOf)
      const file = { note: 'Generated by packages/verify/src/page-sequence-differential.test.ts (CHRONOLOG_UPDATE_PAGE_IMPORT_VECTORS=1).', genesisNodes: [node], facts: Object.fromEntries(pool), cases: vectors }
      await writeFile(VECTORS, `${JSON.stringify(file, null, 1)}\n`)
    }
    const file = JSON.parse(await readFile(VECTORS, 'utf8')) as {
      genesisNodes: { source: string; genesis: string }[]
      facts: Record<string, { payload: string; signature: string }>
      cases: { name: string; source: string; label: string; program: RefProgram; genesis: string; facts: string[]; expected: Statement }[]
    }
    expect(file.genesisNodes).toEqual([node])
    expect(file.cases.map(v => v.name)).toEqual(IMPORT_CASES.map(c => c.name))
    for (const [i, v] of file.cases.entries()) {
      expect(v.program).toEqual(PROGRAMS[IMPORT_CASES[i]!.c.program])
      const facts = v.facts.map(id => {
        const f = file.facts[id]!
        return { ...(decodeKernelCbor(hexToBytes(f.payload)) as object), signature: hexToBytes(f.signature) } as SignedFact
      })
      let s: Statement
      try { s = referencePageSequence({ source: v.source, label: v.label, program: v.program, facts, ...(v.genesis === '' ? {} : { genesis: hexToBytes(v.genesis) }) }) } catch (error) {
        if (!(error instanceof RefRefusal)) throw error
        s = { refused: error.code }
      }
      expect(s, v.name).toEqual(v.expected)
      const { output, refused: code } = IMPORT_CASES[i]!
      expect(v.expected, v.name).toEqual(code !== undefined ? { refused: code } : { coverage: expect.any(Array), output })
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

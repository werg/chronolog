/**
 * `run-axioms` (docs/HIDDEN_CODE.md) against another reading of the same axioms, in TypeScript: for random inputs and outputs of a hidden run both say the same of random
 * axioms. The run is made of random values, as nothing here depends on what made it.
 */
import { readFileSync } from 'node:fs'
import { bytesToBase64, handOverRun, type RunField, PROCESS_RULES, runKey, runOutcome, sha256Sync, stateRun, utf8 } from '@chronolog/canonical'
import { runWasiProcessForProof, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import fc from 'fast-check'
import { expect, it, vi } from 'vitest'
import { type RunAxiom, runAxiomsArgs, runAxiomsInput, type RunPath } from '../../peer-session/src/run-axioms.js'
import { standInProof } from '../../peer-session/src/sealed-stand-in.js'

vi.mock('../../materializer/src/process-proof-verifier.js', async real => (await import('../../peer-session/src/sealed-stand-in.js')).standInVerifier(await real()))

const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
const program = casRef((await putBlobDag(cas, new Uint8Array(readFileSync(new URL('../../peer-session/wasm/run-axioms.wasm', import.meta.url))), 'public')).hash)
const salt = sha256Sync(utf8('salt'))

async function says(input: JsonValue, output: JsonValue, axioms: readonly RunAxiom[]): Promise<boolean> {
  const values = { rules: utf8(PROCESS_RULES), input: utf8(JSON.stringify(input)), stdout: utf8(JSON.stringify(output)), outcome: runOutcome('exit'), given: new Uint8Array() }, { leaves, run } = stateRun(salt, values)
  const open = Object.fromEntries(Object.entries(values).map(([field, bytes]) => [field, { key: runKey(salt, field as RunField), bytes }]))
  const shown = handOverRun(leaves, open), proof = standInProof(run)
  const { output: said } = await runWasiProcessForProof({
    cas, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 100_000_000, maxMemoryBytes: 32 * 65536 },
    inputs: { args: [...runAxiomsArgs(axioms)], timeMs: 0, intentId: 'x', stdinBase64: bytesToBase64(runAxiomsInput({ shown, proof })) }, context: {}, partition: 'public', salt, place: salt,
  })
  const { exitCode, stderr } = said as { exitCode: number; stderr: string }
  if (exitCode !== 0) expect(stderr).toBe('run-axioms:axiom')
  return exitCode === 0
}

/** The other reading. It throws where something isn't there or isn't a number. */
function holds([kind, ...of]: RunAxiom, values: Record<string, JsonValue>): boolean {
  const at = (path: RunPath): JsonValue[] => path.slice(1).reduce<JsonValue[]>((all, step) => all.flatMap(v => {
    if (typeof v !== 'object' || v === null) throw new Error('no such path')
    if (step === '*') return Object.values(v)
    if (Array.isArray(v) !== (typeof step === 'number') || !Object.hasOwn(v, step)) throw new Error('no such path')
    return [(v as Record<string | number, JsonValue>)[step]!]
  }), [values[path[0]]!])
  const only = (path: RunPath) => { const all = at(path); if (all.length !== 1) throw new Error('not one'); return all[0]! }
  const whole = (v: JsonValue) => { if (typeof v === 'number' || (typeof v === 'string' && /^(?:0|-?[1-9][0-9]*)$/u.test(v))) return BigInt(v); throw new Error('no whole number') }
  const eq = (a: JsonValue, b: JsonValue) => canonicalJson(a) === canonicalJson(b), sum = (paths: readonly RunPath[]) => paths.flatMap(at).map(whole).reduce((a, b) => a + b, 0n)
  switch (kind) {
    case 'same': return eq(only(of[0] as RunPath), only(of[1] as RunPath))
    case 'in': return at(of[0] as RunPath).every(v => (of[1] as JsonValue[]).some(l => eq(l, v)))
    case 'between': { const [min, max] = [of[1], of[2]] as (number | string | null)[]; return at(of[0] as RunPath).map(whole).every(n => (min === null || BigInt(min!) <= n) && (max === null || n <= BigInt(max!))) }
    case 'sum': { const [a, b] = [sum(of[0] as RunPath[]), sum(of[2] as RunPath[])]; return of[1] === '=' ? a === b : a <= b }
    case 'names': return at(of[0] as RunPath).every(v => typeof v === 'object' && v !== null && !Array.isArray(v) && Object.keys(v).every(k => (of[1] as string[]).includes(k)))
    case 'changes': {
      const [a, b] = [only(of[0] as RunPath), only(of[1] as RunPath)].map(v => { if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new Error('no object'); return Object.fromEntries(Object.entries(v).filter(([k]) => !(of[2] as string[]).includes(k))) })
      return eq(a!, b!)
    }
  }
}

const small = fc.oneof(fc.integer({ min: -3, max: 3 }), fc.constantFrom('0', '2', '-1', '02', 'a', '-0'), fc.boolean(), fc.constant(null)), name = fc.constantFrom('a', 'b', 'c')
const { json } = fc.letrec<{ json: JsonValue }>(tie => ({ json: fc.oneof({ maxDepth: 3, withCrossShrink: true }, small, fc.array(tie('json'), { maxLength: 3 }), fc.dictionary(name, tie('json'), { maxKeys: 3, noNullPrototype: true })) }))
const holder = fc.record({ a: json, b: fc.array(fc.integer({ min: -3, max: 3 }), { maxLength: 3 }), c: fc.dictionary(name, small, { maxKeys: 3, noNullPrototype: true }) }) as fc.Arbitrary<JsonValue>
const path = fc.tuple(fc.constantFrom('input', 'output'), fc.oneof(fc.constantFrom<(string | number)[]>(['b', '*'], ['c', '*'], ['c'], ['b'], []), fc.array(fc.oneof(name, fc.constantFrom('*', 0, 1)), { maxLength: 3 }))).map(([first, more]) => [first, ...more] as RunPath)
const limit = fc.oneof(fc.integer({ min: -3, max: 3 }), fc.constantFrom('-1', '2', null)), paths = fc.array(path, { maxLength: 2 }), names = fc.uniqueArray(name)
const axiom = fc.oneof(
  fc.tuple(fc.constant('same'), path, path), fc.tuple(fc.constant('in'), path, fc.array(small, { maxLength: 4 })), fc.tuple(fc.constant('between'), path, limit, limit),
  fc.tuple(fc.constant('sum'), paths, fc.constantFrom('=', '<='), paths), fc.tuple(fc.constant('names'), path, names), fc.tuple(fc.constant('changes'), path, path, names),
) as unknown as fc.Arbitrary<RunAxiom>

it('axioms hold for the program just where they hold for another reading of them', async () => {
  const seen = { yes: 0, no: 0 }
  let runs = 0
  await fc.assert(fc.asyncProperty(holder, fc.option(holder, { nil: undefined }), axiom, async (input, other, one) => {
    if (++runs % 50 === 0) await new Promise(resolve => { setImmediate(resolve) })
    const output = other ?? input
    let so: boolean
    try { so = holds(one, { input, output }) } catch { so = false }
    seen[so ? 'yes' : 'no']++
    expect(await says(input, output, [one])).toBe(so)
  }), { numRuns: 3000 })
  expect(Math.min(seen.yes, seen.no)).toBeGreaterThan(100)
}, 60_000)

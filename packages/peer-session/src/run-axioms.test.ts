/** Axioms of runs by a hidden program (docs/HIDDEN_CODE.md). The hidden one here does whatever it is asked, so nothing but the axioms holds it back. */
import binaryen from 'binaryen'
import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { describe, expect, it, vi } from 'vitest'
import { checkPrivateHistory } from './private-history.js'
import { privateHead } from './private-state.js'
import { ANN, BEN, CHECKER, checkSealed, h, LOG, openedOf, topicOf } from './private-state-fixture.js'
import { privateAxiomsArgs, privateCode, privateJson, readRunAxioms, type RunAxiom, RUN_AXIOMS_READS, runAxiomsArgs, runAxiomsInput } from './run-axioms.js'
import { PRIVATE_BALANCE_REF, RUN_AXIOMS_REF } from './sealed-programs.generated.js'
import { standInProof } from './sealed-stand-in.js'
import { SLICE_OUTCOMES } from './slice-stand-in.js'

vi.mock('../../materializer/src/process-proof-verifier.js', async real => (await import('./sealed-stand-in.js')).standInVerifier(await real()))

const escaped = (bytes: Uint8Array) => bytesToHex(bytes).replace(/../gu, '\\$&')
/** Prints what stands between `{"asks":` and `,` before the first line's end: the next state and what it says, as they were asked for. With `takes` it also checks a proof of these bytes. */
const obeys = (mark = '', takes?: Uint8Array) => binaryen.parseText(`(module
  ${takes === undefined ? '' : '(import "chronolog_proc" "zk_verify" (func $holds (param i32 i32 i32 i32 i32) (result i32)))'}
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1) (data (i32.const 32) "${mark}")
  ${takes === undefined ? '' : `(data (i32.const 61000) "${escaped(standInProof(takes))}") (data (i32.const 62000) "${escaped(takes)}")`}
  (func (export "_start") (local $at i32)
    ${takes === undefined ? '' : `(drop (call $holds (i32.const 61000) (i32.const ${standInProof(takes).length}) (i32.const 62000) (i32.const ${takes.length}) (i32.const 0)))`}
    (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 60000)) (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
    (local.set $at (i32.const 64))
    (loop $on (local.set $at (i32.add (local.get $at) (i32.const 1))) (br_if $on (i32.ne (i32.load8_u (local.get $at)) (i32.const 10))))
    (i32.store (i32.const 0) (i32.const 72)) (i32.store (i32.const 4) (i32.sub (local.get $at) (i32.const 73))) (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`).emitBinary()
const asks = (state: JsonValue, next: JsonValue, says: JsonValue = null) => utf8(`{"asks":${JSON.stringify({ state: next, says })},\n"state":${JSON.stringify(state)}}`)

const AXIOMS: readonly RunAxiom[] = [
  ['between', ['output', 'state', 'accounts', '*'], 0, null],
  ['sum', [['output', 'state', 'accounts', '*'], ['output', 'says', 'fee']], '=', [['input', 'state', 'accounts', '*']]],
  ['between', ['output', 'says', 'fee'], 0, 10],
  ['changes', ['input', 'state'], ['output', 'state'], ['accounts']],
  ['same', ['words', 'fee'], ['output', 'says', 'fee']],
]
const first = { accounts: { ann: '70', ben: '30' }, rule: 'x' }, key = (n: number) => h(0x100 + n), codeKey = h(0xc0de)

/** A topic whose program and state are hidden, and a step in it. */
async function hiddenTopic(axioms = AXIOMS, program = obeys()) {
  const draft = await topicOf('run-axioms', {}), { values } = await draft.prove(asks(first, first), { module: await draft.put(program), args: ['x'], opens: [] })
  const code = privateCode(codeKey, values), t = await topicOf('run-axioms', { head: privateHead(key(0), privateJson(first)) }, 'purse', undefined, { checker: CHECKER, code, axioms: axioms as unknown as JsonValue })
  const module = await t.put(program), other = await t.put(obeys('another'))
  let at = 0
  const step = async (from: JsonValue, to: JsonValue, says: JsonValue, o: { module?: string; words?: JsonValue; author?: string; args?: readonly string[]; axioms?: readonly RunAxiom[]; unproven?: Uint8Array } = {}) => {
    const words = o.words ?? says, author = o.author ?? ANN
    const hidden = await t.prove(asks(from, to, says), { module: o.module ?? module, args: o.args ?? ['x'], opens: [] })
    const said = await t.prove(runAxiomsInput(hidden.read(RUN_AXIOMS_READS, o.unproven), { key: key(at), nextKey: key(at + 1), codeKey }), { author, args: privateAxiomsArgs(o.axioms ?? axioms, { author, says: words }) })
    return { why: said.why, fuel: said.fuel, sends: { proof: said.proof, says: words }, seen: { does: 'advance' as const, author, says: words, proof: said.sealed } }
  }
  const send = async (sends: JsonValue, author = ANN) => { const code = await t.send('advance', sends, author); if (code === 'ok') at++; return code }
  return { t, step, send, other, rules: { program: RUN_AXIOMS_REF, code, axioms: axioms as unknown as JsonValue } }
}
const after = (ann: string, ben: string, rule = 'x') => ({ accounts: { ann, ben }, rule })

describe('a topic whose program and state nobody sees', () => {
  it('moves on by the hidden program as long as the axioms hold, and shows neither', async () => {
    const { t, step, send, rules } = await hiddenTopic(), one = await step(first, after('20', '75'), { fee: 5 })
    expect([one.why, await send(one.sends)]).toEqual([null, 'ok'])
    expect(one.fuel).toBeLessThan(30_000_000)
    expect(t.state()).toEqual({ head: privateHead(key(1), privateJson(after('20', '75'))), steps: 1, says: { fee: 5 } })
    expect(await send(one.sends)).toBe('private-state:stale')
    const two = await step(after('20', '75'), after('0', '95'), { fee: 0 })
    expect(await send(two.sends)).toBe('ok')
    expect(t.state().steps).toBe(2)
    // Somebody outside of the log comes to the same by the two proofs
    const from = { head: privateHead(key(0), privateJson(first)) }, history = (steps = [one.seen, two.seen], by = rules) => checkPrivateHistory({ log: LOG, topic: 'purse', rules: by, from, steps }, checkSealed)
    expect(await history()).toEqual({ now: { head: t.state().head }, says: [{ fee: 5 }, { fee: 0 }], unproven: 0 })
    await expect(history(undefined, { ...rules, code: h(1) })).rejects.toThrow('PRIVATE_HISTORY_CODE: step 0')
    await expect(history(undefined, { ...rules, axioms: [] })).rejects.toThrow('PRIVATE_HISTORY_WORDS: step 0')
  }, 60_000)

  it('gets no proof of a step that an axiom doesn\'t hold of', async () => {
    const { step } = await hiddenTopic(), no = async (to: JsonValue, says: JsonValue, o = {}) => (await step(first, to, says, o)).why
    expect(await no(after('70', '31'), { fee: 0 })).toBe('run-axioms:axiom')
    expect(await no(after('-10', '110'), { fee: 0 })).toBe('run-axioms:axiom')
    expect(await no(after('50', '30'), { fee: 20 })).toBe('run-axioms:axiom')
    expect(await no(after('70', '30', 'y'), { fee: 0 })).toBe('run-axioms:axiom')
    expect(await no(after('65', '30'), { fee: 5 }, { words: { fee: 4 } })).toBe('run-axioms:axiom')
    // What isn't there, isn't a whole number, or isn't known holds nothing
    expect(await no({ rule: 'x' }, { fee: 0 })).toBe('run-axioms:axiom')
    expect(await no(after('70.0', '30'), { fee: 0 })).toBe('run-axioms:axiom')
    expect(await no(after('70', '30'), {})).toBe('run-axioms:axiom')
    expect(await no(first, { fee: 0 }, { axioms: [['fine']] })).toBe('run-axioms:axiom')
    expect(await no(first, { fee: 0 }, { axioms: [] })).toBe('run-axioms:axiom')
    // Nor of a hidden run that nobody proved: a device tells the program so, and a proof can't be had of that
    await expect(step(first, first, { fee: 0 }, { unproven: utf8('wasm-native/ none') })).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronolog_proc.zk_verify')
  }, 60_000)

  it('takes no step by a run that took another proof: nothing shows that the program had it in its hands, so on one input it could say two things', async () => {
    const { step } = await hiddenTopic(AXIOMS, obeys('', new Uint8Array(32).fill(9)))
    expect((await step(first, after('20', '75'), { fee: 5 })).why).toBe('run-axioms:code')
  }, 60_000)

  it('takes no step by another program, or by the same one given something else, or with other axioms, or by another author', async () => {
    const { t, step, send, other } = await hiddenTopic(), good = await step(first, after('20', '75'), { fee: 5 })
    expect(await send((await step(first, after('20', '75'), { fee: 5 }, { module: other })).sends)).toBe('private-state:code')
    expect(await send((await step(first, after('20', '75'), { fee: 5 }, { args: ['x', 'y'] })).sends)).toBe('private-state:code')
    expect(await send((await step(first, after('70', '31'), { fee: 0 }, { axioms: [['same', ['output', 'says', 'fee'], ['words', 'fee']]] })).sends)).toBe('private-state:args')
    expect(await send(good.sends, BEN)).toBe('private-state:args')
    expect(t.state()).toEqual({ head: privateHead(key(0), privateJson(first)) })
    // A hidden program without axioms, or axioms without its code
    for (const config of [{ checker: CHECKER, code: h(1) }, { checker: CHECKER, axioms: [] }, { members: [ANN], needs: 1, code: h(1), axioms: [] }]) {
      expect(await (await topicOf('run-axioms', {}, 'purse', undefined, config)).send('advance', good.sends)).toBe('private-state:config')
    }
  }, 60_000)
})

it('axioms are said of one run to whoever asks, without a topic', async () => {
  const t = await topicOf('run-axioms', {}), axioms: readonly RunAxiom[] = [['in', ['output', 'says'], ['yes', 'no']], ['same', ['limits', 'memory'], ['input', 'state']]]
  const hidden = await t.prove(asks(256 * 65536, null, 'yes'), { module: await t.put(obeys()), args: ['x'], opens: [] })
  const run = hidden.read(['input', 'stdout', 'outcome', 'limits', 'given'])
  const said = await t.prove(runAxiomsInput(run), { args: runAxiomsArgs(axioms) })
  expect(said.why).toBe(null)
  const opened = openedOf(said.read(['program', 'args', 'outcome', 'stdout']).shown)
  expect(readRunAxioms(opened, { axioms, run: hidden.run.stated.run })).toBe('yes')
  expect(() => readRunAxioms(opened, { axioms, run: said.run.stated.run })).toThrow('RUN_AXIOMS_RUN')
  expect(() => readRunAxioms(opened, { axioms: axioms.slice(1), run: hidden.run.stated.run })).toThrow('RUN_AXIOMS_OTHERS')
  expect(() => readRunAxioms({ ...opened, program: hexToBytes(PRIVATE_BALANCE_REF.slice(-64)) }, { axioms, run: hidden.run.stated.run })).toThrow('RUN_AXIOMS_PROGRAM')
  // Something that isn't of the run, and an axiom about what isn't opened
  expect((await t.prove(runAxiomsInput({ ...run, shown: run.shown.with(-1, run.shown.at(-1)! ^ 1) }), { args: runAxiomsArgs(axioms) })).why).toBe('run-axioms:run')
  expect((await t.prove(runAxiomsInput(hidden.read(['input', 'stdout', 'outcome', 'given'])), { args: runAxiomsArgs(axioms) })).why).toBe('run-axioms:axiom')
  // A slice of a job, whose last one exits like a whole run
  for (const slice of SLICE_OUTCOMES) {
    const part = await t.prove(asks(256 * 65536, null, 'yes'), { module: await t.put(obeys()), args: ['x'], opens: [], slice })
    expect((await t.prove(runAxiomsInput(part.read(['input', 'stdout', 'outcome', 'limits', 'given'])), { args: runAxiomsArgs(axioms) })).why).toBe('run-axioms:outcome')
    expect(() => readRunAxioms({ ...opened, outcome: slice }, { axioms, run: hidden.run.stated.run })).toThrow('RUN_AXIOMS_REFUSED')
  }
  // A run that took another proof, or that doesn't show whether it did
  const took = await t.prove(asks(256 * 65536, null, 'yes'), { module: await t.put(obeys('', new Uint8Array(32).fill(9))), args: ['x'], opens: [] })
  expect((await t.prove(runAxiomsInput(took.read(['input', 'stdout', 'outcome', 'limits', 'given'])), { args: runAxiomsArgs(axioms) })).why).toBe('run-axioms:given')
  expect((await t.prove(runAxiomsInput(hidden.read(['input', 'stdout', 'outcome', 'limits'])), { args: runAxiomsArgs(axioms) })).why).toBe('run-axioms:given')
}, 60_000)

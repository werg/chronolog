/** Laws that hidden programs were proved to keep (docs/HIDDEN_CODE.md). A small program stands in for the checker of proofs: it takes a proof that begins with `y`. */
import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { hexToBytes, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { describe, expect, it } from 'vitest'
import { openWasiProcessFields, readWasiProcessOpenings } from '../../materializer/src/wasi-process-proof.js'
import { fileTerm, KEPT_CODE_READS, keptCodeArgs, keptCodeInput, type KeptLaw, lawCheckerArgs, readKeptCode } from './kept-code.js'
import { checkPrivateHistory } from './private-history.js'
import { ANN, BEN, CHECKER, checkSealed, h, LOG, topicOf } from './private-state-fixture.js'
import { privateCode, type PrivateCodeValues } from './run-axioms.js'
import { KEPT_CODE_REF, RUN_AXIOMS_REF } from './sealed-programs.generated.js'

const linked = JSON.parse(readFileSync(new URL('../../../rust/core/kept-code/tests/linked.json', import.meta.url), 'utf8')) as {
  shells: (string | null)[]; cases: { name: string; program: string; shell: number; linked: string | null }[]; term: { of: string; is: string }
}
const [echo, long] = ['echo', 'a long one'].map(name => linked.cases.find(c => c.name === name && c.shell === 1)!).map(c => ({ program: hexToBytes(c.program), whole: hexToBytes(c.linked!) }))
const shell = hexToBytes(linked.shells[1]!), codeKey = h(0xc0de)
const checks = (yes: string) => binaryen.parseText(`(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (func (export "_start")
    (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 100)) (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $exit (i32.ne (i32.load8_u (i32.const 64)) (i32.const ${yes.charCodeAt(0)})))))`).emitBinary()

/** The checker looks at a program, and `kept-code` says of whom that was. */
async function lawful() {
  const t = await topicOf('kept-code', {})
  const law: KeptLaw = { checker: await t.put(checks('y')), statement: '"Kept.program" : "Wasm.Promise.FileKeeps" "Fund.Passes" ({file})', shell: await t.put(shell) }
  const check = async (program: Uint8Array, proof = 'yes', o: { module?: string; args?: readonly string[] } = {}) => {
    const run = await t.prove(utf8(proof), { module: o.module ?? law.checker, args: o.args ?? lawCheckerArgs(law, program), opens: [] })
    return { journal: run.journal, openings: openWasiProcessFields(run.salt, run.values, KEPT_CODE_READS) }
  }
  /** A run by the hidden program itself, as a log would have it. */
  const runs = async (whole: Uint8Array) => {
    const run = await t.prove(utf8('hello'), { module: await t.put(whole), args: ['x'], opens: [] })
    return { ...run, key: openWasiProcessFields(run.salt, run.values, ['module'])[0]!.key, module: (JSON.parse(run.journal) as { sealed: { module: string } }).sealed.module }
  }
  const says = async (input: Parameters<typeof keptCodeInput>[0], args = keptCodeArgs(law)) => {
    const said = await t.prove(keptCodeInput(input), { args, opens: [] })
    return { why: said.why, fuel: said.fuel, opened: readWasiProcessOpenings(JSON.parse(said.journal) as never, openWasiProcessFields(said.salt, said.values, ['args', 'module', 'outcome', 'stdout'])) }
  }
  return { t, law, check, runs, says }
}

describe('a hidden program that was proved to keep a law', () => {
  it('is known by its runs, and by the code of its topic', async () => {
    const { law, check, runs, says } = await lawful()
    for (const { program, whole } of [echo!, long!]) {
      const run = await check(program), own = await runs(whole), code = privateCode(codeKey, own.values)
      expect(new TextDecoder().decode(own.values.stdout)).toBe('hello')
      const said = await says({ run, program, shell, moduleKeys: [own.key], codes: [{ codeKey, values: own.values }] })
      expect(said.why).toBe(null)
      expect(said.fuel).toBeLessThan(20_000_000)
      for (const of of [own.module, code]) readKeptCode(said.opened, { law, journal: run.journal, of })
      const no = (wants: Partial<Parameters<typeof readKeptCode>[1]>) => () => readKeptCode(said.opened, { law, journal: run.journal, of: code, ...wants })
      expect(no({ of: h(1) })).toThrow('KEPT_CODE_OTHER')
      expect(no({ law: { ...law, shell: null } })).toThrow('KEPT_CODE_LAW')
      expect(no({ journal: own.journal })).toThrow('KEPT_CODE_RUN')
      expect(() => readKeptCode({ ...said.opened, module: utf8(JSON.stringify(law.checker)) }, { law, journal: run.journal, of: code })).toThrow('KEPT_CODE_PROGRAM')
    }
  }, 60_000)

  it('is none if the checker refused it, or looked at another program, or was another checker', async () => {
    const { t, law, check, runs, says } = await lawful(), { program, whole } = echo!, own = await runs(whole), why = async (run: Awaited<ReturnType<typeof check>>, o = {}, args?: readonly string[]) =>
      (await says({ run, program, shell, moduleKeys: [own.key], ...o }, args)).why
    const good = await check(program)
    expect(await why(await check(program, 'no'))).toBe('kept-code:refused')
    expect(await why(await check(long!.program))).toBe('kept-code:asked')
    expect(await why(await check(program, 'yes', { args: lawCheckerArgs({ ...law, statement: '"Kept.program" : "Anything" ({file})' }, program) }))).toBe('kept-code:asked')
    expect(await why(await check(program, 'yes', { args: [...lawCheckerArgs(law, program), '--kernel'] }))).toBe('kept-code:asked')
    expect(await why(await check(program, 'no', { module: await t.put(checks('n')) }))).toBe('kept-code:checker')
    // A run whose environment or files stay hidden, or aren't the ones that it had
    for (const field of KEPT_CODE_READS) expect(await why({ ...good, openings: good.openings.filter(o => o.field !== field) })).toMatch(/^kept-code:(checker|asked|refused)$/)
    expect(await why({ ...good, openings: good.openings.map(o => (o.field === 'reads' ? { ...o, valueBase64: btoa('{}') } : o)) })).toBe('kept-code:run')
    // Another shell, or a program that isn't the one behind the commitment
    expect(await why(good, { shell: shell.slice(1) })).toBe('kept-code:shell')
    expect(await why(good, { codes: [{ codeKey, values: (await runs(long!.whole)).values }] })).toBe('kept-code:module')
    expect(await why(good, { moduleKeys: [] })).toBe('kept-code:input')
    // A law that asks nothing about the program, or that isn't written as a law is
    expect(await why(good, {}, keptCodeArgs({ ...law, statement: 'anything' }))).toBe('kept-code:law')
    expect(await why(good, {}, ['kept-code', `${keptCodeArgs(law)[1]!} `])).toBe('kept-code:law')
  }, 60_000)

  it('may be the only one that a topic takes steps by', async () => {
    const { law, runs } = await lawful(), { program, whole } = echo!, own = await runs(whole), values = own.values as PrivateCodeValues, code = privateCode(codeKey, values)
    const other = { ...law, statement: '"Kept.program" : "Wasm.Promise.FileKeeps" "Fund.Other" ({file})' }
    const laws = [law, other], config = { checker: CHECKER, code, axioms: [], laws, keeper: { program: KEPT_CODE_REF } } as unknown as JsonValue
    const t = await topicOf('run-axioms', { head: h(1) }, 'purse', undefined, config)
    for (const module of [checks('y'), shell, new Uint8Array(readFileSync(new URL('../wasm/kept-code.wasm', import.meta.url)))]) await t.put(module)
    /** The two proofs for a law, by a program that is looked at. */
    const proofs = async (of: KeptLaw, codes = [{ codeKey, values }], at?: string) => {
      const run = await t.prove(utf8('yes'), { module: of.checker, args: lawCheckerArgs(of, program), opens: ['module', 'limits'], ...(at === undefined ? {} : { at }) })
      const input = keptCodeInput({ run: { journal: run.journal, openings: openWasiProcessFields(run.salt, run.values, KEPT_CODE_READS) }, program, shell, moduleKeys: [own.key], codes })
      const said = await t.prove(input, { module: KEPT_CODE_REF, args: keptCodeArgs(of), opens: ['args', 'module', 'outcome', 'stdout', 'limits'], ...(at === undefined ? {} : { at }) })
      return { run: run.proof, proof: said.proof, seen: { run: run.sealed, proof: said.sealed } }
    }
    const sends = ({ run, proof }: { run: string; proof: string }) => ({ run, proof }), one = await proofs(law), two = await proofs(other)
    expect(await t.send('advance', { proof: one.proof, run: one.run })).toBe('private-state:law')
    // For another law, code, run or topic
    expect(await t.send('keep', { law: 1, ...sends(one) })).toBe('private-state:args')
    expect(await t.send('keep', { law: 0, ...sends(await proofs(law, [])) })).toBe('private-state:code')
    expect(await t.send('keep', { law: 0, ...sends(await proofs(law, [{ codeKey: h(2), values }])) })).toBe('private-state:code')
    expect(await t.send('keep', { law: 0, proof: one.proof, run: two.run })).toBe('private-state:run')
    expect(await t.send('keep', { law: 0, ...sends(await proofs(law, undefined, 'elsewhere')) })).toBe('private-state:proof')
    expect(await t.send('keep', { law: 2, ...sends(one) })).toBe('private-state:input')
    expect(await t.send('keep', { law: 0, proof: one.run, run: one.run })).toBe('private-state:program')
    expect(t.state()).toEqual({ head: h(1) })
    // One law of two isn't enough. With both, a step is refused for what is wrong with it alone, and not for the laws
    expect(await t.send('keep', { law: 0, ...sends(one) }, BEN)).toBe('ok')
    expect(await t.send('advance', { proof: one.proof, run: one.run })).toBe('private-state:law')
    expect(await t.send('keep', { law: 1, ...sends(two) })).toBe('ok')
    expect((t.state().kept as string[]).length).toBe(2)
    expect(await t.send('advance', { proof: one.proof, run: one.run })).toBe('private-state:program')
    // The same for somebody outside of the log
    const outside = (...kept: (typeof one.seen)[]) => checkPrivateHistory({ log: LOG, topic: 'purse', rules: { program: RUN_AXIOMS_REF, code, axioms: [], laws, keeper: { program: KEPT_CODE_REF } }, from: { head: h(1) }, steps: [], kept }, checkSealed)
    expect((await outside(one.seen, two.seen)).now).toEqual({ head: h(1) })
    await expect(outside(one.seen)).rejects.toThrow('PRIVATE_HISTORY_LAW')
    await expect(outside(one.seen, one.seen)).rejects.toThrow('KEPT_CODE_LAW')
    await expect(outside({ ...one.seen, run: two.seen.run }, two.seen)).rejects.toThrow('KEPT_CODE_RUN')
    // Laws without the code that they are about, or beside members, who are only believed
    for (const wrong of [{ checker: CHECKER, laws, keeper: { program: KEPT_CODE_REF } }, { checker: CHECKER, code, axioms: [], laws }, { members: [ANN], needs: 1, laws, keeper: { program: KEPT_CODE_REF } }]) {
      const without = await topicOf('run-axioms', { head: h(1) }, 'purse', undefined, wrong as unknown as JsonValue)
      for (const intent of ['advance', 'keep']) expect(await without.send(intent, { law: 0, ...sends(one) })).toBe('private-state:config')
    }
  }, 60_000)

  it('is named to the checker in the words of the law\'s owner', () => {
    expect(fileTerm(hexToBytes(linked.term.of))).toBe(linked.term.is)
  })
})

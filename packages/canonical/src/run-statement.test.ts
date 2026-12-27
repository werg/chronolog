import { createHash } from 'node:crypto'
import { expect, it } from 'vitest'
import { PROCESS_RULES, PUBLIC_RUN, handOverRun, openRun, runArgs, runEnvironment, runFuel, runJournal, runKey, readOutcome, runLimits, runOutcome, SLICE_ENDS, sliceOutcome, RUN_ENDS, stateRun, takeRun } from './run-statement.js'

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex')
const bytes = (text: string): Uint8Array => new Uint8Array(Buffer.from(text))
const fields = {
  program: new Uint8Array(32).fill(7),
  rules: bytes(PROCESS_RULES),
  args: runArgs(['add', 'ü']),
  input: Uint8Array.of(0, 255),
  environment: runEnvironment(1_700_000_000_000, 'id', { B: '2', A: '1=1' }),
  limits: runLimits(2 ** 40, 2 ** 26),
  outcome: runOutcome('exit', -2),
  stdout: bytes('done\n'),
  fuel: runFuel(9, 7),
}
const salt = new Uint8Array(32).fill(3)

// The same runs are named in `proofs/system/run-statement/tests/form.rs`
it('gives a run the name that all give it', () => {
  const open = stateRun(PUBLIC_RUN, fields)
  expect([open.question, open.answer, open.run, stateRun(salt, fields).run].map(hex)).toEqual([
    '65c96aad9ee02b997cd75e3713f6d963987fa903fb662c6926e6acb4b8c3bbd6',
    '0587b01695b7c0e66319714650aaab70d5f3a39075ec2e087fc0b3a39f5e8f4a',
    '406ed63f82b5094433ec207bff536b4792a14411d544b918566663987d9830bc',
    '0159b08bff7c36c51b5460c1963188b596fcb4c4aec9b138e920d44602f06d93',
  ])
})

it('says of a slice that it is one, whatever it ended with', () => {
  const ends = [...RUN_ENDS.map(end => runOutcome(end)), ...SLICE_ENDS.map(end => sliceOutcome(end))].map(hex)
  expect(ends).toEqual(['00', '01', '02', '03', '04', '05', '06', '80', '81', '82', '83', '84', '85', '86', '87'].map(end => `${end}0000000000`))
  expect(hex(stateRun(salt, { ...fields, rules: bytes('a slice'), outcome: sliceOutcome('exit', -2) }).run)).toBe('4ebd72ffcefbcb13fb84624797eab22a598cfdce7fc2e5fae1fc355c694810ac')
  expect(hex(stateRun(salt, { ...fields, rules: bytes('a slice'), outcome: sliceOutcome('suspended', 1) }).run)).toBe('55d84bf47b03e44c71d9a6ca1e02f502304afba1486aeee4c402493b93eb8c38')
  expect(readOutcome(sliceOutcome('suspended', 1))).toEqual({ slice: true, end: 'suspended', code: 1, signal: 0 })
  expect(readOutcome(sliceOutcome('exit', -2, 9))).toEqual({ slice: true, end: 'exit', code: -2, signal: 9 })
  expect(readOutcome(runOutcome('exit', -2))).toEqual({ slice: false, end: 'exit', code: -2, signal: 0 })
  // `suspended` without the mark of a slice, an end that there isn't, and other lengths
  for (const no of ['070000000000', '880000000000', 'ff0000000000', '8000000000', '80000000000000', '']) expect(readOutcome(Uint8Array.from(Buffer.from(no, 'hex')))).toBeNull()
})

it('opens single fields of a run, and none that it did not have', () => {
  const { run, leaves } = stateRun(salt, fields), stdout = { key: runKey(salt, 'stdout'), bytes: fields.stdout }
  expect(openRun(run, leaves, { stdout })).toEqual({ stdout: fields.stdout })
  expect(openRun(run, leaves, { stdout: { ...stdout, bytes: bytes('gone\n') } })).toBeNull()
  // The key of another field, another field's name, and another run
  expect(openRun(run, leaves, { stdout: { ...stdout, key: runKey(salt, 'stderr') } })).toBeNull()
  expect(openRun(run, leaves, { stderr: stdout })).toBeNull()
  expect(openRun(stateRun(PUBLIC_RUN, fields).run, leaves, { stdout })).toBeNull()
})

it('orders variables by their bytes, and refuses what no program can get', () => {
  const list = (variables: Record<string, string>): string => Buffer.from(runEnvironment(0, '', variables).slice(9)).toString()
  expect(list({ '\u{10000}': 'c', '\uffff': 'b', AB: '', A: '' })).toBe('A=\0AB=\0\uffff=b\0\u{10000}=c\0')
  expect(() => runArgs(['a\0b'])).toThrow('zero')
  expect(() => runEnvironment(0, '', { 'A=': '1' })).toThrow('=')
})

it('hands a run over with the fields that are open', () => {
  const { leaves, run } = stateRun(salt, fields)
  const open = { stdout: { key: runKey(salt, 'stdout'), bytes: fields.stdout }, stderr: { key: runKey(salt, 'stderr'), bytes: new Uint8Array() } }
  const all = handOverRun(leaves, open)
  expect(hex(new Uint8Array(createHash('sha256').update(all).digest()))).toBe('f9feb790a73e1e8d8552e2d654b09793a37920dee389fdd1784e09f3ee26f380')
  expect(takeRun(all)).toMatchObject({ leaves, run, open })
  for (let at = 0; at < all.length; at++) {
    const other = all.slice()
    other[at]! ^= 1
    const read = takeRun(other)
    expect(read === null || hex(read.run) !== hex(run), String(at)).toBe(true)
  }
  const part = (from: number, to?: number): Uint8Array => all.slice(from, to), two = Uint8Array.of(2, 0, 0, 0)
  for (const bad of [[part(0, -1)], [all, Uint8Array.of(0)], [part(0, 512), two, part(516, 561), part(516, 561)], [part(0, 512), two, part(561), part(516, 561)]]) {
    expect(takeRun(new Uint8Array(Buffer.concat(bad)))).toBeNull()
  }
})

it('shows the name of a run, and the image by which it took other proofs', () => {
  const { run } = stateRun(salt, fields), by = new Uint8Array(32).fill(2)
  expect([runJournal(run), runJournal(run, new Uint8Array(32)), runJournal(run, by)].map(hex)).toEqual([hex(run), hex(run), hex(run) + hex(by)])
})

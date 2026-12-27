import { expect, it } from 'vitest'
import { PROCESS_RULES, PUBLIC_RUN, openRun, runArgs, runEnvironment, runFuel, runKey, runLimits, runOutcome, stateRun } from './run-statement.js'

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex')
const bytes = (text: string): Uint8Array => new Uint8Array(Buffer.from(text))
const fields = {
  program: new Uint8Array(32).fill(7),
  rules: bytes(PROCESS_RULES),
  args: runArgs(['add', 'ü']),
  input: Uint8Array.of(0, 255),
  environment: runEnvironment(1_700_000_000_000, 'id', '/', { B: '2', A: '1=1' }),
  limits: runLimits(2 ** 40, 2 ** 26),
  outcome: runOutcome('exit', -2),
  stdout: bytes('done\n'),
  fuel: runFuel(9),
}
const salt = new Uint8Array(32).fill(3)

// The same runs are named in `rust/core/run-statement/tests/form.rs`
it('gives a run the name that all give it', () => {
  const open = stateRun(PUBLIC_RUN, fields)
  expect([open.question, open.answer, open.run, stateRun(salt, fields).run].map(hex)).toEqual([
    'ec9ee512759c519fd9b03ae0750df9dab990fce765af1ba8d8babe66eebcd360',
    'd82a2b3ad60aae4a5dd6b4d76bcd3d40362ba4367798ee021c9e3ef24647313e',
    '0d3a61d804f65282a9c224fe365f71bc4c5b9e6554b936b9ba4cfdd94e22cf6e',
    '1a674fb52c1462f7ee9665fa7acbc9e8ed0eac0a3d9ae961d0af3a5f041c691f',
  ])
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
  const list = (variables: Record<string, string>): string => Buffer.from(runEnvironment(0, '', '', variables).slice(10)).toString()
  expect(list({ '\u{10000}': 'c', '\uffff': 'b', AB: '', A: '' })).toBe('A=\0AB=\0\uffff=b\0\u{10000}=c\0')
  expect(() => runArgs(['a\0b'])).toThrow('zero')
  expect(() => runEnvironment(0, '', '', { 'A=': '1' })).toThrow('=')
})

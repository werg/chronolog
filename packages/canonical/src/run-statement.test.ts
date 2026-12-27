import { createHash } from 'node:crypto'
import { expect, it } from 'vitest'
import { PROCESS_RULES, PUBLIC_RUN, handOverRun, openRun, runArgs, runEnvironment, runFuel, runJournal, runKey, runLimits, runOutcome, stateRun, takeRun } from './run-statement.js'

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
  fuel: runFuel(9, 7),
}
const salt = new Uint8Array(32).fill(3)

// The same runs are named in `proofs/system/run-statement/tests/form.rs`
it('gives a run the name that all give it', () => {
  const open = stateRun(PUBLIC_RUN, fields)
  expect([open.question, open.answer, open.run, stateRun(salt, fields).run].map(hex)).toEqual([
    'ec9ee512759c519fd9b03ae0750df9dab990fce765af1ba8d8babe66eebcd360',
    '0587b01695b7c0e66319714650aaab70d5f3a39075ec2e087fc0b3a39f5e8f4a',
    '4c6a904300c0e7512af8cf71f2d01d958d7ebac4c9c09e7544d8a19f40f1fdb1',
    '6d2f729fe520fdd508a42662efdbb4067e618796b176692801569101d8fad885',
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

it('hands a run over with the fields that are open', () => {
  const { leaves, run } = stateRun(salt, fields)
  const open = { stdout: { key: runKey(salt, 'stdout'), bytes: fields.stdout }, stderr: { key: runKey(salt, 'stderr'), bytes: new Uint8Array() } }
  const all = handOverRun(leaves, open)
  expect(hex(new Uint8Array(createHash('sha256').update(all).digest()))).toBe('436ddabe60568f3116373334a9ca87c503c1aa965ebd068819281c284c841b93')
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

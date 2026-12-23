// A control file (`/db/<topic>/exec`, `/sys/topics/<topic>/ctl`) takes commands: what is written to it is
// sent once, when the process syncs or closes it or ends, with the step that does.
import { describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { casRef } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { device, wat } from './wasi-proc-v3-test-fixture.js'

const CREATE = 1, ACCES = 2, FBIG = 22, INVAL = 28, NOSPC = 51, MiB = 2 ** 20
const FILES = {
  '/db/notes/exec': { topic: 'notes', text: (n: string) => `insert ${n};`, sent: (n: string) => ({ command: 'exec', arguments: { statements: [{ sql: `insert ${n}`, params: [] }] } }) },
  '/sys/topics/wm/ctl': { topic: 'wm', text: (n: string) => `{"command":"${n}"}\n`, sent: (n: string) => ({ command: n, arguments: {} }) },
  '/sys/topics/constructor/ctl': { topic: 'constructor', text: (n: string) => `{"command":"${n}"}\n`, sent: (n: string) => ({ command: n, arguments: {} }) },
  '/sys/topics/__proto__/ctl': { topic: '__proto__', text: (n: string) => `{"command":"${n}"}\n`, sent: (n: string) => ({ command: n, arguments: {} }) },
  '/src/a': { topic: 'source', text: (n: string) => n, sent: (n: string) => n },
} as const
type Control = keyof typeof FILES

const SYNC = '(call $ok (call $sync (i32.load (i32.const 0))))'
const CLOSE = '(call $ok (call $close (i32.load (i32.const 0))))'
const WAIT = '(loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))'
const times = (n: number, ...steps: string[]) => `(loop $n ${steps.join(' ')}
  (i32.store (i32.const 768) (i32.add (i32.load (i32.const 768)) (i32.const 1))) (br_if $n (i32.lt_u (i32.load (i32.const 768)) (i32.const ${n}))))`
const write = (n: 'a' | 'b' | 'x') => `(call $say (i32.const ${{ a: 2048, b: 2112, x: 2176 }[n]}))`

/** Opens `path`, runs `steps` on it, and exits with the first errno. */
function program(path: Control, steps: string[], flags: number): Uint8Array {
  const { text } = FILES[path]
  const data = (at: number, value: string) => `(data (i32.const ${at}) "${String.fromCharCode(92)}${text('a').length.toString(16).padStart(2, '0')}${value.replace(/["\n]/gu, c => c === '"' ? '\\22' : '\\0a')}")`
  return wat(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_sync" (func $sync (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    ${steps.includes(WAIT) ? '(import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))' : ''}
    (memory (export "memory") 1 8)
    (data (i32.const 1024) "${path}")
    ${data(2048, text('a'))} ${data(2112, text('b'))}
    (data (i32.const 2176) "\\02\\ff\\fe")
    (func $ok (param $rc i32) (if (local.get $rc) (then (call $exit (local.get $rc)))))
    (func $say (param $at i32)
      (i32.store (i32.const 256) (i32.add (local.get $at) (i32.const 1))) (i32.store (i32.const 260) (i32.load8_u (local.get $at)))
      (call $ok (call $write (i32.load (i32.const 0)) (i32.const 256) (i32.const 1) (i32.const 512))))
    (func (export "_start")
      (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 1024) (i32.const ${path.length}) (i32.const ${flags}) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)))
      ${steps.join('\n')}
    ))`)
}

/** A page with one SQL topic. */
const queryTopic = async (topic: string, query: JsonValue) => ({
  value: topic === '$topics' ? ['notes', 'source'] : topic === 'notes' && (query as { query?: string } | null)?.query === 'schema' ? { schemaVersion: 1 } : null,
})

interface Output { readonly status?: string; readonly exitCode?: number; readonly checkpointRoot?: string; readonly writes?: Record<string, JsonValue[]> }
const LIMITS = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: MiB, maxFuel: 1_000_000, queriesLog: true } as const

async function machine(path: Control, steps: string[], flags = 0, polls: 'io' | 'io+fuel' = 'io') {
  const { cas } = await device(), bytes = program(path, steps, flags), { topic } = FILES[path]
  const resident = steps.includes(WAIT) || steps.includes(RESIDENT)
  const descriptor = { ...LIMITS, program: resident
    ? await putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, { maxMemoryBytes: MiB, stackMemoryBytes: 64 * 1024, allowWasi: true, polls }), 'public')
    : casRef(await cas.put(bytes, [], 'public')) }
  return async (quantum: Record<string, JsonValue> = {}) => {
    const inputs = resident ? { quantum: { entry: '_start', topicWrites: [topic], ...quantum } } : { writes: [topic] }
    return (await executeWasiProcV3({ cas, partition: 'public', context: {}, inputs, descriptor, queryTopic })).output as Output
  }
}
/** Has no effect: makes `machine` run the program as a resident process's step. */
const RESIDENT = ';; resident'

it('puts a file of /src into the source once, however long the process holds it open', async () => {
  // Without a writable source there is nothing to open
  for (const [topicWrites, exitCode] of [[['source'], 0], [[], ACCES]] as const) {
    const process = await machine('/src/a', [write('a'), SYNC, WAIT, SYNC, CLOSE], CREATE)
    const first = await process({ topicWrites: [...topicWrites] })
    if (exitCode !== 0) { expect(first).toMatchObject({ status: 'exited', exitCode }); continue }
    expect(first.writes).toBeUndefined()
    const go = { topicWrites: [...topicWrites], checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'message', data: 'go' }] }
    const last = await process(go)
    expect(last).toMatchObject({ exitCode: 0 })
    expect(last.writes?.source).toHaveLength(1)
    // What was changed before a fork, the process it is a fork of commits
    const fork = await process({ ...go, forked: true })
    expect(fork).toMatchObject({ exitCode: 0 })
    expect(fork.writes).toBeUndefined()
  }
})

it('a fork commits /src only once it changes it itself, also in a later step than its first', async () => {
  for (const [more, commits] of [[[], undefined], [[write('b')], 1]] as const) {
    const process = await machine('/src/a', [write('a'), WAIT, ...more], CREATE)
    const first = await process()
    const second = await process({ checkpointRoot: first.checkpointRoot!, forked: true })
    expect(second).toMatchObject({ status: 'suspended' })
    const last = await process({ checkpointRoot: second.checkpointRoot!, deliveries: [{ kind: 'message', data: 'go' }] })
    expect([last.exitCode, last.writes?.source?.length]).toEqual([0, commits])
  }
})

it.each(['/sys/topics/constructor/ctl', '/sys/topics/__proto__/ctl'] as const)('%s: a topic may have any name, and the writes are its own', async path => {
  const { topic, sent } = FILES[path]
  for (const kind of [[], [RESIDENT]]) {
    const { exitCode, writes } = await (await machine(path, [write('a'), CLOSE, ...kind]))()
    expect([exitCode, Object.entries(writes!)]).toEqual([0, [[topic, [sent('a')]]]])
  }
  const process = await machine(path, [write('a'), SYNC, WAIT, write('b'), CLOSE]), first = await process()
  expect(Object.entries(first.writes!)).toEqual([[topic, [sent('a')]]])
  const { writes } = await process({ checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'message', data: 'go' }] })
  expect(Object.entries(writes!)).toEqual([[topic, [sent('b')]]])
})

describe.each(['/db/notes/exec', '/sys/topics/wm/ctl'] as const)('%s', path => {
  const { topic, sent } = FILES[path]
  const go = { deliveries: [{ kind: 'message', data: 'go' }] }

  it('sends what was synced with the step that did, and never again, in the process or in a fork of it', async () => {
    const process = await machine(path, [write('a'), SYNC, WAIT, write('b'), CLOSE])
    const { checkpointRoot, writes } = await process()
    expect(writes).toEqual({ [topic]: [sent('a')] })
    for (const forked of [false, true]) {
      expect(await process({ checkpointRoot: checkpointRoot!, forked, ...go })).toMatchObject({ exitCode: 0, writes: { [topic]: [sent('b')] } })
    }
  })

  it('sends what a process had not synced when it was forked from the process, and not from the fork', async () => {
    const process = await machine(path, [write('a'), WAIT, write('b'), CLOSE])
    const { checkpointRoot, writes } = await process()
    expect(writes).toBeUndefined()
    const both = path === '/db/notes/exec' ? [{ command: 'exec', arguments: { statements: ['a', 'b'].map(n => ({ sql: `insert ${n}`, params: [] })) } }] : [sent('a'), sent('b')]
    expect((await process({ checkpointRoot: checkpointRoot!, ...go })).writes).toEqual({ [topic]: both })
    expect((await process({ checkpointRoot: checkpointRoot!, forked: true, ...go })).writes).toEqual({ [topic]: [sent('b')] })
  })

  it('sends any number of commands: a process with many goes on in a next step, and one that cannot is told', async () => {
    const many = [times(3000, write('a'), SYNC)]
    expect((await (await machine(path, [times(700, write('a'), SYNC)]))()).writes?.[topic]).toHaveLength(700)
    const process = await machine(path, [...many, RESIDENT], 0, 'io+fuel')
    const steps = [await process()]
    while (steps.at(-1)!.status === 'suspended') steps.push(await process({ checkpointRoot: steps.at(-1)!.checkpointRoot! }))
    expect(steps.length).toBeGreaterThan(1)
    expect(steps.at(-1)).toMatchObject({ exitCode: 0 })
    expect(steps.flatMap(s => s.writes?.[topic] ?? [])).toEqual(Array.from({ length: 3000 }, () => sent('a')))
    // Without points to stop at, the call there is no room for says so; so does one no step has room for
    const told = await (await machine(path, [...many, RESIDENT]))()
    expect(told).toMatchObject({ exitCode: NOSPC })
    expect(told.writes![topic]!.length).toBeGreaterThan(64)
    const large = await (await machine(path, [times(4000, write('a')), SYNC, RESIDENT]))()
    expect(large).toMatchObject({ exitCode: FBIG })
    expect(large.writes).toBeUndefined()
  })

  it('can be opened again by the step that wrote to it, also after a wait', async () => {
    const open = '(call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 1024) (i32.const ' + String(path.length) + ') (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)))'
    const process = await machine(path, [WAIT, write('a'), SYNC, open, write('b'), CLOSE])
    const { checkpointRoot } = await process()
    expect(await process({ checkpointRoot: checkpointRoot!, ...go })).toMatchObject({ exitCode: 0, writes: { [topic]: [sent('a'), sent('b')] } })
  })

  it.each([[], [RESIDENT]])('sends each write once, whether synced, closed or left open at the end (%s)', async (...kind) => {
    for (const [steps, expected] of [
      [[write('a'), SYNC, CLOSE], ['a']], [[write('a'), SYNC, write('b'), CLOSE], ['a', 'b']],
      [[write('a'), SYNC, write('b'), SYNC], ['a', 'b']], [[write('a'), SYNC, write('a'), SYNC], ['a', 'a']],
      [[write('a'), SYNC, SYNC, write('b')], ['a', 'b']], [[SYNC, CLOSE], []],
    ] as const) {
      const output = await (await machine(path, [...steps, ...kind]))()
      expect(output).toMatchObject({ exitCode: 0 })
      expect(output.writes?.[topic] ?? []).toEqual(expected.map(sent))
    }
  })

  it.each([[], [RESIDENT]])('refuses commands that are no text, and does not send them later (%s)', async (...kind) => {
    const output = await (await machine(path, [write('x'), SYNC, ...kind]))()
    expect(output).toMatchObject({ exitCode: INVAL })
    expect(output.writes?.[topic] ?? []).toEqual([])
  })
})

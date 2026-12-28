import { describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { type ChronologFsHost, ChronologFs } from './wasi-chronolog-fs.js'
import { NEEDS_TIME_AND_ID, putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { wat } from './wasi-proc-v3-test-fixture.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'

// A run that hasn't seen the time is the same run at another time, so its answer is taken again. One note too many costs that; one that is missing would give
// a program a time that isn't its own.

const ok = (call: string) => `(if ${call} (then (unreachable)))`
const PATHS = { proc: '/proc', memory: '/proc/meminfo', boot: '/proc/stat', src: '/src', db: '/db', sys: '/sys/log', info: '/sys/info.json', made: '/tmp/d' } as const
const NAMES = Object.keys(PATHS) as (keyof typeof PATHS)[]
const path = (name: keyof typeof PATHS) => `(i32.const ${1024 + 32 * NAMES.indexOf(name)}) (i32.const ${PATHS[name].length})`
/** Looks at `name`, whose record is then at 256. */
const stat = (name: keyof typeof PATHS) => ok(`(call $stat (i32.const 3) (i32.const 0) ${path(name)} (i32.const 256))`)
const open = (name: keyof typeof PATHS) => ok(`(call $open (i32.const 3) (i32.const 0) ${path(name)} (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 0))`)
const MADE = ok(`(call $mkdir (i32.const 3) ${path('made')})`)
const CLOCK = ok('(call $clock (i32.const 0) (i64.const 0) (i32.const 96))')
/** Waits for the terminal, and for `ms` at most where it says so. */
const wait = (ms?: number) => `(i32.store8 (i32.const 2056) (i32.const 1)) (i32.store (i32.const 2064) (i32.const 0))
  (i32.store (i32.const 2112) (i32.const 1)) (i64.store (i32.const 2120) (i64.const ${(ms ?? 0) * 1_000_000}))
  ${ok(`(call $poll (i32.const 2048) (i32.const 3072) (i32.const ${ms === undefined ? 1 : 2}) (i32.const 16))`)}`
const program = (body: string) => wat(`(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  ${NAMES.map((name, i) => `(data (i32.const ${1024 + 32 * i}) "${PATHS[name]}")`).join('\n')}
  (func (export "_start") ${body}))`)

const LIMITS = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 256 * 1024, maxFuel: 1_000_000, queriesLog: true } as const
const queryTopic = async (): Promise<{ value: JsonValue }> => ({ value: [] })

/** A job of the program, whose every step is by a device that has only what is stored. */
async function job(body: string) {
  const store = new MemoryBytesStore(), cas = () => new ContentAddressedStore({ store })
  const code = await compileWasmContinuation(program(body), { allowWasi: true, maxMemoryBytes: LIMITS.maxMemoryBytes, stackMemoryBytes: 64 * 1024 })
  const descriptor = { ...LIMITS, program: await putWasmContinuationProgram(cas(), code, 'public') }
  /** The step at `timeMs` of a job that started at 10; `null` asks for its start without a time and an id. */
  return async (timeMs: number | null, checkpointRoot: string | null = null) => {
    let seen: boolean | undefined
    const { output } = await executeWasiProcV3({ cas: cas(), descriptor, partition: 'public', context: {}, inputs: { ...(timeMs === null ? {} : { timeMs, intentId: 'a'.repeat(64) }), ...(checkpointRoot === null ? {} : { elapsedMs: timeMs! - 10 }), quantum: { entry: '_start', tty: {}, checkpointRoot, ...(timeMs === null ? { shared: true } : {}) } },
      queryTopic, onQuantumObservations: ({ time }) => { seen = time } })
    return { output: output as { status?: string; rejected?: string; exitCode?: number; checkpointRoot?: string; waitTimeoutMs?: number | null }, seen }
  }
}

it('a program that asks for random numbers is given none where there is no id', async () => {
  const start = await job(ok('(call $random (i32.const 96) (i32.const 32))'))
  expect((await start(null)).output).toEqual({ rejected: NEEDS_TIME_AND_ID })
  expect((await start(10)).output).toMatchObject({ status: 'exited', exitCode: 0 })
})

describe('a job at two times', () => {
  it.each([
    ['only waits for its terminal, without an end', wait()],
    ['waits with an end, which counts from its start', wait(1000), 1000],
    ['looks up and opens what is made for the run', (['proc', 'memory', 'src', 'db', 'sys'] as const).map(name => stat(name) + open(name)).join('') + wait()],
  ] as [string, string, number?][])('is the same one where it %s', async (_, body, waits) => {
    const start = await job(body), first = await start(10)
    expect(first).toMatchObject({ output: { status: 'suspended', waitTimeoutMs: waits ?? null }, seen: false })
    expect(await start(20)).toEqual(first)
    // Nor does it make a difference whether there was one to look at
    expect(await start(null)).toEqual(first)
  })

  it.each([
    ['reads the clock', CLOCK + wait()],
    ['makes a directory, which keeps the time', MADE + wait()],
    ['looks at a file whose text has the time', stat('info') + wait()],
    ['opens it', open('info') + wait()],
    ['reads when its job began', open('boot') + wait()],
  ])('has seen the time where it %s', async (_, body) => {
    const start = await job(body)
    expect(await start(10)).toMatchObject({ output: { status: 'suspended' }, seen: true })
    // Without one to look at it doesn't get a made-up one
    expect((await start(null)).output).toEqual({ rejected: NEEDS_TIME_AND_ID })
  })

  it('wakes from a wait with an end when that has come, however often it was stored before', async () => {
    const step = await job(`${wait(1000)} (call $exit (i32.const 7))`)
    const first = await step(10), later = await step(500, first.output.checkpointRoot), early = await step(1009, later.output.checkpointRoot)
    expect([first, later, early].map(({ output }) => output.waitTimeoutMs)).toEqual([1000, 510, 1])
    expect((await step(1010, early.output.checkpointRoot)).output).toMatchObject({ status: 'exited', exitCode: 7 })
  })
})

it('a run that shows the time of what is made for it shows its own', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const bytes = program(`${stat('src')} (call $exit (i32.wrap_i64 (i64.div_u (i64.load (i32.const 304)) (i64.const 1000000))))`)
  const descriptor = { ...LIMITS, program: casRef((await putBlobDag(cas, bytes, 'public')).hash) }
  expect((await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { timeMs: 42 }, queryTopic })).output).toMatchObject({ exitCode: 42 })
})

it('who changes a file in /src has seen the time, which goes with it and into its commit, and who reads there has not', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), commits: JsonValue[] = []
  let seen = 0
  const host: ChronologFsHost = {
    cas, partition: 'public', queriesLog: true, charge: () => {}, canWrite: () => true, isAdmittedCas: () => false,
    get timeMs() { seen++; return 5_000 },
    askTopic: (topic, query) => ({ value: topic === '$topics' ? ['source'] : (query as { kind: string }).kind === 'summary' ? { defaultBranch: 'main', head: null } : { commits: [] } }),
    stageWrites: (_topic, writes) => { commits.push(...writes.map(write => write.arguments)); return 0 },
  }
  const fs = new ChronologFs(host)
  expect([fs.stat('/src')?.kind, fs.readdir('/src'), fs.stat('/src/none')]).toEqual(['dir', expect.anything(), null])
  expect(seen).toBe(0)
  expect(fs.writeFile('/src/a', new Uint8Array([1]))).toBe(0)
  expect([seen, fs.stat('/src/a')?.updatedAtMs]).toEqual([1, 5_000])
  fs.flushWrites([])
  expect(seen).toBe(2)
  const [{ commits: [commit] }] = commits as unknown as [{ commits: [{ raw: string }] }]
  expect(Buffer.from(commit.raw, 'base64').toString()).toContain('chronolog.local> 5 +0000')
})

// A process that prints the start of a file of each of its packages, and what a device holds it to have done: for the
// devices of one test (`paused-reads-replicas.test.ts`) and for browsers (`tools/test-paused-reads.ts`), so without the compiler.
import { perfCounters } from '@chronolog/canonical'
import { putWasiProcV3Descriptor, putWasmContinuationProgram, seedStandardModules, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, type WasmContinuationProgram } from '@chronolog/materializer'
import { stateRootOf, type LogApplicationSession } from '@chronolog/peer-session'
import type { JsonValue } from '@chronolog/protocol'
import { putPackageDag, putTreeDag } from '@chronolog/records'

export const PACKAGES = 12
export const text = (i: number) => `library ${i} `.padEnd(1_500, `${i} `)
const path = (i: number) => `/pkg/p${i}/lib/a.dist-info/METADATA`

/** Takes its name into its memory, and once it has input prints the start of each package's METADATA. */
export const readerText = (): string => {
  const all = Array.from({ length: PACKAGES }, (_, i) => i)
  return `(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "args_get" (func $args (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 8) "\\00\\10\\00\\00\\0c\\00\\00\\00")
    ${all.map(i => `(data (i32.const ${1024 + i * 64}) "${path(i)}")`).join(' ')}
    (func $ok (param $errno i32) (if (local.get $errno) (then (call $exit (local.get $errno)))))
    (func $show (param $path i32) (param $length i32)
      (call $ok (call $open (i32.const 3) (i32.const 0) (local.get $path) (local.get $length) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)))
      (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 24)))
      (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 24))))
    (func (export "_start")
      (call $ok (call $args (i32.const 64) (i32.const 128)))
      (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))
      ${all.map(i => `(call $show (i32.const ${1024 + i * 64}) (i32.const ${path(i).length}))`).join('\n')}))`
}
/** What the process has printed at its end. */
export const PRINTED = Array.from({ length: PACKAGES }, (_, i) => text(i).slice(0, 12)).join('')
export const READER_LIMITS = { maxMemoryBytes: 1 << 20, stackMemoryBytes: 65_536 }

/** Binds a process tree for the program, whose packages `app` stores. The answer is the descriptor to spawn. */
export async function bindReader(app: LogApplicationSession, program: WasmContinuationProgram): Promise<string> {
  const imports = await seedStandardModules(app.cas), packages: Record<string, string> = {}
  for (let i = 0; i < PACKAGES; i++) {
    const { ref: libRoot } = await putTreeDag(app.cas, { 'a.dist-info/METADATA': text(i) }, 'public')
    packages[`p${i}`] = (await putPackageDag(app.cas, { name: `p${i}`, version: '1', runtime: 'wasi-proc-v3', files: { 'manifest.json': '{}' }, tool: { libRoot } }, 'public')).ref
  }
  const descriptorRef = await putWasiProcV3Descriptor(app.cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages,
    program: await putWasmContinuationProgram(app.cas, program, 'public'), maxMemoryBytes: READER_LIMITS.maxMemoryBytes, maxFuel: 5_000_000 }, 'public')
  const bound = await app.session.bindTopic({ topic: 'procs', module: imports['chronolog/proc-tree']!, imports, config: { derive: { descriptors: [descriptorRef] } } })
  if (!bound.ok) throw new Error('READER_NOT_BOUND')
  await app.sync()
  return descriptorRef
}

/**
 * Both steps of a process of its own, by `app`. A step that runs again loads first what it stopped for, also on another
 * device in the same JavaScript realm: the name, in the process's memory, makes its steps others.
 */
export async function runReader(app: LogApplicationSession, descriptorRef: string, pid: string, name = pid): Promise<void> {
  const send = async (command: string, args: Record<string, JsonValue>): Promise<void> => {
    const op = await app.submit({ updates: [{ topic: 'procs', input: { command, arguments: args } }], attest: true })
    await app.session.publishAttestations()
    await app.sync()
    const { outcome } = await op.materialized()
    if (outcome !== 'accepted') throw new Error(`READER_${command.toUpperCase()}_${outcome}`)
  }
  await send('spawn', { pid, descriptorRef, wasi: true, entry: '_start', argv: [name] })
  await send('deliver', { pid, kind: 'message', data: 'go', step: true })
}

export const processOf = (app: LogApplicationSession, pid: string) => app.query<Record<string, JsonValue>>('procs', { query: 'get', arguments: { pid } })

/** What `app` holds the log to have done: its state, each process, and the output and reads of each step it has an answer for. */
export async function known(app: LogApplicationSession) {
  const pids = (await app.query<{ pid: string }[]>('procs', { query: 'tree', arguments: {} })).map(p => p.pid)
  return {
    state: stateRootOf(app.session.getEngine('os')),
    processes: await Promise.all(pids.map(pid => processOf(app, pid))),
    answers: app.session.derivationAnswers().map(({ keys, outputRoot, readsRoot }) => [keys.drvHash, outputRoot, readsRoot]).sort(),
  }
}

/** How often a step waited where it was for content, and how often it started again for it. */
export const stops = () => ({ pauses: perfCounters()['wasi-proc-v3.fault-pause'] ?? 0, restarts: perfCounters()['wasi-proc-v3.fault-restart'] ?? 0 })

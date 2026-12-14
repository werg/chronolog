import binaryen from 'binaryen'
import { describe, expect, it, type TestContext } from 'vitest'
import {
  clearPureWasiProcV3Memo, putWasiProcV3Descriptor, putWasmContinuationProgram,
  seedStandardModules, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
} from '@chronolog/materializer'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import type { JsonValue } from '@chronolog/protocol'
import { MemoryBytesStore, putPackageDag } from '@chronolog/records'
import { compileWasmContinuation } from '../../materializer/src/wasm-continuation-compiler.js'

// A sliced job's child process may get pipe ends as its standard streams, as
// `subprocess.run(capture_output=True)` gives it (docs/WASI_PROCESSES.md#child-processes). The pipe
// is the process tree's: a read of an empty pipe and a write to a full one wait while another
// process holds the other end, the processes holding a pipe go on in the fact that changes it, and
// a process that ends lets go of its ends. Every replica folds the same tree.

const SLACK_MS = 2_500
const QUANTUM = 200_000
const MEMORY = { maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024 }

interface ProcessRow {
  readonly pid: string
  readonly status: string
  readonly exitCode: number | null
  readonly step: number
  readonly waitReason: string | null
  readonly command?: string
  readonly signal?: number
}

function wasm(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

const IMPORTS = `
  (import "wasi_ext" "pipe" (func $pipe (param i32) (result i32)))
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))`

// Runs `/pkg/<command>` with a pipe as its stdout and reads it to end of file, then waits for it.
// `print`: writes `got:` and what it read, and exits with the child's exit code, or 64 + the
// signal that ended it. `count`: exits with the KiB it read.
function capture(command: string, mode: 'print' | 'count'): Uint8Array {
  const path = `/pkg/${command}`
  return wasm(`(module ${IMPORTS}
    (memory (export "memory") 2)
    (data (i32.const 90) "got:")
    (data (i32.const 100) "${path}")
    (func (export "_start") (local $rc i32) (local $n i32) (local $len i32) (local $status i32)
      (drop (call $pipe (i32.const 0)))
      ;; In the child: dup2(w, 1), close(r), close(w)
      (i32.store (i32.const 32) (i32.const 1)) (i32.store (i32.const 36) (i32.load (i32.const 4))) (i32.store (i32.const 40) (i32.const 1))
      (i32.store (i32.const 44) (i32.const 2)) (i32.store (i32.const 48) (i32.load (i32.const 0))) (i32.store (i32.const 52) (i32.const 0))
      (i32.store (i32.const 56) (i32.const 2)) (i32.store (i32.const 60) (i32.load (i32.const 4))) (i32.store (i32.const 64) (i32.const 0))
      (local.set $rc (call $spawn (i32.const 100) (i32.const ${path.length}) (i32.const 0) (i32.const 0) (i32.const 32) (i32.const 3) (i32.const 16)))
      (if (local.get $rc) (then (call $exit (i32.add (i32.const 100) (local.get $rc)))))
      (drop (call $close (i32.load (i32.const 4))))
      (block $done (loop $l
        (i32.store (i32.const 200) (i32.add (i32.const 256) (${mode === 'print' ? 'local.get $len' : 'i32.const 0'})))
        (i32.store (i32.const 204) (i32.const ${mode === 'print' ? 1024 : 65536}))
        (local.set $rc (call $read (i32.load (i32.const 0)) (i32.const 200) (i32.const 1) (i32.const 208)))
        (if (local.get $rc) (then (call $exit (i32.add (i32.const 150) (local.get $rc)))))
        (local.set $n (i32.load (i32.const 208)))
        (br_if $done (i32.eqz (local.get $n)))
        (local.set $len (i32.add (local.get $len) (local.get $n)))
        (br $l)))
      (local.set $rc (call $wait (i32.load (i32.const 16)) (i32.const 20) (i32.const 0)))
      (if (local.get $rc) (then (call $exit (i32.add (i32.const 200) (local.get $rc)))))
      ${mode === 'count' ? '(call $exit (i32.shr_u (local.get $len) (i32.const 10)))' : ''}
      (i32.store (i32.const 200) (i32.const 90)) (i32.store (i32.const 204) (i32.const 4))
      (i32.store (i32.const 208) (i32.const 256)) (i32.store (i32.const 212) (local.get $len))
      (drop (call $write (i32.const 1) (i32.const 200) (i32.const 2) (i32.const 216)))
      (local.set $status (i32.load (i32.const 20)))
      (if (i32.and (local.get $status) (i32.const 127))
        (then (call $exit (i32.add (i32.const 64) (i32.and (local.get $status) (i32.const 127))))))
      (call $exit (i32.shr_u (local.get $status) (i32.const 8)))))`)
}

// Starts `/pkg/slow` with a pipe as its stdout and gives the read end to `/pkg/rd` as its stdin.
// With `wait`, it first waits until the pipe has bytes (the pipe is then the process tree's when
// `rd` starts). Exits with the exit codes of both added.
function relay(wait: boolean): Uint8Array {
  return wasm(`(module ${IMPORTS}
    (memory (export "memory") 2)
    (data (i32.const 100) "/pkg/slow")
    (data (i32.const 120) "/pkg/rd")
    (func (export "_start") (local $rc i32)
      (drop (call $pipe (i32.const 0)))
      (i32.store (i32.const 32) (i32.const 1)) (i32.store (i32.const 36) (i32.load (i32.const 4))) (i32.store (i32.const 40) (i32.const 1))
      (i32.store (i32.const 44) (i32.const 2)) (i32.store (i32.const 48) (i32.load (i32.const 0))) (i32.store (i32.const 52) (i32.const 0))
      (i32.store (i32.const 56) (i32.const 2)) (i32.store (i32.const 60) (i32.load (i32.const 4))) (i32.store (i32.const 64) (i32.const 0))
      (local.set $rc (call $spawn (i32.const 100) (i32.const 9) (i32.const 0) (i32.const 0) (i32.const 32) (i32.const 3) (i32.const 16)))
      (if (local.get $rc) (then (call $exit (i32.add (i32.const 200) (local.get $rc)))))
      (drop (call $close (i32.load (i32.const 4))))
      ${wait ? `(i32.store8 (i32.const 308) (i32.const 1)) (i32.store (i32.const 316) (i32.load (i32.const 0)))
      (drop (call $poll (i32.const 300) (i32.const 400) (i32.const 1) (i32.const 450)))` : ''}
      ;; In rd: dup2(r, 0), close(r)
      (i32.store (i32.const 72) (i32.const 1)) (i32.store (i32.const 76) (i32.load (i32.const 0))) (i32.store (i32.const 80) (i32.const 0))
      (i32.store (i32.const 84) (i32.const 2)) (i32.store (i32.const 88) (i32.load (i32.const 0))) (i32.store (i32.const 92) (i32.const 0))
      (local.set $rc (call $spawn (i32.const 120) (i32.const 7) (i32.const 0) (i32.const 0) (i32.const 72) (i32.const 2) (i32.const 20)))
      (if (local.get $rc) (then (call $exit (i32.add (i32.const 210) (local.get $rc)))))
      (drop (call $close (i32.load (i32.const 0))))
      (if (call $wait (i32.load (i32.const 20)) (i32.const 24) (i32.const 0)) (then (call $exit (i32.const 220))))
      (if (call $wait (i32.load (i32.const 16)) (i32.const 28) (i32.const 0)) (then (call $exit (i32.const 230))))
      (call $exit (i32.add (i32.shr_u (i32.load (i32.const 24)) (i32.const 8)) (i32.shr_u (i32.load (i32.const 28)) (i32.const 8))))))`)
}

// Gives `/pkg/fd5` the pipe's write end (fd 5) as itself, passed explicitly with dup2(w, w) when
// `keep`, and reads the pipe to end of file: writes `got:` and what it read, exits with the child's code.
function pass(keep: boolean): Uint8Array {
  return wasm(`(module ${IMPORTS}
    (memory (export "memory") 2)
    (data (i32.const 90) "got:")
    (data (i32.const 100) "/pkg/fd5")
    (func (export "_start") (local $rc i32) (local $n i32) (local $len i32)
      (drop (call $pipe (i32.const 0)))
      (if (i32.ne (i32.load (i32.const 4)) (i32.const 5)) (then (call $exit (i32.const 250))))
      ;; In the child: close(r)${keep ? ', dup2(w, w)' : ''}
      (i32.store (i32.const 32) (i32.const 2)) (i32.store (i32.const 36) (i32.load (i32.const 0))) (i32.store (i32.const 40) (i32.const 0))
      (i32.store (i32.const 44) (i32.const 1)) (i32.store (i32.const 48) (i32.load (i32.const 4))) (i32.store (i32.const 52) (i32.load (i32.const 4)))
      (local.set $rc (call $spawn (i32.const 100) (i32.const 8) (i32.const 0) (i32.const 0) (i32.const 32) (i32.const ${keep ? 2 : 1}) (i32.const 16)))
      (if (local.get $rc) (then (call $exit (i32.add (i32.const 100) (local.get $rc)))))
      (drop (call $close (i32.load (i32.const 4))))
      (block $done (loop $l
        (i32.store (i32.const 200) (i32.add (i32.const 256) (local.get $len))) (i32.store (i32.const 204) (i32.const 1024))
        (local.set $rc (call $read (i32.load (i32.const 0)) (i32.const 200) (i32.const 1) (i32.const 208)))
        (if (local.get $rc) (then (call $exit (i32.add (i32.const 150) (local.get $rc)))))
        (local.set $n (i32.load (i32.const 208)))
        (br_if $done (i32.eqz (local.get $n)))
        (local.set $len (i32.add (local.get $len) (local.get $n)))
        (br $l)))
      (if (call $wait (i32.load (i32.const 16)) (i32.const 20) (i32.const 0)) (then (call $exit (i32.const 220))))
      (i32.store (i32.const 200) (i32.const 90)) (i32.store (i32.const 204) (i32.const 4))
      (i32.store (i32.const 208) (i32.const 256)) (i32.store (i32.const 212) (local.get $len))
      (drop (call $write (i32.const 1) (i32.const 200) (i32.const 2) (i32.const 216)))
      (call $exit (i32.shr_u (i32.load (i32.const 20)) (i32.const 8)))))`)
}

// Passes its preopened root (fd 3) to `/pkg/hello` as fd 6 (dup2(3, 6)), waits for it and exits with its code.
const ROOT = wasm(`(module ${IMPORTS}
  (memory (export "memory") 1)
  (data (i32.const 100) "/pkg/hello")
  (func (export "_start") (local $rc i32)
    (i32.store (i32.const 32) (i32.const 1)) (i32.store (i32.const 36) (i32.const 3)) (i32.store (i32.const 40) (i32.const 6))
    (local.set $rc (call $spawn (i32.const 100) (i32.const 10) (i32.const 0) (i32.const 0) (i32.const 32) (i32.const 1) (i32.const 16)))
    (if (local.get $rc) (then (call $exit (i32.add (i32.const 100) (local.get $rc)))))
    (if (call $wait (i32.load (i32.const 16)) (i32.const 20) (i32.const 0)) (then (call $exit (i32.const 220))))
    (call $exit (i32.shr_u (i32.load (i32.const 20)) (i32.const 8)))))`)

// Runs `/pkg/rd` with its own descriptors, waits for it and exits with its code.
const RUN_RD = wasm(`(module ${IMPORTS}
  (memory (export "memory") 1)
  (data (i32.const 100) "/pkg/rd")
  (func (export "_start") (local $rc i32)
    (local.set $rc (call $spawn (i32.const 100) (i32.const 7) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 16)))
    (if (local.get $rc) (then (call $exit (i32.add (i32.const 100) (local.get $rc)))))
    (if (call $wait (i32.load (i32.const 16)) (i32.const 20) (i32.const 0)) (then (call $exit (i32.const 220))))
    (call $exit (i32.shr_u (i32.load (i32.const 20)) (i32.const 8)))))`)

// Starts `/pkg/runrd` with a pipe's read end as its stdin, writes a line to the pipe, runs a few
// slices, closes the pipe, waits for it and exits with its code.
const FEED = wasm(`(module ${IMPORTS}
  (memory (export "memory") 2)
  (data (i32.const 90) "a\\n")
  (data (i32.const 100) "/pkg/runrd")
  (func (export "_start") (local $rc i32) (local $i i32)
    (drop (call $pipe (i32.const 0)))
    (i32.store (i32.const 32) (i32.const 1)) (i32.store (i32.const 36) (i32.load (i32.const 0))) (i32.store (i32.const 40) (i32.const 0))
    (i32.store (i32.const 44) (i32.const 2)) (i32.store (i32.const 48) (i32.load (i32.const 0))) (i32.store (i32.const 52) (i32.const 0))
    (i32.store (i32.const 56) (i32.const 2)) (i32.store (i32.const 60) (i32.load (i32.const 4))) (i32.store (i32.const 64) (i32.const 0))
    (local.set $rc (call $spawn (i32.const 100) (i32.const 10) (i32.const 0) (i32.const 0) (i32.const 32) (i32.const 3) (i32.const 16)))
    (if (local.get $rc) (then (call $exit (i32.add (i32.const 100) (local.get $rc)))))
    (drop (call $close (i32.load (i32.const 0))))
    (i32.store (i32.const 200) (i32.const 90)) (i32.store (i32.const 204) (i32.const 2))
    (drop (call $write (i32.load (i32.const 4)) (i32.const 200) (i32.const 1) (i32.const 208)))
    (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l (i32.lt_u (local.get $i) (i32.const 120000))))
    (drop (call $close (i32.load (i32.const 4))))
    (if (call $wait (i32.load (i32.const 16)) (i32.const 20) (i32.const 0)) (then (call $exit (i32.const 220))))
    (call $exit (i32.shr_u (i32.load (i32.const 20)) (i32.const 8)))))`)

// Writes a line to fd 5 and exits with the write's error (0, or 8 when fd 5 is not open).
const FD5 = wasm(`(module ${IMPORTS}
  (memory (export "memory") 1)
  (data (i32.const 64) "kept\\n")
  (func (export "_start")
    (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 5))
    (call $exit (call $write (i32.const 5) (i32.const 0) (i32.const 1) (i32.const 8)))))`)

// Reads its stdin to end of file and writes `got:` and what it read; exits 5, or 100 + a read's error.
const READ = wasm(`(module ${IMPORTS}
  (memory (export "memory") 1)
  (data (i32.const 90) "got:")
  (func (export "_start") (local $rc i32) (local $n i32) (local $len i32)
    (block $done (loop $l
      (i32.store (i32.const 200) (i32.add (i32.const 256) (local.get $len))) (i32.store (i32.const 204) (i32.const 1024))
      (local.set $rc (call $read (i32.const 0) (i32.const 200) (i32.const 1) (i32.const 208)))
      (if (local.get $rc) (then (call $exit (i32.add (i32.const 100) (local.get $rc)))))
      (local.set $n (i32.load (i32.const 208)))
      (br_if $done (i32.eqz (local.get $n)))
      (local.set $len (i32.add (local.get $len) (local.get $n)))
      (br $l)))
    (i32.store (i32.const 200) (i32.const 90)) (i32.store (i32.const 204) (i32.const 4))
    (i32.store (i32.const 208) (i32.const 256)) (i32.store (i32.const 212) (local.get $len))
    (drop (call $write (i32.const 1) (i32.const 200) (i32.const 2) (i32.const 216)))
    (call $exit (i32.const 5))))`)

/** Writes `text` to stdout. */
const say = (at: number, text: string): string =>
  `(i32.store (i32.const 0) (i32.const ${at})) (i32.store (i32.const 4) (i32.const ${text.length}))
   (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))`

const HELLO = wasm(`(module ${IMPORTS}
  (memory (export "memory") 1)
  (data (i32.const 64) "hi\\n")
  (func (export "_start") ${say(64, 'hi\n')} (call $exit (i32.const 3))))`)

// Writes a line, runs a few slices, writes another and exits.
const SLOW = wasm(`(module ${IMPORTS}
  (memory (export "memory") 1)
  (data (i32.const 64) "a\\n")
  (data (i32.const 68) "b\\n")
  (func (export "_start") (local $i i32)
    ${say(64, 'a\n')}
    (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l (i32.lt_u (local.get $i) (i32.const 120000))))
    ${say(68, 'b\n')}
    (call $exit (i32.const 0))))`)

// Writes 100 KiB, more than a pipe holds, a write at a time, and exits.
const FLOOD = wasm(`(module ${IMPORTS}
  (memory (export "memory") 3)
  (func (export "_start") (local $done i32)
    (block $end (loop $l
      (br_if $end (i32.ge_u (local.get $done) (i32.const 102400)))
      (i32.store (i32.const 0) (i32.add (i32.const 1024) (local.get $done)))
      (i32.store (i32.const 4) (i32.sub (i32.const 102400) (local.get $done)))
      (if (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)) (then (call $exit (i32.const 9))))
      (local.set $done (i32.add (local.get $done) (i32.load (i32.const 8))))
      (br $l)))
    (call $exit (i32.const 0))))`)

const LOOP = wasm(`(module ${IMPORTS}
  (memory (export "memory") 1)
  (func (export "_start") (local $i i32) (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $l))))`)

async function fixture(context: TestContext) {
  clearPureWasiProcV3Memo()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity({ accountId: 'owner' })
  const genesis = await createLog(host, { settlement: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
    creator: identity, domains: [{ domain: 'os', label: 'public', isDefaultDomain: true, topics: ['procs', 'vfs'] }],
  })
  const app = await LogApplicationSession.open({
    genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
    derive: { policy: { mode: 'execute' }, attest: true },
  })
  context.onTestFinished(() => app.close())
  await app.sync()
  const std = await seedStandardModules(app.cas)
  const stoppable = async (bytes: Uint8Array) =>
    putWasmContinuationProgram(app.cas, await compileWasmContinuation(bytes, { ...MEMORY, allowWasi: true, polls: 'io+fuel' }))
  const pkg = async (name: string, bytes: Uint8Array, build = true) =>
    (await putPackageDag(app.cas, {
      name, runtime: 'wasi-proc-v3', files: { [`bin/${name}.wasm`]: bytes },
      tool: { bin: { [name]: `bin/${name}.wasm` }, ...(build ? { continuation: { [name]: await stoppable(bytes) } } : {}) },
    })).ref
  const packages: Record<string, string> = {
    hello: await pkg('hello', HELLO), inline: await pkg('inline', HELLO, false), slow: await pkg('slow', SLOW),
    flood: await pkg('flood', FLOOD), loop: await pkg('loop', LOOP), rd: await pkg('rd', READ, false),
    fd5: await pkg('fd5', FD5), runrd: await pkg('runrd', RUN_RD),
  }
  const descriptors: Record<string, string> = {}
  for (const [name, bytes] of Object.entries({
    hello: capture('hello', 'print'), inline: capture('inline', 'print'), slow: capture('slow', 'print'),
    flood: capture('flood', 'count'), loop: capture('loop', 'print'), relay: relay(true), early: relay(false),
    pass: pass(true), closed: pass(false), root: ROOT, feed: FEED,
  })) {
    descriptors[name] = await putWasiProcV3Descriptor(app.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: await stoppable(bytes), maxMemoryBytes: MEMORY.maxMemoryBytes, maxFuel: 1_000_000_000,
    })
  }
  expect((await app.session.bindTopic({
    domain: 'os', topic: 'procs', module: std['chronolog/proc-tree']!, imports: std,
    config: { derive: { descriptors: Object.values(descriptors) } },
  })).ok).toBe(true)
  await app.sync()
  const tree = (session = app) => session.query<ProcessRow[]>('procs', { query: 'tree', arguments: {} })
  const pipes = (session = app) => session.query<{ id: string; bytes: number; readers: string[]; writers: string[] }[]>('procs', { query: 'pipes', arguments: {} })
  const row = async (pid: string) => (await tree()).find(p => p.pid === pid)
  const get = (pid: string) => app.query<Record<string, JsonValue>>('procs', { query: 'get', arguments: { pid } })
  async function send(command: string, args: Record<string, JsonValue>) {
    const op = await app.submit({ updates: [{ topic: 'procs', input: { command, arguments: args } }] })
    await app.sync()
    return op.materialized()
  }
  const spawn = (pid: string, program: string) => send('spawn', {
    pid, descriptorRef: descriptors[program]!, argv: [pid], packages, tty: { cols: 80, rows: 24 },
    halt: { mode: 'quantum', fuelPolicy: 'per-transition', maxFuel: 1_000_000_000, quantumFuel: QUANTUM },
  })
  /** Step a process while it is busy (a slice at a time), at most `limit` times. */
  const stepWhileBusy = async (pid: string, limit = 6) => {
    for (let i = 0; i < limit && (await row(pid))?.status === 'yielded'; i++) expect(await send('step', { pid })).toMatchObject({ outcome: 'accepted' })
  }
  async function reopen(mode: 'execute' | 'trust') {
    const replica = await LogApplicationSession.open({
      genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: { policy: mode === 'execute' ? { mode } : { mode, trustedSigners: '*', threshold: 1 }, attest: false },
    })
    context.onTestFinished(() => replica.close())
    await replica.sync()
    expect(replica.session.interruptedFolds.size).toBe(0)
    return replica
  }
  return { tree, pipes, row, get, send, spawn, stepWhileBusy, reopen }
}

describe('pipes between processes', () => {
  it('captures a child process\'s output through a pipe: the reader waits for it, and reads end of file once it exits', async context => {
    const { tree, pipes, row, get, spawn, stepWhileBusy, reopen } = await fixture(context)
    // A child that writes at once and exits: one fact, the child a process of its own.
    expect(await spawn('run', 'hello')).toMatchObject({ outcome: 'accepted' })
    expect(await row('run.2')).toMatchObject({ command: 'hello', status: 'exited', exitCode: 3 })
    expect(await row('run')).toMatchObject({ status: 'exited', exitCode: 3 })
    // What the child wrote went to its parent through the pipe, not to the terminal.
    expect(await get('run')).toMatchObject({ stdout: 'got:hi\r\n' })
    // A child that writes, runs a few slices, then writes again: its reader waits on the pipe.
    expect(await spawn('cap', 'slow')).toMatchObject({ outcome: 'accepted' })
    expect(await row('cap')).toMatchObject({ status: 'waiting', waitReason: 'pipe' })
    expect(await row('cap.2')).toMatchObject({ command: 'slow', status: 'yielded' })
    expect(await pipes()).toEqual([{ id: 'cap:1', bytes: 0, readers: ['cap'], writers: ['cap.2'] }])
    await stepWhileBusy('cap.2')
    expect(await row('cap.2')).toMatchObject({ status: 'exited', exitCode: 0 })
    expect(await row('cap')).toMatchObject({ status: 'exited', exitCode: 0 })
    expect(await get('cap')).toMatchObject({ stdout: 'got:a\r\nb\r\n' })
    // Nobody holds it any more: it is gone.
    expect(await pipes()).toEqual([])
    // The nearest refusal: a command without a stoppable build runs inside the step, its pipe local.
    expect(await spawn('old', 'inline')).toMatchObject({ outcome: 'accepted' })
    expect(await row('old')).toMatchObject({ status: 'exited', exitCode: 3 })
    expect(await row('old.2')).toBeUndefined()
    expect(await get('old')).toMatchObject({ stdout: 'got:hi\r\n' })
    const final = await tree()
    for (const mode of ['execute', 'trust'] as const) {
      const replica = await reopen(mode)
      expect(await tree(replica)).toEqual(final)
      expect(await pipes(replica)).toEqual([])
    }
  })

  it('makes a writer wait while its pipe is full, and gives a reader end of file when its writer is killed', async context => {
    const { tree, pipes, row, send, spawn, stepWhileBusy, reopen } = await fixture(context)
    // 100 KiB through a pipe of 64 KiB: the writer waits until the reader takes some.
    expect(await spawn('big', 'flood')).toMatchObject({ outcome: 'accepted' })
    await stepWhileBusy('big.2')
    await stepWhileBusy('big')
    // Its first step filled the pipe and waited; the reader's reads woke it until it was done.
    expect(await row('big.2')).toMatchObject({ command: 'flood', status: 'exited', exitCode: 0, step: 2 })
    expect(await row('big')).toMatchObject({ status: 'exited', exitCode: 100 })
    // A writer that never writes: killing it closes its end, and its reader reads end of file.
    expect(await spawn('hang', 'loop')).toMatchObject({ outcome: 'accepted' })
    expect(await row('hang')).toMatchObject({ status: 'waiting', waitReason: 'pipe' })
    expect(await send('signal', { pid: 'hang.2', signal: 'SIGKILL' })).toMatchObject({ outcome: 'accepted' })
    expect(await row('hang.2')).toMatchObject({ status: 'killed', exitCode: 137 })
    expect(await row('hang')).toMatchObject({ status: 'exited', exitCode: 64 + 9 })
    expect(await pipes()).toEqual([])
    const final = await tree()
    for (const mode of ['execute', 'trust'] as const) expect(await tree(await reopen(mode))).toEqual(final)
  })

  it('gives up a step whose child inside it would wait on a pipe, and runs it again once the pipe changes', async context => {
    const { tree, pipes, row, get, spawn, stepWhileBusy, reopen } = await fixture(context)
    // The job waits until the pipe has a line, then starts a reader without a stoppable build inside
    // its step. The reader reads it and would wait for more: the step is given up, the line kept.
    expect(await spawn('relay', 'relay')).toMatchObject({ outcome: 'accepted' })
    // Its first step waited for the line, its second was given up.
    expect(await row('relay')).toMatchObject({ status: 'waiting', waitReason: 'pipe', step: 2 })
    expect(await row('relay.2')).toMatchObject({ command: 'slow', status: 'yielded' })
    expect(await pipes()).toEqual([{ id: 'relay:1', bytes: 2, readers: ['relay'], writers: ['relay.2'] }])
    // The writer writes its second line and exits: the step runs again, and the reader reads both lines and end of file.
    await stepWhileBusy('relay.2')
    expect(await row('relay.2')).toMatchObject({ status: 'exited', exitCode: 0 })
    expect(await row('relay')).toMatchObject({ status: 'exited', exitCode: 5 })
    expect(await get('relay')).toMatchObject({ stdout: 'got:a\r\nb\r\n' })
    expect(await pipes()).toEqual([])
    // The nearest refusal: a reader inside the step that made the pipe cannot wait for it (EAGAIN).
    expect(await spawn('early', 'early')).toMatchObject({ outcome: 'accepted' })
    await stepWhileBusy('early.2')
    expect(await row('early')).toMatchObject({ status: 'exited', exitCode: 106 })
    // A child process whose first step is given up gets its pipe stdin again when that step runs again.
    expect(await spawn('feed', 'feed')).toMatchObject({ outcome: 'accepted' })
    expect(await row('feed.2')).toMatchObject({ command: 'runrd', status: 'waiting', waitReason: 'pipe' })
    expect(await get('feed.2')).toMatchObject({ checkpointRoot: null })
    await stepWhileBusy('feed')
    expect(await row('feed.2')).toMatchObject({ status: 'exited', exitCode: 5 })
    expect(await row('feed')).toMatchObject({ status: 'exited', exitCode: 5 })
    expect(await get('feed')).toMatchObject({ stdout: 'got:a\r\n' })
    const final = await tree()
    for (const mode of ['execute', 'trust'] as const) expect(await tree(await reopen(mode))).toEqual(final)
  })

  it('passes a child process a pipe end above its standard streams that its spawn names, and closes the others', async context => {
    const { tree, row, get, spawn, reopen } = await fixture(context)
    // dup2(w, w) in its file actions: the child process holds the write end at fd 5 and writes there.
    expect(await spawn('pass', 'pass')).toMatchObject({ outcome: 'accepted' })
    expect(await row('pass.2')).toMatchObject({ command: 'fd5', status: 'exited', exitCode: 0 })
    expect(await row('pass')).toMatchObject({ status: 'exited', exitCode: 0 })
    expect(await get('pass')).toMatchObject({ stdout: 'got:kept\r\n' })
    // The nearest refusal: not named, fd 5 closes in the child as if close-on-exec (EBADF), and the reader reads end of file.
    expect(await spawn('closed', 'closed')).toMatchObject({ outcome: 'accepted' })
    expect(await row('closed.2')).toMatchObject({ command: 'fd5', status: 'exited', exitCode: 8 })
    expect(await row('closed')).toMatchObject({ status: 'exited', exitCode: 8 })
    expect(await get('closed')).toMatchObject({ stdout: 'got:' })
    // Passed a descriptor that is not a pipe end (its root, as fd 6): the child runs inside the step.
    expect(await spawn('root', 'root')).toMatchObject({ outcome: 'accepted' })
    expect(await row('root')).toMatchObject({ status: 'exited', exitCode: 3 })
    expect(await row('root.2')).toBeUndefined()
    const final = await tree()
    for (const mode of ['execute', 'trust'] as const) expect(await tree(await reopen(mode))).toEqual(final)
  })

  it('lets a fork hold the pipe ends its process holds: the reader reads end of file once both writers let go', async context => {
    const { tree, pipes, row, get, send, spawn, stepWhileBusy, reopen } = await fixture(context)
    expect(await spawn('cap', 'slow')).toMatchObject({ outcome: 'accepted' })
    expect(await row('cap')).toMatchObject({ status: 'waiting', waitReason: 'pipe' })
    // A fork of the writer after its first line holds the write end too, and has a PID of its own.
    expect(await send('fork', { pid: 'cap.2', childPid: 'twin' })).toMatchObject({ outcome: 'accepted' })
    expect(await pipes()).toEqual([{ id: 'cap:1', bytes: 0, readers: ['cap'], writers: ['cap.2', 'twin'] }])
    expect(await get('twin')).toMatchObject({ guestPid: 3, parentPid: 'cap.2' })
    expect(await get('cap')).toMatchObject({ nextGuestPid: 4 })
    // Its process writes its second line and exits; the fork still holds the write end, so the reader waits on.
    await stepWhileBusy('cap.2')
    expect(await row('cap.2')).toMatchObject({ status: 'exited', exitCode: 0 })
    expect(await row('cap')).toMatchObject({ status: 'waiting', waitReason: 'pipe' })
    expect(await pipes()).toEqual([{ id: 'cap:1', bytes: 0, readers: ['cap'], writers: ['twin'] }])
    // The fork goes on from the same point: its second line reaches the reader, then end of file.
    await stepWhileBusy('twin')
    expect(await row('twin')).toMatchObject({ status: 'exited', exitCode: 0 })
    expect(await row('cap')).toMatchObject({ status: 'exited', exitCode: 0 })
    expect(await get('cap')).toMatchObject({ stdout: 'got:a\r\nb\r\nb\r\n' })
    expect(await pipes()).toEqual([])
    const final = await tree()
    for (const mode of ['execute', 'trust'] as const) expect(await tree(await reopen(mode))).toEqual(final)
  })
})

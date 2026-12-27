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

// The pipes of a job (docs/WASI_PROCESSES.md, "A long-running job"): a read of an empty one and a write to a full one wait while
// another process holds the other end, whichever step that goes on in. A process that ends lets go of its ends. Every replica
// folds the same tree.

const SLACK_MS = 2_500
const QUANTUM = 400_000
const MEMORY = { maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024 }

interface ProcessRow {
  readonly pid: string
  readonly status: string
  readonly exitCode: number | null
  readonly step: number
  readonly waitReason: string | null
}

function wasm(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

const IMPORTS = `
  (import "wasi_ext" "pipe" (func $pipe (param i32 i32) (result i32)))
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
      (drop (call $pipe (i32.const 0) (i32.const 0)))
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
      (drop (call $pipe (i32.const 0) (i32.const 0)))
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

// Leaves `/pkg/fd5` the pipe's write end (fd 5) when `keep`, or closes it in the child, and reads the pipe to end of file: writes `got:` and what it read, exits with the child's code.
function pass(keep: boolean): Uint8Array {
  return wasm(`(module ${IMPORTS}
    (memory (export "memory") 2)
    (data (i32.const 90) "got:")
    (data (i32.const 100) "/pkg/fd5")
    (func (export "_start") (local $rc i32) (local $n i32) (local $len i32)
      (drop (call $pipe (i32.const 0) (i32.const 0)))
      (if (i32.ne (i32.load (i32.const 4)) (i32.const 5)) (then (call $exit (i32.const 250))))
      ;; In the child: close(r)${keep ? '' : ', close(w)'}
      (i32.store (i32.const 32) (i32.const 2)) (i32.store (i32.const 36) (i32.load (i32.const 0))) (i32.store (i32.const 40) (i32.const 0))
      (i32.store (i32.const 44) (i32.const 2)) (i32.store (i32.const 48) (i32.load (i32.const 4))) (i32.store (i32.const 52) (i32.const 0))
      (local.set $rc (call $spawn (i32.const 100) (i32.const 8) (i32.const 0) (i32.const 0) (i32.const 32) (i32.const ${keep ? 1 : 2}) (i32.const 16)))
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
    (drop (call $pipe (i32.const 0) (i32.const 0)))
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
  const identity = createLogIdentity()
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK_MS, intervalMs: 0 }),
    creator: identity, creatorAccountId: 'owner',
  })
  const app = await LogApplicationSession.open({
    genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
    derive: { policy: { mode: 'execute' }, attest: 'all' },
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
    topic: 'procs', module: std['chronolog/proc-tree']!, imports: std,
    config: { derive: { descriptors: Object.values(descriptors) } },
  })).ok).toBe(true)
  await app.sync()
  const tree = (session = app) => session.query<ProcessRow[]>('procs', { query: 'tree', arguments: {} })
  const row = async (pid: string) => (await tree()).find(p => p.pid === pid)
  const get = (pid: string) => app.query<Record<string, JsonValue>>('procs', { query: 'get', arguments: { pid } })
  async function send(command: string, args: Record<string, JsonValue>) {
    const op = await app.submit({ updates: [{ topic: 'procs', input: { command, arguments: args } }] })
    await app.session.publishAttestations()
    await app.sync()
    return op.materialized()
  }
  const spawn = (pid: string, program: string) => send('spawn', {
    pid, descriptorRef: descriptors[program]!, argv: [pid], packages, tty: { cols: 80, rows: 24 },
    halt: { mode: 'quantum', fuelPolicy: 'per-transition', maxFuel: 1_000_000_000, quantumFuel: QUANTUM },
  })
  /** Steps of `pid` while it is busy, a slice at a time, until it ends. */
  const ends = async (pid: string) => {
    for (let i = 0; i < 40 && (await row(pid))?.status === 'yielded'; i++) expect(await send('step', { pid })).toMatchObject({ outcome: 'accepted' })
    return get(pid)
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
  /** Every replica that reads the log from its start has the same tree. */
  const agrees = async () => {
    const final = await tree()
    for (const mode of ['execute', 'trust'] as const) expect(await tree(await reopen(mode))).toEqual(final)
  }
  return { row, get, send, spawn, ends, agrees }
}

describe('pipes within a job', () => {
  it("gives a reader what its writer writes, over any number of steps, and end of file once that has ended", async context => {
    const { row, spawn, ends, agrees } = await fixture(context)
    // What the child writes goes to its parent through the pipe, not to the terminal
    for (const [pid, program, exitCode, stdout] of [['run', 'hello', 3, 'got:hi\r\n'], ['made', 'inline', 3, 'got:hi\r\n'], ['cap', 'slow', 0, 'got:a\r\nb\r\n']] as const) {
      expect(await spawn(pid, program)).toMatchObject({ outcome: 'accepted' })
      expect(await ends(pid)).toMatchObject({ status: 'exited', exitCode, stdout })
    }
    expect((await row('cap'))!.step).toBeGreaterThan(2)
    // 100 KiB through a pipe of 64 KiB: the writer waits until the reader has taken some
    expect(await spawn('big', 'flood')).toMatchObject({ outcome: 'accepted' })
    expect(await ends('big')).toMatchObject({ status: 'exited', exitCode: 100 })
    await agrees()
  })

  it('lets a process that has its end from another wait for it, whoever wrote and whenever it was started', async context => {
    const { spawn, ends, agrees } = await fixture(context)
    // Two children that share a pipe: the reader is started once there is a line, or before; or by a child of its own
    for (const [pid, program, stdout] of [['relay', 'relay', 'got:a\r\nb\r\n'], ['early', 'early', 'got:a\r\nb\r\n'], ['feed', 'feed', 'got:a\r\n']] as const) {
      expect(await spawn(pid, program)).toMatchObject({ outcome: 'accepted' })
      expect(await ends(pid)).toMatchObject({ status: 'exited', exitCode: 5, stdout })
    }
    await agrees()
  })

  it('leaves a child the descriptors above its standard streams that its spawn does not close', async context => {
    const { spawn, ends, agrees } = await fixture(context)
    // It holds the write end at fd 5 and writes there. The nearest refusal: closed in the child (EBADF), and the reader reads
    // end of file. The last is passed its root, as fd 6
    for (const [pid, exitCode, stdout] of [['pass', 0, 'got:kept\r\n'], ['closed', 8, 'got:'], ['root', 3, 'hi\r\n']] as const) {
      expect(await spawn(pid, pid)).toMatchObject({ outcome: 'accepted' })
      expect(await ends(pid)).toMatchObject({ status: 'exited', exitCode, stdout })
    }
    await agrees()
  })

  it('gives a fork of a job all of it, with pipes and processes of its own', async context => {
    const { row, get, send, spawn, ends, agrees } = await fixture(context)
    expect(await spawn('cap', 'slow')).toMatchObject({ outcome: 'accepted' })
    expect(await send('step', { pid: 'cap' })).toMatchObject({ outcome: 'accepted' })
    expect(await row('cap')).toMatchObject({ status: 'yielded', processes: [{ pid: 1 }, { pid: 2 }] })
    expect(await send('fork', { pid: 'cap', childPid: 'twin' })).toMatchObject({ outcome: 'accepted' })
    expect(await send('signal', { pid: 'cap', signal: 'SIGKILL' })).toMatchObject({ outcome: 'accepted' })
    expect(await ends('twin')).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'got:a\r\nb\r\n' })
    expect(await get('cap')).toMatchObject({ status: 'killed', exitCode: 137 })
    await agrees()
  })
})

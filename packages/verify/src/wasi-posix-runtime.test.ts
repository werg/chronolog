import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import {
  executeWasiProcV3, putWasmContinuationProgram, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
} from '@chronolog/materializer'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { compileWasmContinuation } from '../../materializer/src/wasm-continuation-compiler.js'

// The terminal, signal and process-identity imports a POSIX libc builds on (wasi_ext tty_get,
// tty_set, sig_next, proc_ids, /dev/tty), and the batch runtime's spawn launch options, large
// pipes and poll_oneoff. Guests assert every errno and word themselves; violations trap.

function wasm(wat: string) {
  const module = binaryen.parseText(wat)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

const common = `
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_fdstat_get" (func $fdstat (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_ext" "pipe" (func $pipe (param i32 i32) (result i32)))
  (import "wasi_ext" "tty_get" (func $ttyGet (param i32 i32) (result i32)))
  (import "wasi_ext" "tty_set" (func $ttySet (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sig_next" (func $sigNext (param i32) (result i32)))
  (import "wasi_ext" "proc_ids" (func $procIds (param i32) (result i32)))
  (memory (export "memory") 1 2)
  (data (i32.const 512) "dev/tty")
  (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
  (func $eq (param $a i32) (param $b i32) (call $ok (i32.ne (local.get $a) (local.get $b))))
  (func $out (param $ptr i32) (param $len i32)
    (i32.store (i32.const 0) (local.get $ptr)) (i32.store (i32.const 4) (local.get $len))
    (call $ok (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))`

// Memory: 0 iov, 8 count, 16 tty record (iflag 16, oflag 20, cflag 24, lflag 28, cc 32, cols 64,
// rows 66), 100 fdstat, 200 read buffer, 600 scratch words.
const terminal = `(module ${common}
  ;; Read from the terminal, retrying while it suspends. Returns the count, or -signo when a
  ;; signal arrives first.
  (func $take (param $len i32) (result i32) (local $rc i32)
    (loop $retry
      (i32.store (i32.const 0) (i32.const 200)) (i32.store (i32.const 4) (local.get $len))
      (local.set $rc (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
      (if (i32.eq (local.get $rc) (i32.const 6)) (then
        (call $ok (call $sigNext (i32.const 640)))
        (if (i32.load (i32.const 640)) (then (return (i32.sub (i32.const 0) (i32.load (i32.const 640))))))
        (br $retry)))
      (call $ok (local.get $rc)))
    (i32.load (i32.const 8)))
  (data (i32.const 700) "INT\\n")
  (func (export "_start") (local $n i32)
    (call $ok (call $procIds (i32.const 600)))
    (call $eq (i32.load (i32.const 600)) (i32.const 1)) (call $eq (i32.load (i32.const 604)) (i32.const 0))
    ;; A terminal is a character device that cannot seek or tell (how isatty recognizes it).
    (call $ok (call $fdstat (i32.const 0) (i32.const 100)))
    (call $eq (i32.load8_u (i32.const 100)) (i32.const 2))
    (call $eq (i32.and (i32.wrap_i64 (i64.load (i32.const 108))) (i32.const 0x24)) (i32.const 0))
    (call $ok (call $ttyGet (i32.const 1) (i32.const 16)))
    (call $eq (i32.load16_u (i32.const 64)) (i32.const 100)) (call $eq (i32.load16_u (i32.const 66)) (i32.const 40))
    (call $eq (i32.and (i32.load (i32.const 28)) (i32.const 0xb)) (i32.const 0xb))
    ;; Rejected: a closed descriptor, a pipe, an unknown action.
    (call $eq (call $ttyGet (i32.const 9) (i32.const 16)) (i32.const 8))
    (call $ok (call $pipe (i32.const 608) (i32.const 0)))
    (call $eq (call $ttyGet (i32.load (i32.const 608)) (i32.const 16)) (i32.const 59))
    (call $eq (call $ttySet (i32.const 0) (i32.const 3) (i32.const 16)) (i32.const 28))
    ;; /dev/tty is another description of the same terminal.
    (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 512) (i32.const 7) (i32.const 0)
      (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 620)))
    (call $ok (call $ttyGet (i32.load (i32.const 620)) (i32.const 16)))
    ;; Canonical: one edited line.
    (local.set $n (call $take (i32.const 64)))
    (call $out (i32.const 200) (local.get $n))
    ;; ^C raises SIGINT and leaves nothing to read.
    (call $eq (call $take (i32.const 64)) (i32.const -2))
    (call $out (i32.const 700) (i32.const 4))
    ;; Raw: a single key, no newline, no output processing.
    (i32.store (i32.const 28) (i32.and (i32.load (i32.const 28)) (i32.const -12)))
    (i32.store (i32.const 20) (i32.and (i32.load (i32.const 20)) (i32.const -2)))
    (call $ok (call $ttySet (i32.load (i32.const 620)) (i32.const 0) (i32.const 16)))
    (call $eq (call $take (i32.const 1)) (i32.const 1))
    (call $out (i32.const 200) (i32.const 1))
    (call $out (i32.const 703) (i32.const 1))))`

const noTerminal = `(module ${common}
  (func (export "_start")
    (call $eq (call $open (i32.const 3) (i32.const 0) (i32.const 512) (i32.const 7) (i32.const 0)
      (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 620)) (i32.const 60))
    (call $eq (call $ttyGet (i32.const 0) (i32.const 16)) (i32.const 59))
    (call $ok (call $sigNext (i32.const 640))) (call $eq (i32.load (i32.const 640)) (i32.const 0))))`

async function quantumProgram(cas: ContentAddressedStore, wat: string) {
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm(wat), {
    maxMemoryBytes: 131072, allowWasi: true, stackMemoryBytes: 65536,
  }), 'public')
  return { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 131072, maxFuel: 10_000_000 } as const
}

type Step = { status: string; checkpointRoot: string; waitReason?: string; stdoutDelta?: string; exitCode?: number
  cumulativeFuelUsed: string; tty?: unknown; rejected?: string }

/** Drive a terminal session, delivering the next keys only while the guest waits for input. */
async function session(cas: ContentAddressedStore, descriptor: Awaited<ReturnType<typeof quantumProgram>>,
  keys: string[], quantumFuel: number, tty: { readonly cols: number; readonly rows: number } | undefined) {
  const pending = [...keys]
  let checkpointRoot: string | null = null, transcript = '', waiting = false, steps = 0
  for (; steps < 4096; steps++) {
    const deliveries = waiting && pending.length ? [{ kind: 'stdin', data: pending.shift()! }] : []
    const { output } = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel, checkpointRoot, deliveries, ...(tty ? { tty } : {}) } } })
    const step = output as unknown as Step
    expect(step.rejected).toBeUndefined()
    transcript += step.stdoutDelta ?? ''
    if (step.status === 'exited') return { transcript, exitCode: step.exitCode, fuel: step.cumulativeFuelUsed, steps, tty: step.tty }
    waiting = step.waitReason === 'stdin'
    if (waiting && !pending.length) throw new Error(`guest waits after the last key: ${JSON.stringify(transcript)}`)
    checkpointRoot = step.checkpointRoot
  }
  throw new Error('session did not finish')
}

// Memory: 0 iov, 8 count, 16 pipe, 24 fd, 32 nread, 200 buffer, 300 "hello", 512 "dev/tty", 520 "mnt/n", 540 "mnt/missing".
const fileCalls = `(module
  (import "wasi_snapshot_preview1" "fd_pread" (func $pread (param i32 i32 i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_filestat_set_times" (func $times (param i32 i64 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_readlink" (func $readlink (param i32 i32 i32 i32 i32 i32) (result i32)))
  ${common}
  (data (i32.const 520) "mnt/n")
  (data (i32.const 540) "mnt/missing")
  (data (i32.const 300) "hello")
  (func (export "_start")
    (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 520) (i32.const 5) (i32.const 1)
      (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 24)))
    (i32.store (i32.const 0) (i32.const 300)) (i32.store (i32.const 4) (i32.const 5))
    (call $ok (call $write (i32.load (i32.const 24)) (i32.const 0) (i32.const 1) (i32.const 8)))
    ;; pread at offset 1 reads "ell" and leaves the position at the end.
    (i32.store (i32.const 0) (i32.const 200)) (i32.store (i32.const 4) (i32.const 3))
    (call $ok (call $pread (i32.load (i32.const 24)) (i32.const 0) (i32.const 1) (i64.const 1) (i32.const 32)))
    (call $eq (i32.load (i32.const 32)) (i32.const 3))
    (call $out (i32.const 200) (i32.const 3))
    ;; Rejected: stdin and pipes cannot seek, a time is set or now but not both, a regular file is not a link.
    (call $eq (call $pread (i32.const 0) (i32.const 0) (i32.const 1) (i64.const 0) (i32.const 32)) (i32.const 70))
    (call $ok (call $pipe (i32.const 16) (i32.const 0)))
    (call $eq (call $pread (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i64.const 0) (i32.const 32)) (i32.const 70))
    (call $eq (call $times (i32.load (i32.const 24)) (i64.const 0) (i64.const 0) (i32.const 12)) (i32.const 28))
    (call $ok (call $times (i32.load (i32.const 24)) (i64.const 0) (i64.const 0) (i32.const 4)))
    (call $eq (call $readlink (i32.const 3) (i32.const 520) (i32.const 5) (i32.const 200) (i32.const 64) (i32.const 32)) (i32.const 28))
    (call $eq (call $readlink (i32.const 3) (i32.const 540) (i32.const 11) (i32.const 200) (i32.const 64) (i32.const 32)) (i32.const 44))))`

describe('terminal, signals and process identity (quantum)', () => {
  it('reads files at an offset and rejects seeks, times and links it cannot honor', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const run = await session(cas, await quantumProgram(cas, fileCalls), [], 5_000_000, undefined)
    expect(run).toMatchObject({ transcript: 'ell', exitCode: 0 })
  })

  const keys = ['ab\x7fc\r', '\x03', 'x']
  const transcript = 'ab\b \bc\r\nac\r\n^CINT\r\nx\n'

  it('edits lines, echoes, raises SIGINT and switches to raw delivery', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const descriptor = await quantumProgram(cas, terminal)
    const run = await session(cas, descriptor, keys, 5_000_000, { cols: 100, rows: 40 })
    expect(run).toMatchObject({ transcript, exitCode: 0, tty: { raw: true } })
  })

  it('gives the same transcript and fuel when every quantum restores from its checkpoint', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const descriptor = await quantumProgram(cas, terminal)
    const retained = await session(cas, descriptor, keys, 5_000_000, { cols: 100, rows: 40 })
    const restored = await session(cas, descriptor, keys, 4, { cols: 100, rows: 40 })
    expect(restored.steps).toBeGreaterThan(retained.steps * 2)
    expect({ ...restored, steps: 0 }).toEqual({ ...retained, steps: 0 })
  })

  it('has no controlling terminal without a tty', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const run = await session(cas, await quantumProgram(cas, noTerminal), [], 5_000_000, undefined)
    expect(run).toMatchObject({ transcript: '', exitCode: 0 })
  })
})

// Memory: 0 iov, 8 count, 16 pipe A, 24 pipe B, 32 pid, 36 status, 48 subscriptions (48 bytes
// each), 200 events (32 each), 300 nevents, 400 fdstat, 500 filestat, 1024 env block, 1100 cwd,
// 1200 spawn path, 1216 argv, 1232 actions, 4096.. bulk bytes for the pipe.
const batch = `(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_fdstat_get" (func $fdstat (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_filestat_get" (func $filestat (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "pipe" (func $pipe (param i32 i32) (result i32)))
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
  (memory (export "memory") 4 4)
  (data (i32.const 1024) "A=1\\00B=two\\00") (data (i32.const 1100) "/tmp")
  (data (i32.const 1110) "NOEQUALS\\00")
  (data (i32.const 1200) "/pkg/env") (data (i32.const 1216) "env\\00")
  (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
  (func $eq (param $a i32) (param $b i32) (call $ok (i32.ne (local.get $a) (local.get $b))))
  (func $iov (param $ptr i32) (param $len i32) (i32.store (i32.const 0) (local.get $ptr)) (i32.store (i32.const 4) (local.get $len)))
  (func $sub (param $i i32) (param $userdata i32) (param $type i32) (param $fd i32) (param $timeout i64)
    (local $at i32) (local.set $at (i32.add (i32.const 48) (i32.mul (local.get $i) (i32.const 48))))
    (memory.fill (local.get $at) (i32.const 0) (i32.const 48))
    (i64.store (local.get $at) (i64.extend_i32_u (local.get $userdata)))
    (i32.store8 (i32.add (local.get $at) (i32.const 8)) (local.get $type))
    (if (local.get $type)
      (then (i32.store (i32.add (local.get $at) (i32.const 16)) (local.get $fd)))
      (else (i32.store (i32.add (local.get $at) (i32.const 16)) (i32.const 1))
            (i64.store (i32.add (local.get $at) (i32.const 24)) (local.get $timeout)))))
  (func $action (param $i i32) (param $op i32) (param $a i32) (param $b i32)
    (local $at i32) (local.set $at (i32.add (i32.const 1232) (i32.mul (local.get $i) (i32.const 12))))
    (i32.store (local.get $at) (local.get $op))
    (i32.store (i32.add (local.get $at) (i32.const 4)) (local.get $a))
    (i32.store (i32.add (local.get $at) (i32.const 8)) (local.get $b)))
  (func $spawnEnv (param $count i32) (result i32)
    (call $spawn (i32.const 1200) (i32.const 8) (i32.const 1216) (i32.const 4) (i32.const 1232) (local.get $count) (i32.const 32)))
  (func (export "_start") (local $r i32) (local $w i32) (local $n i32)
    ;; A pipe holds more than one 64 KiB socket buffer: a child's whole output fits.
    (call $ok (call $pipe (i32.const 16) (i32.const 0)))
    (local.set $r (i32.load (i32.const 16))) (local.set $w (i32.load (i32.const 20)))
    (call $iov (i32.const 4096) (i32.const 60000))
    (call $ok (call $write (local.get $w) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $eq (i32.load (i32.const 8)) (i32.const 60000))
    (call $ok (call $fdstat (local.get $r) (i32.const 400)))
    (call $eq (i32.load8_u (i32.const 400)) (i32.const 0)) (call $eq (i32.load16_u (i32.const 402)) (i32.const 0))
    (call $ok (call $filestat (local.get $r) (i32.const 500)))
    (call $eq (i32.wrap_i64 (i64.load (i32.const 532))) (i32.const 60000))
    ;; Readable pipe with a one-second timeout: only the descriptor event.
    (call $sub (i32.const 0) (i32.const 1) (i32.const 1) (local.get $r) (i64.const 0))
    (call $sub (i32.const 1) (i32.const 2) (i32.const 0) (i32.const 0) (i64.const 600000000))
    (call $ok (call $poll (i32.const 48) (i32.const 200) (i32.const 2) (i32.const 300)))
    (call $eq (i32.load (i32.const 300)) (i32.const 1))
    (call $eq (i32.wrap_i64 (i64.load (i32.const 200))) (i32.const 1))
    (call $eq (i32.wrap_i64 (i64.load (i32.const 216))) (i32.const 60000))
    ;; A lone timeout elapses at once: nothing else can happen while the process waits.
    (call $sub (i32.const 0) (i32.const 3) (i32.const 0) (i32.const 0) (i64.const 5000000))
    (call $ok (call $poll (i32.const 48) (i32.const 200) (i32.const 1) (i32.const 300)))
    (call $eq (i32.wrap_i64 (i64.load (i32.const 200))) (i32.const 3))
    (call $ok (call $pipe (i32.const 24) (i32.const 0)))
    ;; Launch options: a replaced environment and a working directory, seen by the child.
    (call $action (i32.const 0) (i32.const 1) (i32.load (i32.const 28)) (i32.const 1))
    (call $action (i32.const 1) (i32.const 3) (i32.const 1024) (i32.const 10))
    (call $action (i32.const 2) (i32.const 4) (i32.const 1100) (i32.const 4))
    (call $ok (call $spawnEnv (i32.const 3)))
    (call $ok (call $wait (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
    (call $ok (call $close (i32.load (i32.const 28))))
    (call $iov (i32.const 2048) (i32.const 512))
    (call $ok (call $read (i32.load (i32.const 24)) (i32.const 0) (i32.const 1) (i32.const 8)))
    (local.set $n (i32.load (i32.const 8)))
    (call $iov (i32.const 2048) (local.get $n))
    (call $ok (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
    ;; Rejected launch options: a directory that isn't there, counted from the caller's, an entry without '=', an unknown op.
    (call $action (i32.const 0) (i32.const 4) (i32.const 1102) (i32.const 2))
    (call $eq (call $spawnEnv (i32.const 1)) (i32.const 44))
    (call $action (i32.const 0) (i32.const 3) (i32.const 1110) (i32.const 9))
    (call $eq (call $spawnEnv (i32.const 1)) (i32.const 28))
    (call $action (i32.const 0) (i32.const 5) (i32.const 0) (i32.const 0))
    (call $eq (call $spawnEnv (i32.const 1)) (i32.const 28))))`

// Writes its environment block to stdout.
const env = `(module
  (import "wasi_snapshot_preview1" "environ_sizes_get" (func $sizes (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "environ_get" (func $get (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 1)
  (func (export "_start")
    (if (call $sizes (i32.const 0) (i32.const 4)) (then (unreachable)))
    (if (call $get (i32.const 64) (i32.const 1024)) (then (unreachable)))
    (i32.store (i32.const 8) (i32.const 1024)) (i32.store (i32.const 12) (i32.load (i32.const 4)))
    (if (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16)) (then (unreachable)))))`

describe('spawn launch options, pipes and poll_oneoff (batch)', () => {
  it('passes env and cwd to the child, holds 60 kB in a pipe and answers polls', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: casRef(await cas.put(wasm(batch), [], 'public')),
      packages: { env: casRef(await cas.put(wasm(env), [], 'public')) }, maxMemoryBytes: 262144, maxFuel: 10_000_000 } as const
    const { output } = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { env: { OUTER: 'x' } } })
    expect(output).toMatchObject({ exitCode: 0, stdout: 'A=1\0B=two\0', stderr: '' })
  })
})

it('gives a pipe that is full one size and one ending, in the form of a program that stops and in the one that does not', async () => {
  // `whole`: with a table that it could change, so that no device has a form of it that stops
  const run = async (name: string, whole: boolean, ...more: string[]) => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = binaryen.readBinary(readFileSync(new URL(`../../../proofs/system/fixtures/wat/${name}.wasm`, import.meta.url)))
    const text = module.emitText().trimEnd()
    module.dispose()
    const program = casRef(await cas.put(wasm(whole ? `${text.slice(0, -1)} (table 1 1 funcref) (func (export "change") (table.set (i32.const 0) (table.get (i32.const 0)))))` : text), [], 'public'))
    return (await executeWasiProcV3({ cas, partition: 'public', context: {}, inputs: { args: ['own', ...more] },
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 1 << 20, maxFuel: 10_000_000 } })).output
  }
  const first = await run('own-pipe', false)
  // 64 KiB of 70,000 bytes, then EAGAIN
  expect(first).toMatchObject({ exitCode: 0, stdout: expect.stringMatching(/^000065536\n060000000\n/u) })
  for (const name of ['own-pipe', 'own-pipe-stops']) for (const whole of [false, true]) {
    expect(await run(name, whole)).toEqual(first)
    expect(await run(name, whole, 'waits')).toEqual({ rejected: 'wasi:deadlock' })
  }
})

it('reports matching file modes by path and fd and rejects invalid POSIX stat buffers in both executors', async () => {
  const wat = `(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_ext" "fd_stat" (func $fd (param i32 i32) (result i32)))
    (import "wasi_ext" "path_stat" (func $path (param i32 i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 16) "/tmp/a")
    (func $check (param i32 i32) (if (i32.ne (local.get 0) (local.get 1)) (then unreachable)))
    (func (export "_start")
      (call $check (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 6)
        (i32.const 1) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)) (i32.const 0))
      (call $check (call $fd (i32.load (i32.const 0)) (i32.const 64)) (i32.const 0))
      (call $check (i32.load (i32.const 128)) (i32.const ${0o644}))
      (call $check (call $path (i32.const 3) (i32.const 1) (i32.const 16) (i32.const 6) (i32.const 256)) (i32.const 0))
      (call $check (i32.load (i32.const 320)) (i32.const ${0o644}))
      (call $check (call $path (i32.const 3) (i32.const 1) (i32.const 16) (i32.const 1) (i32.const 64)) (i32.const 0))
      (call $check (i32.load (i32.const 128)) (i32.const ${0o555}))
      (call $check (call $fd (i32.const 999) (i32.const 64)) (i32.const 8))
      (call $check (call $fd (i32.const 3) (i32.const -1)) (i32.const 21))
      (call $check (call $path (i32.const 3) (i32.const 1) (i32.const -1) (i32.const 1) (i32.const 64)) (i32.const 21))
      (call $check (i32.load (i32.const 128)) (i32.const ${0o555}))))`
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: casRef(await cas.put(wasm(wat), [], 'public')), maxMemoryBytes: 131072, maxFuel: 10_000_000 } as const
  const { output } = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: {} })
  expect(output).toMatchObject({ exitCode: 0 })
  const program = await quantumProgram(cas, wat)
  const run = await session(cas, program, [], 5_000_000, undefined)
  expect(run).toMatchObject({ exitCode: 0 })
})

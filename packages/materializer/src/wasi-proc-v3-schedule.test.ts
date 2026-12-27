import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag, putPackageDag } from '@chronolog/records'
import { PROCESS_TURN_FUEL } from './process-schedule.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor } from './wasi-proc-v3.js'

// Processes of one run side by side: programs that stop where they wait, and those that cannot.

function wasm(wat: string): Uint8Array {
  const module = binaryen.parseText(wat)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

/** A program with the calls these tests use. `WHOLE` has no form that stops: a copy would lack what it did to its table. */
const program = (body: string, extra = ''): Uint8Array => wasm(`(module
  (import "wasi_ext" "pipe" (func $pipe (param i32 i32) (result i32)))
  (import "wasi_ext" "posix_spawn" (func $posix_spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "setsid" (func $setsid (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 8)
  (data (i32.const 64) "/pkg/a\\00\\00/pkg/b") (data (i32.const 90) "x\\00")
  ${extra}
  ;; Reads or writes once at 65536: the bytes moved, or minus the errno
  (func $read (param $fd i32) (param $n i32) (result i32) (local $errno i32)
    (i32.store (i32.const 0) (i32.const 65536)) (i32.store (i32.const 4) (local.get $n))
    (local.set $errno (call $fd_read (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
    (select (i32.sub (i32.const 0) (local.get $errno)) (i32.load (i32.const 8)) (local.get $errno)))
  (func $write (param $fd i32) (param $n i32) (result i32) (local $errno i32)
    (i32.store (i32.const 0) (i32.const 65536)) (i32.store (i32.const 4) (local.get $n))
    (local.set $errno (call $fd_write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
    (select (i32.sub (i32.const 0) (local.get $errno)) (i32.load (i32.const 8)) (local.get $errno)))
  (func $num (param $n i32) (local $at i32)
    (if (i32.lt_s (local.get $n) (i32.const 0)) (then (call $num (i32.sub (i32.const 0) (local.get $n))) (return)))
    (local.set $at (i32.const 340)) (i32.store8 (i32.const 340) (i32.const 32))
    (loop $digit
      (local.set $at (i32.sub (local.get $at) (i32.const 1)))
      (i32.store8 (local.get $at) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
      (br_if $digit (local.tee $n (i32.div_u (local.get $n) (i32.const 10)))))
    (i32.store (i32.const 0) (local.get $at)) (i32.store (i32.const 4) (i32.sub (i32.const 341) (local.get $at)))
    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  ;; Starts /pkg/a (0) or /pkg/b (8) with \`from\` as its fd \`to\` and without the pipe at \`pipe\`: its PID
  (func $spawn (param $name i32) (param $from i32) (param $to i32) (param $pipe i32) (result i32)
    (i32.store (i32.const 100) (i32.const 1)) (i32.store (i32.const 104) (local.get $from)) (i32.store (i32.const 108) (local.get $to))
    (i32.store (i32.const 112) (i32.const 2)) (i32.store (i32.const 116) (i32.load (local.get $pipe)))
    (i32.store (i32.const 124) (i32.const 2)) (i32.store (i32.const 128) (i32.load offset=4 (local.get $pipe)))
    (if (call $posix_spawn (i32.add (i32.const 64) (local.get $name)) (i32.const 6) (i32.const 90) (i32.const 2) (i32.const 100) (i32.const 3) (i32.const 140)) (then (unreachable)))
    (i32.load (i32.const 140)))
  ;; Waits for the child and prints its status as waitpid gives it
  (func $reap (param $pid i32) (if (call $waitpid (local.get $pid) (i32.const 144) (i32.const 0)) (then (unreachable))) (call $num (i32.load (i32.const 144))))
  (func $spin (param $n i32) (loop $on (br_if $on (local.tee $n (i32.sub (local.get $n) (i32.const 1))))))
  (func (export "_start") (local $pid i32) (local $other i32) (local $n i32) (local $got i32) ${body}))`)
const WHOLE = '(table 1 1 funcref) (func (export "change") (table.set (i32.const 0) (table.get (i32.const 0))))'

async function run(main: Uint8Array, packages: Record<string, Uint8Array> = {}, over: { readonly descriptor?: Partial<WasiProcV3Descriptor>; readonly limits?: Record<string, number> } = {}) {
  const once = async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), refs: Record<string, string> = {}
    for (const [name, bytes] of Object.entries(packages)) {
      const maxFuel = over.limits?.[name]
      refs[name] = (await putPackageDag(cas, {
        name, runtime: 'wasi-proc-v3', tool: { bin: { [name]: `bin/${name}.wasm` }, ...(maxFuel === undefined ? {} : { limits: { maxFuel } }) }, files: { [`bin/${name}.wasm`]: bytes },
      }, 'public')).ref
    }
    const { output } = await executeWasiProcV3({
      cas, inputs: { args: ['t'], env: { LD_LIBRARY_PATH: '/pkg/lib' } }, context: { drive: null }, partition: 'public',
      descriptor: {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, processes: WASI_PROC_V3_PROCESSES_V1, program: casRef((await putBlobDag(cas, main, 'public')).hash),
        packages: refs, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 20_000_000_000, ...over.descriptor,
      },
    })
    return output as { stdout?: string; exitCode?: number; rejected?: string; usage?: { wasmOps: number } }
  }
  const output = await once()
  expect(await once()).toEqual(output)
  return output
}

/** `a | b`, then the status of each. */
const PIPELINE = `(drop (call $pipe (i32.const 16) (i32.const 0)))
  (local.set $pid (call $spawn (i32.const 0) (i32.load (i32.const 20)) (i32.const 1) (i32.const 16)))
  (local.set $other (call $spawn (i32.const 8) (i32.load (i32.const 16)) (i32.const 0) (i32.const 16)))
  (drop (call $close (i32.load (i32.const 16)))) (drop (call $close (i32.load (i32.const 20))))
  (call $reap (local.get $other)) (call $reap (local.get $pid))`
/** Writes `count` times 50,000 bytes. */
const writes = (count: number): string => `(loop $more
  (local.set $got (i32.const 0))
  (loop $rest
    (local.set $other (call $write (i32.const 1) (i32.sub (i32.const 50000) (local.get $got))))
    (if (i32.lt_s (local.get $other) (i32.const 0)) (then (call $exit (i32.sub (i32.const 0) (local.get $other)))))
    (br_if $rest (i32.lt_u (local.tee $got (i32.add (local.get $got) (local.get $other))) (i32.const 50000))))
  (br_if $more (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (i32.const ${count}))))`
/** Reads to the end, and prints how much that was. */
const COUNTS = `(loop $more (local.set $got (call $read (i32.const 0) (i32.const 30000))) (local.set $n (i32.add (local.get $n) (local.get $got))) (br_if $more (i32.gt_s (local.get $got) (i32.const 0)))) (call $num (local.get $n))`
const forms = [['stops', 'stops', 'stops'], ['whole', 'stops', 'stops'], ['stops', 'whole', 'stops'], ['stops', 'stops', 'whole'], ['whole', 'whole', 'whole']] as const
const as = (form: 'stops' | 'whole', body: string): Uint8Array => program(body, form === 'whole' ? WHOLE : '')

describe('processes side by side', () => {
  it.each(forms)('stream through a pipe more than it holds (shell %s, writer %s, reader %s)', async (shell, writer, reader) => {
    const output = await run(as(shell, PIPELINE), { a: as(writer, writes(20)), b: as(reader, COUNTS) })
    expect(output.stdout).toBe('1000000 0 0 ')
  })

  it.each(forms)('write more than a pipe holds in one call, of several parts (shell %s, writer %s, reader %s)', async (shell, writer, reader) => {
    const byte = (n: string) => `(i32.and (i32.mul (local.get ${n}) (i32.const 7919)) (i32.const 255))`
    const long = `(loop $fill (i32.store8 offset=65536 (local.get $n) ${byte('$n')}) (br_if $fill (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (i32.const 200000))))
      ${[[65536, 10], [65546, 0], [65546, 70000], [135546, 129990]].map(([at, length], i) => `(i32.store (i32.const ${200 + i * 8}) (i32.const ${at})) (i32.store (i32.const ${204 + i * 8}) (i32.const ${length}))`).join(' ')}
      (if (call $fd_write (i32.const 1) (i32.const 200) (i32.const 4) (i32.const 8)) (then (unreachable)))
      (call $exit (i32.eq (i32.load (i32.const 8)) (i32.const 200000)))`
    // Prints how many bytes came as they should
    const checks = `(loop $more
        (local.set $got (call $read (i32.const 0) (i32.const 7001))) (local.set $pid (i32.const 0))
        (if (i32.gt_s (local.get $got) (i32.const 0)) (then
          (loop $each
            (if (i32.ne (i32.load8_u offset=65536 (local.get $pid)) ${byte('$n')}) (then (unreachable)))
            (local.set $n (i32.add (local.get $n) (i32.const 1)))
            (br_if $each (i32.lt_u (local.tee $pid (i32.add (local.get $pid) (i32.const 1))) (local.get $got))))
          (br $more)))) (call $num (local.get $n))`
    const output = await run(as(shell, PIPELINE), { a: as(writer, long), b: as(reader, checks) })
    expect(output.stdout).toBe(`200000 0 ${1 << 8} `)
  })

  it.each(forms)('end a writer without an end once its reader has gone (shell %s, writer %s, reader %s)', async (shell, writer, reader) => {
    const output = await run(as(shell, PIPELINE), { a: as(writer, writes(-1)), b: as(reader, '(call $num (call $read (i32.const 0) (i32.const 5)))') })
    // EPIPE is 64: exit code 64
    expect(output.stdout).toBe(`5 0 ${64 << 8} `)
  })

  it.each(forms)('go on while their parent asks for them and sleeps in between (shell %s, writer %s, reader %s)', async (shell, writer, reader) => {
    // Polls for a millisecond, and nothing else, after each time that `waitpid` with WNOHANG finds the reader alive (EAGAIN: 6)
    const asks = (sleeps: boolean): string => `${PIPELINE.slice(0, PIPELINE.indexOf('(call $reap'))}
      (i64.store (i32.const 1048) (i64.const 1000000))
      (loop $ask (if (i32.eq (call $waitpid (local.get $other) (i32.const 144) (i32.const 1)) (i32.const 6)) (then
        ${sleeps ? '(if (call $poll (i32.const 1024) (i32.const 1100) (i32.const 1) (i32.const 1200)) (then (unreachable)))' : ''}
        (br $ask))))
      (call $num (i32.load (i32.const 144))) (call $reap (local.get $pid))`
    const packages = { a: as(writer, writes(20)), b: as(reader, COUNTS) }, limited = { descriptor: { maxFuel: 400_000_000 } }
    expect((await run(as(shell, asks(true)), packages, limited)).stdout).toBe('1000000 0 0 ')
    // One that cannot be stopped between two instructions lets them go on when it asks
    if (shell === 'whole') expect((await run(as(shell, asks(false)), packages, limited)).stdout).toBe('1000000 0 0 ')
  })

  it('end alike whichever of them can stop', async () => {
    const shells = [
      PIPELINE,
      // Writes into a pipe of its own what that holds, and then a byte more that nobody but it could read
      `(drop (call $pipe (i32.const 16) (i32.const 0))) (call $num (call $write (i32.load (i32.const 20)) (i32.const 65536))) ${PIPELINE.replaceAll('(i32.const 16)', '(i32.const 24)').replaceAll('(i32.const 20)', '(i32.const 28)')}
        (call $num (call $write (i32.load (i32.const 20)) (i32.const 1)))`,
    ], ends = [{ exitCode: 0, stdout: '1000000 0 0 ' }, { rejected: 'wasi:deadlock' }]
    for (const [i, shell] of shells.entries()) for (const forms of [0, 1, 2, 3, 4, 5, 6, 7]) {
      const form = (bit: number) => (forms & bit) === 0 ? 'stops' : 'whole'
      expect(await run(as(form(1), shell), { a: as(form(2), writes(20)), b: as(form(4), COUNTS) }), `${i} ${forms}`).toMatchObject(ends[i]!)
    }
  })

  it('hand a line to a dynamic program that waits for it, and get its answer', async () => {
    const main = new Uint8Array(readFileSync(new URL('./fixtures/dynamic-linking/main.wasm', import.meta.url)))
    const shell = `(drop (call $pipe (i32.const 16) (i32.const 0)))
      (local.set $pid (call $spawn (i32.const 0) (i32.load (i32.const 16)) (i32.const 0) (i32.const 16)))
      (call $num (i32.const 1))
      (i32.store8 (i32.const 65536) (i32.const 113)) ;; q
      (drop (call $write (i32.load (i32.const 20)) (i32.const 1)))
      (drop (call $close (i32.load (i32.const 20))))
      (call $reap (local.get $pid))`
    expect((await run(program(shell), { a: main })).stdout).toBe('start\n1 0 ')
    // One that cannot stop goes on until it waits
    expect((await run(program(shell, WHOLE), { a: main })).stdout).toBe('1 start\n0 ')
  })

  it('take turns: one that computes for long does not hold up the next', async () => {
    const long = Math.ceil(PROCESS_TURN_FUEL / 2)
    const output = await run(program(`(drop (call $fork (i32.const 0) (i32.const 16))) (local.set $pid (i32.load (i32.const 16)))
      (if (i32.eqz (local.get $pid)) (then (call $num (i32.const 1)) (call $spin (i32.const ${long})) (call $num (i32.const 3)) (call $exit (i32.const 0))))
      (call $num (i32.const 2)) (call $reap (local.get $pid))`))
    expect(output.stdout).toBe('1 2 3 0 ')
  })

  it('use their own fuel limit, whatever the others use meanwhile', async () => {
    // Each child's own work is a third of its limit. Their sibling uses many times that.
    const limit = 30_000_000, busy = `(call $spin (i32.const 2000000)) (drop (call $read (i32.const 0) (i32.const 1))) (call $num (i32.const 5))`
    const shell = program(`(drop (call $pipe (i32.const 16) (i32.const 0)))
      (local.set $pid (call $spawn (i32.const 0) (i32.load (i32.const 16)) (i32.const 0) (i32.const 16)))
      (call $spin (i32.const 30000000))
      (drop (call $close (i32.load (i32.const 20))))
      (call $reap (local.get $pid))`)
    expect((await run(shell, { a: program(busy) }, { limits: { a: limit } })).stdout).toBe('5 0 ')
    expect((await run(shell, { a: program(busy, WHOLE) }, { limits: { a: limit } })).stdout).toBe('5 0 ')
    // SIGXCPU (24) once it uses its own up
    expect((await run(shell, { a: program('(call $spin (i32.const 30000000))') }, { limits: { a: limit } })).stdout).toBe('24 ')
    expect((await run(shell, { a: program('(call $spin (i32.const 30000000))', WHOLE) }, { limits: { a: limit } })).stdout).toBe('24 ')
  })

  it('keep their memory when there are more than have an instance', async () => {
    const output = await run(program(`(drop (call $pipe (i32.const 16) (i32.const 0)))
      (loop $again
        (drop (call $fork (i32.const 0) (i32.const 32)))
        (if (i32.eqz (i32.load (i32.const 32))) (then
          (drop (call $close (i32.load (i32.const 20))))
          (i32.store (i32.const 400000) (i32.mul (local.get $n) (i32.const 3)))
          (drop (call $read (i32.load (i32.const 16)) (i32.const 1)))
          (call $exit (i32.load (i32.const 400000)))))
        (br_if $again (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (i32.const 50))))
      (drop (call $close (i32.load (i32.const 20))))
      (local.set $n (i32.const 0))
      (loop $reap
        (drop (call $waitpid (i32.add (local.get $n) (i32.const 2)) (i32.const 144) (i32.const 0)))
        (local.set $got (i32.add (local.get $got) (i32.eq (i32.load (i32.const 144)) (i32.shl (i32.mul (local.get $n) (i32.const 3)) (i32.const 8)))))
        (br_if $reap (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (i32.const 50))))
      (call $num (local.get $got))`))
    expect(output.stdout).toBe('50 ')
  })

  it.each(['stops', 'whole'] as const)('poll a pipe: with a time limit until nobody else can go on, without one until it changes (%s)', async form => {
    // One subscription to read fd 0, and one to a clock of a second
    const watch = `(i32.store8 (i32.const 208) (i32.const 1)) (i32.store (i32.const 216) (i32.const 0))
      (i32.store8 (i32.const 256) (i32.const 0)) (i64.store (i32.const 272) (i64.const 1000000000))`
    const child = (count: number) => as(form, `${watch} (drop (call $poll (i32.const 200) (i32.const 400) (i32.const ${count}) (i32.const 500))) (call $num (i32.load8_u (i32.const 410)))`)
    const shell = (before: string) => program(`(drop (call $pipe (i32.const 16) (i32.const 0)))
      (local.set $pid (call $spawn (i32.const 0) (i32.load (i32.const 16)) (i32.const 0) (i32.const 16)))
      (call $num (i32.const 7)) ${before} (call $reap (local.get $pid))`)
    const says = '(drop (call $write (i32.load (i32.const 20)) (i32.const 1)))'
    // The event's type: 1 for the pipe, 0 for the clock
    expect((await run(shell(says), { a: child(2) })).stdout).toBe('7 1 0 ')
    expect((await run(shell(''), { a: child(2) })).stdout).toBe('7 0 0 ')
    expect((await run(shell(says), { a: child(1) })).stdout).toBe('7 1 0 ')
    expect((await run(shell(''), { a: child(1) })).rejected).toBe('wasi:deadlock')
  })

  it('go on when the first has ended, whose exit code the run has', async () => {
    const output = await run(program(`(drop (call $fork (i32.const 0) (i32.const 16)))
      (if (i32.eqz (i32.load (i32.const 16))) (then
        (drop (call $setsid (i32.const 24))) (call $num (i32.load (i32.const 24)))
        (call $spin (i32.const ${PROCESS_TURN_FUEL})) (call $num (i32.const 9)) (call $exit (i32.const 4))))
      (call $exit (i32.const 3))`))
    expect(output).toMatchObject({ stdout: '2 9 ', exitCode: 3 })
  })
})

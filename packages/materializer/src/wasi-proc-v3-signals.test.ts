import { readFile } from 'node:fs/promises'
import binaryen from 'binaryen'
import { expect, it } from 'vitest'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

// `kill` between the processes of a run with `posix-processes-v1` (docs/WASI_PROCESSES.md#signals).

/** A program whose `_start` is `body`. `$num` prints a number of up to two digits and a space, `$wait` how child `pid` ended. */
function program(body: string): Uint8Array {
  const module = binaryen.parseText(`(module
    (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
    (import "wasi_ext" "pipe" (func $pipe (param i32 i32) (result i32)))
    (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
    (import "wasi_ext" "proc_kill" (func $kill (param i32 i32) (result i32)))
    (import "wasi_ext" "sig_catch" (func $catch (param i32 i32 i32 i32) (result i32)))
    (import "wasi_ext" "sig_next" (func $next (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (memory (export "memory") 1)
    (func $num (param $n i32)
      (i32.store8 (i32.const 512) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
      (i32.store8 (i32.const 513) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
      (i32.store8 (i32.const 514) (i32.const 32))
      (i32.store (i32.const 0) (i32.const 512)) (i32.store (i32.const 4) (i32.const 3))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
    ;; The child's PID; 0 in the child
    (func $dofork (result i32)
      (drop (call $fork (i32.const 0) (i32.const 32)))
      (i32.load (i32.const 32)))
    ;; A read of a pipe that nobody else writes to: it waits for ever
    (func $stuck
      (drop (call $pipe (i32.const 40) (i32.const 0)))
      (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 1))
      (drop (call $read (i32.load (i32.const 40)) (i32.const 0) (i32.const 1) (i32.const 8))))
    (func $spin (loop $l (drop (call $yield)) (br $l)))
    ;; Computes for ever and calls nothing
    (func $busy (loop $l (br $l)))
    ;; A sleep as a libc's: a wait of this long from when it is made
    (func $sleep (param $ms i32)
      (memory.fill (i32.const 700) (i32.const 0) (i32.const 48))
      (i32.store (i32.const 716) (i32.const 1))
      (i64.store (i32.const 724) (i64.mul (i64.extend_i32_u (local.get $ms)) (i64.const 1000000)))
      (drop (call $poll (i32.const 700) (i32.const 800) (i32.const 1) (i32.const 840))))
    ;; The errno, then the signal that ended the child, or its exit code (they lie apart in the status)
    (func $wait (param $pid i32)
      (call $num (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))
      (call $num (i32.or (i32.and (i32.load (i32.const 36)) (i32.const 127)) (i32.shr_u (i32.load (i32.const 36)) (i32.const 8)))))
    (func (export "_start") (local $pid i32) ${body}))`)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

async function run(body: string | Uint8Array, posix = true, maxFuel = 1_000_000_000) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const result = await executeWasiProcV3({
    cas, partition: 'public', context: {}, inputs: { args: ['t'] },
    descriptor: {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, ...(posix ? { processes: WASI_PROC_V3_PROCESSES_V1 } : {}),
      program: casRef((await putBlobDag(cas, typeof body === 'string' ? program(body) : body, 'public')).hash), maxMemoryBytes: 1 << 20, maxFuel,
    },
  })
  return result.output as { stdout: string; exitCode: number; signal?: number; usage: { wasmOps: number } }
}

const child = (does: string) => `(if (i32.eqz (local.tee $pid (call $dofork))) (then ${does} (call $exit (i32.const 3))))`
const kill = (pid: string, signal: number) => `(call $num (call $kill ${pid} (i32.const ${signal})))`
const PID = '(local.get $pid)'

it('ends a child that waits or computes, with the signal in its status', async () => {
  for (const does of ['(call $stuck)', '(call $spin)']) {
    for (const signal of [2, 9, 15]) {
      const body = `${child(does)} ${kill(PID, 0)} ${kill(PID, signal)} (call $wait ${PID}) ${kill(PID, 0)}`
      // There, killed, waited for with the signal as its status, and then no process
      expect((await run(body)).stdout).toBe(`00 00 00 ${String(signal).padStart(2, '0')} 71 `)
    }
  }
})

it('has no process to signal where there is none, and takes no signal number that is none', async () => {
  expect((await run(`${kill('(i32.const 99)', 0)} ${kill('(i32.const 99)', 15)} ${kill('(i32.const 1)', 65)}`)).stdout).toBe('71 71 28 ')
  // One that has ended and is not waited for is still there, and keeps how it ended
  expect((await run(`${child('')} (drop (call $yield)) ${kill(PID, 15)} (call $wait ${PID})`)).stdout).toBe('00 00 03 ')
})

it('lets what ends nothing by default pass, and keeps what a process takes itself for its sig_next', async () => {
  // SIGCHLD to a child that then exits 3
  expect((await run(`${child('(drop (call $yield))')} ${kill(PID, 17)} (call $wait ${PID})`)).stdout).toBe('00 00 03 ')
  // It takes SIGTERM (bit 14): sent twice it is there once, and SIGKILL ends it all the same
  const takes = `(drop (call $catch (i32.const 16640) (i32.const 0) (i32.const 0) (i32.const 0))) (drop (call $yield))
    (drop (call $next (i32.const 44))) (call $num (i32.load (i32.const 44)))
    (drop (call $next (i32.const 44))) (call $num (i32.load (i32.const 44)))`
  expect((await run(`${child(takes)} ${kill(PID, 15)} ${kill(PID, 15)} (call $wait ${PID})`)).stdout).toBe('00 00 15 00 00 03 ')
  expect((await run(`${child(takes)} ${kill(PID, 9)} (call $wait ${PID})`)).stdout).toBe('00 00 09 ')
})

it('ends a process that signals itself, as a death by that signal', async () => {
  expect((await run(`${child(`${kill('(i32.const 2)', 15)} (call $num (i32.const 1))`)} (call $wait ${PID})`)).stdout).toBe('00 15 ')
  expect(await run(`(call $num (i32.const 1)) ${kill('(i32.const 1)', 15)} (call $num (i32.const 2))`)).toMatchObject({ stdout: '01 ', exitCode: 143, signal: 15 })
})

it('has neither without the profile', async () => {
  expect((await run(`${kill('(i32.const 1)', 15)} (call $num (call $catch (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))`, false)).stdout).toBe('52 52 ')
})

it('lets a time limit run out while another process computes, after the work of that much time', async () => {
  for (const posix of [true, false]) {
    // A second is 1,500,000,000 fuel. Without `posix-processes-v1` there is no kill: the child ends by its budget's end
    const body = posix
      ? `${child('(call $busy)')} (call $sleep (i32.const 1000)) ${kill(PID, 9)} (call $wait ${PID})`
      : `${child('(local.set $pid (i32.const 0)) (loop $l (br_if $l (i32.lt_u (local.tee $pid (i32.add (local.get $pid) (i32.const 1))) (i32.const 40000000))))')}
         (call $sleep (i32.const 100)) (call $num (i32.const 1)) (call $wait ${PID})`
    const out = await run(body, posix, 3_000_000_000)
    expect(out.stdout).toBe(posix ? '00 00 09 ' : '01 00 03 ')
    if (!posix) continue
    expect(out.usage.wasmOps).toBeGreaterThan(1_500_000_000)
    expect(out.usage.wasmOps).toBeLessThan(1_800_000_000)
  }
})

it('lets time limits run out in the order in which they are due, beside one that computes and among themselves', async () => {
  const sleeper = (ms: number, says: number) => child(`(call $sleep (i32.const ${ms})) (call $num (i32.const ${says}))`)
  // The longer sleep is started first. With and without a process that never stops
  for (const busy of ['', child('(call $busy)')]) {
    const out = await run(`${sleeper(30, 30)} ${sleeper(10, 10)} ${sleeper(20, 20)} ${busy} (call $sleep (i32.const 40)) (call $num (i32.const 40))
      ${busy === '' ? '' : '(drop (call $kill (local.get $pid) (i32.const 9)))'}`)
    expect(out.stdout).toBe('10 20 30 40 ')
  }
})

it('lets a time limit run out at once where all that are beside it wait', async () => {
  const out = await run(`${child('(call $stuck)')} (call $sleep (i32.const 10000)) ${kill(PID, 9)} (call $wait ${PID})`)
  expect(out.stdout).toBe('00 00 09 ')
  expect(out.usage.wasmOps).toBeLessThan(10_000_000)
})

/** The child takes SIGTERM itself and says so through the pipe at 16, then `does`. */
const handles = (does: string) => `(drop (call $pipe (i32.const 16) (i32.const 0))) (drop (call $pipe (i32.const 24) (i32.const 0)))
  ${child(`(drop (call $catch (i32.const 16384) (i32.const 0) (i32.const 0) (i32.const 0)))
    (drop (call $close (i32.load (i32.const 28))))
    (i32.store (i32.const 0) (i32.const 512)) (i32.store (i32.const 4) (i32.const 1))
    (drop (call $write (i32.load (i32.const 20)) (i32.const 0) (i32.const 1) (i32.const 8)))
    ${does}`)}
  (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 1))
  (drop (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8)))`
/** A read of the pipe at 24, which prints its errno and how much came. */
const READ = `(i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 8)) (i32.store (i32.const 8) (i32.const 0))
  (call $num (call $read (i32.load (i32.const 24)) (i32.const 0) (i32.const 1) (i32.const 8)))`
const TAKE = '(drop (call $next (i32.const 44))) (call $num (i32.load (i32.const 44)))'

it('ends the wait of a process for a signal it takes itself, which runs its handler before the call answers', async () => {
  // The parent signals and closes the pipe the child reads: the read answers AGAIN and the signal is there to take
  const out = await run(`${handles(`${READ} ${TAKE} (call $exit (i32.const 5))`)} ${kill(PID, 15)} (drop (call $close (i32.load (i32.const 28)))) (call $wait ${PID})`)
  expect(out.stdout).toBe('00 06 15 00 05 ')
  // Left open, it is no deadlock either
  expect((await run(`${handles(`${READ} ${TAKE} (call $exit (i32.const 5))`)} ${kill(PID, 15)} (call $wait ${PID})`)).stdout).toBe('00 06 15 00 05 ')
})

it('gives the data to a program that goes on waiting after its handler', async () => {
  const out = await run(`${handles(`${READ} ${TAKE} ${READ} (call $num (i32.load (i32.const 8))) (call $exit (i32.const 5))`)}
    ${kill(PID, 15)} (i32.store (i32.const 0) (i32.const 512)) (i32.store (i32.const 4) (i32.const 3))
    (drop (call $write (i32.load (i32.const 28)) (i32.const 0) (i32.const 1) (i32.const 8))) (call $wait ${PID})`)
  expect(out.stdout).toBe('00 06 15 00 03 00 05 ')
})

it('ends a waitpid and a sleep so, and no call of a process that takes no signal', async () => {
  // The child waits for its own child, which computes; then sleeps with a signal queued
  const out = await run(`${handles(`(if (i32.eqz (call $dofork)) (then (call $stuck)))
      (call $num (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
      (call $sleep (i32.const 1000)) ${TAKE} (drop (call $kill (i32.load (i32.const 32)) (i32.const 9))) (call $exit (i32.const 5))`)}
    ${kill(PID, 15)} (call $wait ${PID})`)
  expect(out.stdout).toBe('00 06 15 00 05 ')
})

it('waits for any child, the one that ended first before the others', async () => {
  // errno, exit code, PID. The second child sleeps less than the first; the parent sleeps longer than both
  const any = (options: number) => `(i64.store (i32.const 48) (i64.const 0))
    (call $num (call $waitpid (i32.const -1) (i32.const 48) (i32.const ${options})))
    (call $num (i32.shr_u (i32.load (i32.const 48)) (i32.const 8))) (call $num (i32.load (i32.const 52)))`
  const children = [20, 10].map((ms, i) => child(`(call $sleep (i32.const ${ms})) (call $exit (i32.const ${i + 1}))`)).join(' ')
  for (const first of ['', '(call $sleep (i32.const 40))']) {
    expect((await run(`${children} ${first} ${any(0)} ${any(0)} ${any(0)}`)).stdout).toBe('00 02 03 00 01 02 12 00 00 ')
  }
  // While all live: AGAIN, and there is no child to speak of without one
  expect((await run(`${children} ${any(1)}`)).stdout).toBe('06 00 00 ')
  expect((await run(any(1))).stdout).toBe('12 00 00 ')
})

it('sends a parent that takes SIGCHLD the end of a child, which ends another wait but not the one for that child', async () => {
  const taken = '(drop (call $next (i32.const 44))) (call $num (i32.load (i32.const 44)))'
  const body = (mask: number) => `
    (drop (call $catch (i32.const ${mask}) (i32.const 0) (i32.const 0) (i32.const 0)))
    (drop (call $pipe (i32.const 40) (i32.const 0)))
    (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 1))
    ${child('')}
    ;; It holds both ends of this pipe, so that nothing but the signal ends the read
    (call $num (call $read (i32.load (i32.const 40)) (i32.const 0) (i32.const 1) (i32.const 8)))
    ${taken}
    (call $wait ${PID})`
  expect((await run(body(1 << 16))).stdout).toBe('06 17 00 03 ')
  // In waitpid it hears of the child first, and has the signal then
  expect((await run(`(drop (call $catch (i32.const ${1 << 16}) (i32.const 0) (i32.const 0) (i32.const 0))) ${child('')} (call $wait ${PID}) ${taken} ${taken}`)).stdout).toBe('00 03 17 00 ')
  // One that does not take it hears nothing: the read is a deadlock
  expect(await run(body(0))).toEqual({ rejected: 'wasi:deadlock' })
})

/** The program of the process proofs (`proofs/system/fixtures/posix-v1/groups.wat`), which says what each number is. */
const GROUPS = '01 01 02 01 02 01 71 63 28 71 59 59 00 71 00 15 00 15 71 10 10 05 05 71 09 63 00 15 15 71 '
it('keeps process groups and sessions, and gives a signal to a whole group', async () => {
  const groups = new Uint8Array(await readFile(new URL('../../../proofs/system/fixtures/posix-v1/groups.wasm', import.meta.url)))
  expect(await run(groups)).toMatchObject({ stdout: GROUPS, signal: 15, exitCode: 143 })
})

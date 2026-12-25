import binaryen from 'binaryen'
import { expect, it } from 'vitest'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

// `kill` between the processes of a run with `posix-processes-v1` (docs/WASI_PROCESSES.md#signals).

/** A program whose `_start` is `body`. `$num` prints a number of up to two digits and a space, `$wait` how child `pid` ended. */
function program(body: string): Uint8Array {
  const module = binaryen.parseText(`(module
    (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
    (import "wasi_ext" "pipe" (func $pipe (param i32) (result i32)))
    (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
    (import "wasi_ext" "proc_kill" (func $kill (param i32 i32) (result i32)))
    (import "wasi_ext" "sig_catch" (func $catch (param i32 i32) (result i32)))
    (import "wasi_ext" "sig_next" (func $next (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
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
      (drop (call $pipe (i32.const 40)))
      (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 1))
      (drop (call $read (i32.load (i32.const 40)) (i32.const 0) (i32.const 1) (i32.const 8))))
    (func $spin (loop $l (drop (call $yield)) (br $l)))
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

async function run(body: string, posix = true) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const result = await executeWasiProcV3({
    cas, partition: 'public', context: {}, inputs: { args: ['t'] },
    descriptor: {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, ...(posix ? { processes: WASI_PROC_V3_PROCESSES_V1 } : {}),
      program: casRef((await putBlobDag(cas, program(body), 'public')).hash), maxMemoryBytes: 1 << 20, maxFuel: 1_000_000_000,
    },
  })
  return result.output as { stdout: string; exitCode: number; signal?: number }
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
  const takes = `(drop (call $catch (i32.const 16640) (i32.const 0))) (drop (call $yield))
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
  expect((await run(`${kill('(i32.const 1)', 15)} (call $num (call $catch (i32.const 0) (i32.const 0)))`, false)).stdout).toBe('52 52 ')
})

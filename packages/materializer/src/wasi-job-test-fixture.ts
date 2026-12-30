// Programs that make the calls of a job's processes, written as the body of their `_start`, and what they print in every way to run them.
import { expect } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { clearWarmContinuationInstances, putWasmContinuationProgram, type WasiProcV3QuantumOutput } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { runWasiProcessForProof } from './wasi-process-proof.js'
import { wat } from './wasi-proc-v3-test-fixture.js'

const CALLS = `
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "posix_spawn" (func $posix_spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "pipe" (func $pipe (param i32 i32) (result i32)))
  (import "wasi_ext" "dup2" (func $dup2 (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "proc_ids" (func $ids (param i32) (result i32)))
  (import "wasi_ext" "setsid" (func $setsid (param i32) (result i32)))
  (import "wasi_ext" "setpgid" (func $setpgid (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "proc_kill" (func $kill (param i32 i32) (result i32)))
  (import "wasi_ext" "sig_catch" (func $catch (param i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "sig_next" (func $next (param i32) (result i32)))
  (import "wasi_ext" "tty_get" (func $tty_get (param i32 i32) (result i32)))
  (import "wasi_ext" "tty_set" (func $tty_set (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "tty_group" (func $tty_group (param i32 i32) (result i32)))
  (import "wasi_ext" "tty_set_group" (func $tty_set_group (param i32 i32) (result i32)))
  (import "wasi_ext" "tty_info" (func $tty_info (param i32 i32) (result i32)))
  (import "wasi_ext" "tty_size_set" (func $tty_size_set (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "tty_control" (func $tty_control (param i32 i32) (result i32)))
  (import "wasi_ext" "watch_open" (func $watch_open (param i32 i32) (result i32)))
  (import "wasi_ext" "watch_add" (func $watch_add (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "watch_remove" (func $watch_remove (param i32 i32) (result i32)))
  (import "wasi_ext" "event_open" (func $event_open (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sig_open" (func $sig_open (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "epoll_open" (func $epoll_open (param i32 i32) (result i32)))
  (import "wasi_ext" "epoll_ctl" (func $epoll_ctl (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "epoll_wait" (func $epoll_wait (param i32 i32 i32 i64 i32) (result i32)))
  (import "wasi_ext" "sock_open" (func $sock_open (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_pair" (func $sock_pair (param i32 i32) (result i32)))
  (import "wasi_ext" "sock_bind" (func $sock_bind (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_listen" (func $sock_listen (param i32 i32) (result i32)))
  (import "wasi_ext" "sock_connect" (func $sock_connect (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_accept" (func $sock_accept (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_send_fds" (func $sock_send_fds (param i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "sock_recv_fds" (func $sock_recv_fds (param i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "path_hold" (func $path_hold (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "path_chmod" (func $path_chmod (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_create_directory" (func $path_mkdir (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_remove_directory" (func $path_rmdir (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_unlink_file" (func $path_unlink (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_rename" (func $path_rename (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_readdir" (func $readdir (param i32 i32 i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_fdstat_get" (func $fdstat (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_filestat_get" (func $filestat (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_filestat_get" (func $path_stat (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_readlink" (func $readlink (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))`
const FUNCTIONS = `
  (func $put (param $fd i32) (param $at i32) (param $n i32) (result i32)
    (i32.store (i32.const 0) (local.get $at)) (i32.store (i32.const 4) (local.get $n))
    (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
  (func $say (param $at i32) (param $n i32) (drop (call $put (i32.const 1) (local.get $at) (local.get $n))))
  (func $num (param $n i32) (local $at i32)
    (local.set $at (i32.const 526)) (i32.store8 (i32.const 527) (i32.const 32))
    (loop $l
      (i32.store8 (local.get $at) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
      (local.set $at (i32.sub (local.get $at) (i32.const 1)))
      (br_if $l (local.tee $n (i32.div_u (local.get $n) (i32.const 10)))))
    (call $say (i32.add (local.get $at) (i32.const 1)) (i32.sub (i32.const 527) (local.get $at))))
  ;; What it reads lies at 1024. How much, or an errno below 0
  (func $get (param $fd i32) (result i32) (local $rc i32)
    (i32.store (i32.const 0) (i32.const 1024)) (i32.store (i32.const 4) (i32.const 1024))
    (if (local.tee $rc (call $read (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8))) (then (return (i32.sub (i32.const 0) (local.get $rc)))))
    (i32.load (i32.const 8)))
  (func $tell (param $n i32)
    (if (i32.lt_s (local.get $n) (i32.const 0)) (then (call $say 'E') (call $num (i32.sub (i32.const 0) (local.get $n))) (return)))
    (if (local.get $n) (then (call $say (i32.const 1024) (local.get $n))) (else (call $say 'EOF '))))
  (func $show (param $fd i32) (call $tell (call $get (local.get $fd))))
  (func $until (param $fd i32) (param $c i32) (local $n i32) (local $i i32)
    (loop $more
      (call $tell (local.tee $n (call $get (local.get $fd))))
      (if (i32.le_s (local.get $n) (i32.const 0)) (then (return)))
      (local.set $i (i32.const 0))
      (loop $l
        (if (i32.eq (i32.load8_u (i32.add (i32.const 1024) (local.get $i))) (local.get $c)) (then (return)))
        (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (local.get $n))))
      (br $more)))
  (func $all (param $fd i32) (local $n i32)
    (loop $l (call $tell (local.tee $n (call $get (local.get $fd)))) (br_if $l (i32.gt_s (local.get $n) (i32.const 0)))))
  (func $open (param $at i32) (param $n i32) (param $flags i32) (result i32) (local $rc i32)
    (local.set $rc (call $path_open (i32.const 3) (i32.const 0) (local.get $at) (local.get $n) (i32.const 0) (i64.const 0x1fffffff) (i64.const 0x1fffffff) (local.get $flags) (i32.const 16)))
    (if (local.get $rc) (then (return (i32.sub (i32.const 0) (local.get $rc)))))
    (i32.load (i32.const 16)))
  ;; Opens to write, and makes it (oflags 1) or empties it (9)
  (func $openw (param $at i32) (param $n i32) (param $oflags i32) (result i32)
    (if (call $path_open (i32.const 3) (i32.const 0) (local.get $at) (local.get $n) (local.get $oflags) (i64.const 0x40) (i64.const 0x40) (i32.const 0) (i32.const 16)) (then (unreachable)))
    (i32.load (i32.const 16)))
  ;; Writes a file with one byte in it
  (func $file (param $at i32) (param $n i32) (local $fd i32)
    (local.set $fd (call $openw (local.get $at) (local.get $n) (i32.const 9))) (drop (call $put (local.get $fd) (i32.const 527) (i32.const 1))) (drop (call $close (local.get $fd))))
  (func $watcher (param $flags i32) (result i32) (if (call $watch_open (local.get $flags) (i32.const 16)) (then (unreachable))) (i32.load (i32.const 16)))
  ;; The number of the watch, or an errno below 0
  (func $watch (param $fd i32) (param $at i32) (param $n i32) (param $mask i32) (result i32) (local $rc i32)
    (if (local.tee $rc (call $watch_add (local.get $fd) (i32.const 3) (local.get $at) (local.get $n) (local.get $mask) (i32.const 16))) (then (return (i32.sub (i32.const 0) (local.get $rc)))))
    (i32.load (i32.const 16)))
  ;; What one read gives: of each event the watch, the mask, the cookie and the name
  (func $events (param $fd i32) (local $n i32) (local $at i32)
    (if (i32.lt_s (local.tee $n (call $get (local.get $fd))) (i32.const 0)) (then (call $tell (local.get $n)) (return)))
    (local.set $at (i32.const 1024)) (local.set $n (i32.add (local.get $n) (i32.const 1024)))
    (loop $l
      (call $num (i32.load (local.get $at))) (call $num (i32.load offset=4 (local.get $at))) (call $num (i32.load offset=8 (local.get $at)))
      (call $say (i32.add (local.get $at) (i32.const 16)) (i32.load offset=12 (local.get $at))) (call $say ';')
      (br_if $l (i32.lt_u (local.tee $at (i32.add (i32.add (local.get $at) (i32.const 16)) (i32.load offset=12 (local.get $at)))) (local.get $n)))))
  ;; The errno of looking at a path; then its type and its size
  (func $stat (param $at i32) (param $n i32) (local $rc i32)
    (call $num (local.tee $rc (call $path_stat (i32.const 3) (i32.const 1) (local.get $at) (local.get $n) (i32.const 48))))
    (if (i32.eqz (local.get $rc)) (then (call $num (i32.load8_u (i32.const 64))) (call $num (i32.load (i32.const 80))))))
  (func $counter (param $initial i32) (param $flags i32) (result i32) (if (call $event_open (local.get $initial) (local.get $flags) (i32.const 16)) (then (unreachable))) (i32.load (i32.const 16)))
  (func $signalfd (param $low i32) (param $flags i32) (result i32) (if (call $sig_open (i32.const -1) (local.get $low) (i32.const 0) (local.get $flags) (i32.const 16)) (then (unreachable))) (i32.load (i32.const 16)))
  (func $epoll (result i32) (if (call $epoll_open (i32.const 0) (i32.const 16)) (then (unreachable))) (i32.load (i32.const 16)))
  ;; The events of fd go with its own number
  (func $ctl (param $ep i32) (param $op i32) (param $fd i32) (param $events i32) (result i32) (call $epoll_ctl (local.get $ep) (local.get $op) (local.get $fd) (local.get $events) (local.get $fd) (i32.const 0)))
  (func $add (param $ep i32) (param $fd i32) (param $events i32) (if (call $ctl (local.get $ep) (i32.const 1) (local.get $fd) (local.get $events)) (then (unreachable))))
  ;; Up to 8 events within so many milliseconds, below 0 without an end: data and events of each, or the errno
  (func $due (param $ep i32) (param $ms i32) (local $rc i32) (local $at i32) (local $end i32)
    (if (local.tee $rc (call $epoll_wait (local.get $ep) (i32.const 4096) (i32.const 8) (i64.mul (i64.extend_i32_s (local.get $ms)) (i64.const 1000000)) (i32.const 16)))
      (then (call $tell (i32.sub (i32.const 0) (local.get $rc))) (return)))
    (local.set $at (i32.const 4096)) (local.set $end (i32.add (i32.const 4096) (i32.shl (i32.load (i32.const 16)) (i32.const 4))))
    (loop $l (if (i32.lt_u (local.get $at) (local.get $end)) (then
      (call $num (i32.load offset=8 (local.get $at))) (call $say ':') (call $num (i32.load (local.get $at)))
      (local.set $at (i32.add (local.get $at) (i32.const 16))) (br $l))))
    (call $say '; '))
  ;; Adds to a counter: the errno
  (func $up (param $fd i32) (param $n i32) (result i32) (i64.store (i32.const 24) (i64.extend_i32_u (local.get $n))) (call $put (local.get $fd) (i32.const 24) (i32.const 8)))
  ;; Prints what a read takes from a counter
  (func $down (param $fd i32) (local $n i32)
    (if (i32.eq (local.tee $n (call $get (local.get $fd))) (i32.const 8)) (then (call $num (i32.load (i32.const 1024)))) (else (call $tell (local.get $n)))))
  ;; The names in a directory
  (func $list (param $at i32) (param $n i32) (local $fd i32) (local $end i32)
    (if (i32.lt_s (local.tee $fd (call $open (local.get $at) (local.get $n) (i32.const 0))) (i32.const 0)) (then (call $tell (local.get $fd)) (return)))
    (if (call $readdir (local.get $fd) (i32.const 1024) (i32.const 1024) (i64.const 0) (i32.const 8)) (then (unreachable)))
    (local.set $at (i32.const 1024)) (local.set $end (i32.add (i32.const 1024) (i32.load (i32.const 8))))
    (loop $l (if (i32.lt_u (local.get $at) (local.get $end)) (then
      (local.set $n (i32.load offset=16 (local.get $at)))
      (call $say (i32.add (local.get $at) (i32.const 24)) (local.get $n)) (call $say ' ')
      (local.set $at (i32.add (i32.add (local.get $at) (i32.const 24)) (local.get $n))) (br $l)))))
  ;; The PID of the child; 0 in the child
  (func $dofork (result i32) (if (call $fork (i32.const 0) (i32.const 32)) (then (unreachable))) (i32.load (i32.const 32)))
  ;; The errno of a wait, and the status where there is one
  (func $wait (param $pid i32) (param $options i32) (local $rc i32)
    (local.set $rc (call $waitpid (local.get $pid) (i32.const 36) (local.get $options)))
    (if (local.get $rc) (then (call $tell (i32.sub (i32.const 0) (local.get $rc)))) (else (call $num (i32.load (i32.const 36))))))
  ;; A session of its own, at the terminal /dev/pts/0, which it opens as its descriptors 0 to 2. The master is not its
  (func $login (param $master i32) (local $fd i32)
    (drop (call $close (local.get $master)))
    (if (call $setsid (i32.const 40)) (then (unreachable)))
    (local.set $fd (call $open '/dev/pts/0' (i32.const 0)))
    (if (call $tty_control (local.get $fd) (i32.const 1)) (then (unreachable)))
    (drop (call $dup2 (local.get $fd) (i32.const 0) (i32.const 0))) (drop (call $dup2 (local.get $fd) (i32.const 1) (i32.const 0))) (drop (call $dup2 (local.get $fd) (i32.const 2) (i32.const 0)))
    (drop (call $close (local.get $fd))))
  ;; It is stopped in the write, if the call before has stopped it
  (func $quit (param $code i32) (drop (call $put (i32.const 2) (i32.const 0) (i32.const 0))) (call $exit (local.get $code)))`

/**
 * A program whose `_start` is `body`, in which 'text' stands for its address and its length. `$num` prints a number, `$show` what a read of a
 * descriptor gives, `$until` all that it gives up to a character, `$open` answers a descriptor or an errno below 0.
 */
export const program = (body: string, extra = '', imports = ''): Uint8Array => wat(programText(body, extra, imports))
export function programText(body: string, extra = '', imports = ''): string {
  const data: string[] = []
  let at = 8192
  const texts = (code: string): string => code.replace(/'([^']*)'/gu, (_, chars: string) => {
    const from = at
    data.push(`(data (i32.const ${from}) "${[...chars].map(c => `\\${c.charCodeAt(0).toString(16).padStart(2, '0')}`).join('')}")`)
    at += chars.length
    return `(i32.const ${from}) (i32.const ${chars.length})`
  })
  const main = texts(body), functions = texts(FUNCTIONS), more = texts(extra)
  return `(module ${CALLS} ${imports} (memory (export "memory") 2) ${data.join('\n')} ${more} ${functions}
    (func (export "_start") (local $pid i32) (local $m i32) (local $s i32) (local $n i32) ${main}))`
}

export const fork = (does: string) => `(if (i32.eqz (local.tee $pid (call $dofork))) (then ${does} (call $quit (i32.const 0))))`
export const $ = (name: string, ...args: (number | string)[]): string => `(call $${name} ${args.map(arg => typeof arg === 'number' ? `(i32.const ${arg})` : arg).join(' ')})`
export const drop = (call: string) => `(drop ${call})`, num = (call: string) => $('num', call)
export const LIMITS = { maxMemoryBytes: 1 << 20, maxFuel: 1_000_000_000 }
/** Stores the packages of a run. */
export type Packages = (cas: ContentAddressedStore) => Promise<Record<string, string>>
export async function oneShot(bytes: Uint8Array, child?: Uint8Array, packages?: Packages, inputs: Record<string, JsonValue> = {}) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const put = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  const { output } = await executeWasiProcV3({
    cas, partition: 'public', context: {}, inputs: { args: ['t'], ...inputs },
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, processes: WASI_PROC_V3_PROCESSES_V1, program: await put(bytes), packages: { ...(child === undefined ? {} : { child: await put(child) }), ...await packages?.(cas) }, ...LIMITS },
  })
  return output as { stdout?: string; exitCode?: number; signal?: number; rejected?: string; asks?: JsonValue }
}

/** Makes a step of a job. `cold`: on a device that has only the checkpoint. `run`: by which operation, with what drive, and who hears what it read. */
export type Step = ((quantum: Record<string, JsonValue>, cold?: boolean, run?: { readonly context?: JsonValue; readonly intentId?: string; readonly elapsedMs?: number; readonly reads?: (reads: JsonValue) => void }) => Promise<WasiProcV3QuantumOutput>) & { readonly cas: ContentAddressedStore }
export async function job(bytes: Uint8Array, mounts?: Packages): Promise<Step> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), packages = await mounts?.(cas)
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, { allowWasi: true, residency: true, maxMemoryBytes: LIMITS.maxMemoryBytes, stackMemoryBytes: 64 * 1024 }), 'public')
  return Object.assign(async (quantum: Record<string, JsonValue>, cold = false, { context = {}, intentId, elapsedMs = 0, reads: hears }: Parameters<Step>[2] & object = {}) => {
    if (cold) clearWarmContinuationInstances()
    const { output, reads } = await executeWasiProcV3({
      cas, partition: 'public', context, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, ...(packages && { packages }), ...LIMITS },
      inputs: { timeMs: 1_000 + elapsedMs, elapsedMs, ...(intentId === undefined ? {} : { intentId }), quantum: { entry: '_start', argv: ['t'], ...quantum } },
    })
    hears?.(reads as unknown as JsonValue)
    return output as never
  }, { cas })
}
export async function steps(step: Step, quantumFuel: number, cold = false): Promise<WasiProcV3QuantumOutput[]> {
  const all = [await step({ quantumFuel }, cold)]
  while (all.at(-1)!.waitReason === 'quantum' && all.length < 1000) all.push(await step({ quantumFuel, checkpointRoot: all.at(-1)!.checkpointRoot! }, cold))
  return all
}

/** What the program prints, which exits with 0: in a one-shot run, in a job in one step and in many, and on devices that have only the checkpoints. */
export async function prints(body: string, quantumFuel = 100, packages?: Packages, extra = '', imports = ''): Promise<string> {
  const bytes = program(body, extra, imports), once = await oneShot(bytes, undefined, packages), step = await job(bytes, packages)
  expect(once).toMatchObject({ exitCode: 0 })
  const whole = await steps(step, 100_000_000), kept = await steps(step, quantumFuel), loaded = await steps(step, quantumFuel, true)
  for (const outputs of [whole, kept]) expect(outputs.at(-1)).toMatchObject({ status: 'exited', exitCode: 0, stdout: once.stdout })
  expect(kept.length).toBeGreaterThan(1)
  expect(loaded).toEqual(kept)
  return once.stdout!
}

/** Runs the program whose body this is for a proof. */
export async function proves(body: string) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), { hash } = await putBlobDag(cas, program(body), 'public')
  return runWasiProcessForProof({ cas, partition: 'public', inputs: {}, context: null, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, processes: WASI_PROC_V3_PROCESSES_V1, program: casRef(hash), ...LIMITS } })
}

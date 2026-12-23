import binaryen from 'binaryen'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { describe, expect, it } from 'vitest'
import { casRef, computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import {
  executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESS_START_FUEL, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE,
  type WasiProcV3Descriptor,
} from './wasi-proc-v3.js'
import { compileWasmFork } from './wasm-fork-compiler.js'

// What a program that starts processes without end, or holds many at once, may take from its host:
// each limit is an error the program sees, or its fuel, at the same point on every replica.

const MiB = 1024 * 1024

function wasm(wat: string): Uint8Array {
  const imports = wat.match(/^\s*\(import .*$/gmu) ?? [] // they come first in a module, wherever a test adds one
  const module = binaryen.parseText(wat.replace(/^\s*\(import .*$/gmu, '').replace('(module', () => ['(module', ...imports].join('\n')))
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

/** `$dofork` answers the PID, 0 in the child, or minus the errno. `$num` prints a number and a space. */
const program = (body: string, pages = 2): string => `(module
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "pipe" (func $pipe (param i32) (result i32)))
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_unlink_file" (func $path_unlink (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_filestat_set_size" (func $truncate (param i32 i64) (result i32)))
  (import "wasi_snapshot_preview1" "fd_pwrite" (func $pwrite (param i32 i32 i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_pread" (func $pread (param i32 i32 i32 i64 i32) (result i32)))
  (memory (export "memory") ${pages})
  (data (i32.const 64) "/pkg/t")
  (data (i32.const 80) "t\\00")
  (data (i32.const 96) "/tmp/f00")
  ;; Open /tmp/f<number>, made or ($flags 1 or 9) emptied; answers the descriptor, or minus the errno
  (func $name (param $n i32)
    (i32.store8 (i32.const 102) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 103) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10)))))
  (func $open (param $n i32) (param $flags i32) (result i32) (local $errno i32)
    (call $name (local.get $n))
    (local.set $errno (call $path_open (i32.const 3) (i32.const 0) (i32.const 96) (i32.const 8) (local.get $flags) (i64.const 66) (i64.const 66) (i32.const 0) (i32.const 44)))
    (if (local.get $errno) (then (return (i32.sub (i32.const 0) (local.get $errno)))))
    (i32.load (i32.const 44)))
  (func $unlink (param $n i32) (result i32) (call $name (local.get $n)) (call $path_unlink (i32.const 3) (i32.const 96) (i32.const 8)))
  ;; Write one byte at $at of the file; answers the errno
  (func $poke (param $fd i32) (param $at i64) (param $byte i32) (result i32)
    (i32.store8 (i32.const 700) (local.get $byte)) (i32.store (i32.const 0) (i32.const 700)) (i32.store (i32.const 4) (i32.const 1))
    (call $pwrite (local.get $fd) (i32.const 0) (i32.const 1) (local.get $at) (i32.const 8)))
  ;; Fill $count pages of 64 KiB of the file, a byte in each: a hole would take no room; answers the first errno
  (func $fill (param $fd i32) (param $count i32) (result i32) (local $i i32) (local $errno i32)
    (loop $more
      (local.set $errno (call $poke (local.get $fd) (i64.add (i64.mul (i64.extend_i32_u (local.get $i)) (i64.const 65536)) (i64.const 65535)) (i32.const 1)))
      (br_if $more (i32.and (i32.eqz (local.get $errno)) (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (local.get $count)))))
    (local.get $errno))
  (func $peek (param $fd i32) (param $at i64) (result i32)
    (i32.store8 (i32.const 700) (i32.const 0)) (i32.store (i32.const 0) (i32.const 700)) (i32.store (i32.const 4) (i32.const 1))
    (drop (call $pread (local.get $fd) (i32.const 0) (i32.const 1) (local.get $at) (i32.const 8)))
    (i32.load8_u (i32.const 700)))
  (func $put (param $fd i32) (param $at i32) (param $n i32)
    (i32.store (i32.const 0) (local.get $at)) (i32.store (i32.const 4) (local.get $n))
    (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func $num (param $n i32) (local $at i32)
    (local.set $at (i32.const 519))
    (i32.store8 (i32.const 519) (i32.const 32))
    (loop $digit
      (local.set $at (i32.sub (local.get $at) (i32.const 1)))
      (i32.store8 (local.get $at) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
      (local.set $n (i32.div_u (local.get $n) (i32.const 10)))
      (br_if $digit (local.get $n)))
    (call $put (i32.const 1) (local.get $at) (i32.sub (i32.const 520) (local.get $at))))
  (func $dofork (result i32) (local $errno i32)
    (i32.store (i32.const 1024) (i32.const 4096)) (i32.store (i32.const 1028) (i32.const 65536))
    (if (local.tee $errno (call $fork (i32.const 1024) (i32.const 32))) (then (return (i32.sub (i32.const 0) (local.get $errno)))))
    (i32.load (i32.const 32)))
  ;; Read one byte from the pipe at 16; answers how many came (0 at its end)
  (func $byte (result i32)
    (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 1)) (i32.store (i32.const 8) (i32.const 0))
    (drop (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8)))
    (i32.load (i32.const 8)))
  ${body})`

/** Run it on two devices that share nothing, which must agree on the whole output. */
async function run(wat: string, over: Partial<WasiProcV3Descriptor> = {}, topicWrites: string[] = []) {
  const once = async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = casRef((await putBlobDag(cas, await compileWasmFork(wasm(wat)), 'public')).hash)
    const descriptor: WasiProcV3Descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, processes: WASI_PROC_V3_PROCESSES_V1,
      program: ref, packages: { t: ref }, maxMemoryBytes: 64 * MiB, maxFuel: 20_000_000_000, ...over,
    }
    const { output } = await executeWasiProcV3({ cas, descriptor, inputs: { args: ['t'], writes: topicWrites }, context: { drive: null }, partition: 'public' })
    return output as { stdout?: string; stdoutRef?: string; exitCode?: number; rejected?: string; usage?: { wasmOps: number } }
  }
  const output = await once()
  expect(await once()).toEqual(output)
  return output
}

describe('what the processes of a run may hold', () => {
  it('ends a fork bomb when its fuel is out', async () => {
    const bomb = program('(func (export "_start") (loop $again (drop (call $dofork)) (br $again)))')
    expect((await run(bomb, { maxFuel: 300 * WASI_PROC_V3_PROCESS_START_FUEL })).rejected).toBe('wasi:fuel_exhausted')
  })

  it('runs thousands of short children one after another', async () => {
    const output = await run(program(`(func (export "_start") (local $i i32) (local $pid i32)
      (loop $again
        (local.set $pid (call $dofork))
        (if (i32.eqz (local.get $pid)) (then (call $exit (i32.const 0))))
        (if (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)) (then (unreachable)))
        (br_if $again (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 3000))))
      (call $num (local.get $i)))`))
    expect(output.stdout).toBe('3000 ')
  })

  // Every process recurses to about `depth` units of call depth, then runs the program again below that.
  // Its locals are read before the call and used after it, which may change that memory: each is held.
  const nested = (depth: number, locals = 0): string => program(`
    (func $deep (param $n i32) (result i32) (local $errno i32) ${'(local i64)'.repeat(locals)}
      ${Array.from({ length: locals }, (_, i) => `(local.set ${i + 2} (i64.load (i32.const ${2000 + 8 * i})))`).join('')}
      (if (i32.eqz (local.get $n)) (then
        (local.set $errno (call $spawn (i32.const 64) (i32.const 6) (i32.const 80) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 36)))
        (if (local.get $errno) (then (call $num (local.get $errno))) (else (call $num (i32.const 0))))
        (return (i32.const 0))))
      (i32.add (i32.wrap_i64 ${Array.from({ length: locals }, (_, i) => `(local.get ${i + 2})`).reduce((a, b) => `(i64.add ${a} ${b})`, '(i64.const 1)')}) (call $deep (i32.sub (local.get $n) (i32.const 1)))))
    (func (export "_start") (if (i32.eq (i32.const -1) (call $deep (i32.const ${depth}))) (then (drop (call $dofork)))))`)

  it('refuses a child 64 levels down', async () => {
    expect((await run(nested(1))).stdout).toBe('6 ' + '0 '.repeat(64))
  })

  it('refuses a child once the processes above it use the call stack they share, however large the host\'s is', async () => {
    // 1024 units below a new process: the second process at 1000 may not start a third
    expect((await run(nested(1000))).stdout).toBe('6 0 ')
    // Frames of 200 locals, about 13 units and 2 KiB of host stack each
    expect((await run(nested(75, 200))).stdout).toBe('6 0 ')
  })

  // The same through fork: each child goes on from its parent's frames, at the bottom of the recursion.
  const forks = (depth: number, locals: number): string => program(`
    (func $deepfork (result i32) (local $errno i32)
      (i32.store (i32.const 1024) (i32.const 4096)) (i32.store (i32.const 1028) (i32.const 524288))
      (if (local.tee $errno (call $fork (i32.const 1024) (i32.const 32))) (then (return (i32.sub (i32.const 0) (local.get $errno)))))
      (i32.load (i32.const 32)))
    (func $deep (param $n i32) (result i32) (local $errno i32) ${'(local i64)'.repeat(locals)}
      ${Array.from({ length: locals }, (_, i) => `(local.set ${i + 2} (i64.load (i32.const ${2000 + 8 * i})))`).join('')}
      (if (i32.eqz (local.get $n)) (then
        (loop $again
          (local.set $errno (call $deepfork))
          (br_if $again (i32.eqz (local.get $errno))))
        (if (i32.lt_s (local.get $errno) (i32.const 0)) (then (call $num (i32.sub (i32.const 0) (local.get $errno)))) (else (call $num (i32.const 0))))
        (return (i32.const 0))))
      (i32.add (i32.wrap_i64 ${Array.from({ length: locals }, (_, i) => `(local.get ${i + 2})`).reduce((a, b) => `(i64.add ${a} ${b})`, '(i64.const 1)')}) (call $deep (i32.sub (local.get $n) (i32.const 1)))))
    (func (export "_start") (drop (call $deep (i32.const ${depth}))))`, 8)

  // These two shapes were once seen to end in the host's own stack or memory error on some engines
  // and to pass on others, with a call depth of 2048 below a new process. Why is not known, and it
  // could not be repeated since: they must end the same on every engine this file runs on.
  it.each([[1000, 0], [60, 200]])('refuses a fork 64 levels down, each %i frames of %i locals deep', async (depth, locals) => {
    expect((await run(forks(depth, locals))).stdout).toBe('6 ' + '0 '.repeat(64))
  })

  it('refuses a child once the memory of the processes that wait reaches the limit', async () => {
    // 1 GiB and the 64 MiB cap hold 17 memories of 64 MiB: the 17th process may not start another
    const chain = program(`(func (export "_start") (local $i i32) (local $pid i32)
      (loop $again
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (local.set $pid (call $dofork))
        (br_if $again (i32.eqz (local.get $pid))))
      (if (i32.lt_s (local.get $pid) (i32.const 0)) (then (call $num (i32.sub (i32.const 0) (local.get $pid))) (call $num (local.get $i)))))`, 1024)
    expect((await run(chain)).stdout).toBe('48 18 ')
  })

  // One process starts children that wait for its pipe until a start is refused, prints the errno
  // and their number, then closes the pipe and reaps them.
  const crowd = (pages: number): string => program(`(func (export "_start") (local $i i32) (local $pid i32)
    (drop (call $pipe (i32.const 16)))
    (loop $again
      (local.set $pid (call $dofork))
      (if (i32.eqz (local.get $pid)) (then
        (drop (call $close (i32.load (i32.const 20))))
        (call $exit (call $byte))))
      (if (i32.gt_s (local.get $pid) (i32.const 0)) (then
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again))))
    (call $num (i32.sub (i32.const 0) (local.get $pid)))
    (call $num (local.get $i))
    (drop (call $close (i32.load (i32.const 20))))
    (local.set $i (i32.const 0))
    (loop $reap (if (i32.eqz (call $waitpid (i32.add (local.get $i) (i32.const 2)) (i32.const 36) (i32.const 0))) (then
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $reap))))
    (call $num (local.get $i)))`, pages)

  it('counts the copies that waiting children start from', async () => {
    expect((await run(crowd(1024))).stdout).toBe('48 16 16 ')
  })

  it('refuses a child when 1024 processes run or wait', async () => {
    expect((await run(crowd(2))).stdout).toBe('6 1023 1023 ')
  })

  it('fills a pipe at 64 MiB, and gives none more once the run holds its limit', async () => {
    // Writes 64 KiB at a time into a pipe until it takes no more, and prints how many it took and why it stopped
    const fill = (before: string) => run(program(`(func (export "_start") (local $i i32) (local $n i32) (local $errno i32)
      ${before}
      (drop (call $pipe (i32.const 16)))
      (i32.store (i32.const 0) (i32.const 65536)) (i32.store (i32.const 4) (i32.const 65536))
      (loop $more
        (local.set $errno (call $write (i32.load (i32.const 20)) (i32.const 0) (i32.const 1) (i32.const 8)))
        (if (i32.eqz (local.get $errno)) (then (local.set $n (i32.add (local.get $n) (i32.const 1))) (br $more))))
      (call $num (local.get $n)) (call $num (local.get $errno))
      (if (i32.eq (local.get $n) (i32.const -1)) (then (drop (call $dofork)))))`))
    expect((await fill('')).stdout).toBe('1024 6 ')
    // 16 files of 64 MiB, and one of 44: a pipe grows to 8 MiB, not to 16
    expect((await fill(`${files(16)} (drop (call $fill (call $open (i32.const 50) (i32.const 1)) (i32.const 704)))`)).stdout).toBe('128 48 ')
  })

  // Files `/tmp/f00` on, each 64 MiB or `pages`; `$i` counts them
  const files = (count: number, pages = 1024, each = ''): string => `(local.set $i (i32.const 0))
    (loop $file
      (drop (call $fill (call $open (local.get $i) (i32.const 1)) (i32.const ${pages}))) ${each}
      (br_if $file (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${count}))))`

  it('refuses a file past the memory cap, and files past the limit together; a hole takes no room', async () => {
    // How many files take `grow` before one does not, and its errno
    const count = (grow: string, after = '') => run(program(`(func (export "_start") (local $i i32) (local $fd i32) (local $errno i32)
      (loop $file
        (local.set $fd (call $open (local.get $i) (i32.const 1)))
        (local.set $errno ${grow})
        ${after}
        (if (i32.eqz (local.get $errno)) (then (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $file))))
      (call $num (local.get $i)) (call $num (local.get $errno))
      (if (i32.eq (local.get $i) (i32.const -1)) (then (drop (call $dofork)))))`))
    const full = '(call $fill (local.get $fd) (i32.const 1024))', closed = '(drop (call $close (local.get $fd))) (if (i32.eq (local.get $i) (i32.const 60)) (then (local.set $errno (i32.const 99))))'
    expect((await count(full)).stdout).toBe('16 51 ')
    // Unlinked but open they are held all the same; closed they are free, and any number fits
    expect((await count(full, '(drop (call $unlink (local.get $i)))')).stdout).toBe('16 51 ')
    expect((await count(full, `(drop (call $unlink (local.get $i))) ${closed}`)).stdout).toBe('60 99 ')
    expect((await count('(call $fill (local.get $fd) (i32.const 1025))')).stdout).toBe('0 22 ')
    expect((await count('(call $truncate (local.get $fd) (i64.const 67108864))', closed)).stdout).toBe('60 99 ')
  })

  it('counts writes staged for a topic, and refuses one past the limit', async () => {
    // 17 files leave about 65 KB; each write is a text of 2,000 characters, two bytes each
    const stage = (files: number) => run(program(`(import "chronolog_proc" "topic_write" (func $stage (param i32 i32 i32 i32) (result i32)))
      (data (i32.const 1100) "t{\\"command\\":\\"c\\",\\"arguments\\":\\"")
      (func (export "_start") (local $i i32) (local $answer i32)
        (loop $file
          (if (call $fill (call $open (local.get $i) (i32.const 1)) (select (i32.const 1024) (i32.const 952) (i32.lt_u (local.get $i) (i32.const 16)))) (then (unreachable)))
          (br_if $file (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${files}))))
        (memory.copy (i32.const 65536) (i32.const 1101) (i32.const 28))
        (memory.fill (i32.const 65564) (i32.const 120) (i32.const 2000))
        (i32.store16 (i32.const 67564) (i32.const 32034))
        (local.set $i (i32.const 0))
        (loop $more
          (local.set $answer (call $stage (i32.const 1100) (i32.const 1) (i32.const 65536) (i32.const 2030)))
          (if (i32.eqz (local.get $answer)) (then (br_if $more (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 30))))))
        (call $num (local.get $i)) (call $num (i32.sub (i32.const 0) (local.get $answer)))
        (if (i32.eq (local.get $i) (i32.const -1)) (then (drop (call $dofork)))))`, 3), {}, ['t'])
    expect((await stage(1)).stdout).toBe('30 0 ')
    expect((await stage(17)).stdout).toBe('13 4 ')
  })

  // Processes one below the other, each a child that may wait for a pipe of its parent, `levels` deep:
  // `each` is what each does (`$i` its level) before it starts the next, `last` what the first does at the end.
  const levels = (count: number, first: string, each: string, last: string): string => program(`(func (export "_start") (local $i i32) (local $fd i32) (local $pid i32) (local $errno i32)
    ${first}
    (loop $down
      (drop (call $pipe (i32.const 16)))
      (local.set $pid (call $dofork))
      (if (i32.eqz (local.get $pid)) (then
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        ${each}
        (br_if $down (i32.lt_u (local.get $i) (i32.const ${count})))
        (call $exit (i32.const 0)))))
    (if (local.get $i) (then (call $exit (i32.const 0))))
    ${last})`)

  it('shares a large open file between the levels that change it, and counts one each level writes anew', async () => {
    const open = '(local.set $fd (call $open (i32.const 0) (i32.const 1))) (drop (call $fill (local.get $fd) (i32.const 768)))'
    const shared = await run(levels(40, open, '(drop (call $poke (local.get $fd) (i64.extend_i32_u (i32.mul (local.get $i) (i32.const 5000))) (local.get $i)))',
      '(call $num (call $peek (local.get $fd) (i64.const 5000))) (call $num (call $peek (local.get $fd) (i64.const 200000)))'))
    expect(shared.stdout).toBe('1 40 ')
    // Each level writes to every page, which leaves the levels above their own copy
    const copied = await run(levels(40, open, `(if (call $fill (local.get $fd) (i32.const 768)) (then (call $num (local.get $i)) (call $exit (i32.const 0))))`, ''))
    expect(copied.stdout).toBe('22 ')
  })

  it('undoes what a waiting child did to an open file, and to the room past its end', async () => {
    const output = await run(program(`(func (export "_start") (local $fd i32) (local $pid i32)
      (local.set $fd (call $open (i32.const 0) (i32.const 1)))
      (drop (call $poke (local.get $fd) (i64.const 9000) (i32.const 7)))
      (drop (call $poke (local.get $fd) (i64.const 9001) (i32.const 8)))
      (drop (call $pipe (i32.const 16)))
      (local.set $pid (call $dofork))
      (if (i32.eqz (local.get $pid)) (then
        (drop (call $close (i32.load (i32.const 20))))
        ;; Changes a byte and writes past the end, in the buffer's room, then waits
        (drop (call $poke (local.get $fd) (i64.const 9000) (i32.const 50)))
        (drop (call $poke (local.get $fd) (i64.const 9100) (i32.const 51)))
        (call $exit (call $byte))))
      (call $num (call $peek (local.get $fd) (i64.const 9000)))
      (drop (call $poke (local.get $fd) (i64.const 9200) (i32.const 9)))
      (call $num (call $peek (local.get $fd) (i64.const 9100)))
      (drop (call $close (i32.load (i32.const 20))))
      (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))
      (call $num (call $peek (local.get $fd) (i64.const 9000)))
      (call $num (call $peek (local.get $fd) (i64.const 9100)))
      (call $num (call $peek (local.get $fd) (i64.const 9200))))`))
    expect(output.stdout).toBe('7 0 50 51 9 ')
  })

  it('undoes what a waiting child\'s own child, which ended, did to the page the file ended in', async () => {
    const output = await run(program(`(func (export "_start") (local $fd i32) (local $pid i32) (local $inner i32)
      (local.set $fd (call $open (i32.const 0) (i32.const 1)))
      (drop (call $poke (local.get $fd) (i64.const 9000) (i32.const 7)))
      (drop (call $poke (local.get $fd) (i64.const 9001) (i32.const 8)))
      (drop (call $pipe (i32.const 16)))
      (local.set $pid (call $dofork))
      (if (i32.eqz (local.get $pid)) (then
        (drop (call $close (i32.load (i32.const 20))))
        ;; Past the end by a page, in the buffer's room, so that page is all the inner level saves
        (drop (call $poke (local.get $fd) (i64.const 13000) (i32.const 51)))
        (local.set $inner (call $dofork))
        (if (i32.eqz (local.get $inner)) (then
          (drop (call $poke (local.get $fd) (i64.const 8200) (i32.const 52)))
          (call $exit (i32.const 0))))
        (drop (call $waitpid (local.get $inner) (i32.const 36) (i32.const 0)))
        (call $exit (call $byte))))
      (call $num (call $peek (local.get $fd) (i64.const 8200)))
      (drop (call $close (i32.load (i32.const 20))))
      (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))
      (call $num (call $peek (local.get $fd) (i64.const 8200)))
      (call $num (call $peek (local.get $fd) (i64.const 9000)))
      (call $num (call $peek (local.get $fd) (i64.const 13000))))`))
    expect(output.stdout).toBe('0 52 7 51 ')
  })

  it('does not copy or charge for the files there are at each level, whose changes alone it keeps', async () => {
    const used = async (count: number) => (await run(levels(40, files(count, 1, '(drop (call $close (i32.load (i32.const 44))))'), '', '(call $num (i32.const 1))'))).usage!.wasmOps
    const few = await used(1), many = await used(99)
    // 98 files more cost their own calls; a copy per level cost as much again for each of the 40
    expect(many - few).toBeLessThan(98 * 6 * 20_000)
  })

  it('joins output written a byte at a time, and refuses it once the run holds its limit', async () => {
    const bytes = (count: number, before = '') => run(program(`(func (export "_start") (local $i i32) (local $pid i32) (local $errno i32)
      ${before} (local.set $i (i32.const 0))
      (local.set $pid (call $dofork))
      (if (i32.eqz (local.get $pid)) (then
        (i32.store (i32.const 0) (i32.const 80)) (i32.store (i32.const 4) (i32.const 1))
        (loop $more
          (if (local.tee $errno (call $write (i32.const 2) (i32.const 0) (i32.const 1) (i32.const 8))) (then (call $exit (local.get $errno))))
          (br_if $more (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${count}))))
        (call $exit (i32.const 0))))
      (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))
      (call $num (i32.shr_u (i32.load (i32.const 36)) (i32.const 8))))`))
    // An output this long is recorded by reference, both streams
    const stored = (text: string) => casRef(computeBlobDagHash(utf8(text)))
    expect(await bytes(300_000)).toMatchObject({ exitCode: 0, stdoutRef: stored('0 '), stderrRef: stored('t'.repeat(300_000)) })
    // All but a few hundred KiB is taken by files
    expect((await bytes(300_000, `${files(16)} (drop (call $fill (call $open (i32.const 50) (i32.const 1)) (i32.const 946)))`)).stdoutRef).toBe(stored('51 '))
  })

  // The child reads the pipe to its end, so it is undone and run again after each byte
  const rerun = (count: number | null): string => program(`(func (export "_start") (local $i i32) (local $pid i32)
    (drop (call $pipe (i32.const 16)))
    (local.set $pid (call $dofork))
    (if (i32.eqz (local.get $pid)) (then
      (drop (call $close (i32.load (i32.const 20))))
      (loop $more (if (call $byte) (then (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $more))))
      (call $num (local.get $i))
      (call $exit (i32.const 0))))
    (loop $again
      (call $put (i32.load (i32.const 20)) (i32.const 80) (i32.const 1))
      (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 1)))
      ${count === null ? '(br $again)' : `(br_if $again (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${count})))`})
    (drop (call $close (i32.load (i32.const 20))))
    (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0))))`)

  it('charges a child for each time it is undone and run again, and shows it once', async () => {
    const some = await run(rerun(40))
    expect(some.stdout).toBe('40 ')
    expect(some.usage!.wasmOps).toBeGreaterThan(40 * WASI_PROC_V3_PROCESS_START_FUEL)
    expect((await run(rerun(null), { maxFuel: 100 * WASI_PROC_V3_PROCESS_START_FUEL })).rejected).toBe('wasi:fuel_exhausted')
  })
})

describe('a run without the profile', () => {
  // Pipes, files, children to the 128th and 16 levels: recorded with the release before the profile (0.3.4)
  const PLAIN = program(`
    (func (export "_start") (local $i i32) (local $errno i32)
      (drop (call $pipe (i32.const 16)))
      (call $put (i32.load (i32.const 20)) (i32.const 64) (i32.const 6))
      (call $num (call $byte))
      (loop $again
        (local.set $errno (call $spawn (i32.const 64) (i32.const 6) (i32.const 80) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 36)))
        (br_if $again (i32.and (i32.eqz (local.get $errno)) (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 3)))))
      (call $num (local.get $errno)))`).replace(/\(import "wasi_ext" "fork".*/u, '')
    .replace(/\(call \$fork [^\n]*?32\)\)\) \(then/u, '(i32.const 52)) (then')

  it('gives the same output and uses the same fuel as before there was one', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = casRef((await putBlobDag(cas, wasm(PLAIN), 'public')).hash)
    const { output, reads } = await executeWasiProcV3({
      cas, inputs: { args: ['t'] }, context: { drive: null }, partition: 'public',
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: ref, packages: { t: ref }, maxMemoryBytes: 64 * MiB, maxFuel: 20_000_000_000 },
    })
    expect(bytesToHex(sha256Sync(utf8(canonicalJson({ output, reads } as unknown as JsonValue))))).toBe('290640b4ea4c4b3c2f809c4bdf740a18e343a90d25ca152c4259d594fd2dcef8')
    expect((output as { usage: { wasmOps: number } }).usage.wasmOps).toBe(21666)
  })
})

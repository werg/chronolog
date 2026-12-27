import binaryen from 'binaryen'
import { utf8 } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { casRef, computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import {
  executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESS_START_FUEL, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE,
  type WasiProcV3Descriptor,
} from './wasi-proc-v3.js'

// What a program that starts processes without end, or holds many at once, may take from its host:
// each limit is an error the program sees, a process that ends, or its fuel, at the same point on every replica.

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
  (import "wasi_ext" "pipe" (func $pipe (param i32 i32) (result i32)))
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
    (if (local.tee $errno (call $fork (i32.const 0) (i32.const 32))) (then (return (i32.sub (i32.const 0) (local.get $errno)))))
    (i32.load (i32.const 32)))
  ;; Read one byte from the pipe at 16; answers how many came (0 at its end)
  (func $byte (result i32)
    (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 1)) (i32.store (i32.const 8) (i32.const 0))
    (drop (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8)))
    (i32.load (i32.const 8)))
  ${body})`

/** Run it on two devices that share nothing, which must agree on the whole output. */
async function run(wat: string, { processes, ...over }: Partial<Omit<WasiProcV3Descriptor, 'processes'>> & { processes?: typeof WASI_PROC_V3_PROCESSES_V1 | null } = {}, topicWrites: string[] = [], again = true) {
  const once = async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = casRef((await putBlobDag(cas, wasm(wat), 'public')).hash)
    const descriptor: WasiProcV3Descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, ...(processes === null ? {} : { processes: WASI_PROC_V3_PROCESSES_V1 }),
      program: ref, packages: { t: ref }, maxMemoryBytes: 64 * MiB, maxFuel: 20_000_000_000, ...over,
    }
    const { output } = await executeWasiProcV3({ cas, descriptor, inputs: { args: ['t'], writes: topicWrites }, context: { drive: null }, partition: 'public' })
    return output as { stdout?: string; stdoutRef?: string; exitCode?: number; rejected?: string; usage?: { wasmOps: number } }
  }
  const output = await once()
  if (again) expect(await once()).toEqual(output)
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
  }, 60_000)

  // `count` processes, one below the other: each copy goes on from its parent's frames, `depth` calls deep
  const nested = (count: number, depth: number, locals: number): string => program(`
    (func $deep (param $n i32) (result i32) (local $pid i32) (local $left i32) ${'(local i64)'.repeat(locals)}
      ${Array.from({ length: locals }, (_, i) => `(local.set ${i + 3} (i64.load (i32.const ${2000 + 8 * i})))`).join('')}
      (if (i32.eqz (local.get $n)) (then
        (local.set $left (i32.const ${count}))
        (loop $again
          (if (i32.eqz (local.get $left)) (then (call $num (i32.const 7)) (return (i32.const 0))))
          (local.set $left (i32.sub (local.get $left) (i32.const 1)))
          (br_if $again (i32.eqz (local.tee $pid (call $dofork)))))
        (if (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)) (then (unreachable)))
        (return (i32.const 0))))
      (i32.add (i32.wrap_i64 ${Array.from({ length: locals }, (_, i) => `(local.get ${i + 3})`).reduce((a, b) => `(i64.add ${a} ${b})`, '(i64.const 1)')}) (call $deep (i32.sub (local.get $n) (i32.const 1)))))
    (func (export "_start") (drop (call $deep (i32.const ${depth}))))`, 8)

  it.each([[1, 0], [1000, 0], [60, 200]])('runs processes a hundred levels deep, each %i frames of %i locals: none takes the call stack of another', async (depth, locals) => {
    expect((await run(nested(100, depth, locals))).stdout).toBe('7 ')
  })

  it('refuses a child once the memory of the processes there are reaches 4 GiB', async () => {
    const chain = program(`(func (export "_start") (local $i i32) (local $pid i32)
      (loop $again
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (local.set $pid (call $dofork))
        (br_if $again (i32.eqz (local.get $pid))))
      (if (i32.lt_s (local.get $pid) (i32.const 0)) (then (call $num (i32.sub (i32.const 0) (local.get $pid))) (call $num (local.get $i)))))`, 1024)
    expect((await run(chain)).stdout).toBe('48 64 ')
  })

  it('ends the youngest process when those there are grow past 4 GiB together', async () => {
    // 70 children wait for one pipe, grow to 64 MiB each and wait for another; `$i` counts those that SIGKILL ended
    const output = await run(program(`(func (export "_start") (local $i i32) (local $n i32) (local $pid i32)
      (drop (call $pipe (i32.const 16) (i32.const 0)))
      (loop $again
        (local.set $pid (call $dofork))
        (if (i32.eqz (local.get $pid)) (then
          (drop (call $close (i32.load (i32.const 20))))
          (drop (call $byte))
          (if (i32.eq (memory.grow (i32.const 1022)) (i32.const -1)) (then (unreachable)))
          (call $exit (i32.const 0))))
        (br_if $again (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (i32.const 70))))
      (drop (call $close (i32.load (i32.const 20))))
      (local.set $n (i32.const 0))
      (loop $reap
        (if (call $waitpid (i32.add (local.get $n) (i32.const 2)) (i32.const 36) (i32.const 0)) (then (unreachable)))
        (if (i32.eq (i32.load (i32.const 36)) (i32.const 9)) (then (local.set $i (i32.add (local.get $i) (i32.const 1)))))
        (br_if $reap (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (i32.const 70))))
      (call $num (local.get $i)))`))
    expect(output.stdout).toBe('0 ')
  })

  // One process starts children that wait for its pipe until a start is refused, prints the errno
  // and their number, then closes the pipe and reaps them.
  const crowd = (pages: number): string => program(`(func (export "_start") (local $i i32) (local $pid i32)
    (drop (call $pipe (i32.const 16) (i32.const 0)))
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

  it('refuses a child when there are 4096 processes', async () => {
    expect((await run(crowd(2), {}, [], false)).stdout).toBe('6 4095 4095 ')
  }, 120_000)

  it('has a pipe take 64 KiB, and then none from one that does not wait', async () => {
    const output = await run(program(`(import "wasi_snapshot_preview1" "fd_fdstat_set_flags" (func $flags (param i32 i32) (result i32)))
      (func (export "_start") (local $n i32) (local $errno i32)
        (drop (call $pipe (i32.const 16) (i32.const 0)))
        (drop (call $flags (i32.load (i32.const 20)) (i32.const 4)))
        (loop $more
          (i32.store (i32.const 0) (i32.const 65536)) (i32.store (i32.const 4) (i32.const 40000))
          (local.set $errno (call $write (i32.load (i32.const 20)) (i32.const 0) (i32.const 1) (i32.const 8)))
          (if (i32.eqz (local.get $errno)) (then (call $num (i32.load (i32.const 8))) (br $more))))
        (call $num (local.get $errno))
        (if (i32.eq (local.get $n) (i32.const -1)) (then (drop (call $dofork)))))`))
    expect(output.stdout).toBe('40000 25536 6 ')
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
    const stage = (files: number, last = 955) => run(program(`(import "chronolog_proc" "topic_write" (func $stage (param i32 i32 i32 i32) (result i32)))
      (data (i32.const 1100) "t{\\"command\\":\\"c\\",\\"arguments\\":\\"")
      (func (export "_start") (local $i i32) (local $answer i32)
        (loop $file
          (if (call $fill (call $open (local.get $i) (i32.const 1)) (select (i32.const 1024) (i32.const ${last}) (i32.lt_u (local.get $i) (i32.const 16)))) (then (unreachable)))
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
    expect((await stage(17)).stdout).toBe('12 4 ')
  })

  it('shows each process what another writes to a file both have open', async () => {
    const output = await run(program(`(func (export "_start") (local $fd i32) (local $pid i32)
      (local.set $fd (call $open (i32.const 0) (i32.const 1)))
      (drop (call $poke (local.get $fd) (i64.const 9000) (i32.const 7)))
      (drop (call $pipe (i32.const 16) (i32.const 0)))
      (local.set $pid (call $dofork))
      (if (i32.eqz (local.get $pid)) (then
        (drop (call $close (i32.load (i32.const 20))))
        (drop (call $poke (local.get $fd) (i64.const 9100) (i32.const 51)))
        (drop (call $byte))
        (call $exit (call $peek (local.get $fd) (i64.const 9000)))))
      (call $num (call $peek (local.get $fd) (i64.const 9100)))
      (drop (call $poke (local.get $fd) (i64.const 9000) (i32.const 9)))
      (drop (call $close (i32.load (i32.const 20))))
      (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))
      (call $num (i32.shr_u (i32.load (i32.const 36)) (i32.const 8))))`))
    expect(output.stdout).toBe('51 9 ')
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

  // The child reads the pipe a byte at a time while its parent asks after each whether it has ended
  it('starts a child that waits many times once', async () => {
    const output = await run(program(`(func (export "_start") (local $i i32) (local $pid i32)
      (drop (call $pipe (i32.const 16) (i32.const 0)))
      (local.set $pid (call $dofork))
      (if (i32.eqz (local.get $pid)) (then
        (drop (call $close (i32.load (i32.const 20))))
        (loop $more (if (call $byte) (then (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $more))))
        (call $num (local.get $i))
        (call $exit (i32.const 0))))
      (loop $again
        (call $put (i32.load (i32.const 20)) (i32.const 80) (i32.const 1))
        (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 1)))
        (br_if $again (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 400))))
      (drop (call $close (i32.load (i32.const 20))))
      (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0))))`))
    expect(output.stdout).toBe('400 ')
    expect(output.usage!.wasmOps).toBeLessThan(3 * WASI_PROC_V3_PROCESS_START_FUEL)
  })
})

describe('a run without the profile', () => {
  // Each process with a PID below 100 starts three: a hundred of them are one another's children, and 298 there are in all
  it('starts as many processes, and as deep, as one with it', async () => {
    const output = await run(program(`(func (export "_start") (local $i i32) (local $pid i32)
      (drop (call $ids (i32.const 40)))
      (call $num (local.tee $pid (i32.load (i32.const 40))))
      (if (i32.lt_u (local.get $pid) (i32.const 100)) (then
        (loop $again
          (if (call $spawn (i32.const 64) (i32.const 6) (i32.const 80) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 36)) (then (unreachable)))
          (br_if $again (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 3)))))))`)
      .replace('(import "wasi_ext" "pipe"', '(import "wasi_ext" "proc_ids" (func $ids (param i32) (result i32)))\n  (import "wasi_ext" "pipe"'), { processes: null })
    expect(output.stdout).toBe(Array.from({ length: 298 }, (_, i) => `${i + 1} `).join(''))
  })
})

import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly/sync'
import { casRef, ContentAddressedStore, MemoryBytesStore, MerklePageFile } from '@chronolog/records'
import { MissingDependencyError } from './sandbox-errors.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { clearWarmContinuationInstances, putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { wat } from './wasi-proc-v3-test-fixture.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

// The descriptions a resident program has open at one path have one file, before and after a checkpoint.
// `proofs/system/fixtures/wat/shared-files.wat` is the same for a one-shot run, with several processes and in the proof.

/** A program that has `file` for its path. */
const program = (file: string, body: string) => `(module
  (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_pread" (func $fd_pread (param i32 i32 i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_fdstat_get" (func $fdstat (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_prestat_get" (func $prestat (param i32 i32) (result i32)))
  (import "wasi_ext" "dup2" (func $dup2 (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
  (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 64) "${file}")
  (data (i32.const 96) "one two three four five \\n")
  (func $ok (param i32) (if (local.get 0) (then (unreachable))))
  (func $is (param i32 i32) (if (i32.ne (local.get 0) (local.get 1)) (then (unreachable))))
  (func $path (param $oflags i32) (param $rights i64) (param $append i32) (result i32)
    (call $path_open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const ${file.length}) (local.get $oflags) (local.get $rights) (i64.const 0) (local.get $append) (i32.const 0)))
  (func $open (param $oflags i32) (param $rights i64) (param $append i32) (result i32)
    (call $ok (call $path (local.get $oflags) (local.get $rights) (local.get $append)))
    (i32.load (i32.const 0)))
  (func $write (param $fd i32) (param $at i32) (param $length i32) (result i32)
    (i32.store (i32.const 8) (local.get $at))
    (i32.store (i32.const 12) (local.get $length))
    (call $fd_write (local.get $fd) (i32.const 8) (i32.const 1) (i32.const 16)))
  (func $show (param $fd i32)
    (i32.store (i32.const 8) (i32.const 1024))
    (i32.store (i32.const 12) (i32.const 1024))
    (call $ok (call $fd_pread (local.get $fd) (i32.const 8) (i32.const 1) (i64.const 0) (i32.const 16)))
    (call $ok (call $write (i32.const 1) (i32.const 1024) (i32.load (i32.const 16))))
    (call $ok (call $write (i32.const 1) (i32.const 120) (i32.const 1))))
  ;; until input comes, and reads it, so that the next pause waits again
  (func $pause
    (loop $again (br_if $again (i32.eqz (call $wait (i32.const 0)))))
    (i32.store (i32.const 8) (i32.const 2048))
    (i32.store (i32.const 12) (i32.const 64))
    (call $ok (call $fd_read (i32.const 0) (i32.const 8) (i32.const 1) (i32.const 16))))
  (func (export "_start") (local $a i32) (local $b i32) (local $r i32)
    ${body}))`

/** `file` is open three times: twice to append and once to read. */
const threeTimes = (file: string) => program(file, `
    (local.set $a (call $open (i32.const 1) (i64.const 0x42) (i32.const 1)))
    (local.set $b (call $open (i32.const 0) (i64.const 0x42) (i32.const 1)))
    (local.set $r (call $open (i32.const 0) (i64.const 2) (i32.const 0)))
    (call $ok (call $write (local.get $a) (i32.const 96) (i32.const 4)))
    (call $ok (call $write (local.get $b) (i32.const 100) (i32.const 4)))
    (call $show (local.get $r))
    (call $is (call $write (local.get $r) (i32.const 96) (i32.const 4)) (i32.const 8))
    (call $ok (call $fdstat (local.get $r) (i32.const 200)))
    (call $ok (i32.and (i32.load (i32.const 208)) (i32.const 0x40)))
    (call $pause)
    ;; From the checkpoint: still one file, for a description that is opened now too
    (call $ok (call $write (local.get $a) (i32.const 104) (i32.const 6)))
    (call $ok (call $write (call $open (i32.const 0) (i64.const 0x40) (i32.const 1)) (i32.const 110) (i32.const 5)))
    (call $show (local.get $r))
    ;; Removed: those who have it open keep it, and it does not come back
    (call $ok (call $unlink (i32.const 3) (i32.const 64) (i32.const ${file.length})))
    (call $ok (call $write (local.get $b) (i32.const 115) (i32.const 5)))
    (call $is (call $path (i32.const 0) (i64.const 2) (i32.const 0)) (i32.const 44))
    (call $pause)
    (call $ok (call $write (local.get $a) (i32.const 96) (i32.const 4)))
    (call $show (local.get $a))
    (call $show (local.get $b))
    (call $is (call $path (i32.const 0) (i64.const 2) (i32.const 0)) (i32.const 44))`)

type Step = { status: string; stdoutDelta?: string; stdout?: string; checkpointRoot?: string; commands?: { command: string; arguments: { path: string } }[] }

async function job(module: Uint8Array) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), partition = 'public', maxMemoryBytes = 256 * 1024
  const descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes, maxFuel: 100_000,
    program: await putWasmContinuationProgram(cas, await compileWasmContinuation(module, { allowWasi: true, maxMemoryBytes, stackMemoryBytes: 64 * 1024 }), partition),
  }
  /** A drive with `/a` of that content, or without it. */
  const drive = (content?: string) => {
    const entries: JsonValue[] = [{ path: '/', kind: 'dir' }]
    if (content !== undefined) {
      const pages = new MerklePageFile({ dbRoot: null, cas, partition, pageSize: 4096, onMissingCas: hash => { throw new MissingDependencyError(hash, 'cas') } })
      pages.writeFrom(0, utf8(content))
      entries.push({ path: '/a', kind: 'file', size: content.length, pageRoot: casRef(pages.commit()) })
    }
    return { treeRoot: casRef(mutateProllyTreeSync(cas, createEmptyProllyTreeSync(cas, { partition, keyMode: 'order-keyed' }),
      entries.map(entry => ({ type: 'set' as const, key: utf8((entry as { path: string }).path), value: utf8(JSON.stringify(entry)) })), { partition })) }
  }
  const run = async (on: ReturnType<typeof drive>, from?: Step) => (await executeWasiProcV3({
    cas, descriptor, partition, context: { drive: on },
    inputs: { quantum: { entry: '_start', quantumFuel: 50_000, ...(from === undefined ? {} : { checkpointRoot: from.checkpointRoot!, deliveries: [{ kind: 'stdin', data: 'x' }] }) } },
  })).output as Step
  return { drive, run }
}

it.each(['mnt/a', 'tmp/a'])('%s: descriptions of one file see what each writes, across checkpoints', async file => {
  const { drive, run } = await job(wat(threeTimes(file))), old = file === 'mnt/a' ? 'old ' : ''
  for (const warm of [true, false]) {
    const first = await run(drive('old '))
    expect(first).toMatchObject({ status: 'suspended', stdout: `${old}one two \n` })
    if (!warm) clearWarmContinuationInstances()
    const second = await run(drive('old one two '), first)
    expect(second.stdout).toBe(`${old}one two \n${old}one two three four \n`)
    // Of a drive file, only that it is gone
    expect((second.commands ?? []).map(({ command, arguments: { path } }) => [command, path])).toEqual(file === 'mnt/a' ? [['delete', '/a']] : [])
    if (!warm) clearWarmContinuationInstances()
    const third = await run(drive(), second), kept = `${old}one two three four five one \n`
    expect(third).toMatchObject({ status: 'exited', commands: [] })
    expect(third.stdout).toBe(`${second.stdout}${kept}${kept}`)
  }
})

// Who has it open keeps what it opened; who opens it now gets the new file
it('a file that another puts in place of an open one between two steps is a file of its own', async () => {
  const { drive, run } = await job(wat(program('mnt/a', `
    (local.set $r (call $open (i32.const 0) (i64.const 2) (i32.const 0)))
    (call $show (local.get $r))
    (call $pause)
    (local.set $a (call $open (i32.const 0) (i64.const 0x40) (i32.const 1)))
    (local.set $b (call $open (i32.const 0) (i64.const 2) (i32.const 0)))
    (call $ok (call $write (local.get $a) (i32.const 96) (i32.const 4)))
    (call $show (local.get $b))
    (call $show (local.get $r))`)))
  for (const [next, seen] of [['new ', 'new one \nold \n'], ['old ', 'old one \nold one \n']] as const) {
    const first = await run(drive('old '))
    expect(first).toMatchObject({ status: 'suspended', stdout: 'old \n' })
    const second = await run(drive(next), first)
    expect(second).toMatchObject({ status: 'exited', stdout: `old \n${seen}` })
    expect(second.commands).toMatchObject([{ command: 'writeFile', arguments: { path: '/a' } }, { command: 'utimes', arguments: { times: { '/a': expect.any(String) } } }])
  }
})

// A libc reaches every path by descriptor 3 (`proofs/system/fixtures/wat/root.wat`)
it('a program that closes descriptor 3 or puts a file there finds its files, across checkpoints', async () => {
  const { drive, run } = await job(wat(program('mnt/a', `
    (call $ok (call $close (i32.const 3)))
    (call $is (call $close (i32.const 3)) (i32.const 8))
    (call $pause)
    (call $ok (call $prestat (i32.const 3) (i32.const 200)))
    (call $show (call $open (i32.const 0) (i64.const 2) (i32.const 0)))
    (call $ok (call $dup2 (i32.const 1) (i32.const 3) (i32.const 0)))
    (call $pause)
    (call $show (call $open (i32.const 0) (i64.const 2) (i32.const 0)))
    (call $ok (call $write (i32.const 3) (i32.const 96) (i32.const 4)))
    (call $is (call $prestat (i32.const 9) (i32.const 200)) (i32.const 8))`)))
  for (const warm of [true, false]) {
    const first = await run(drive('old '))
    expect(first.status).toBe('suspended')
    if (!warm) clearWarmContinuationInstances()
    const second = await run(drive('old '), first)
    expect(second).toMatchObject({ status: 'suspended', stdout: 'old \n' })
    if (!warm) clearWarmContinuationInstances()
    expect(await run(drive('old '), second)).toMatchObject({ status: 'exited', stdout: 'old \nold \none ' })
  }
})

// A libc takes the rights of what it opens from those descriptor 3 passes on, whatever lies there
it('a log on descriptor 3 leaves other files readable', async () => {
  const { drive, run } = await job(wat(program('mnt/a', `
    (local.set $a (call $open (i32.const 0) (i64.const 0x40) (i32.const 1)))
    (call $ok (call $dup2 (local.get $a) (i32.const 3) (i32.const 0)))
    (call $ok (call $fdstat (i32.const 3) (i32.const 200)))
    ;; Itself it is only written
    (call $is (i32.and (i32.load (i32.const 208)) (i32.const 0x42)) (i32.const 0x40))
    (call $show (call $open (i32.const 0) (i64.and (i64.load (i32.const 216)) (i64.const 2)) (i32.const 0)))
    ;; A file on another number passes on what it has
    (call $ok (call $fdstat (local.get $a) (i32.const 200)))
    (call $is (i32.and (i32.load (i32.const 216)) (i32.const 0x42)) (i32.const 0x40))`)))
  expect(await run(drive('old '))).toMatchObject({ status: 'exited', stdout: 'old \n' })
})

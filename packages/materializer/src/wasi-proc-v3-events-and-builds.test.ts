import { expect, it } from 'vitest'
import { casRef, ContentAddressedStore, MemoryBytesStore, putPackageDag } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { compileDeepCalls } from './wasm-deep-calls.js'
import { assemble } from './wasm-deep-calls-test-programs.js'

interface Step { status: string; waitReason?: string; stdout: string; checkpointRoot?: string; exitCode?: number }

const PAGE = 65_536
const store = () => new ContentAddressedStore({ store: new MemoryBytesStore() })
const compiled = (cas: ContentAddressedStore, bytes: Uint8Array, pages: number) =>
  compileWasmContinuation(bytes, { allowWasi: true, maxMemoryBytes: pages * PAGE, stackMemoryBytes: PAGE }).then(program => putWasmContinuationProgram(cas, program, 'public'))
const step = async (cas: ContentAddressedStore, program: string, quantum: Record<string, JsonValue>, packages: Record<string, string> = {}): Promise<Step> => (await executeWasiProcV3({
  cas, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', ...quantum } },
  descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, packages, maxMemoryBytes: 4 * PAGE, maxFuel: 100_000_000 },
})).output as unknown as Step

/** Reads the terminal for ever. Prints `r` for what is typed, `a` where the read says AGAIN; `takes`: then the next event, as `e`. */
const reader = (takes: boolean) => assemble(`(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  ${takes ? '(import "chronolog_proc" "poll_event" (func $event (param i32 i32) (result i32)))' : ''}
  (memory (export "memory") 1)
  (func $say (param $c i32)
    (i32.store8 (i32.const 64) (local.get $c)) (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 1))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func (export "_start") (local $rc i32)
    (loop $l
      (i32.store (i32.const 0) (i32.const 128)) (i32.store (i32.const 4) (i32.const 1))
      (local.set $rc (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
      (if (i32.eqz (local.get $rc)) (then (call $say (i32.const 114))))
      (if (i32.eq (local.get $rc) (i32.const 6)) (then
        (call $say (i32.const 97))
        ${takes ? '(if (i32.gt_s (call $event (i32.const 1024) (i32.const 4096)) (i32.const 0)) (then (call $say (i32.const 101))))' : ''}))
      (br $l))))`)

it('what is sent to a program that takes events ends its wait for typing, and not that of another program', async () => {
  const cas = store(), tty = { raw: true, cols: 80, rows: 24 }
  for (const takes of [true, false]) {
    const program = await compiled(cas, reader(takes), 4)
    const first = await step(cas, program, { tty })
    expect(first).toMatchObject({ status: 'suspended', stdout: '', waitReason: takes ? 'input' : 'stdin' })
    const sent = await step(cas, program, { checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'message', data: '{}' }] })
    expect(sent).toMatchObject({ status: 'suspended', stdout: takes ? 'ae' : '', waitReason: takes ? 'input' : 'stdin' })
    const typed = await step(cas, program, { checkpointRoot: sent.checkpointRoot!, deliveries: [{ kind: 'stdin', data: 'x' }] })
    expect(typed).toMatchObject({ status: 'suspended', stdout: takes ? 'aer' : 'r' })
  }
})

/** Starts /pkg/child, waits for it and prints how it ended: the exit code as a letter from `A`, or `!` and the signal, or `?` and the refusal. */
const PARENT = assemble(`(module
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 64) "/pkg/child")
  (func $say (param $c i32) (param $n i32)
    (i32.store8 (i32.const 200) (local.get $c)) (i32.store8 (i32.const 201) (i32.add (i32.const 65) (local.get $n)))
    (i32.store (i32.const 0) (i32.const 200)) (i32.store (i32.const 4) (i32.const 2))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func (export "_start") (local $rc i32)
    (if (local.tee $rc (call $spawn (i32.const 64) (i32.const 10) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 128)))
      (then (call $say (i32.const 63) (local.get $rc)) (return)))
    (drop (call $waitpid (i32.load (i32.const 128)) (i32.const 132) (i32.const 0)))
    (local.set $rc (i32.load (i32.const 132)))
    (if (i32.and (local.get $rc) (i32.const 127))
      (then (call $say (i32.const 33) (i32.and (local.get $rc) (i32.const 127))))
      (else (call $say (i32.const 61) (i32.shr_u (local.get $rc) (i32.const 8)))))))`)

/** Calls itself, grows by `pages`, lets others have a turn, and ends with 3. */
const child = (pages: number) => assemble(`(module
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
  (memory (export "memory") 1)
  (func $deep (param $n i32) (result i32)
    (if (result i32) (local.get $n) (then (i32.add (i32.const 1) (call $deep (i32.sub (local.get $n) (i32.const 1))))) (else (i32.const 0))))
  (func (export "_start")
    (drop (call $deep (i32.const 20)))
    (drop (memory.grow (i32.const ${pages})))
    (drop (call $yield))
    (call $exit (i32.const 3))))`)

it('starts a package\'s own build of a program, up to the memory the descriptor gives a process', async () => {
  const cas = store(), parent = await compiled(cas, PARENT, 4)
  const childOf = async (pages: number, own: boolean) => {
    // The program as one-shot runs take it has a second memory, for deep calls: no process of a job can be made of it
    const plain = child(pages), wasm = (await compileDeepCalls(plain)).bytes
    const { ref } = await putPackageDag(cas, {
      name: 'child', version: '1', runtime: 'wasi-proc-v3', fileRefs: { 'bin/child.wasm': casRef(await cas.put(wasm, [], 'public')) },
      wasm: { entry: 'bin/child.wasm', abi: 'wasi-proc-v3' },
      tool: { bin: { child: 'bin/child.wasm' }, limits: { maxMemoryBytes: 64 * PAGE }, ...(own ? { continuation: { child: await compiled(cas, plain, 64) } } : {}) },
    }, 'public')
    return (await step(cas, parent, {}, { child: ref })).stdout
  }
  expect(await childOf(1, false)).toBe(`?${String.fromCharCode(65 + 45)}`)
  // It says it may take 64 pages, where a process may have 4
  expect(await childOf(3, true)).toBe('=D')
  expect(await childOf(4, true)).toBe('!J')
})

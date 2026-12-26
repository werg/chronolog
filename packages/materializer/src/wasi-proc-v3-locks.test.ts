import binaryen from 'binaryen'
import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly/sync'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

// File locks between the processes of a job (`wasi_ext.fd_lock`, docs/WASI_PROCESSES.md).

/** `$a` and `$b` are two descriptions of the drive's file `l`; `$code` prints an errno of one or two digits. */
function assemble(body: string): Uint8Array {
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (import "wasi_ext" "fd_lock" (func $lock (param i32 i32) (result i32)))
    (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
    (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
    ${body.includes('call $wait ') ? '(import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))' : ''}
    (memory (export "memory") 1)
    (data (i32.const 100) "mnt/l")
    (func $code (param $n i32)
      (i32.store8 (i32.const 64) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
      (i32.store8 (i32.const 65) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
      (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 2))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
    (func $at (result i32)
      (drop (call $open (i32.const 3) (i32.const 1) (i32.const 100) (i32.const 5) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 32)))
      (i32.load (i32.const 32)))
    (func (export "_start") (local $a i32) (local $b i32) (local $pid i32)
      (local.set $a (call $at)) (local.set $b (call $at))
      ${body}))`)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}
const lock = (file: string, op: number) => `(call $code (call $lock ${file} (i32.const ${op})))`
const A = '(local.get $a)', B = '(local.get $b)', OWN = '(call $at)'

async function setup(wasm: Uint8Array, resident: boolean, posix = false) {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const ref = casRef((await putBlobDag(cas, utf8('x'), 'public')).hash)
  const empty = createEmptyProllyTreeSync(cas, { partition: 'public', keyMode: 'order-keyed' })
  const entries = [{ path: '/', kind: 'dir' }, { path: '/l', kind: 'file', mode: 0o644, size: 1, ref }]
  const context = { drive: { treeRoot: casRef(mutateProllyTreeSync(cas, empty, entries.map(entry => ({ type: 'set' as const, key: utf8(entry.path), value: utf8(JSON.stringify({ version: 1, updatedAtMs: 0, ...entry })) })), { partition: 'public' })) } }
  const program = resident
    ? await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm, { allowWasi: true, maxMemoryBytes: 1 << 20, stackMemoryBytes: 64 * 1024 }), 'public')
    : casRef((await putBlobDag(cas, wasm, 'public')).hash)
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, ...(posix ? { processes: WASI_PROC_V3_PROCESSES_V1 } : {}), program, maxMemoryBytes: 1 << 20, maxFuel: 100_000_000 }
  return async (quantum: Record<string, JsonValue> = {}, on = cas) => (await executeWasiProcV3({
    cas: on, descriptor, partition: 'public', context, inputs: resident ? { quantum: { entry: '_start', ...quantum } } : { args: ['t'] },
  })).output as { status?: string; stdout: string; checkpointRoot?: string }
}

it('keeps two open descriptions of a file from locking it against each other, in a fork\'s copy too', async () => {
  // The parent locks `a`. Its copy has `a`'s lock as its own, not `b`'s nor a new description's; what the copy locks alone ends with it
  const wasm = assemble(`${lock(A, 2)}
    (drop (call $fork (i32.const 0) (i32.const 40)))
    (if (i32.eqz (i32.load (i32.const 40))) (then
      ${lock(A, 2)} ${lock(B, 1)} ${lock(OWN, 1)}
      (drop (call $close (local.get $a)))
      (call $exit (i32.const 0))))
    (drop (call $waitpid (i32.load (i32.const 40)) (i32.const 44) (i32.const 0)))
    ;; The parent still has its descriptor, so the lock is there
    ${lock(B, 1)} ${lock(A, 8)} ${lock(B, 2)}`)
  for (const posix of [false, true]) expect((await (await setup(wasm, false, posix))()).stdout).toBe('00' + '00' + '06' + '06' + '06' + '00' + '00')
})

it('keeps the locks of a long-running program over a checkpoint', async () => {
  const wasm = assemble(`${lock(A, 2)}
    (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))
    ${lock(B, 1)} ${lock(A, 1)} ${lock(B, 1)} ${lock(B, 2)}`)
  const run = await setup(wasm, true)
  const first = await run()
  expect(first).toMatchObject({ status: 'suspended', stdout: '00' })
  const second = await run({ checkpointRoot: first.checkpointRoot!, deliveries: [{ kind: 'message', data: 'go' }] })
  expect(second.stdout).toBe('00' + '06' + '00' + '00' + '06')
})

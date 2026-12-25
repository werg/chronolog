import binaryen from 'binaryen'
import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

// A file without its owner's write bit (docs/WASI_PROCESSES.md): it is not opened to be written, but by a job of `UID=0`.

const WRITE = 64, READ = 2, CREAT = 1, TRUNC = 8

/** A program whose `_start` is `body`. `$code` prints a number of one digit. */
function assemble(body: string, data = ''): Uint8Array {
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    ${data === '' ? '' : '(import "wasi_ext" "path_chmod" (func $chmod (param i32 i32 i32 i32) (result i32)))'}
    (memory (export "memory") 1)
    (data (i32.const 100) "mnt/ro")
    (data (i32.const 110) "mnt/rw")
    (data (i32.const 120) "tmp/f")
    (func $code (param $n i32)
      (i32.store8 (i32.const 64) (i32.add (i32.const 48) (local.get $n)))
      (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 1))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
    ;; Write a byte to the descriptor that was opened last: the errno
    (func $put (result i32)
      (i32.store (i32.const 16) (i32.const 100)) (i32.store (i32.const 20) (i32.const 1))
      (call $write (i32.load (i32.const 32)) (i32.const 16) (i32.const 1) (i32.const 24)))
    (func (export "_start") ${body}))`)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}
const open = (at: number, length: number, oflags: number, rights: number) =>
  `(call $open (i32.const 3) (i32.const 1) (i32.const ${at}) (i32.const ${length}) (i32.const ${oflags}) (i64.const ${rights}) (i64.const 0) (i32.const 0) (i32.const 32))`
const code = (call: string) => `(call $code ${call})`

/** The drive's file of mode 0444: read, written through that descriptor, then opened to write, to cut and to make. */
const DRIVE = assemble(`${code(open(100, 6, 0, READ))} ${code('(call $put)')}
  ${code(open(100, 6, 0, WRITE))} ${code(open(100, 6, TRUNC, READ))} ${code(open(100, 6, CREAT, WRITE))}
  ${code(open(110, 6, 0, WRITE))}`)

async function drive(cas: ContentAddressedStore): Promise<JsonValue> {
  const ref = casRef((await putBlobDag(cas, utf8('x'), 'public')).hash)
  const entries = [{ path: '/', kind: 'dir' }, ...[['/ro', 0o444], ['/rw', 0o644]].map(([path, mode]) => ({ path, kind: 'file', mode, size: 1, ref }))]
  const empty = createEmptyProllyTreeSync(cas, { partition: 'public', keyMode: 'order-keyed' })
  return { drive: { treeRoot: casRef(mutateProllyTreeSync(cas, empty, entries.map(entry => ({ type: 'set' as const, key: utf8(entry.path as string), value: utf8(JSON.stringify({ version: 1, updatedAtMs: 0, ...entry })) })), { partition: 'public' })) } }
}

async function oneShot(wasm: Uint8Array, env: Record<string, string>, posix: boolean) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const result = await executeWasiProcV3({
    cas, partition: 'public', context: await drive(cas), inputs: { args: ['t'], env },
    descriptor: {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, ...(posix ? { processes: WASI_PROC_V3_PROCESSES_V1 } : {}),
      program: casRef((await putBlobDag(cas, wasm, 'public')).hash), maxMemoryBytes: 1 << 20, maxFuel: 100_000_000,
    },
  })
  return (result.output as { stdout: string }).stdout
}

async function resident(wasm: Uint8Array, env: Record<string, string>) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm, { allowWasi: true, maxMemoryBytes: 1 << 20, stackMemoryBytes: 64 * 1024 }), 'public')
  const result = await executeWasiProcV3({
    cas, partition: 'public', context: await drive(cas), inputs: { quantum: { entry: '_start', env } },
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 1 << 20, maxFuel: 100_000_000 },
  })
  return (result.output as { stdout: string }).stdout
}

it('opens a file without its owner\'s write bit to read, and to write only in a job of UID=0', async () => {
  for (const run of [(env: Record<string, string>) => oneShot(DRIVE, env, true), (env: Record<string, string>) => oneShot(DRIVE, env, false), (env: Record<string, string>) => resident(DRIVE, env)]) {
    // Read; a write through that descriptor is refused; EACCES to write, to cut and to open for a new one; another file is written
    for (const env of [{}, { UID: '1000' }]) expect(await run(env)).toBe('082220')
    // Also of UID=0, a descriptor opened to read doesn't write
    expect(await run({ UID: '0' })).toBe('080000')
  }
})

it('keeps the descriptor that was there before the mode changed, and the one that made the file', async () => {
  // Made and set to 0444 through calls on the path: the descriptor writes, a new one is refused
  const wasm = assemble(`${code(open(120, 5, CREAT, WRITE))}
    ${code('(call $chmod (i32.const 3) (i32.const 120) (i32.const 5) (i32.const 292))')}
    ${code('(call $put)')} ${code(open(120, 5, 0, WRITE))} ${code(open(120, 5, 0, READ))}`, 'chmod')
  expect(await oneShot(wasm, {}, true)).toBe('00020')
})

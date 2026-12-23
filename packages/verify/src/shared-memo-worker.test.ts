// A reducer worker remembers pure runs for every session it serves. Another session's store gets the
// content of a remembered answer through the worker's reply, as it gets a run's
// (materializer/src/wasi-proc-v3-shared-memo.test.ts has the rest).
import { expect, it } from 'vitest'
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, readBlobDag } from '@chronolog/records'
import { DerivationTable } from '../../materializer/src/derivation-table.js'
import { wat } from '../../materializer/src/wasi-proc-v3-test-fixture.js'
import { createSourceReducerHost } from '../../peer-session/src/test-reducer-host.js'

it('a second session on a worker has the blob of a run the worker remembers', async context => {
  const program = wat(`(module (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 8) (func (export "_start")
      (memory.fill (i32.const 1024) (i32.const 97) (i32.const 300000))
      (i32.store (i32.const 0) (i32.const 1024)) (i32.store (i32.const 4) (i32.const 300000))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
  const host = createSourceReducerHost({ maxWorkers: 1 })
  const sandboxes = [host.sandbox({}), host.sandbox({})]
  context.onTestFinished(async () => {
    for (const sandbox of sandboxes) sandbox.dispose()
    await host.close()
  })
  // A host still starting runs in process, which would prove nothing
  for (let i = 0; i < 3_000 && !host.workersReady && !host.degraded; i++) await new Promise(resolve => { setTimeout(resolve, 10) })
  expect([host.workersReady, host.degraded]).toEqual([true, false])
  const counts: number[][] = []
  for (const sandbox of sandboxes) {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    const fn = await putWasiProcV3Descriptor(cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: 'cas:sha256-' + await cas.put(program, [], 'public'), maxFuel: 50_000_000, maxMemoryBytes: 8 << 20 })
    const table = new DerivationTable({ cas, allowed: new Set([fn]), partition: 'public', policy: { mode: 'execute' }, sandbox })
    const request = { fn, context: {}, inputs: { args: ['long'] } }
    resetPerfCounters()
    await table.resolve(request)
    const counted = perfCounters()
    counts.push([counted['wasi-proc-v3.run.canonical'] ?? 0, counted['wasi-proc-v3.memo-hit'] ?? 0])
    const { stdoutRef } = table.known(request)!.output as unknown as { stdoutRef: string }
    expect(await readBlobDag(new ContentAddressedStore({ store }), parseCasRef(stdoutRef), 'public')).toEqual(utf8('a'.repeat(300_000)))
  }
  expect(counts).toEqual([[1, 0], [0, 1]])
}, 60_000)

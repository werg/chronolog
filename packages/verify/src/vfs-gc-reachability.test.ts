import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToBase64 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { contentResourceHashes } from '../../materializer/src/resource-refs.js'

const LOG = '11'.repeat(32)
const PATHS = ['/a', '/a/x', '/a/y', '/a/y/deep', '/b', '/b/z'] as const

const pathArb = fc.constantFrom(...PATHS)
const bytesArb = fc.uint8Array({ minLength: 0, maxLength: 5000 })
const commandArb = fc.oneof(
  fc.record({ command: fc.constant('writeFile'), arguments: fc.record({ path: pathArb, text: fc.string({ maxLength: 40 }) }) }),
  fc.record({ command: fc.constant('writeFile'), arguments: fc.record({ path: pathArb, base64: bytesArb.map(bytesToBase64) }) }),
  fc.record({ command: fc.constant('writeRange'), arguments: fc.record({ path: pathArb, offset: fc.integer({ min: 0, max: 20_000 }), bytes: fc.array(fc.integer({ min: 0, max: 255 }), { maxLength: 64 }) }) }),
  fc.record({ command: fc.constant('append'), arguments: fc.record({ path: pathArb, text: fc.string({ maxLength: 40 }) }) }),
  fc.record({ command: fc.constant('truncate'), arguments: fc.record({ path: pathArb, size: fc.integer({ min: 0, max: 10_000 }) }) }),
  fc.record({ command: fc.constant('mkdir'), arguments: fc.record({ path: pathArb }) }),
  fc.record({ command: fc.constant('delete'), arguments: fc.record({ path: pathArb }) }),
  fc.record({ command: fc.constant('move'), arguments: fc.record({ from: pathArb, to: pathArb, overwrite: fc.boolean() }) }),
  fc.record({ command: fc.constant('symlink'), arguments: fc.record({ path: pathArb, target: fc.constantFrom('/a', '/b/z') }) }),
)

describe('Layer 3 — chronolog/vfs state is closed under CAS links', () => {
  it('after GC on the state roots alone, every directory entry and file body still reads back', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const imports = await seedStandardModules(cas)
    const moduleRoots = contentResourceHashes([imports])
    const sandbox = new QuickJsSandbox()
    const invoke = async (method: 'reduce' | 'query', state: JsonValue, payload: JsonValue, seq: number) => {
      const batch = cas.beginBatch()
      const result = await sandbox.invoke({
        moduleSpecifier: 'chronolog/vfs', exportName: 'default', method, state, payload, imports, builtins: DEFAULT_RUNTIME_MANIFEST.builtins,
        config: { allowPublicWrite: true }, logId: LOG, executionState: null, publicOnly: true,
        tx: { logId: LOG, opId: seq.toString(16).padStart(64, '0'), author: '22'.repeat(32), authorTimestampMs: seq, operationId: seq.toString(16).padStart(64, '0') },
        topics: {}, cas, casPartition: 'public', readOnly: method !== 'reduce', maxFuel: 200_000, maxMemoryBytes: 64 * 1024 * 1024,
      })
      await cas.flushBatch(batch)
      if (!result.ok) throw new Error(`${result.code}:${result.detail ?? ''}`)
      return result.value
    }
    /** Every entry, and the bytes of every paged file, as the reducer answers them. */
    const snapshot = async (state: JsonValue, seq: number) => {
      const tree = await invoke('query', state, { query: 'tree', arguments: {} }, seq) as { entries: { path: string; kind: string }[] }
      const files: Record<string, unknown> = {}
      for (const entry of tree.entries) {
        if (entry.kind === 'file') files[entry.path] = await invoke('query', state, { query: 'readRange', arguments: { path: entry.path } }, seq)
      }
      return { entries: tree.entries, files }
    }
    let seq = 0
    try {
      await fc.assert(fc.asyncProperty(fc.array(commandArb, { minLength: 1, maxLength: 10 }), async commands => {
        let state: JsonValue = null
        for (const payload of commands) {
          const out = await invoke('reduce', state, payload, ++seq) as { ok: boolean; state?: JsonValue }
          if (out.ok) state = out.state ?? null
        }
        const before = await snapshot(state, ++seq)
        await cas.collectGarbage([...contentResourceHashes([state]), ...moduleRoots])
        expect(await snapshot(state, ++seq)).toEqual(before)
      }), { numRuns: 20 })
    } finally {
      sandbox.dispose()
    }
  }, 300_000)
})

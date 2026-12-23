import { describe, expect, it } from 'vitest'
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from './quickjs-sandbox.js'

describe('chronolog:pages', () => {
  it('gives a reducer page files and what differs between two of them, and counts what it uses', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const modSrc = `
      import { open, diffRoots } from 'chronolog:pages';
      export default {
        reduce(state, tx) {
          const prev = state?.root ?? null;
          const f = open(prev, { pageSize: 4096 });
          if (tx.payload.kind === 'write') {
            f.write(tx.payload.offset, tx.payload.text);
          } else if (tx.payload.kind === 'truncate') {
            f.truncate(tx.payload.size);
          }
          const next = f.commit();
          const size = f.size();
          f.close();
          const diff = diffRoots(prev, next);
          return { ok: true, state: { root: next, size, diff } };
        },
        query(state, req) {
          const f = open(state.root, { pageSize: 4096, readOnly: true });
          const bytes = f.read(req.offset, req.length);
          f.close();
          return Array.from(bytes);
        },
      };
    `
    const modHash = await cas.put(utf8(modSrc), [], 'public')
    const modRef = `cas:sha256-${modHash}`
    const sandbox = new QuickJsSandbox()

    const r1 = await sandbox.invoke({
      imports: { 'app/pages': modRef },
      builtins: DEFAULT_RUNTIME_MANIFEST.builtins,
      moduleSpecifier: 'app/pages',
      exportName: 'default',
      method: 'reduce',
      logId: 'a'.repeat(64),
      state: null,
      payload: { kind: 'write', offset: 4092, text: 'HELLO_PAGES' },
      tx: {
        logId: 'a'.repeat(64),
        opId: 'b'.repeat(64),
        author: 'c'.repeat(64),
        authorTimestampMs: 1_700_000_000_000,
        operationId: 'b'.repeat(64),
      },
      topics: {},
      cas,
      casPartition: 'public',
      readOnly: false,
      maxMemoryBytes: 32 * 1024 * 1024,
      maxFuel: 100_000,
      reportUsage: true,
    })
    expect(r1.ok).toBe(true)
    if (!r1.ok) throw new Error(r1.code)
    const out1 = (r1.value as { state: { root: string; size: number; diff: { addedPages: number[] } } }).state
    expect(out1.size).toBe(4103)
    expect(out1.diff.addedPages).toEqual([0, 1])
    expect(r1.usage!.pageWrites).toBeGreaterThanOrEqual(2)

    const q1 = await sandbox.invoke({
      imports: { 'app/pages': modRef },
      builtins: DEFAULT_RUNTIME_MANIFEST.builtins,
      moduleSpecifier: 'app/pages',
      exportName: 'default',
      method: 'query',
      logId: 'a'.repeat(64),
      state: out1,
      payload: { offset: 4092, length: 11 },
      topics: {},
      cas,
      casPartition: 'public',
      readOnly: true,
      maxMemoryBytes: 32 * 1024 * 1024,
      maxFuel: 100_000,
    })
    expect(q1.ok).toBe(true)
    if (!q1.ok) throw new Error(q1.code)
    expect(decodeUtf8(Uint8Array.from(q1.value as number[]))).toBe('HELLO_PAGES')

    sandbox.dispose()
  })
})

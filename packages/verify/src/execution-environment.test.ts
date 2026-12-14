import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'

describe('immutable on-log execution environment', () => {
  it('keeps bounded crypto canonicalization explicit and identical to the shared host implementation', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = 'cas:sha256-' + await cas.put(utf8(`import {canonicalJson} from 'chronolog:crypto';export default {query(state,input){return canonicalJson(input.value,input.limits);}}`), [], 'public')
    const sandbox = new QuickJsSandbox()
    const query = (payload: JsonValue) => sandbox.invoke({
      imports: { canonical: ref }, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'canonical', exportName: 'default',
      method: 'query', logId: 'aa'.repeat(32), state: null, payload, topics: {}, cas, casPartition: 'public', readOnly: true,
      publicOnly: true, executionState: null, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 2_000_000,
    })
    const value = { data: 'x'.repeat(80_000), '€': ['stable', -0] }
    const limits = { maxBytes: 2 * 1024 * 1024, maxNodes: 65_536, maxDepth: 32 }
    try {
      expect(await query({ value, limits })).toMatchObject({ ok: true, value: canonicalJson(value, limits) })
      // Without explicit limits the default payload bound refuses an 80 KB value
      const unbounded = await query({ value })
      expect(unbounded.ok).toBe(false)
      expect(JSON.stringify(unbounded)).toMatch(/too large/iu)
      for (const bad of [{ ...limits, maxBytes: limits.maxBytes + 1 }, { ...limits, maxDepth: 33 }, { ...limits, maxNodes: 0 }, { ...limits, extra: true }]) {
        const result = await query({ value: null, limits: bad as JsonValue })
        expect(result.ok).toBe(false)
        expect(JSON.stringify(result)).toContain('CANONICAL_JSON_LIMITS_INVALID')
      }
    } finally { sandbox.dispose() }
  })
})

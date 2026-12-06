import { describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { decodeLogGenesis, encodeLogGenesis, genesisLogId, signOperationCore, verifySignedOperation, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel } from '@chronolog/materializer'
import { createApplicationSession, createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'

const source = `export default {
  reduce(state,tx,ctx) {
    try { ctx.query('$probe',tx.payload.arguments); } catch {}
    return {ok:true,state:'caught'};
  },
  query(state,input,ctx) {
    if(input.query==='state') return state;
    if(input.query==='context') return ctx.views;
    try {
      if(input.query==='observe') ctx.observe('1'.repeat(64),{kind:'json-path',topic:'data',path:[]});
      if(input.query==='keys') ctx.keyExposures('default','2'.repeat(64),'3'.repeat(64));
      if(input.query==='mount') ctx.mountQuery('missing','data',null);
    } catch {}
    return 'caught';
  }
};`

describe('immutable on-log execution environment', () => {
  it.each([false, true])('rejects caught external reads through a nested public control query (private: %s)', async privateLog => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({ creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey },
      privateLog, executionEnvironment: 'on-log', imports: { source },
      topics: { values: { module: 'source', initialState: 0 }, $probe: { module: 'source', initialState: null } } })
    expect(decodeLogGenesis(encodeLogGenesis(created.genesis)).executionEnvironment).toBe('on-log')
    const { executionEnvironment: _environment, ...open } = created.genesis
    expect(bytesToHex(genesisLogId(open))).not.toBe(created.logId)
    expect(() => encodeLogGenesis({ ...created.genesis, executionEnvironment: 'external' as 'on-log' })).toThrow('Invalid execution environment')
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes,
      ...(privateLog ? { epochKeys: new Map([[0, created.epoch0Key!]]) } : {}) })
    try {
      for (const query of ['observe', 'keys', 'mount']) {
        const result = await session.submit({ operationId: query,
          updates: [{ topic: 'values', input: { command: 'try', arguments: { query, arguments: null } } }] })
        expect(await result.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'execution:external_dependency' })
        expect((await session.query('values', { query: 'state', arguments: null })).value).toBe(0)
        await expect(session.query('$probe', { query, arguments: null })).rejects.toMatchObject({ code: 'execution:external_dependency' })
      }
    } finally { await session.close(); await device.close() }
  })

  it('removes external host views and proposal context before custom interpretation, including private domains', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    try {
      for (const privateLog of [false, true]) for (const closed of [false, true]) {
        const created = await createLogGenesis({ creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey },
          privateLog, ...(closed ? { executionEnvironment: 'on-log' as const } : {}),
          imports: { source, interpreter: `export default {derive(input) {return {commands:input.facts.map(f=>f.id),context:{views:input.views,proposal:input.proposalContext}};}}` },
          interpretation: { module: 'interpreter', export: 'default' },
          topics: { values: { module: 'source', initialState: 0 } } })
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore(), scope: created.logId })
        await cas.putManyVerified(created.casNodes)
        const kernel = new TopicKernel({ genesis: created.genesis, cas,
          interpretationEnvironment: { views: { future: 17 }, proposalContext: { mutable: true } } })
        try {
          await kernel.materialize([])
          const expected = { views: closed ? {} : { future: 17 }, proposal: closed ? null : { mutable: true } }
          expect(await kernel.query('values', { query: 'context', arguments: null })).toEqual(expected)
          const signed = await signOperationCore({ version: 1, logId: genesisLogId(created.genesis),
            author: hexToBytes(device.identity.publicKey), operationId: 'original', authorTimestampMs: 1n,
            nonce: new Uint8Array(16).fill(19), visibility: privateLog ? 'encrypted' : 'public',
            ...(privateLog ? { encryptionContext: { group: 'default', epoch: 0 } } : {}),
            updates: [{ topic: 'values', input: { command: 'try', arguments: null } }] }, device.identity.privateKey)
          const original = await verifySignedOperation(signed)
          await kernel.materialize([{ ...original, verified: true }])
          const value = await kernel.query('values', { query: 'context', arguments: null })
          expect(value).toEqual(expected)
        } finally { kernel.dispose() }
      }
    } finally { await device.close() }
  })

  it('keeps bounded crypto canonicalization explicit and identical to the shared host implementation', async () => {
    const { canonicalJson } = await import('@chronolog/protocol')
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({ creator: { publicKey: device.identity.publicKey }, privateLog: false,
      imports: { canonical: `import {canonicalJson} from 'chronolog:crypto';export default {query(state,input){return canonicalJson(input.value,input.limits);}}` },
      topics: { canonical: { module: 'canonical' } }, limits: { maxFuel: 2_000_000 } })
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
    const value = { data: 'x'.repeat(80_000), '\u20ac': ['stable', -0] }
    const limits = { maxBytes: 2 * 1024 * 1024, maxNodes: 65_536, maxDepth: 32 }
    try {
      expect((await session.query('canonical', { value, limits })).value).toBe(canonicalJson(value, limits))
      await expect(session.query('canonical', { value })).rejects.toThrow()
      for (const bad of [{ ...limits, maxBytes: limits.maxBytes + 1 }, { ...limits, maxDepth: 33 }, { ...limits, maxNodes: 0 }, { ...limits, extra: true }])
        await expect(session.query('canonical', { value: null, limits: bad as JsonValue })).rejects.toThrow('CANONICAL_JSON_LIMITS_INVALID')
    } finally { await session.close(); await device.close() }
  })
})

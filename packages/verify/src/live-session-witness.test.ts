import { describe, expect, it, vi } from 'vitest'
import { TopicKernel } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'
import { verifyExecutionWitness, type ExecutionWitness } from '../../peer-session/src/proofs.js'
import { createSqliteCasDriver } from '../../sqlite-cas/src/driver.js'

const app = `export default {
  reduce(state, tx) { return {ok:true,state:[...(state||[]),tx.payload.arguments.value]}; },
  query(state, request, ctx) { return {state,count:ctx.views.count??null}; }
};`
const request = { topic: 'values', input: { query: 'snapshot', arguments: null } } as const
const sql = `import { openDb } from 'chronolog:sqlite'; export default {
  reduce(state, tx) { const db=openDb(state); try {
    db.exec('CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, value TEXT NOT NULL)');
    db.exec('INSERT INTO items VALUES (?,?)',[tx.payload.arguments.id,tx.payload.arguments.value]);
    return {ok:true,state:db.commit()}; } finally {db.close();} },
  query(state, request) { const db=openDb(state); try {
    if(request.query==='history') {try {return db.query('SELECT count(*) FROM chronolog_history').rows;} catch {return 'unavailable';}}
    return db.query('SELECT id,value FROM items ORDER BY id').rows;
  } finally {db.close();} }
};`

describe('live ApplicationSession witness export', () => {
  it('pins interpreter context with state, exports exact originals, and never reruns reducers to produce a query witness', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({ creator: { publicKey: device.identity.publicKey }, privateLog: false,
      interpretation: { module: 'interpret', export: 'default' },
      imports: { app, interpret: `export default {derive(input) {return {
        commands:input.facts.slice().sort((a,b)=>Number(a.authorTimestampMs)-Number(b.authorTimestampMs)).map(f=>f.id),context:{count:input.facts.length}};}}` },
      topics: { values: { module: 'app', initialState: [] } }, limits: { maxFuel: 2_000_000 } })
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
    try {
      const first = await session.submit({ operationId: 'one', authorTimestampMs: 1n,
        updates: [{ topic: 'values', input: { command: 'append', arguments: { value: 'one' } } }] })
      expect((await first.materialized()).outcome).toBe('accepted')
      const held = await session.readView()
      try {
        const second = await session.submit({ operationId: 'two', authorTimestampMs: 2n,
          updates: [{ topic: 'values', input: { command: 'append', arguments: { value: 'two' } } }] })
        expect((await second.materialized()).outcome).toBe('accepted')
        expect(await held.query('values', request.input)).toEqual({ state: ['one'], count: 1 })
        expect((await session.query('values', request.input)).value).toEqual({ state: ['one','two'], count: 2 })
      } finally { held.release() }
      const replay = vi.spyOn(TopicKernel.prototype, 'materialize')
      let witness: ExecutionWitness
      try {
        const firstCapture = await session.createWitness({ queries: [request] })
        const secondCapture = await session.createWitness({ queries: [request] })
        expect(firstCapture.kind).toBe('created'); expect(secondCapture.kind).toBe('created')
        if (firstCapture.kind !== 'created' || secondCapture.kind !== 'created') throw new Error('capture failed')
        expect(replay).not.toHaveBeenCalled()
        expect(secondCapture.id).toBe(firstCapture.id)
        expect(await session.createWitness({ queries: [request], budget: { maxNodes: 2, maxBytes: 1, maxQueries: 1 } }))
          .toEqual({ kind: 'unsupported', reason: 'witness-budget' })
        witness = firstCapture.witness
        expect(witness.proposal.facts).toHaveLength(2)
        expect(witness.queries[0]?.outcome).toEqual({ kind: 'value', value: { state: ['one','two'], count: 2 } })
      } finally { replay.mockRestore() }
      const receiver = { genesis: created.genesis, cas: new ContentAddressedStore({ store: new MemoryBytesStore(), scope: session.logId }) }
      const verified = await verifyExecutionWitness({ kernel: receiver, witness,
        expected: { revision: witness.proposal.revision, queries: [request] } })
      expect(verified.kind, JSON.stringify(verified)).toBe('verified')
      if (verified.kind === 'verified') {
        try {
          const materialize = vi.spyOn(TopicKernel.prototype, 'materialize')
          try { expect((await verified.candidate.createWitness({ queries: [request] })).kind).toBe('created'); expect(materialize).not.toHaveBeenCalled() }
          finally { materialize.mockRestore() }
        } finally { verified.candidate.dispose() }
      }
      const changed = structuredClone(witness)
      Object.assign(changed.queries[0]!, { outcome: { kind: 'value', value: { state: [], count: 2 } } })
      expect((await verifyExecutionWitness({ kernel: receiver, witness: changed,
        expected: { revision: witness.proposal.revision, queries: [request] } })).kind).toBe('invalid')
    } finally { await session.close(); await device.close() }
  })

  it('exports cold packed private SQL originals and separates local-history queries from evidence queries', async () => {
    const store = new MemoryBytesStore()
    let device = await openApplicationDevice({ store, create: true })
    const created = await createLogGenesis({ creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey }, privateLog: true,
      imports: { app: sql }, topics: { values: { module: 'app', initialState: null } }, limits: { maxFuel: 2_000_000 } })
    const options = { device, genesis: created.genesisBytes, casNodes: created.casNodes,
      epochKeys: new Map([[0, created.epoch0Key!]]), fold: { high: 2, keep: 1, checkpoint: 1, pack: 2 } }
    let session = await createApplicationSession(options)
    try {
      const ids: string[] = []
      for (let index = 1; index <= 4; index++) {
        const result = await session.submit({ operationId: 'sql-' + index,
          updates: [{ topic: 'values', input: { command: 'insert', arguments: { id: index, value: 'row-' + index } } }] })
        expect((await result.materialized()).outcome).toBe('accepted'); ids.push(result.id)
      }
      await session.close(); device = await openApplicationDevice({ store }); session = await createApplicationSession({ ...options, device })
      const local = { topic: 'values', input: { query: 'history', arguments: null } } as const
      const rows = { topic: 'values', input: { query: 'rows', arguments: null } } as const
      const localValue = (await session.query('values', local.input)).value
      const replay = vi.spyOn(TopicKernel.prototype, 'materialize')
      let witness: ExecutionWitness
      try {
        const captured = await session.createWitness({ queries: [rows, local] })
        expect(captured.kind, JSON.stringify(captured)).toBe('created')
        if (captured.kind !== 'created') throw new Error('capture failed')
        expect(replay).not.toHaveBeenCalled(); witness = captured.witness
      } finally { replay.mockRestore() }
      expect(witness.proposal.facts).toHaveLength(ids.length)
      expect(witness.queries[0]?.outcome).toEqual({ kind: 'value', value: [[1,'row-1'],[2,'row-2'],[3,'row-3'],[4,'row-4']] })
      expect(witness.queries[1]?.outcome).not.toEqual({ kind: 'value', value: localValue })
      const verified = await verifyExecutionWitness({ kernel: { genesis: created.genesis,
        cas: new ContentAddressedStore({ store: new MemoryBytesStore(), scope: session.logId }), sqliteDriver: await createSqliteCasDriver() },
        witness, expected: { revision: witness.proposal.revision, queries: [rows, local] } })
      expect(verified.kind, JSON.stringify(verified)).toBe('verified')
      if (verified.kind === 'verified') verified.candidate.dispose()
      for (const id of ids) expect(await session.opOutcome(id)).toBe('accepted')
    } finally { await session.close(); await device.close() }
  })
})

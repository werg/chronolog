import { describe, expect, it } from 'vitest'
import { bytesToHex, generateSigningKeyPair, type JsonValue } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { signSettlementStatement, type ConsensusContract, type SettlementStatement } from '@chronolog/authority/settlement'
import { createApplicationSession } from './index.js'
import { ApplicationSession } from './session.js'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'

const source = `import {defineReducer} from 'chronolog/reducer'; export default defineReducer({initialState:0,
 commands:{add:{input:{type:'integer'},run(state,value){return state+value;}}},
 queries:{value:{input:{type:'null'},run(state){return state;}}}});`
async function owner(privateLog = false) {
  const store = new MemoryBytesStore(), device = await openApplicationDevice({ store, create: true })
  const genesis = await createLogGenesis({ privateLog, executionEnvironment: 'on-log',
    creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, administrator: true, writer: true, reader: true },
    consensus: { partition: 'log', members: [device.identity.publicKey], threshold: 1 },
    imports: { 'app/value': source }, topics: { value: { module: 'app/value' } } })
  const session = await createApplicationSession({ device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes,
    ...(privateLog ? { epochKeys: new Map([[0, genesis.epoch0Key!]]) } : {}) })
  const prepare = async (throughMs: number, next?: ConsensusContract) => {
    const result = await session.admission.prepareSettlement({ throughMs, ...(next === undefined ? {} : { next }) })
    if (result.kind !== 'prepared') throw new Error(JSON.stringify(result))
    return result.statement
  }
  const settle = async (statement: SettlementStatement, readiness: JsonValue | null = null) => {
    const signature = await signSettlementStatement(statement, device.identity.privateKey)
    const evidence = { kind: 'settlement', payload: statement as unknown as JsonValue, data: { commit: { signatures: [signature] }, readiness } }
    await session.admission.submitEvidence([evidence])
    return evidence
  }
  return { store, device, genesis, session, prepare, settle, close: async () => { await session.close(); await device.close() } }
}

describe('one on-log settlement path for real application sessions', () => {
  it('settles an exact interval, rejects late omitted inputs, and keeps captured reads independent of later frontiers', async () => {
    const f = await owner()
    try {
      const first = await f.session.command('value:add', 3, { operationId: 'first', authorTimestampMs: 10n })
      expect((await first.materialized()).outcome).toBe('accepted')
      await f.settle(await f.prepare(10))
      const captured = await f.session.settledReadView()
      expect(captured.kind).toBe('settled'); if (captured.kind !== 'settled') return
      try {
        expect(captured.capture.stability).toBe('prefix')
        const late = await f.session.command('value:add', 99, { operationId: 'late', authorTimestampMs: 5n })
        ;(await f.session.readView()).release()
        expect(f.session.admission.opStatus(late.id)).toBe('excluded')
        const next = await f.session.command('value:add', 4, { operationId: 'next', authorTimestampMs: 20n }); await next.materialized()
        await f.settle(await f.prepare(20))
        expect(f.session.admission.status().includedOpIds.has(next.id)).toBe(true)
        expect(captured.capture.covers(next.id)).toBe(false)
        expect(await captured.capture.view.query('value', { query: 'value', arguments: null })).toBe(3)
        const latest = await f.session.settledReadView(); if (latest.kind !== 'settled') throw new Error(JSON.stringify(latest))
        try { expect(await latest.capture.view.query('value', { query: 'value', arguments: null })).toBe(7) }
        finally { latest.capture.release() }
      } finally { captured.capture.release() }
    } finally { await f.close() }
  })

  it('uses opaque envelope receipts for private eligibility, including early future facts and late backdated facts', async () => {
    const f = await owner(true)
    try {
      const future = await f.session.command('value:add', 8, { operationId: 'future', authorTimestampMs: 200n }); await future.materialized()
      const first = await f.prepare(100)
      const delta = await f.session.cas.get(first.delta.slice(11), 'public')
      const payload = JSON.parse(new TextDecoder().decode(delta!.bytes)) as {inputs:{kind:string;id:string}[]}
      expect(payload.inputs.some(input => input.kind === 'envelope')).toBe(true)
      expect(payload.inputs.some(input => input.id === future.id)).toBe(false)
      await f.settle(first)
      expect(f.session.admission.status().includedOpIds.has(future.id)).toBe(false)
      const late = await f.session.command('value:add', 99, { operationId: 'late', authorTimestampMs: 50n })
      await f.settle(await f.prepare(200))
      expect(f.session.admission.status().includedOpIds.has(future.id)).toBe(true)
      expect(f.session.admission.opStatus(late.id)).toBe('excluded')
      const capture = await f.session.settledReadView(); if (capture.kind !== 'settled') throw new Error(JSON.stringify(capture))
      try { expect(await capture.capture.view.query('value', {query:'value',arguments:null})).toBe(8) }
      finally { capture.capture.release() }
    } finally { await f.close() }
  })

  it('keeps a cold settled read pending until all certified originals arrive, then recovers the same frontier', async () => {
    const f = await owner()
    let recovered: ApplicationSession | undefined
    try {
      const op = await f.session.command('value:add', 7, { operationId: 'original', authorTimestampMs: 10n })
      await op.materialized()
      await f.settle(await f.prepare(10))
      const store = new MemoryBytesStore(), omitted = `v2/${f.session.logId}/public-op/${op.id}`
      // A receiver holds the authentic genesis, public CAS and evidence, but not this original.
      // Disposable caches are omitted so the assertion concerns verified original availability.
      const entries = (await f.store.entries()).filter(entry => entry.key !== omitted &&
        (!entry.key.startsWith(`v2/${f.session.logId}/`) || /\/(?:public-op|enc-env|evidence)\//u.test(entry.key)))
      await store.putMany(entries)
      recovered = await ApplicationSession.open({ store, device: f.device, logId: f.session.logId, genesis: f.genesis.genesis,
        casNodes: f.genesis.casNodes, release: () => undefined })
      expect(recovered.admission.consensus()?.frontier?.id).toBe(f.session.admission.consensus()?.frontier?.id)
      expect((await recovered.settledReadView()).kind).toBe('pending')
      await store.put(omitted, (await f.store.get(omitted))!)
      await recovered.syncFromStore()
      const result = await recovered.settledReadView()
      if (result.kind !== 'settled') throw new Error(JSON.stringify(result))
      try { expect(await result.capture.view.query('value', {query:'value',arguments:null})).toBe(7) }
      finally { result.capture.release() }
    } finally { await recovered?.close(); await f.close() }
  })

  it('requires both old authority and new readiness for a governed epoch change, and rejects retired signers afterward', async () => {
    const f = await owner(), nextKey = await generateSigningKeyPair()
    try {
      const initial = f.session.admission.consensus()!.contract
      const next: ConsensusContract = { ...initial, epoch: 1, config: { members: [bytesToHex(nextKey.publicKeyBytes)], threshold: 1 } }
      const transition = await f.prepare(10, next)
      await f.settle(transition)
      expect(f.session.admission.consensus()!.contract.epoch).toBe(0)
      const readiness = await signSettlementStatement(transition, nextKey.privateKey, 'readiness')
      await f.settle(transition, { signatures: [readiness] })
      expect(f.session.admission.consensus()!.contract.epoch).toBe(1)
      const successor = await f.prepare(10)
      await f.settle(successor)
      expect(f.session.admission.consensus()!.frontier!.statement.height).toBe(1)
      const signature = await signSettlementStatement(successor, nextKey.privateKey)
      await f.session.admission.submitEvidence([{ kind:'settlement',payload:successor as unknown as JsonValue,data:{commit:{signatures:[signature]},readiness:null} }])
      expect(f.session.admission.consensus()!.frontier!.statement.height).toBe(2)
      expect(await f.session.admission.validateSettlement(transition)).toEqual({kind:'ready'})
    } finally { await f.close() }
  })
})

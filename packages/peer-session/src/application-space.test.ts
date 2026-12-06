import { describe, expect, it } from 'vitest'
import { bytesToHex, genesisLogId, utf8 } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { ApplicationSpace } from './application-space.js'

const program = `import { defineReducer } from 'chronolog/reducer';
export default defineReducer({
  initialState: null,
  commands: { set: { input: {type:'object',properties:{value:{type:'string'}},required:['value']},
    run(state, args) { return {state:args.value,events:[{slot:'set',topic:'updated',payload:{value:args.value}}]}; } } },
  queries: { value: {input:{type:'null'},run(state){return state;}} }
});`

describe('shared physical application hosting', () => {
  it('keeps real private owners independent while sharing one store and signer, including close and cold reopen', async () => {
    const store = new MemoryBytesStore(), device = await openApplicationDevice({ store, create: true })
    const space = new ApplicationSpace({ store, device })
    const creator = { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, administrator: true, writer: true, reader: true }
    const gen = await Promise.all([0, 1].map(() => createLogGenesis({ privateLog: true, creator })))
    const ids = gen.map(value => bytesToHex(genesisLogId(value.genesis)))
    const options = gen.map(value => ({ genesis: value.genesis, casNodes: value.casNodes,
      epochKeys: new Map([[0, value.epoch0Key!]]), fold: { high: 2, keep: 1, checkpoint: 1, pack: 2 } }))
    try {
      expect(space.openOwners).toEqual([])
      const [left, right] = await Promise.all([space.acquire(ids[0]!, options[0]), space.acquire(ids[1]!, options[1])])
      expect(space.openOwners).toEqual([...ids].sort())
      expect(left.session).not.toBe(right.session)
      expect(left.session.identity.publicKey).toBe(right.session.identity.publicKey)
      for (const owner of [left, right]) {
        const bound = await owner.session.updatePrivateReducers({ imports: { 'app/value': program }, topics: { notes: { module: 'app/value' } } })
        expect((await bound.materialized()).outcome).toBe('accepted')
      }
      for (const [lease, value] of [[left, 'left'], [right, 'right']] as const) {
        const submitted = await lease.session.command('notes:set', { value }, { operationId: 'same-request' })
        expect((await submitted.materialized()).outcome).toBe('accepted')
      }
      expect((await left.session.query('notes:value', null)).value).toBe('left')
      expect((await right.session.query('notes:value', null)).value).toBe('right')
      const captured = await left.session.prepareInterpretation()
      expect(captured.kind).toBe('prepared')
      if (captured.kind === 'prepared') {
        try {
          expect(await captured.candidate.query('notes', { query: 'value', arguments: null })).toBe('left')
          const event = left.session.readEvents({ topics: ['updated'] }).events.at(-1)!
          expect(captured.candidate.readEffect(event.id)?.payload).toEqual({ value: 'left' })
          expect((await (await left.session.command('notes:set', { value: 'left after capture' })).materialized()).outcome).toBe('accepted')
          expect(await captured.candidate.query('notes', { query: 'value', arguments: null })).toBe('left')
        } finally { captured.candidate.dispose() }
      }
      const leftRequest = await left.session.operations.get('same-request'), rightRequest = await right.session.operations.get('same-request')
      expect((await leftRequest!.inspect()).opId).not.toBe((await rightRequest!.inspect()).opId)

      const secret = await left.session.cas.put(utf8('only the left application owns this private object'), [], 'private')
      expect(await right.session.cas.get(secret, 'private')).toBeNull()
      await right.session.cas.put(utf8('a bare link is not a private grant'), [secret], 'private')
      expect(await right.session.cas.get(secret, 'private')).toBeNull()
      expect((await left.session.cas.get(secret, 'private'))?.bytes).toEqual(utf8('only the left application owns this private object'))

      const sharedLease = await space.acquire(ids[0]!)
      expect(sharedLease.session).toBe(left.session)
      await left.release()
      expect((await sharedLease.session.query('notes:value', null)).value).toBe('left after capture')
      await sharedLease.release()
      expect(space.openOwners).toEqual([ids[1]!])
      expect((await (await right.session.command('notes:set', { value: 'still live' })).materialized()).outcome).toBe('accepted')
      const reopened = await space.acquire(ids[0]!)
      expect(reopened.session).not.toBe(left.session)
      expect((await reopened.session.query('notes:value', null)).value).toBe('left after capture')
      const coldCapture = await reopened.session.prepareInterpretation()
      expect(coldCapture.kind).toBe('prepared')
      if (coldCapture.kind === 'prepared') {
        try { expect(await coldCapture.candidate.query('notes', { query: 'value', arguments: null })).toBe('left after capture') }
        finally { coldCapture.candidate.dispose() }
      }
      expect(await right.session.cas.get(secret, 'private')).toBeNull()
      expect((await right.session.query('notes:value', null)).value).toBe('still live')
      await reopened.release(); await right.release()
      expect(space.openOwners).toEqual([])
    } finally { await space.close(); await device.close() }
  })

  it('rejects owner aliases and incompatible acquisition options without replacing the live owner', async () => {
    const store = new MemoryBytesStore(), device = await openApplicationDevice({ store, create: true })
    const space = new ApplicationSpace({ store, device })
    try {
      const prepared = await createLogGenesis({ privateLog: false, creator: { publicKey: device.identity.publicKey, administrator: true, writer: true } })
      const id = bytesToHex(genesisLogId(prepared.genesis))
      const owner = await space.acquire(id, { genesis: prepared.genesis, casNodes: prepared.casNodes })
      await expect(space.acquire(id, { applicationId: 'other' })).rejects.toThrow('ALIAS_CONFLICT')
      await expect(space.acquire(id, { blindHostMode: true })).rejects.toThrow('OPTIONS_CONFLICT')
      await expect(space.acquire('0'.repeat(64), { genesis: prepared.genesis })).rejects.toThrow('GENESIS_MISMATCH')
      expect((await space.acquire(id)).session).toBe(owner.session)
      await space.close()
      await expect(space.acquire(id)).rejects.toThrow('CLOSED')
    } finally { await space.close(); await device.close() }
  })
})

import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { bytesToHex } from '@chronolog/protocol'
import { testSigningKeys, ref } from '../../../test/interpretation-fixtures.js'
import { ProtocolStepJournal } from './protocol-step-journal.js'

async function openJournal() {
  const store = new MemoryBytesStore()
  const signer = bytesToHex((await testSigningKeys(1))[0]!.publicKey())
  const options = { store, logId: ref(4), signer, owner: 'first', expectedFence: 0 }
  const journal = await ProtocolStepJournal.open({ ...options, create: true })
  return { journal, contract: ref(5), reopen: () => ProtocolStepJournal.open({ ...options, owner: 'next', expectedFence: journal.fence }) }
}

describe('fenced append/delta protocol journal', () => {
  it('recovers checkpoints plus bounded deltas and fences old writers without rewriting large history per step', async () => {
    const store = new MemoryBytesStore(), signer = bytesToHex((await testSigningKeys(1))[0]!.publicKey()), options = { store, logId: ref(1), signer, owner: 'first', expectedFence: 0 }
    const journal = await ProtocolStepJournal.open({ ...options, create: true }), contract = ref(2)
    let state = await journal.initializeCore(contract, { revision: 0, entries: ['x'.repeat(100_000)], outbox: [] })
    for (let revision = 1; revision <= 130; revision++) {
      state = await journal.persistCore(contract, state, { format: 'chronolog-consensus-persistence/v2', expectedRevision: revision - 1, revision,
        delta: { format: 'chronolog-consensus-delta/v1', fields: { revision: { kind: 'set', value: revision } } } })
    }
    const keys = await store.keys(), coreKeys = keys.filter(key => key.includes('/core/'))
    expect(coreKeys.length).toBeLessThan(65)
    const large = (await store.entries()).filter(entry => entry.value.length > 50_000)
    expect(large).toHaveLength(1)
    const recovered = await ProtocolStepJournal.open({ ...options, owner: 'next', expectedFence: journal.fence })
    expect(await recovered.recoverCore(contract)).toEqual(state)
    await expect(journal.write([{ key: 'stale', value: true }])).rejects.toThrow('CONSENSUS_FENCED')
    expect(await recovered.get('stale')).toBeNull()
    await recovered.assertCurrent()
  })
  it('treats a lost strict ACK as recovery-required and retains the actually committed transition', async () => {
    class LostAckStore extends MemoryBytesStore {
      armed = false
      override async conditionalBatch(...args: Parameters<MemoryBytesStore['conditionalBatch']>) {
        const result = await super.conditionalBatch(...args)
        if (result && this.armed) { this.armed = false; throw new Error('test:lost-ack') }
        return result
      }
    }
    const store = new LostAckStore(), signer = bytesToHex((await testSigningKeys(1))[0]!.publicKey()), options = { store, logId: ref(3), signer, owner: 'first', expectedFence: 0 }
    const journal = await ProtocolStepJournal.open({ ...options, create: true })
    store.armed = true
    await expect(journal.write([{ key: 'signed-intent', value: { id: ref(9), signature: null } }])).rejects.toThrow('test:lost-ack')
    await expect(journal.assertCurrent()).rejects.toThrow('RECOVERY_REQUIRED')
    const next = await ProtocolStepJournal.open({ ...options, owner: 'recovered', expectedFence: journal.fence })
    expect(await next.get('signed-intent')).toEqual({ id: ref(9), signature: null })
  })
  it('refuses a stale delta even when it matches a stale caller snapshot', async () => {
    const { journal, contract, reopen } = await openJournal()
    const before = await journal.initializeCore(contract, { revision: 0, vote: null })
    const voteFor = (vote: string) => ({
      format: 'chronolog-consensus-persistence/v2', expectedRevision: 0, revision: 1,
      delta: { format: 'chronolog-consensus-delta/v1', fields: {
        revision: { kind: 'set', value: 1 }, vote: { kind: 'set', value: vote },
      } },
    })
    await journal.persistCore(contract, before, voteFor('first'))
    await expect(journal.persistCore(contract, before, voteFor('other'))).rejects.toThrow('CONSENSUS_CORE_REVISION')
    expect(await (await reopen()).recoverCore(contract)).toEqual({ revision: 1, vote: 'first' })
  })
  it('replays a splice with its exact prefix, replacement and suffix after reopening', async () => {
    const { journal, contract, reopen } = await openJournal()
    const before = await journal.initializeCore(contract, { revision: 0, entries: ['head', 'old1', 'old2', 'tail'] })
    const live = await journal.persistCore(contract, before, {
      format: 'chronolog-consensus-persistence/v2', expectedRevision: 0, revision: 1,
      delta: { format: 'chronolog-consensus-delta/v1', fields: {
        revision: { kind: 'set', value: 1 }, entries: { kind: 'splice', from: 1, remove: 2, values: ['new'] },
      } },
    })
    // Live and recovered state both use applyProtocolDelta. Check each against independent data.
    const expected = { revision: 1, entries: ['head', 'new', 'tail'] }
    const recovered = await (await reopen()).recoverCore(contract)
    expect(recovered).toEqual(expected)
    expect(live).toEqual(expected)
    expect(before.entries).toEqual(['head', 'old1', 'old2', 'tail'])
  })
})

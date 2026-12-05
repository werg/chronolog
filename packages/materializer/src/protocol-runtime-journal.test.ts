import { describe, expect, it } from 'vitest'
import { bytesToHex, decisionConfigurationId } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { configuration, ref, testSigningKeys } from '../../../test/interpretation-fixtures.js'
import { ProtocolRuntimeJournal } from './protocol-runtime-journal.js'

describe('shared native protocol transport journal', () => {
  it('retries exact signatures after recovery, retires acknowledged traffic, and never signs a retired sequence again', async () => {
    const keys = await testSigningKeys(), config = configuration(keys), store = new MemoryBytesStore()
    const options = { store, configuration: config, signingKey: keys[0]!, owner: 'first', expectedFence: 0, initial: {}, validateState: () => {}, maxPendingMessages: 1,
      binding: { binary: ref(91), protocol: config.protocol, configuration: decisionConfigurationId(config), node: 1, trustAnchor: ref(99) } }
    let journal = await ProtocolRuntimeJournal.open({ ...options, create: true })
    const recipient = bytesToHex(keys[1]!.publicKey())
    await journal.commit({}, [{ sequence: 1, recipient, body: '01' }])
    const first = (await journal.outbound())[0]!
    const old = journal
    journal = await ProtocolRuntimeJournal.open({ ...options, owner: 'recovered', expectedFence: journal.lease.fence })
    expect(await journal.outbound()).toEqual([first])
    await expect(old.outbound()).rejects.toThrow('PROTOCOL_FENCED')
    await journal.acknowledge(1)
    for (let sequence = 2; sequence <= 8; sequence++) {
      await journal.commit({ sequence }, [{ sequence, recipient, body: sequence.toString(16).padStart(2, '0') }])
      expect((await journal.outbound()).map(wire => wire.message.sequence)).toEqual([sequence])
      await journal.acknowledge(sequence)
      await journal.acknowledge(sequence)
      expect(await journal.outbound()).toEqual([])
    }
    // Broken stale engine output cannot reuse any retired signing identity with different bytes.
    await journal.commit({}, [{ sequence: 1, recipient, body: 'ff' }, { sequence: 9, recipient, body: '09' }])
    const live = (await journal.outbound())[0]!
    expect(live.message.sequence).toBe(9)
    await expect(journal.commit({}, [{ sequence: 9, recipient, body: 'ff' }])).rejects.toThrow('OUTBOX_EQUIVOCATION')
    expect(await journal.outbound()).toEqual([live])
    await journal.acknowledge(9)
    const resumed = await ProtocolRuntimeJournal.open({ ...options, owner: 'again', expectedFence: journal.lease.fence })
    await resumed.commit({}, [{ sequence: 9, recipient, body: 'ff' }])
    expect(await resumed.outbound()).toEqual([])
  })
})

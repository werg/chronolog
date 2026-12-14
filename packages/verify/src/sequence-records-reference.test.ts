import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { decodeLogGenesis, generateSigningKeyPair, genesisLogId, signOperationCore, type JsonValue, type OperationCore, type SigningKeyPair } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSequenceRecordsGenesis } from '../../materializer/src/std/sequence-records.js'
import { replaySequenceRecords } from './sequence-records-reference.js'

const fixtures = new URL('../../../proofs/sequence/fixtures/', import.meta.url)

describe('sequence-records reference replay', () => {
  it('reproduces the committed signed fixture state', async () => {
    const witness = JSON.parse(await readFile(new URL('authenticate.json', fixtures), 'utf8')) as {
      readonly genesis: number[]; readonly batches: readonly { readonly operations: readonly { readonly core: number[]; readonly signature: number[] }[] }[]
    }
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const genesis = decodeLogGenesis(new Uint8Array(witness.genesis))
    // The template's module is content addressed: putting the current program source must resolve it
    await createSequenceRecordsGenesis({ cas, writers: [(genesis.initialTopics.$admission as { writers: string[] }).writers[0]!], salt: new Uint8Array(16) })
    const operations = witness.batches[0]!.operations.map(op => ({ coreBytes: new Uint8Array(op.core), signature: new Uint8Array(op.signature) }))
    const expected = JSON.parse(await readFile(new URL('expected-state.json', fixtures), 'utf8')) as unknown
    expect(await replaySequenceRecords({ genesis, cas, operations })).toEqual(expected)
  })

  it('orders canonically, lets the first (author, operationId) win even when rejected, and refuses outsiders', async () => {
    const [alice, bob, outsider] = await Promise.all([generateSigningKeyPair(), generateSigningKeyPair(), generateSigningKeyPair()])
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const genesis = await createSequenceRecordsGenesis({ cas, writers: [alice, bob].map(k => bytesToHex(k.publicKeyBytes)), salt: new Uint8Array(16).fill(7) })
    let nonce = 0
    const op = (key: SigningKeyPair, time: number, operationId: string, input: JsonValue) => {
      const core: OperationCore = { version: 1, logId: genesisLogId(genesis), author: key.publicKeyBytes, operationId, authorTimestampMs: BigInt(time),
        nonce: new Uint8Array(16).fill(++nonce), visibility: 'public', updates: [{ topic: 'records', input }] }
      return signOperationCore(core, key.privateKey)
    }
    const put = (key: string, amount: number, label = 'ok'): JsonValue => ({ action: 'put', key, value: { amount, label } })
    const operations = await Promise.all([
      // Submitted out of order: authored time decides
      op(alice, 3, 'a2', { action: 'remove', key: 'a' }),
      op(alice, 1, 'a1', put('a', 1)),
      op(alice, 4, 'a3', put('a', 4)),
      // A rejected first payload still consumes bob's handle `b1`
      op(bob, 2, 'b1', put('b', 2, 'x'.repeat(129))),
      op(bob, 5, 'b1', put('b', 5)),
      op(bob, 6, 'b2', put('__proto__', 6)),
      op(outsider, 7, 'o1', put('o', 7)),
    ])
    const state = await replaySequenceRecords({ genesis, cas, operations })
    expect(Object.keys(state).sort()).toEqual(['__proto__', 'a'])
    expect(state.a).toEqual({ amount: 4, label: 'ok' })
    expect(Object.getOwnPropertyDescriptor(state, '__proto__')?.value).toEqual({ amount: 6, label: 'ok' })
  })
})

import { Buffer } from 'node:buffer'
import { describe, expect, it } from 'vitest'
import { signSettlementStatement } from '@chronolog/authority/settlement'
import { decodeEncryptedEnvelope, decodeLogGenesis, decodeSignedOperation, encodeEncryptedEnvelope, encodeSignedOperation, envelopeAad, genesisLogId, operationIdDigest, signOperationCore, type JsonValue } from '@chronolog/protocol'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { decryptEpochPayload, encryptEpochPayload } from '@chronolog/crypto'
import { MemoryBytesStore } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'

const source = `export default {
  reduce(state,tx) {return {ok:true,state:(state||0)+tx.payload.arguments};},
  query(state) {return state||0;}
};`

describe('settled private computation availability', () => {
  it('cannot expose a prefix capture with a selected unopened envelope in an already visible group', async () => {
    const owner = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const reader = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const key0 = new Uint8Array(32).fill(17), key1 = new Uint8Array(32).fill(91)
    const created = await createLogGenesis({ creator: { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey },
      privateLog: true, epoch0Key: key0, executionEnvironment: 'on-log', fuel: 'trusted',
      consensus: { members: [owner.identity.publicKey], threshold: 1, partition: 'log' },
      imports: { source }, topics: { value: { module: 'source', initialState: 0 } } })
    const writer = await createApplicationSession({ device: owner, genesis: created.genesisBytes, casNodes: created.casNodes,
      epochKeys: new Map([[0, key0]]) })
    const partial = await createApplicationSession({ device: reader, genesis: created.genesisBytes, casNodes: created.casNodes,
      epochKeys: new Map([[0, key0]]) })
    try {
      const initial = await writer.rotateEpoch({ newEpochKey: key0, authorTimestampMs: 1n })
      expect((await initial.operation.materialized()).outcome).toBe('accepted')
      const old = await writer.submit({ operationId: 'old-key', authorTimestampMs: 10n,
        updates: [{ topic: 'value', input: { command: 'add', arguments: 7 } }] })
      expect((await old.materialized()).outcome).toBe('accepted')
      // Settle old under epoch 0 before rotating so its epoch-0 envelope stays protected and visible to partial.
      const firstPrepared = await writer.admission.prepareSettlement({ throughMs: 10 })
      if (firstPrepared.kind !== 'prepared') throw new Error(JSON.stringify(firstPrepared))
      const firstSig = await signSettlementStatement(firstPrepared.statement, owner.identity.privateKey)
      await writer.admission.submitEvidence([{ kind: 'settlement', payload: firstPrepared.statement as unknown as JsonValue,
        data: { commit: { signatures: [firstSig] }, readiness: null } }])
      await partial.mergeFacts(await writer.exportFacts({ includePrivateCas: true }))
      expect((await partial.query('value', null, { provisional: true })).value).toBe(7)
      const rotation = await writer.rotateEpoch({ newEpochKey: key1, authorTimestampMs: 20n })
      expect(rotation.epoch).toBe(1); expect((await rotation.operation.materialized()).outcome).toBe('accepted')
      const newer = await writer.submit({ operationId: 'new-key', authorTimestampMs: 30n,
        updates: [{ topic: 'value', input: { command: 'add', arguments: 5 } }] })
      expect((await newer.materialized()).outcome).toBe('accepted')
      const prepared = await writer.admission.prepareSettlement({ throughMs: 30 })
      if (prepared.kind !== 'prepared') throw new Error(JSON.stringify(prepared))
      const signature = await signSettlementStatement(prepared.statement, owner.identity.privateKey)
      await writer.admission.submitEvidence([{ kind: 'settlement', payload: prepared.statement as unknown as JsonValue,
        data: { commit: { signatures: [signature] }, readiness: null } }])
      await partial.mergeFacts(await writer.exportFacts({ includePrivateCas: true }))
      expect(partial.admission.consensus()!.frontier?.id).toBe(writer.admission.consensus()!.frontier!.id)
      expect(partial.groups.key('default', 1)).toBeNull()
      expect((await partial.query('value', null, { provisional: true })).value).toBe(7)
      const incomplete = await partial.settledReadView()
      if (incomplete.kind === 'settled') incomplete.capture.release()
      expect(incomplete.kind).toBe('pending')
      const originals = await partial.exportFacts({ includePrivateCas: true })
      const callerKey = Buffer.from(key1)
      await partial.groups.installKey('default', 1, callerKey)
      expect(new Uint8Array(callerKey)).toEqual(key1)
      const complete = await partial.settledReadView()
      if (complete.kind !== 'settled') throw new Error(JSON.stringify(complete))
      try {
        expect(complete.capture.stability).toBe('prefix')
        expect(await complete.capture.view.query('value')).toBe(12)
        expect(complete.capture.covers(old.id)).toBe(true)
        expect(complete.capture.covers(newer.id)).toBe(true)
      } finally { complete.capture.release() }
      const after = await partial.exportFacts({ includePrivateCas: true })
      expect(after.publicOps).toEqual(originals.publicOps)
      expect(after.encryptedEnvelopes).toEqual(originals.encryptedEnvelopes)
    } finally { await partial.close(); await writer.close(); await reader.close(); await owner.close() }
  })
  it('resolves authenticated malformed originals as non-operations, including after cold evidence replay', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const reader = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const key = new Uint8Array(32).fill(41)
    const created = await createLogGenesis({ creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey },
      privateLog: true, epoch0Key: key, executionEnvironment: 'on-log', fuel: 'trusted',
      consensus: { members: [device.identity.publicKey], threshold: 1, partition: 'log' },
      imports: { source }, topics: { value: { module: 'source', initialState: 0 } } })
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes,
      epochKeys: new Map([[0, key]]) })
    const cold = await createApplicationSession({ device: reader, genesis: created.genesisBytes, casNodes: created.casNodes,
      epochKeys: new Map([[0, key]]) })
    try {
      const rotation = await session.rotateEpoch({ newEpochKey: key, authorTimestampMs: 1n })
      expect((await rotation.operation.materialized()).outcome).toBe('accepted')
      let delayed: Uint8Array | undefined, delayedId = ''
      for (const [index, defect] of ['cbor', 'signature', 'binding'].entries()) {
        const core = { version: 1 as const, logId: genesisLogId(decodeLogGenesis(created.genesisBytes)),
          author: hexToBytes(device.identity.publicKey), operationId: 'invalid-' + defect, authorTimestampMs: 2n,
          visibility: 'encrypted' as const, encryptionContext: { group: 'default', epoch: 0 },
          nonce: new Uint8Array(16).fill(index + 1), updates: [{ topic: 'value', input: { command: 'add', arguments: 99 } }] }
        const signed = await signOperationCore(core, device.identity.privateKey)
        const opId = defect === 'binding' ? new Uint8Array(32).fill(55) : operationIdDigest(core)
        const plaintext = defect === 'cbor' ? new Uint8Array([0xff]) : encodeSignedOperation(defect === 'signature'
          ? { ...signed, signature: new Uint8Array(signed.signature.length) } : signed)
        if (defect === 'signature') {
          const valid = await encryptEpochPayload(key, 0n, encodeSignedOperation(signed), envelopeAad(core.logId, opId, core.author, 'default'))
          delayed = encodeEncryptedEnvelope({ version: 1, logId: core.logId, opId, author: core.author,
            epoch: 0, nonce: valid.nonce, ciphertext: valid.ciphertext })
          delayedId = bytesToHex(opId)
        }
        const encrypted = await encryptEpochPayload(key, 0n, plaintext, envelopeAad(core.logId, opId, core.author, 'default'))
        const raw = encodeEncryptedEnvelope({ version: 1, logId: core.logId, opId, author: core.author,
          epoch: 0, nonce: encrypted.nonce, ciphertext: encrypted.ciphertext })
        await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [raw], casNodes: [], retentions: [], evidence: [] })
      }
      const prepared = await session.admission.prepareSettlement({ throughMs: 10 })
      if (prepared.kind !== 'prepared') throw new Error(JSON.stringify(prepared))
      const signature = await signSettlementStatement(prepared.statement, device.identity.privateKey)
      await session.admission.submitEvidence([{ kind: 'settlement', payload: prepared.statement as unknown as JsonValue,
        data: { commit: { signatures: [signature] }, readiness: null } }])
      const earlier = await session.settledReadView()
      if (earlier.kind !== 'settled') throw new Error(JSON.stringify(earlier))
      try { expect(await earlier.capture.view.query('value')).toBe(0) } finally { earlier.capture.release() }
      // The selected invalid envelope claimed this opId, but it never authenticated an original.
      // A valid envelope arriving after the closed time must remain excluded, including cold intake.
      await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [delayed!], casNodes: [], retentions: [], evidence: [] })
      expect(session.admission.opStatus(delayedId)).toBe('excluded')
      await cold.mergeFacts(await session.exportFacts({ includePrivateCas: true }))
      expect(cold.admission.opStatus(delayedId)).toBe('excluded')
      for (const owner of [session, cold]) {
        const result = await owner.settledReadView()
        if (result.kind !== 'settled') throw new Error(JSON.stringify(result))
        try { expect(result.capture.stability).toBe('prefix'); expect(await result.capture.view.query('value')).toBe(0) }
        finally { result.capture.release() }
      }
    } finally { await cold.close(); await session.close(); await reader.close(); await device.close() }
  })

  it('does not authenticate a selected envelope from a cached core ID across store reopen', async () => {
    const store = new MemoryBytesStore()
    const device = await openApplicationDevice({ store, create: true })
    const key = new Uint8Array(32).fill(73)
    const created = await createLogGenesis({ creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey },
      privateLog: true, epoch0Key: key, executionEnvironment: 'on-log', fuel: 'trusted',
      consensus: { members: [device.identity.publicKey], threshold: 1, partition: 'log' },
      imports: { source }, topics: { value: { module: 'source', initialState: 0 } } })
    const logId = genesisLogId(decodeLogGenesis(created.genesisBytes))
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes,
      epochKeys: new Map([[0, key]]) })
    let goodOpId = ''
    let badEnvelopeRaw!: Uint8Array
    let goodEnvelopeRaw!: Uint8Array
    let publicOps!: readonly Uint8Array[]
    let publicCasNodes!: readonly { readonly hash: string; readonly bytes: Uint8Array; readonly partition: 'public' | 'private' }[]
    try {
      const rotation = await session.rotateEpoch({ newEpochKey: key, authorTimestampMs: 1n })
      expect((await rotation.operation.materialized()).outcome).toBe('accepted')

      // Author genuine operation O locally before the settlement boundary: this creates both a valid
      // envelope E_good and a real local-pending record + local materialized cache entry for O's core ID.
      const authored = await session.submit({ operationId: 'late-valid', authorTimestampMs: 2n,
        updates: [{ topic: 'value', input: { command: 'add', arguments: 99 } }] })
      expect((await authored.materialized()).outcome).toBe('accepted')
      expect((await session.query('value', null, { provisional: true })).value).toBe(99)
      goodOpId = authored.id

      // Build an AEAD-valid envelope E_bad carrying the exact same core bytes with an invalid ML-DSA signature.
      const exported = await session.exportFacts({ includePrivateCas: true })
      publicOps = exported.publicOps
      publicCasNodes = exported.casNodes
      const localPendingKey = (await store.keys('')).find(key => key.endsWith(`/local-pending/${goodOpId}`))
      expect(localPendingKey).toBeDefined()
      goodEnvelopeRaw = exported.encryptedEnvelopes[0]!
      const goodEnv = decodeEncryptedEnvelope(goodEnvelopeRaw)
      const goodPlaintext = await decryptEpochPayload(key, { epoch: BigInt(goodEnv.epoch), nonce: goodEnv.nonce, ciphertext: goodEnv.ciphertext },
        envelopeAad(goodEnv.logId, goodEnv.opId, goodEnv.author, 'default'))
      const original = decodeSignedOperation(goodPlaintext)
      const badPlaintext = encodeSignedOperation({
        coreBytes: original.coreBytes,
        signature: new Uint8Array(original.signature.length),
      })
      const opIdBytes = hexToBytes(goodOpId)
      const authorBytes = hexToBytes(device.identity.publicKey)
      const badEncrypted = await encryptEpochPayload(key, 0n, badPlaintext, envelopeAad(logId, opIdBytes, authorBytes, 'default'))
      badEnvelopeRaw = encodeEncryptedEnvelope({ version: 1, logId, opId: opIdBytes, author: authorBytes,
        epoch: 0, nonce: badEncrypted.nonce, ciphertext: badEncrypted.ciphertext })

      // Close flushes the ordinary local materialized cache while O is provisionally materialized,
      // so the store holds BOTH local-pending/<opId> AND a sealed materialized cache naming O's core ID.
    } finally { await session.close() }
    const keysAfterClose = await store.keys('')
    expect(keysAfterClose.some(k => k.endsWith('/materialized-cache'))).toBe(true)

    // Settle ONLY E_bad (never E_good) on a clean verifier session that never saw E_good, then export that certificate.
    const settlerDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const settler = await createApplicationSession({
      device: settlerDevice,
      genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, key]]),
    })
    let settlementEvidence: JsonValue[]
    let settlementCasNodes: readonly { readonly hash: string; readonly bytes: Uint8Array; readonly partition: 'public' | 'private' }[]
    const signerDevice = await openApplicationDevice({ store })
    try {
      await settler.mergeFacts({ publicOps, encryptedEnvelopes: [badEnvelopeRaw],
        casNodes: publicCasNodes, retentions: [], evidence: [] })
      const prepared = await settler.admission.prepareSettlement({ throughMs: 10 })
      if (prepared.kind !== 'prepared') throw new Error(JSON.stringify(prepared))
      const signature = await signSettlementStatement(prepared.statement, signerDevice.identity.privateKey)
      await settler.admission.submitEvidence([{ kind: 'settlement', payload: prepared.statement as unknown as JsonValue,
        data: { commit: { signatures: [signature] }, readiness: null } }])
      const settledExport = await settler.exportFacts({ includePrivateCas: false })
      settlementEvidence = settledExport.evidence as unknown as JsonValue[]
      settlementCasNodes = settledExport.casNodes
    } finally { await settler.close(); await settlerDevice.close(); await signerDevice.close() }

    // Persist E_bad + settlement evidence into the original store, then reopen from that same store
    // (pure fromStore hydration with warm cache + local-pending + E_bad + E_good + settlement).
    const preloadDevice = await openApplicationDevice({ store })
    const preload = await createApplicationSession({
      device: preloadDevice, logId: bytesToHex(logId), epochKeys: new Map([[0, key]]),
    })
    try {
      await preload.mergeFacts({
        publicOps: [], encryptedEnvelopes: [badEnvelopeRaw, goodEnvelopeRaw],
        casNodes: settlementCasNodes, retentions: [], evidence: settlementEvidence as never,
      })
      expect(preload.admission.opStatus(goodOpId)).toBe('excluded')
    } finally { await preload.close(); await preloadDevice.close() }

    for (const backgroundReplay of [false, true]) {
      const reopenedDevice = await openApplicationDevice({ store })
      const reopened = await createApplicationSession({
        device: reopenedDevice, logId: bytesToHex(logId), epochKeys: new Map([[0, key]]), backgroundReplay,
      })
      try {
        expect((await reopened.query('value', null)).value).toBe(0)
        expect(reopened.admission.opStatus(goodOpId)).toBe('excluded')
        const settled = await reopened.settledReadView()
        if (settled.kind !== 'settled') throw new Error(JSON.stringify(settled))
        try {
          expect(settled.capture.stability).toBe('prefix')
          expect(await settled.capture.view.query('value')).toBe(0)
          expect(settled.capture.covers(goodOpId)).toBe(false)
        } finally { settled.capture.release() }
      } finally { await reopened.close(); await reopenedDevice.close() }
    }

    // Reopen a third time from the same store (pure fromStore hydration with E_bad + E_good + settlement + cache).
    const finalDevice = await openApplicationDevice({ store })
    const finalOpen = await createApplicationSession({
      device: finalDevice, logId: bytesToHex(logId), epochKeys: new Map([[0, key]]),
    })
    try {
      expect(finalOpen.admission.opStatus(goodOpId)).toBe('excluded')
      const settled = await finalOpen.settledReadView()
      if (settled.kind !== 'settled') throw new Error(JSON.stringify(settled))
      try {
        expect(settled.capture.stability).toBe('prefix')
        expect(await settled.capture.view.query('value')).toBe(0)
        expect(settled.capture.covers(goodOpId)).toBe(false)
      } finally { settled.capture.release() }
    } finally { await finalOpen.close(); await finalDevice.close() }
    // Positive control: a selected genuine early envelope plus a later valid rewrap of the same
    // original must produce exactly one accepted effect without duplicating request execution.
    const posStore = new MemoryBytesStore()
    const posDevice = await openApplicationDevice({ store: posStore, create: true })
    const posKey = new Uint8Array(32).fill(89)
    const posCreated = await createLogGenesis({ creator: { publicKey: posDevice.identity.publicKey, wrapKey: posDevice.wrapKey.publicKey },
      privateLog: true, epoch0Key: posKey, executionEnvironment: 'on-log', fuel: 'trusted',
      consensus: { members: [posDevice.identity.publicKey], threshold: 1, partition: 'log' },
      imports: { source }, topics: { value: { module: 'source', initialState: 0 } } })
    const posLogId = genesisLogId(decodeLogGenesis(posCreated.genesisBytes))
    const posSession = await createApplicationSession({ device: posDevice, genesis: posCreated.genesisBytes, casNodes: posCreated.casNodes,
      epochKeys: new Map([[0, posKey]]) })
    try {
      const rot = await posSession.rotateEpoch({ newEpochKey: posKey, authorTimestampMs: 1n })
      expect((await rot.operation.materialized()).outcome).toBe('accepted')
      const op = await posSession.submit({ operationId: 'valid-once', authorTimestampMs: 2n,
        updates: [{ topic: 'value', input: { command: 'add', arguments: 13 } }] })
      expect((await op.materialized()).outcome).toBe('accepted')
      const prepared = await posSession.admission.prepareSettlement({ throughMs: 10 })
      if (prepared.kind !== 'prepared') throw new Error(JSON.stringify(prepared))
      const sig = await signSettlementStatement(prepared.statement, posDevice.identity.privateKey)
      await posSession.admission.submitEvidence([{ kind: 'settlement', payload: prepared.statement as unknown as JsonValue,
        data: { commit: { signatures: [sig] }, readiness: null } }])
      // Add a second valid rewrap of the same signed operation after settlement.
      const envRaw = (await posSession.exportFacts({ includePrivateCas: true })).encryptedEnvelopes[0]!
      const env = decodeEncryptedEnvelope(envRaw)
      const pt = await decryptEpochPayload(posKey, { epoch: BigInt(env.epoch), nonce: env.nonce, ciphertext: env.ciphertext },
        envelopeAad(env.logId, env.opId, env.author, 'default'))
      const rewrapped = await encryptEpochPayload(posKey, 0n, pt, envelopeAad(env.logId, env.opId, env.author, 'default'))
      const rewrapRaw = encodeEncryptedEnvelope({ version: 1, logId: env.logId, opId: env.opId, author: env.author,
        epoch: 0, nonce: rewrapped.nonce, ciphertext: rewrapped.ciphertext })
      await posSession.mergeFacts({ publicOps: [], encryptedEnvelopes: [rewrapRaw], casNodes: [], retentions: [], evidence: [] })
    } finally { await posSession.close() }
    const posReopenDevice = await openApplicationDevice({ store: posStore })
    const posReopened = await createApplicationSession({ device: posReopenDevice, logId: bytesToHex(posLogId), epochKeys: new Map([[0, posKey]]) })
    try {
      const settled = await posReopened.settledReadView()
      if (settled.kind !== 'settled') throw new Error(JSON.stringify(settled))
      try {
        expect(settled.capture.stability).toBe('prefix')
        expect(await settled.capture.view.query('value')).toBe(13)
      } finally { settled.capture.release() }
    } finally { await posReopened.close(); await posReopenDevice.close() }
  })

})

/**
 * Backward key chain at scale: N pure-PQ (ML-KEM-768) members, R flat rotations of the default key
 * group. `$keys` grows by a small constant header per rotation (independent of N), keeps lockboxes
 * for the current epoch only, and an admission carries one box. Default: 70 members x 6 rotations;
 * `CHRONOLOG_KEY_CHAIN_SCALE=1000x50` runs the full measurement and prints it.
 */
import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { decodeOperationCore, decodeSignedOperation } from '@chronolog/protocol'
import { KEY_BOX_SUITE_MLKEM, MLKEM_PUBLIC_KEY_BYTES } from '@chronolog/crypto'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair } from './wrap-keys.js'
import type { ApplicationSession } from './session.js'

const [MEMBERS, ROTATIONS] = (process.env.CHRONOLOG_KEY_CHAIN_SCALE ?? '70x6').split('x').map(Number) as [number, number]

/** `$keys` state size (JSON bytes). */
const keysBytes = (s: ApplicationSession): number => JSON.stringify(s.topic('$keys')).length

async function newOps(s: ApplicationSession, before: ReadonlySet<string>): Promise<Uint8Array[]> {
  return [...(await s.exportFactsById('public', s.factIds('public').ids('').filter(id => !before.has(id)))).publicOps]
}

async function pqMember() {
  const identity = await createSigningIdentity()
  return { publicKey: identity.publicKey, wrapKey: (await createWrapKeyPair()).publicKey, }
}

describe('key chain at scale', () => {
  it(`${MEMBERS} PQ members x ${ROTATIONS} rotations: $keys grows O(epochs x constant); admission is one box`, async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: true,
      keysPolicy: { minSuite: KEY_BOX_SUITE_MLKEM },
      topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    })
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]) })
    try {
      let t = performance.now()
      for (let i = 0; i < MEMBERS; i++) {
        const done = await (await session.admitMember({ ...await pqMember(), reader: true, writer: false })).materialized()
        expect(done.outcome).toBe('accepted')
      }
      const admitMs = performance.now() - t
      const rows: { rotations: number; keysBytes: number; rotationOpBytes: number; ms: number }[] = []
      for (let r = 1; r <= ROTATIONS; r++) {
        const before = new Set(session.factIds('public').ids(''))
        t = performance.now()
        await (await session.rotateEpoch()).operation.materialized()
        const ms = Math.round(performance.now() - t)
        const [op] = await newOps(session, before)
        rows.push({ rotations: r, keysBytes: keysBytes(session), rotationOpBytes: op!.byteLength, ms })
      }
      const late = await pqMember()
      const before = new Set(session.factIds('public').ids(''))
      expect((await (await session.admitMember({ ...late, reader: true, writer: false })).materialized()).outcome).toBe('accepted')
      const [admitOp] = await newOps(session, before)
      const grant = decodeOperationCore(decodeSignedOperation(admitOp!).coreBytes).updates.find(u => u.topic === '$keys')!.input as { epochBoxes?: Record<string, unknown>; epochBoxesRef?: string }
      const perRotation = (rows.at(-1)!.keysBytes - rows[0]!.keysBytes) / Math.max(1, rows.length - 1)
      const summary = {
        members: MEMBERS + 2,
        epochs: session.currentEpoch() + 1,
        admitMsPerMember: Math.round(admitMs / MEMBERS),
        rotationMs: rows.at(-1)!.ms,
        rotationOpBytes: rows.at(-1)!.rotationOpBytes,
        keysBytesAfterFirstRotation: rows[0]!.keysBytes,
        keysBytesFinal: keysBytes(session),
        keysBytesPerRotation: Math.round(perRotation),
        admissionOpBytes: admitOp!.byteLength,
      }
      console.log('key-chain scale', JSON.stringify(summary))
      // The constant header contains a 3904-character ML-DSA-65 mailbox public
      // key, one derived ML-KEM public recipient key and metadata; it never repeats
      // recipient lockboxes from past epochs.
      expect(perRotation).toBeLessThan(3904 + MLKEM_PUBLIC_KEY_BYTES * 2 + 600)
      // The admission seals exactly one (current-epoch) box: inline, or one CAS grant node.
      if (grant.epochBoxes !== undefined) expect(Object.keys(grant.epochBoxes)).toEqual([String(session.currentEpoch())])
      else expect(grant.epochBoxesRef).toMatch(/^cas:sha256-/u)
      // One admission carries the fixed-size signer/signature, one new member,
      // and one current-epoch grant, independent of the number of old epochs.
      expect(admitOp!.byteLength).toBeLessThan(24 * 1024)
    } finally {
      await session.close()
    }
  }, 3_600_000)
})

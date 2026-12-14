import { describe, expect, it } from 'vitest'
import { assertCanonicalCbor, bytesToHex, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, type CborMapKey, type CborValue } from '@chronolog/canonical'
import { generateSigningKeyPair } from './primitives.js'
import {
  decodeLogGenesis,
  decodeOperationCore,
  encodeLogGenesis,
  encodeOperationCore,
  genesisLogId,
  normalizeJsonValue,
  JSON_MAX_VALUES,
  DEFAULT_GENESIS_LIMITS,
  operationIdDigest,
  signOperationCore,
  verifySignedOperation,
  type LogGenesis,
  type OperationCore,
} from './v2.js'

describe('protocol v2 codecs', () => {
  it('encodes, decodes, and hashes LogGenesis deterministically', () => {
    const modHash = 'a'.repeat(64)
    const genesis: LogGenesis = {
      version: 1,
      privateLog: true,
      initialTopics: {
        $reducers: {
          runtime: { js: 'quickjs-ng@1', builtins: { 'chronolog:crypto': 'crypto@1' } },
          imports: { 'chronolog/admission': `cas:sha256-${modHash}` },
          topics: { $admission: { module: 'chronolog/admission', export: 'attestedAdmission' } },
        },
        $admission: { members: [] },
      },
      limits: { maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 32, maxFuel: 100_000 },
      salt: new Uint8Array(16).fill(7),
    }
    const bytes = encodeLogGenesis(genesis)
    const decoded = decodeLogGenesis(bytes)
    expect(decoded).toEqual(genesis)
    expect(bytesToHex(genesisLogId(bytes))).toBe(bytesToHex(genesisLogId(decoded)))
  })

  it('requires maxFuel in genesis limits (no implementation default)', () => {
    const genesis: LogGenesis = {
      version: 1,
      privateLog: false,
      initialTopics: { $reducers: { runtime: { js: 'quickjs-ng@1', builtins: {} }, imports: {}, topics: {} } },
      limits: { maxMemoryBytes: 1024, maxTopicStateBytes: 1024, maxUpdatesPerOp: 4, maxFuel: 10 },
      salt: new Uint8Array(16).fill(1),
    }
    const map = assertCanonicalCbor(encodeLogGenesis(genesis), DEFAULT_DECODE_LIMITS) as Map<CborMapKey, CborValue>
    const limits = new Map(map.get(3n) as Map<CborMapKey, CborValue>)
    expect(limits.get(3n)).toBe(10n)
    limits.delete(3n)
    const withoutFuel = encodeCanonicalCbor(new Map([...map, [3n, limits]]))
    expect(() => decodeLogGenesis(withoutFuel)).toThrow(/Invalid genesis limits/)
    const { maxFuel: _omit, ...partial } = genesis.limits
    expect(() => encodeLogGenesis({ ...genesis, limits: partial as LogGenesis['limits'] })).toThrow(/Invalid genesis limits/)
  })

  it('signs, verifies and round-trips flat timestamp operations', async () => {
    const keys = await generateSigningKeyPair()
    const logId = new Uint8Array(32).fill(1)
    const opA: OperationCore = {
      version: 1,
      logId,
      author: keys.publicKeyBytes,
      operationId: 'op-1',
      authorTimestampMs: 100n,
      nonce: new Uint8Array(16).fill(2),
      visibility: 'public',
      updates: [{ topic: '$admission', input: { action: 'add', member: 'abc' } }],
    }
    const signed = await signOperationCore(opA, keys.privateKey)
    const verified = await verifySignedOperation(signed)
    expect(verified.core).toEqual(opA)
    expect(verified.opId).toEqual(operationIdDigest(opA))

    const opB: OperationCore = { ...opA, operationId: 'op-2', authorTimestampMs: 200n }
    expect(operationIdDigest(encodeOperationCore(opB))).not.toEqual(operationIdDigest(encodeOperationCore(opA)))
    expect(decodeOperationCore(encodeOperationCore(opB))).toEqual(opB)
  })

  it('rejects non-JSON / non-finite / -0 values cleanly', () => {
    expect(normalizeJsonValue(-0)).toBe(0)
    expect(() => normalizeJsonValue(Number.NaN)).toThrow()
    expect(() => normalizeJsonValue(Number.POSITIVE_INFINITY)).toThrow()
    expect(() => normalizeJsonValue(undefined)).toThrow()
  })

  it('bounds JSON values generously: by values far past the old 16,384, under the byte limits', () => {
    // 20,000 rows x 5 values (an SQL batch of 20,000 inserts): 100,001 values, accepted.
    const rows = Array.from({ length: 20_000 }, (_, i) => ({ id: i, body: 'x', ok: true, n: i }))
    expect((normalizeJsonValue({ rows }) as { rows: unknown[] }).rows).toHaveLength(20_000)
    const tooMany = { values: new Array<number>(JSON_MAX_VALUES).fill(0) }
    expect(() => normalizeJsonValue(tooMany)).toThrow('Value exceeds depth/node limits')
    expect(DEFAULT_GENESIS_LIMITS).toMatchObject({ maxMemoryBytes: 256 * 1024 * 1024, maxTopicStateBytes: 16 * 1024 * 1024, maxUpdatesPerOp: 64 })
  })
})

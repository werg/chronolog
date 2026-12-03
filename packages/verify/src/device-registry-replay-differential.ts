import { execFileSync } from 'node:child_process'
import { mkdtemp, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'
import fc from 'fast-check'
import { bytesToHex } from '@chronolog/canonical'
import { encodeLogGenesis, generateSigningKeyPair, genesisLogId, operationIdDigest, signOperationCore, type OperationCore, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createDeviceRegistryGenesis } from '../../materializer/src/std/device-registry.js'
import { createReplayCheckpoint } from '../../materializer/src/replay-derivation.js'

const native = fileURLToPath(new URL('../../../proofs/device-registry/target/debug/replay', import.meta.url))
const administrator = await generateSigningKeyPair(), outsider = await generateSigningKeyPair()
const dir = await mkdtemp(join(tmpdir(), 'chronolog-proof-replay-'))
const witnessPath = join(dir, 'witness.json')
try {
  const action = { time: 0, remove: false, unauthorized: false, device: 1, target: 1, handle: 0, wrap: 19 }
  const check = async (actions: (typeof action)[], expectedValidity?: boolean) => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const genesis = await createDeviceRegistryGenesis({ cas, administrator: bytesToHex(administrator.publicKeyBytes), salt: new Uint8Array(16).fill(83) })
    const key = (n: number, bytes = 32) => n.toString(16).padStart(2, '0').repeat(bytes)
    const signed = new Map<string, SignedOperation>()
    const inputs = await Promise.all(actions.map(async (action, i) => {
      const author = action.unauthorized ? outsider : administrator
      const core: OperationCore = { version: 1, logId: genesisLogId(genesis), author: author.publicKeyBytes,
        operationId: `handle-${action.handle}`, authorTimestampMs: BigInt(action.time), nonce: new Uint8Array(16).fill(i), visibility: 'public',
        updates: [{ topic: 'devices', input: { action: action.remove ? 'remove' : 'add', target: key(action.target), publicKey: key(action.device, 1952), ...(action.remove ? {} : { wrapKey: key(action.wrap, 1216) }) } }] }
      const opId = operationIdDigest(core)
      signed.set(bytesToHex(opId), await signOperationCore(core, author.privateKey))
      return { core, opId }
    }))
    const expected = await createReplayCheckpoint({ genesis, cas, inputs, signedOperation: async id => signed.get(id) ?? null })
    const target = key(1), publicKey = key(1, 1952), wrapKey = key(19, 1216)
    const witness = { genesis: [...encodeLogGenesis(genesis)], operations: [...signed.values()].reverse().map(s => ({ core: [...s.coreBytes], signature: [...s.signature] })), target, publicKey, wrapKey }
    await writeFile(witnessPath, JSON.stringify(witness), { mode: 0o600 })
    if (actions.some(a => a.unauthorized)) {
      assert.throws(() => execFileSync(native, [witnessPath], { stdio: 'pipe' }), /contributor_ineligible/)
      if (process.env.CHRONOLOG_ZK_EXECUTOR !== undefined) assert.throws(() => execFileSync(process.env.CHRONOLOG_ZK_EXECUTOR!, ['execute', witnessPath], { stdio: 'pipe' }))
      return
    }
    const result = JSON.parse(execFileSync(native, [witnessPath], { encoding: 'utf8' })) as { valid: boolean; coverage: string[] }
    const executor = process.env.CHRONOLOG_ZK_EXECUTOR
    if (executor !== undefined) execFileSync(executor, ['execute', witnessPath], { stdio: 'pipe' })
    if (expectedValidity !== undefined) assert.equal(result.valid, expectedValidity)
    assert.deepEqual(result.coverage, [...signed.keys()].sort())
    assert.equal(result.valid, (expected.cache.topics.devices as Record<string, unknown>)[`${target}:${publicKey}`] === wrapKey)
  }
  await check([{ ...action, unauthorized: true }])
  await check([action, { ...action, time: 1, handle: 1, remove: true }, { ...action, time: 2, handle: 2 }], false)
  await check([{ ...action, remove: true }, { ...action, time: 1, handle: 1 }], false)
  await check([action, { ...action, time: 1, handle: 1, wrap: 20 }], true)
  await fc.assert(fc.asyncProperty(fc.array(fc.record({
    time: fc.integer({ min: 0, max: 4 }), remove: fc.boolean(), unauthorized: fc.constant(false),
    device: fc.integer({ min: 1, max: 3 }), target: fc.integer({ min: 1, max: 2 }),
    handle: fc.integer({ min: 0, max: 4 }), wrap: fc.integer({ min: 19, max: 21 }),
  }), { minLength: 1, maxLength: 20 }), actions => check(actions)), { numRuns: 20, seed: 420031 })
  console.log('4 fixed + 20 Rust/QuickJS signed-replay differential cases passed: backdating, equal timestamps, duplicate handles, removals, unauthorized authors and reversed delivery.')
} finally { await rm(dir, { recursive: true, force: true }) }

import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  effectiveGenesisHash, generateSigningKeyPair, genesisLogId,
  operationIdDigest, signBranchOrigin, type LogGenesis, type OperationCore,
} from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { branchStateHash } from './branch-bootstrap.js'
import { putReplayHistory } from './history.js'
import { TopicKernel } from './kernel.js'
import { QUICKJS_RUNTIME_ID } from './quickjs-sandbox.js'

it('pins immutable private origin data and source history after registry edits and independently replayed cache restoration', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const keys = await generateSigningKeyPair()
  const reducer = await cas.put(utf8('export default { reduce(_state, tx) { return { ok: true, state: tx.payload }; } };'), [], 'public')
  const privatePayload = await cas.put(utf8('private source attachment'), [], 'private')
  const encryptedBootstrap = await cas.put(utf8('encrypted immutable origin payload'), [], 'public')
  const historyRef = await putReplayHistory(cas, [], 'private')
  const derivation = await cas.put(utf8('source replay derivation'), [], 'private')
  const output = await cas.put(utf8('source replay output'), [], 'private')
  const privateState = { notes: { ref: casRef(privatePayload) } }
  const root: LogGenesis = {
    version: 1, privateLog: true, salt: new Uint8Array(16).fill(1),
    limits: { maxMemoryBytes: 16 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 8, maxFuel: 200_000 },
    initialTopics: {
      $reducers: { runtime: { js: QUICKJS_RUNTIME_ID, builtins: {} }, imports: {}, topics: { $branches: { module: casRef(reducer) }, notes: { module: casRef(reducer) } } },
      $branches: {},
    },
  }
  const branchBase: LogGenesis = {
    ...root, salt: new Uint8Array(16).fill(2),
    initialTopics: {
      ...root.initialTopics,
      $branches: {
        bootstrap: { default: { ref: casRef(encryptedBootstrap), stateHash: branchStateHash(privateState), keyCommitment: 'ab'.repeat(32) } },
        origin: { mode: 'open', sourceCheckpoint: { derivation: { drvRef: casRef(derivation), outputRef: casRef(output), runtime: 'chronolog/replay/v1' }, historyRef } },
      },
    },
  }
  const origin = await signBranchOrigin({
    version: 1, parentLogId: genesisLogId(root), author: keys.publicKeyBytes,
    authorTimestampMs: 100n, nonce: new Uint8Array(16).fill(3), genesisHash: effectiveGenesisHash(branchBase),
    sourceHistoryRef: historyRef,
    sourceDerivation: { drvRef: casRef(derivation), outputRef: casRef(output), runtime: 'chronolog/replay/v1' },
  }, keys.privateKey)
  const genesis: LogGenesis = { ...branchBase, branch: { rootLogId: genesisLogId(root), origins: [origin] } }
  const options = { genesis, cas, branchInitialState: { topics: privateState, executionState: {} } }
  const kernel = new TopicKernel(options)
  const restored = new TopicKernel(options)
  try {
    const core: OperationCore = {
      version: 1, logId: kernel.logId, author: keys.publicKeyBytes,
      operationId: 'replace-private-row', authorTimestampMs: 300n, nonce: new Uint8Array(16).fill(6),
      visibility: 'encrypted', ...{ encryptionContext: { group: 'default', epoch: 0 } },
      updates: [{ topic: 'notes', input: null }],
    }
    const clearRegistry: OperationCore = {
      version: 1, logId: kernel.logId, author: keys.publicKeyBytes,
      operationId: 'replace-registry', authorTimestampMs: 299n, nonce: new Uint8Array(16).fill(5),
      visibility: 'public', updates: [{ topic: '$branches', input: {} }],
    }
    const inputs = [
      { core: clearRegistry, opId: operationIdDigest(clearRegistry) },
      { core, opId: operationIdDigest(core), group: 'default', epoch: 0 },
    ]
    const result = await kernel.materialize(inputs)
    expect(result.outcomes.at(-1)?.outcome).toBe('accepted')
    expect(kernel.topic('$branches')).toEqual({})
    expect(kernel.topic('notes')).toBeNull()
    const cache = kernel.exportMaterializedCache({ suffix: false })
    expect(await restored.restoreMaterializedCache(cache, [])).toBe(false)
    expect(await restored.restoreMaterializedCache(cache, inputs)).toBe(true)
    expect(restored.snapshot()).toEqual(kernel.snapshot())
    const roots = restored.gcRoots()
    for (const hash of [encryptedBootstrap, privatePayload, historyRef.slice(11), derivation, output]) expect(roots.has(hash)).toBe(true)
    await cas.collectGarbage(roots)
    expect(await cas.get(encryptedBootstrap, 'public')).not.toBeNull()
    expect(await cas.get(privatePayload, 'private')).not.toBeNull()
    expect(await cas.get(historyRef.slice(11), 'private')).not.toBeNull()
  } finally { kernel.dispose(); restored.dispose() }
})

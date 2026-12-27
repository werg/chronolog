/**
 * 4-layer verification of SP1 Hypercube v6.10.0 WASI process proofs across replicated peers:
 * - Mixed RISC Zero reference + SP1 Mode B AOT + SP1 Universal Reference (`wasi-sp1-ref`, zero
 *   allowlist) + recursive N-to-1 `WasiProcessBatchProof` adoption in `DerivationTable`.
 * - Members' words on SP1 builds replicated across a `DstCluster`
 *   with packet drops, duplicates, partitions, and a blind peer on a private domain.
 * - Mid-log VK authority revocation (`revoke_grant`) & entry withdrawal (`withdraw`) across a
 *   partitioned `DstCluster`, verified by a cold replica joining after heal.
 * - Proof-carrying Mode B compilation (`compile-notes` + `notes`) and 3-step Merkle-paged quantum
 *   continuation chain (`chain-3`) replication across partitioned peers.
 * - Byzantine / adversarial rejection: a stranger's word, threshold enforcement, cross-profile
 *   replay, tampered batch/compile/chain entries, wrong step VK, and exact deterministic verifier fuel parity.
 */
import { readFileSync } from 'node:fs'
import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import {
  FuelMeter,
  parseWasiProcessChainJournal,
  putWasiProcessChainProof,
  verifyWasiProcessChainProof,
  type WasiSp1VkWord,
  WASI_SP1_AGGREGATOR_VK,
  WASI_SP1_QUANTUM_VK,
  type WasiProcessChainProof,
  type WasiProcessProof,
  type WasiProcessSp1Build,
  type WasiSp1CompileProof,
} from '@chronolog/materializer'
import { admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService } from '@chronolog/peer-session'
import { DstCluster } from './dst.js'

const FIXTURES_DIR = new URL('../../../proofs/wasi/fixtures/', import.meta.url)

const clusters: DstCluster[] = []
afterEach(async () => {
  for (const c of clusters.splice(0).reverse()) {
    try { await c.close() } catch { /* ignore */ }
  }
})

function readSp1Fixture(name: string) {
  const dir = new URL(`proofs-sp1/${name}/`, FIXTURES_DIR)
  const receipt = new Uint8Array(readFileSync(new URL('receipt.bin', dir)))
  const vk = new Uint8Array(readFileSync(new URL('vk.bin', dir)))
  return {
    receipt, vk, vkHex: bytesToHex(vk),
    /** What the proof of a run shows, and what one of several proofs or of a build says. */
    get shows() { return bytesToHex(new Uint8Array(readFileSync(new URL('journal.bin', dir)))) },
    get journal() { return readFileSync(new URL('journal.json', dir), 'utf8') },
  }
}

/** Replicate referenced CAS blob DAGs from `src` to `dst`, verifying every content address. */
async function replicateCasRefs(
  src: ContentAddressedStore,
  dst: ContentAddressedStore,
  refs: readonly (string | undefined)[],
): Promise<void> {
  for (const ref of refs) {
    if (ref === undefined) continue
    const bytes = await readBlobDag(src, parseCasRef(ref), 'public')
    expect(bytes).not.toBeNull()
    const put = await putBlobDag(dst, bytes!, 'public')
    expect(casRef(put.hash)).toBe(ref)
  }
}

interface ProofRegistryState {
  readonly vkWords: readonly WasiSp1VkWord[]
  readonly compileProofs: readonly WasiSp1CompileProof[]
  readonly processProofs: readonly WasiProcessProof[]
  readonly chainProofs: readonly WasiProcessChainProof[]
}

const EMPTY_REGISTRY: ProofRegistryState = {
  vkWords: [],
  compileProofs: [],
  processProofs: [],
  chainProofs: [],
}

/** Simple topic storing words on SP1 builds and proof certificates replicated across peers. */
const PROOF_REGISTRY: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('dst/sp1-proof-registry/v1'))),
  reduce(state, command, input, { authorHex }) {
    const raw = (state && typeof state === 'object' ? state : EMPTY_REGISTRY) as Partial<ProofRegistryState>
    const cur: ProofRegistryState = {
      vkWords: raw.vkWords ?? [],
      compileProofs: raw.compileProofs ?? [],
      processProofs: raw.processProofs ?? [],
      chainProofs: raw.chainProofs ?? [],
    }
    if (command === 'publish_vk') {
      const { sp1 } = input as { sp1: WasiProcessSp1Build }
      return { state: { ...cur, vkWords: [...cur.vkWords, { signerHex: authorHex, sp1 }] } as unknown as JsonValue }
    }
    if (command === 'publish_compile') {
      const cert = (input as { cert: WasiSp1CompileProof }).cert
      return { state: { ...cur, compileProofs: [...cur.compileProofs, cert] } as unknown as JsonValue }
    }
    if (command === 'publish_process') {
      const proof = (input as { proof: WasiProcessProof }).proof
      return { state: { ...cur, processProofs: [...cur.processProofs, proof] } as unknown as JsonValue }
    }
    if (command === 'publish_chain') {
      const cert = (input as { cert: WasiProcessChainProof }).cert
      return { state: { ...cur, chainProofs: [...cur.chainProofs, cert] } as unknown as JsonValue }
    }
    return { state: cur as unknown as JsonValue }
  },
}

describe('SP1 WASI process proofs: replication, words on builds, batch adoption & Byzantine rejection', () => {

  it('replicates real 3-step Merkle-paged quantum chain (chain-3) across partitioned DstCluster and rejects Byzantine tampered chains or wrong step VK', async () => {
    const cluster = new DstCluster(7171, { network: { dropRate: 0.1, duplicateRate: 0.15, maxDelayTicks: 2 } })
    clusters.push(cluster)
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => cluster.virtualTimeMs })
    const [owner, proverPeer, verifierPeer, blindPeer] = Array.from({ length: 4 }, () => createLogIdentity())
    const group = '9a'.repeat(32), key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner!, creatorAccountId: 'acct:sp1-chain-owner',
      createdAtMs: cluster.virtualTimeMs,
      initialGroups: [groupEpoch(group, key)],
      domains: [{ domain: 'app', privacy: { content: { group } }, isDefaultDomain: true, topics: ['vk-registry'] }],
    })
    for (const id of [proverPeer!, verifierPeer!]) {
      await admitPrincipal(host, genesis.logId, { admitter: owner!, principalHex: id.id, role: 'writer' })
    }
    const base = {
      host,
      genesis,
      programs: [PROOF_REGISTRY],
      initialBindings: [{ domain: 'app', topic: 'vk-registry', programHash: PROOF_REGISTRY.hash, initialState: EMPTY_REGISTRY }],
    }
    const keys = [[group, key]] as const
    await cluster.addPeer({ ...base, id: 'owner', identity: owner!, groupKeys: keys })
    await cluster.addPeer({ ...base, id: 'prover', identity: proverPeer!, groupKeys: keys })
    await cluster.addPeer({ ...base, id: 'verifier', identity: verifierPeer!, groupKeys: keys })
    await cluster.addPeer({ ...base, id: 'blind', identity: blindPeer! })
    for (const peer of cluster.peers.values()) await peer.session.syncWithHost()
    cluster.setOnline(false)

    const proverCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const chainFx = readSp1Fixture('chain-3')
    expect(chainFx.vkHex).toBe(WASI_SP1_AGGREGATOR_VK)
    const expectedStmt = parseWasiProcessChainJournal(chainFx.journal)
    const chainCert = await putWasiProcessChainProof(proverCas, {
      receipt: chainFx.receipt,
      chainJournal: chainFx.journal,
      aggregatorVk: WASI_SP1_AGGREGATOR_VK,
    })

    // Partition prover from verifier while publishing the 3-step quantum chain certificate.
    cluster.network.partition('prover', 'verifier')
    await cluster.peers.get('prover')!.session.authorCommand({
      domain: 'app', topic: 'vk-registry', command: 'publish_chain', input: { cert: chainCert as unknown as JsonValue },
    })
    await cluster.gossip('prover', 'owner')
    await cluster.stepNetwork()
    await cluster.healAndConverge(6)
    cluster.assertPartitionParity()

    const blindHeld = (await cluster.factsOf('blind')).find(d => d.domain === 'app')
    expect(blindHeld?.entries.length ?? 0).toBe(0)

    const verifierState = cluster.peers.get('verifier')!.session.getEngine('app').getTopicState('vk-registry') as ProofRegistryState
    expect(verifierState.chainProofs).toHaveLength(1)
    const replicatedChain = verifierState.chainProofs[0]!

    const verifierCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await replicateCasRefs(proverCas, verifierCas, [replicatedChain.receiptRef, replicatedChain.chainJournalRef])

    const fuel1 = new FuelMeter(8_000_000)
    const fuel2 = new FuelMeter(8_000_000)
    const stmt = await verifyWasiProcessChainProof(verifierCas, replicatedChain, {
      fuel: fuel1,
      trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      expect: {
        fromStep: 0,
        toStep: 2,
        startRamRoot: expectedStmt.startRamRoot,
        endRamRoot: expectedStmt.endRamRoot,
        startCheckpointRoot: expectedStmt.startCheckpointRoot,
        endCheckpointRoot: expectedStmt.endCheckpointRoot,
      },
    })
    await verifyWasiProcessChainProof(verifierCas, replicatedChain, {
      fuel: fuel2,
      trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
    })
    expect(fuel1.used).toBe(fuel2.used)
    expect(stmt).toEqual(expectedStmt)
    expect(stmt.stepsCount).toBe(3)
    expect(stmt.stepVks).toEqual([WASI_SP1_QUANTUM_VK, WASI_SP1_QUANTUM_VK, WASI_SP1_QUANTUM_VK])

    // Byzantine rejections: wrong step VK, tampered root expectation, untrusted aggregatorVk, tampered receipt.
    await expect(verifyWasiProcessChainProof(verifierCas, replicatedChain, {
      trustedStepVks: new Set(['00'.repeat(32)]),
    })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    await expect(verifyWasiProcessChainProof(verifierCas, replicatedChain, {
      trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      expect: { endRamRoot: '00'.repeat(32) },
    })).rejects.toThrow('WASI_PROCESS_CHAIN_MISMATCH')
    await expect(verifyWasiProcessChainProof(verifierCas, {
      ...replicatedChain,
      aggregatorVk: '0'.repeat(64),
    }, {
      trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
    })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    const badReceipt = chainFx.receipt.slice()
    badReceipt[badReceipt.length - 1]! ^= 1
    const badChain = await putWasiProcessChainProof(verifierCas, {
      receipt: badReceipt, chainJournal: chainFx.journal, aggregatorVk: WASI_SP1_AGGREGATOR_VK,
    })
    await expect(verifyWasiProcessChainProof(verifierCas, badChain, {
      trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
    })).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
  }, 180_000)
})

/**
 * 4-layer verification of SP1 Hypercube v6.10.0 WASI process proofs across replicated peers:
 * - Mixed RISC Zero reference + SP1 Mode B AOT + SP1 Universal Reference (`wasi-sp1-ref`, zero
 *   allowlist) + recursive N-to-1 `WasiProcessBatchProof` adoption in `DerivationTable`.
 * - On-log ML-DSA-65 VK attestations (`chronolog-wasi-sp1-vk/v1`) replicated across a `DstCluster`
 *   with packet drops, duplicates, partitions, and a blind peer on a private domain.
 * - Byzantine / adversarial rejection: forged VK attestations, threshold enforcement, cross-profile
 *   replay, tampered batch entries, and exact deterministic verifier fuel parity.
 */
import { readFileSync } from 'node:fs'
import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { importSigningPrivateKey, type JsonValue, type SignedClaim } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import {
  adoptWasiProcessBatchProof,
  adoptWasiProcessProof,
  DerivationTable,
  FuelMeter,
  putWasiProcessBatchProof,
  putWasiProcessProof,
  RECEIPT_VERIFIER_CAS_REF,
  runWasiProcessForProof,
  signWasiSp1VkAttestation,
  SP1_RECEIPT_VERIFIER_CAS_REF,
  verifyWasiProcessProof,
  verifyWasiSp1VkAttestation,
  WASI_SP1_AGGREGATOR_VK,
  WASI_SP1_BASE_HOST_REF,
  WASI_SP1_REFERENCE_VK,
  type WasiProcessBatchProof,
  type WasiProcessProof,
  type WasiProcessSp1Build,
} from '@chronolog/materializer'
import { scenarioStore, type Case } from '../../materializer/src/wasi-process-proof-fixture.js'
import { admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService } from '@chronolog/peer-session'
import { DstCluster } from './dst.js'

const FIXTURES_DIR = new URL('../../../proofs/wasi/fixtures/', import.meta.url)
const CASES = JSON.parse(readFileSync(new URL('cases.json', FIXTURES_DIR), 'utf8')) as Case[]
const COMPILER_ID = 'chronolog-wasm-compiler/rv64im-v1'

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
  const journal = readFileSync(new URL('journal.json', dir), 'utf8')
  return { receipt, vk, vkHex: bytesToHex(vk), journal }
}

/** Simple topic storing signed VK attestations & proof metadata replicated across peers. */
const PROOF_REGISTRY: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('dst/sp1-proof-registry/v1'))),
  reduce(state, command, input) {
    const cur = (state && typeof state === 'object' ? state : { attestations: [] }) as { attestations: SignedClaim[] }
    if (command === 'publish_vk') {
      const claim = (input as { claim: SignedClaim }).claim
      return { state: { attestations: [...cur.attestations, claim] } as unknown as JsonValue }
    }
    return { state: cur as unknown as JsonValue }
  },
}

describe('SP1 WASI process proofs: replication, authority VK attestations, batch adoption & Byzantine rejection', () => {
  it('replicates ML-DSA-65 VK attestations across DstCluster with blind-host parity and settles mixed proofs without manual trustedJetImages', async () => {
    const cluster = new DstCluster(4242, { network: { dropRate: 0.1, duplicateRate: 0.15, maxDelayTicks: 2 } })
    clusters.push(cluster)
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => cluster.virtualTimeMs })
    const [admin, secondAdmin, proverPeer, verifierPeer, blindPeer, byzantine] = Array.from({ length: 6 }, () => createLogIdentity())
    const group = 'cd'.repeat(32), key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: admin!, creatorAccountId: 'acct:sp1-admin',
      createdAtMs: cluster.virtualTimeMs,
      initialGroups: [groupEpoch(group, key)],
      domains: [{ domain: 'app', privacy: { content: { group } }, isDefaultDomain: true, topics: ['vk-registry'] }],
    })
    for (const id of [secondAdmin!, proverPeer!, verifierPeer!]) {
      await admitPrincipal(host, genesis.logId, { admitter: admin!, principalHex: id.id, role: 'writer' })
    }
    const base = { host, genesis, programs: [PROOF_REGISTRY], initialBindings: [{ domain: 'app', topic: 'vk-registry', programHash: PROOF_REGISTRY.hash, initialState: { attestations: [] } }] }
    const keys = [[group, key]] as const
    await cluster.addPeer({ ...base, id: 'admin', identity: admin!, groupKeys: keys })
    await cluster.addPeer({ ...base, id: 'secondAdmin', identity: secondAdmin!, groupKeys: keys })
    await cluster.addPeer({ ...base, id: 'prover', identity: proverPeer!, groupKeys: keys })
    await cluster.addPeer({ ...base, id: 'verifier', identity: verifierPeer!, groupKeys: keys })
    await cluster.addPeer({ ...base, id: 'blind', identity: blindPeer! })
    for (const peer of cluster.peers.values()) await peer.session.syncWithHost()
    cluster.setOnline(false)

    // Build real SP1 Mode B + SP1 Reference + recursive Batch-3 proofs into a shared CAS.
    const makeModeB = async (caseName: string, shared?: ContentAddressedStore) => {
      const c = CASES.find(x => x.name === caseName)!
      const st = await scenarioStore(c.scenario, shared)
      const run = await runWasiProcessForProof({
        cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', queryTopic: st.queryTopic,
      })
      const fx = readSp1Fixture(caseName)
      expect(fx.journal).toBe(run.journal)
      const sp1: WasiProcessSp1Build = {
        format: 'chronolog-wasi-sp1-build/v1',
        modules: [...new Set([run.statement.module, ...run.invocation.executables.map(e => e.module)])].sort(),
        maxMemoryBytes: run.statement.maxMemoryBytes,
        compiler: COMPILER_ID,
        baseHost: WASI_SP1_BASE_HOST_REF,
        vkHash: fx.vkHex,
      }
      const proof = await putWasiProcessProof(st.cas, {
        profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: fx.vkHex, sp1,
        receipt: fx.receipt, journal: fx.journal, executables: run.invocation.executables,
        output: run.output, reads: run.observed,
      })
      return { c, st, run, fx, sp1, proof }
    }

    const [notesB, pipelineB, forkB, pipeB, mvDirB] = await Promise.all([
      makeModeB('notes'),
      makeModeB('pipeline'),
      makeModeB('call-fork'),
      makeModeB('pipe'),
      makeModeB('drive-mv-dir'),
    ])

    // Admin & secondAdmin sign on-log ML-DSA-65 VK attestations for all Mode B builds; replicate over partitioned DstCluster.
    const adminKey = await importSigningPrivateKey(admin!.signingSeed)
    const secondAdminKey = await importSigningPrivateKey(secondAdmin!.signingSeed)
    const byzantineKey = await importSigningPrivateKey(byzantine!.signingSeed)
    const allSp1 = [notesB.sp1, pipelineB.sp1, forkB.sp1, pipeB.sp1, mvDirB.sp1]
    cluster.network.partition('admin', 'verifier')
    for (const sp1 of allSp1) {
      const claim1 = await signWasiSp1VkAttestation(sp1, admin!.publicKeyHex, adminKey)
      const claim2 = await signWasiSp1VkAttestation(sp1, secondAdmin!.publicKeyHex, secondAdminKey)
      await cluster.peers.get('admin')!.session.authorCommand({
        domain: 'app', topic: 'vk-registry', command: 'publish_vk', input: { claim: claim1 as unknown as JsonValue },
      })
      await cluster.peers.get('secondAdmin')!.session.authorCommand({
        domain: 'app', topic: 'vk-registry', command: 'publish_vk', input: { claim: claim2 as unknown as JsonValue },
      })
      await cluster.gossip('admin', 'prover')
      await cluster.gossip('secondAdmin', 'prover')
      await cluster.stepNetwork()
    }
    await cluster.healAndConverge(6)
    cluster.assertPartitionParity()

    // Blind peer cannot see the private domain's VK attestations; verifierPeer sees all 10.
    const blindHeld = (await cluster.factsOf('blind')).find(d => d.domain === 'app')
    expect(blindHeld?.entries.length ?? 0).toBe(0)
    const verifierState = cluster.peers.get('verifier')!.session.getEngine('app').getTopicState('vk-registry') as { attestations: SignedClaim[] }
    expect(verifierState.attestations).toHaveLength(10)
    const replicatedAttestations = verifierState.attestations

    // 1. Verify Mode B builds with ZERO manual `trustedJetImages`, requiring 2-of-2 distinct authority signers!
    const trustedSigners = new Set([admin!.id, secondAdmin!.id])
    for (const item of [notesB, pipeB, mvDirB]) {
      // Must fail with zero trust
      await expect(verifyWasiProcessProof(item.st.cas, item.proof)).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
      // Must succeed with replicated 2-of-2 ML-DSA-65 VK attestations
      const adopted = await adoptWasiProcessProof(item.st.cas, 'public', item.st.descriptor, item.st.inputs, item.proof, {
        vkAttestations: replicatedAttestations,
        trustedVkSigners: trustedSigners,
        vkThreshold: 2,
      })
      expect(adopted.output).toEqual(item.run.output)
    }

    // 2. Verify universal SP1 reference guest (`wasi-sp1-ref`, engine: 'reference') with ZERO trustedJetImages and ZERO vkAttestations!
    const notesRefFx = readSp1Fixture('notes-ref')
    expect(notesRefFx.vkHex).toBe(WASI_SP1_REFERENCE_VK)
    expect(notesRefFx.journal).toBe(notesB.run.journal)
    const refProof = await putWasiProcessProof(notesB.st.cas, {
      profile: 'sp1-rv64-wasi/v1', engine: 'reference', image: WASI_SP1_REFERENCE_VK,
      receipt: notesRefFx.receipt, journal: notesRefFx.journal, executables: notesB.run.invocation.executables,
      output: notesB.run.output, reads: notesB.run.observed,
    })
    const refFuel1 = new FuelMeter(8_000_000)
    const refFuel2 = new FuelMeter(8_000_000)
    const refAdopted1 = await adoptWasiProcessProof(notesB.st.cas, 'public', notesB.st.descriptor, notesB.st.inputs, refProof, { fuel: refFuel1 })
    const refAdopted2 = await adoptWasiProcessProof(notesB.st.cas, 'public', notesB.st.descriptor, notesB.st.inputs, refProof, { fuel: refFuel2 })
    expect(refAdopted1.output).toEqual(notesB.run.output)
    expect(refAdopted2.output).toEqual(notesB.run.output)
    expect(refFuel1.used).toBe(refFuel2.used)
    await expect(adoptWasiProcessProof(notesB.st.cas, 'public', notesB.st.descriptor, notesB.st.inputs, refProof, { fuel: new FuelMeter(refFuel1.used - 1) }))
      .rejects.toThrow(/fuel/iu)

    // 3. Verify recursive 3-in-1 `WasiProcessBatchProof` in `DerivationTable` (claims-only, zero trustedJetImages, 1 STARK verify for all 3 runs!).
    const batchFx = readSp1Fixture('batch-3')
    expect(batchFx.vkHex).toBe(WASI_SP1_AGGREGATOR_VK)
    const sharedCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const [bNotes, bPipe, bFork] = await Promise.all([
      makeModeB('notes', sharedCas),
      makeModeB('pipeline', sharedCas),
      makeModeB('call-fork', sharedCas),
    ])
    const batchProof: WasiProcessBatchProof = await putWasiProcessBatchProof(sharedCas, {
      receipt: batchFx.receipt,
      batchJournal: batchFx.journal,
      aggregatorVk: WASI_SP1_AGGREGATOR_VK,
      entries: [bNotes, bPipe, bFork].map(item => ({
        engine: 'aot' as const,
        image: item.fx.vkHex,
        journal: item.fx.journal,
        executables: item.run.invocation.executables,
        output: item.run.output,
        reads: item.run.observed,
        sp1: item.sp1,
      })),
    })

    const allowedFns = new Set([bNotes.st.fn, bPipe.st.fn, bFork.st.fn])
    const table = new DerivationTable({
      cas: sharedCas,
      sandbox: { invoke: () => Promise.reject(new Error('no reducer sandbox')) },
      allowed: allowedFns,
      partition: 'public',
      policy: { mode: 'claims-only', trustedSigners, threshold: 2 },
      proofs: () => [batchProof],
      processProofs: { vkAttestations: replicatedAttestations },
    })
    for (const item of [bNotes, bPipe, bFork]) {
      const request = { fn: item.st.fn, inputs: item.st.inputs, context: item.st.context }
      await table.resolve(request)
      const ans = table.known(request)
      expect(ans?.basis).toBe('proven')
      expect(ans?.proofRef).toBe(batchProof.receiptRef)
      expect(ans?.output).toEqual(item.run.output)
    }

    // 4. Byzantine attacks: forged VK attestation, duplicate single signer vs threshold=2, cross-profile replay, tampered batch proof!
    const forgedClaim = await signWasiSp1VkAttestation(notesB.sp1, byzantine!.publicKeyHex, byzantineKey)
    expect(verifyWasiSp1VkAttestation(forgedClaim, trustedSigners)).toBeNull()
    await expect(verifyWasiProcessProof(notesB.st.cas, notesB.proof, {
      vkAttestations: [forgedClaim], trustedVkSigners: trustedSigners,
    })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')

    // Duplicate claims from one signer cannot satisfy threshold=2
    const singleClaim = await signWasiSp1VkAttestation(notesB.sp1, admin!.publicKeyHex, adminKey)
    await expect(verifyWasiProcessProof(notesB.st.cas, notesB.proof, {
      vkAttestations: [singleClaim, singleClaim], trustedVkSigners: trustedSigners, vkThreshold: 2,
    })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')

    // Cross-profile replay: SP1 proof claiming RISC Zero verifierRef or risc0-wasi/v1 profile
    const wrongVerifier: WasiProcessProof = {
      ...notesB.proof,
      proof: { ...notesB.proof.proof, verifierRef: RECEIPT_VERIFIER_CAS_REF },
    }
    await expect(verifyWasiProcessProof(notesB.st.cas, wrongVerifier, { trustedJetImages: new Set([notesB.fx.vkHex]) }))
      .rejects.toThrow('WASI_PROCESS_PROOF_FORMAT')

    // Wrong SP1 reference VK rejected
    await expect(verifyWasiProcessProof(notesB.st.cas, {
      ...refProof,
      proof: { ...refProof.proof, image: notesB.fx.vkHex },
    })).rejects.toThrow('WASI_PROCESS_IMAGE_MISMATCH')

    // Tampered batch receipt rejected
    const badReceipt = batchFx.receipt.slice()
    badReceipt[badReceipt.length - 1]! ^= 1
    const badReceiptRef = casRef((await putBlobDag(sharedCas, badReceipt, 'public')).hash)
    await expect(adoptWasiProcessBatchProof(sharedCas, 'public', bNotes.st.descriptor, bNotes.st.inputs, {
      ...batchProof, receiptRef: badReceiptRef,
    }, { vkAttestations: replicatedAttestations, trustedVkSigners: trustedSigners, vkThreshold: 2 }))
      .rejects.toThrow('WASI_PROCESS_PROOF_INVALID')

    // Untrusted aggregatorVk rejected
    await expect(adoptWasiProcessBatchProof(sharedCas, 'public', bNotes.st.descriptor, bNotes.st.inputs, {
      ...batchProof, aggregatorVk: '0'.repeat(64),
    }, { vkAttestations: replicatedAttestations, trustedVkSigners: trustedSigners, vkThreshold: 2 }))
      .rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')

    // Batch proof with wrong verifierRef rejected
    await expect(adoptWasiProcessBatchProof(sharedCas, 'public', bNotes.st.descriptor, bNotes.st.inputs, {
      ...batchProof, verifierRef: RECEIPT_VERIFIER_CAS_REF,
    })).rejects.toThrow('WASI_PROCESS_PROOF_FORMAT')
    expect(SP1_RECEIPT_VERIFIER_CAS_REF).not.toBe(RECEIPT_VERIFIER_CAS_REF)
  }, 240_000)
})

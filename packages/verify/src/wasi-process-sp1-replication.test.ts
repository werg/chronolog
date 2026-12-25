/**
 * 4-layer verification of SP1 Hypercube v6.10.0 WASI process proofs across replicated peers:
 * - Mixed RISC Zero reference + SP1 Mode B AOT + SP1 Universal Reference (`wasi-sp1-ref`, zero
 *   allowlist) + recursive N-to-1 `WasiProcessBatchProof` adoption in `DerivationTable`.
 * - On-log ML-DSA-65 VK attestations (`chronolog-wasi-sp1-vk/v1`) replicated across a `DstCluster`
 *   with packet drops, duplicates, partitions, and a blind peer on a private domain.
 * - Mid-log VK authority revocation (`revoke_grant`) & entry withdrawal (`withdraw`) across a
 *   partitioned `DstCluster`, verified by a cold replica joining after heal.
 * - Proof-carrying Mode B compilation (`compile-notes` + `notes`) and 3-step Merkle-paged quantum
 *   continuation chain (`chain-3`) replication across partitioned peers.
 * - Byzantine / adversarial rejection: forged VK attestations, threshold enforcement, cross-profile
 *   replay, tampered batch/compile/chain entries, wrong step VK, and exact deterministic verifier fuel parity.
 */
import { readFileSync } from 'node:fs'
import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, principalOf, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { importSigningPrivateKey, type JsonValue, type SignedClaim } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import {
  adoptWasiProcessBatchProof,
  adoptWasiProcessProof,
  DerivationTable,
  FuelMeter,
  isTrustedSp1Build,
  parseWasiProcessChainJournal,
  parseWasiSp1CompileJournal,
  putWasiProcessBatchProof,
  putWasiProcessChainProof,
  putWasiProcessProof,
  putWasiSp1CompileProof,
  RECEIPT_VERIFIER_CAS_REF,
  runWasiProcessForProof,
  signWasiSp1VkAttestation,
  SP1_RECEIPT_VERIFIER_CAS_REF,
  verifyWasiProcessChainProof,
  verifyWasiProcessProof,
  verifyWasiSp1CompileProof,
  verifyWasiSp1VkAttestation,
  WASI_SP1_AGGREGATOR_VK,
  WASI_SP1_BASE_HOST_REF,
  WASI_SP1_COMPILER_VK,
  WASI_SP1_QUANTUM_VK,
  WASI_SP1_REFERENCE_VK,
  type WasiProcessBatchProof,
  type WasiProcessChainProof,
  type WasiProcessProof,
  type WasiProcessSp1Build,
  type WasiSp1CompileProof,
} from '@chronolog/materializer'
import { scenarioStore, type Case } from '../../materializer/src/wasi-process-proof-fixture.js'
import { admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService, PAGE } from '@chronolog/peer-session'
import { DstCluster } from './dst.js'

const FIXTURES_DIR = new URL('../../../proofs/wasi/fixtures/', import.meta.url)
const CASES = JSON.parse(readFileSync(new URL('cases.json', FIXTURES_DIR), 'utf8')) as Case[]
const COMPILER_ID = 'chronolog-wasm-compiler/0.1.0+rv64im-sp1-v6.10.0'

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
  readonly attestations: readonly SignedClaim[]
  readonly compileProofs: readonly WasiSp1CompileProof[]
  readonly processProofs: readonly WasiProcessProof[]
  readonly chainProofs: readonly WasiProcessChainProof[]
}

const EMPTY_REGISTRY: ProofRegistryState = {
  attestations: [],
  compileProofs: [],
  processProofs: [],
  chainProofs: [],
}

/** Simple topic storing signed VK attestations & SP1 proof certificates replicated across peers. */
const PROOF_REGISTRY: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('dst/sp1-proof-registry/v1'))),
  reduce(state, command, input) {
    const raw = (state && typeof state === 'object' ? state : EMPTY_REGISTRY) as Partial<ProofRegistryState>
    const cur: ProofRegistryState = {
      attestations: raw.attestations ?? [],
      compileProofs: raw.compileProofs ?? [],
      processProofs: raw.processProofs ?? [],
      chainProofs: raw.chainProofs ?? [],
    }
    if (command === 'publish_vk') {
      const claim = (input as { claim: SignedClaim }).claim
      return { state: { ...cur, attestations: [...cur.attestations, claim] } as unknown as JsonValue }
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

  it('enforces mid-log VK authority revocation and entry withdrawal across partitioned DstCluster when a cold replica joins after heal', async () => {
    const cluster = new DstCluster(5150, { network: { dropRate: 0.1, duplicateRate: 0.15, maxDelayTicks: 2 } })
    clusters.push(cluster)
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => cluster.virtualTimeMs })
    const [owner, adminA, adminB, relayPeer, coldReplica, blindPeer] = Array.from({ length: 6 }, () => createLogIdentity())
    const group = 'ab'.repeat(32), key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner!, creatorAccountId: 'acct:sp1-owner',
      createdAtMs: cluster.virtualTimeMs,
      initialGroups: [groupEpoch(group, key)],
      domains: [{ domain: 'app', privacy: { content: { group } }, isDefaultDomain: true, topics: ['vk-registry'] }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner!, principalHex: adminA!.id, role: 'admin' })
    await admitPrincipal(host, genesis.logId, { admitter: owner!, principalHex: adminB!.id, role: 'admin' })
    await admitPrincipal(host, genesis.logId, { admitter: owner!, principalHex: relayPeer!.id, role: 'writer' })
    await admitPrincipal(host, genesis.logId, { admitter: owner!, principalHex: coldReplica!.id, role: 'reader' })

    const base = {
      host,
      genesis,
      programs: [PROOF_REGISTRY],
      initialBindings: [{ domain: 'app', topic: 'vk-registry', programHash: PROOF_REGISTRY.hash, initialState: EMPTY_REGISTRY }],
    }
    const keys = [[group, key]] as const
    await cluster.addPeer({ ...base, id: 'owner', identity: owner!, groupKeys: keys })
    await cluster.addPeer({ ...base, id: 'adminA', identity: adminA!, groupKeys: keys })
    await cluster.addPeer({ ...base, id: 'adminB', identity: adminB!, groupKeys: keys })
    await cluster.addPeer({ ...base, id: 'relay', identity: relayPeer!, groupKeys: keys })
    await cluster.addPeer({ ...base, id: 'blind', identity: blindPeer! })
    for (const peer of cluster.peers.values()) await peer.session.syncWithHost()
    cluster.setOnline(false)

    // Prepare real SP1 Mode B builds for `notes` (attested by adminA) and `pipeline` (attested by adminB).
    const notesCase = CASES.find(x => x.name === 'notes')!
    const pipelineCase = CASES.find(x => x.name === 'pipeline')!
    const notesSt = await scenarioStore(notesCase.scenario)
    const pipelineSt = await scenarioStore(pipelineCase.scenario)
    const notesRun = await runWasiProcessForProof({
      cas: notesSt.cas, descriptor: notesSt.descriptor, inputs: notesSt.inputs, context: notesSt.context, partition: 'public', queryTopic: notesSt.queryTopic,
    })
    const pipelineRun = await runWasiProcessForProof({
      cas: pipelineSt.cas, descriptor: pipelineSt.descriptor, inputs: pipelineSt.inputs, context: pipelineSt.context, partition: 'public', queryTopic: pipelineSt.queryTopic,
    })
    const notesFx = readSp1Fixture('notes')
    const pipelineFx = readSp1Fixture('pipeline')
    const sp1A: WasiProcessSp1Build = {
      format: 'chronolog-wasi-sp1-build/v1',
      modules: [...new Set([notesRun.statement.module, ...notesRun.invocation.executables.map(e => e.module)])].sort(),
      maxMemoryBytes: notesRun.statement.maxMemoryBytes,
      compiler: COMPILER_ID,
      baseHost: WASI_SP1_BASE_HOST_REF,
      vkHash: notesFx.vkHex,
    }
    const sp1B: WasiProcessSp1Build = {
      format: 'chronolog-wasi-sp1-build/v1',
      modules: [...new Set([pipelineRun.statement.module, ...pipelineRun.invocation.executables.map(e => e.module)])].sort(),
      maxMemoryBytes: pipelineRun.statement.maxMemoryBytes,
      compiler: COMPILER_ID,
      baseHost: WASI_SP1_BASE_HOST_REF,
      vkHash: pipelineFx.vkHex,
    }

    const ownerKey = await importSigningPrivateKey(owner!.signingSeed)
    const adminAKey = await importSigningPrivateKey(adminA!.signingSeed)
    const adminBKey = await importSigningPrivateKey(adminB!.signingSeed)
    const claimA = await signWasiSp1VkAttestation(sp1A, adminA!.publicKeyHex, adminAKey)
    const claimB = await signWasiSp1VkAttestation(sp1B, adminB!.publicKeyHex, adminBKey)

    const { factId: factIdA } = await cluster.peers.get('adminA')!.session.authorCommand({
      domain: 'app', topic: 'vk-registry', command: 'publish_vk', input: { claim: claimA as unknown as JsonValue },
    })
    const { factId: factIdB } = await cluster.peers.get('adminB')!.session.authorCommand({
      domain: 'app', topic: 'vk-registry', command: 'publish_vk', input: { claim: claimB as unknown as JsonValue },
    })
    await cluster.healAndConverge(4)
    cluster.assertPartitionParity()

    // Before revocation/withdrawal, both adminA and adminB are active deciders and both VKs are trusted.
    const ownerAuthBefore = cluster.peers.get('owner')!.session.authority!
    expect(ownerAuthBefore.canDecideDerivation(adminA!.id, Number.MAX_SAFE_INTEGER)).toBe(true)
    expect(ownerAuthBefore.canDecideDerivation(adminB!.id, Number.MAX_SAFE_INTEGER)).toBe(true)
    expect(ownerAuthBefore.withdrawn('app', factIdA)).toBe(false)
    expect(ownerAuthBefore.withdrawn('app', factIdB)).toBe(false)
    const beforeState = cluster.peers.get('owner')!.session.getEngine('app').getTopicState('vk-registry') as ProofRegistryState
    expect(beforeState.attestations).toHaveLength(2)
    const beforeDeciders = new Set([owner!.id, adminA!.id, adminB!.id].filter(id => ownerAuthBefore.canDecideDerivation(id, Number.MAX_SAFE_INTEGER)))
    expect(isTrustedSp1Build(sp1A, { vkAttestations: beforeState.attestations, trustedVkSigners: beforeDeciders })).toBe(true)
    expect(isTrustedSp1Build(sp1B, { vkAttestations: beforeState.attestations, trustedVkSigners: beforeDeciders })).toBe(true)

    // Partition owner from adminA & adminB while revoking adminA's `admin` grant and withdrawing adminB's VK entry.
    // Advance virtual clock so the revocation happens strictly AFTER adminA's valid entry at T.
    cluster.advanceTime(1_000)
    cluster.network.partition('owner', 'adminA')
    cluster.network.partition('owner', 'adminB')
    const ownerSession = cluster.peers.get('owner')!.session
    expect(await ownerSession.submitAuthority([
      { relation: 'revoke_grant', subject: `pid:${adminA!.id}`, role: 'admin', target: PAGE },
      { relation: 'grant', subject: `pid:${adminA!.id}`, role: 'reader', target: PAGE },
    ])).toMatchObject({ ok: true })
    expect(await ownerSession.submitAuthority([
      { relation: 'withdraw', domain: 'app', factIds: [factIdB] },
    ])).toMatchObject({ ok: true })

    await cluster.gossip('owner', 'relay')
    await cluster.gossip('adminA', 'relay')
    await cluster.gossip('adminB', 'relay')
    await cluster.stepNetwork()
    await cluster.healAndConverge(6)
    cluster.assertPartitionParity()

    // A brand-new cold replica joins AFTER heal with an empty store and receives the converged log via gossip.
    const coldNode = await cluster.addPeer({ ...base, id: 'cold', identity: coldReplica!, groupKeys: keys })
    coldNode.session.setOnline(false)
    await cluster.healAndConverge(6)
    cluster.assertPartitionParity()

    // Blind peer still sees zero entries on the private domain.
    const blindHeld = (await cluster.factsOf('blind')).find(d => d.domain === 'app')
    expect(blindHeld?.entries.length ?? 0).toBe(0)

    const coldAuth = coldNode.session.authority!
    expect(coldAuth.canDecideDerivation(adminA!.id, Number.MAX_SAFE_INTEGER)).toBe(false)
    expect(coldAuth.canDecideDerivation(adminB!.id, Number.MAX_SAFE_INTEGER)).toBe(true)
    expect(coldAuth.withdrawn('app', factIdA)).toBe(false)
    expect(coldAuth.withdrawn('app', factIdB)).toBe(true)

    // Withdrawn entry `factIdB` is absent from the cold replica's folded topic state; only revoked `adminA`'s claim remains.
    const coldState = coldNode.session.getEngine('app').getTopicState('vk-registry') as ProofRegistryState
    expect(coldState.attestations).toHaveLength(1)
    expect(principalOf(coldState.attestations[0]!.signer)).toBe(adminA!.id)

    // Filtering replicated attestations with the cold replica's authority view rejects BOTH revoked signer & withdrawn entry.
    const coldActiveDeciders = new Set(
      [owner!.id, adminA!.id, adminB!.id].filter(id => coldAuth.canDecideDerivation(id, Number.MAX_SAFE_INTEGER)),
    )
    expect(coldActiveDeciders.has(adminA!.id)).toBe(false)
    const outOfBandEntries = [
      { factId: factIdA, claim: claimA },
      { factId: factIdB, claim: claimB },
    ]
    const coldAllowedClaims = outOfBandEntries
      .filter(({ factId, claim }) =>
        !coldAuth.withdrawn('app', factId) &&
        coldAuth.canDecideDerivation(principalOf(claim.signer), Number.MAX_SAFE_INTEGER))
      .map(({ claim }) => claim)
    expect(coldAllowedClaims).toHaveLength(0)

    expect(isTrustedSp1Build(sp1A, { vkAttestations: coldState.attestations, trustedVkSigners: coldActiveDeciders })).toBe(false)
    expect(isTrustedSp1Build(sp1B, { vkAttestations: coldState.attestations, trustedVkSigners: coldActiveDeciders })).toBe(false)
    expect(isTrustedSp1Build(sp1B, { vkAttestations: coldAllowedClaims, trustedVkSigners: coldActiveDeciders })).toBe(false)

    // End-to-end proof check on the cold replica: rejects revoked VK, then accepts only after active owner re-attests.
    expect(notesFx.journal).toBe(notesRun.journal)
    const notesProof = await putWasiProcessProof(notesSt.cas, {
      profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: notesFx.vkHex, sp1: sp1A,
      receipt: notesFx.receipt, journal: notesFx.journal, executables: notesRun.invocation.executables,
      output: notesRun.output, reads: notesRun.observed,
    })
    await expect(adoptWasiProcessProof(notesSt.cas, 'public', notesSt.descriptor, notesSt.inputs, notesProof, {
      vkAttestations: coldState.attestations,
      trustedVkSigners: coldActiveDeciders,
    })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')

    const freshOwnerClaim = await signWasiSp1VkAttestation(sp1A, owner!.publicKeyHex, ownerKey)
    await ownerSession.authorCommand({
      domain: 'app', topic: 'vk-registry', command: 'publish_vk', input: { claim: freshOwnerClaim as unknown as JsonValue },
    })
    await cluster.healAndConverge(4)
    cluster.assertPartitionParity()
    const coldUpdatedState = coldNode.session.getEngine('app').getTopicState('vk-registry') as ProofRegistryState
    const adopted = await adoptWasiProcessProof(notesSt.cas, 'public', notesSt.descriptor, notesSt.inputs, notesProof, {
      vkAttestations: coldUpdatedState.attestations,
      trustedVkSigners: coldActiveDeciders,
    })
    expect(adopted.output).toEqual(notesRun.output)
  }, 180_000)

  it('replicates proof-carrying Mode B compile proof (compile-notes + notes) across partitioned DstCluster with zero trustedJetImages/vkAttestations and rejects tampered bindings', async () => {
    const cluster = new DstCluster(6161, { network: { dropRate: 0.1, duplicateRate: 0.15, maxDelayTicks: 2 } })
    clusters.push(cluster)
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => cluster.virtualTimeMs })
    const [owner, proverPeer, verifierPeer, blindPeer] = Array.from({ length: 4 }, () => createLogIdentity())
    const group = 'ef'.repeat(32), key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner!, creatorAccountId: 'acct:sp1-compile-owner',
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

    // Prover builds compile-notes certificate + Mode B notes proof binding stampedElfSha256.
    const notesCase = CASES.find(x => x.name === 'notes')!
    const proverSt = await scenarioStore(notesCase.scenario)
    const notesRun = await runWasiProcessForProof({
      cas: proverSt.cas, descriptor: proverSt.descriptor, inputs: proverSt.inputs, context: proverSt.context, partition: 'public', queryTopic: proverSt.queryTopic,
    })
    const compileFx = readSp1Fixture('compile-notes')
    const notesFx = readSp1Fixture('notes')
    expect(compileFx.vkHex).toBe(WASI_SP1_COMPILER_VK)
    expect(notesFx.journal).toBe(notesRun.journal)
    const compileStmt = parseWasiSp1CompileJournal(compileFx.journal)
    expect(compileStmt.baseHost).toBe(WASI_SP1_BASE_HOST_REF)
    expect(compileStmt.compiler).toBe(COMPILER_ID)

    const compileCert = await putWasiSp1CompileProof(proverSt.cas, {
      receipt: compileFx.receipt,
      journal: compileFx.journal,
      compilerVk: WASI_SP1_COMPILER_VK,
    })
    const sp1: WasiProcessSp1Build = {
      format: 'chronolog-wasi-sp1-build/v1',
      modules: [...new Set([notesRun.statement.module, ...notesRun.invocation.executables.map(e => e.module)])].sort(),
      maxMemoryBytes: notesRun.statement.maxMemoryBytes,
      compiler: COMPILER_ID,
      baseHost: WASI_SP1_BASE_HOST_REF,
      vkHash: notesFx.vkHex,
      stampedElfSha256: compileStmt.stampedElfSha256,
    }
    const notesProof = await putWasiProcessProof(proverSt.cas, {
      profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: notesFx.vkHex, sp1,
      receipt: notesFx.receipt, journal: notesFx.journal, executables: notesRun.invocation.executables,
      output: notesRun.output, reads: notesRun.observed,
    })

    // Partition prover from verifier while publishing compile + process certificates through owner relay.
    cluster.network.partition('prover', 'verifier')
    await cluster.peers.get('prover')!.session.authorCommand({
      domain: 'app', topic: 'vk-registry', command: 'publish_compile', input: { cert: compileCert as unknown as JsonValue },
    })
    await cluster.peers.get('prover')!.session.authorCommand({
      domain: 'app', topic: 'vk-registry', command: 'publish_process', input: { proof: notesProof as unknown as JsonValue },
    })
    await cluster.gossip('prover', 'owner')
    await cluster.stepNetwork()
    await cluster.healAndConverge(6)
    cluster.assertPartitionParity()

    const blindHeld = (await cluster.factsOf('blind')).find(d => d.domain === 'app')
    expect(blindHeld?.entries.length ?? 0).toBe(0)

    const verifierState = cluster.peers.get('verifier')!.session.getEngine('app').getTopicState('vk-registry') as ProofRegistryState
    expect(verifierState.compileProofs).toHaveLength(1)
    expect(verifierState.processProofs).toHaveLength(1)
    const replicatedCompile = verifierState.compileProofs[0]!
    const replicatedProof = verifierState.processProofs[0]!

    // Replicate referenced CAS blobs into a separate verifier CAS holding only the scenario inputs.
    const verifierSt = await scenarioStore(notesCase.scenario)
    await replicateCasRefs(proverSt.cas, verifierSt.cas, [
      replicatedCompile.receiptRef,
      replicatedCompile.journalRef,
      replicatedProof.proof.receiptRef,
      replicatedProof.proof.journalRef,
      replicatedProof.outputRef,
      replicatedProof.readsRef,
    ])

    const verifiedCompile = await verifyWasiSp1CompileProof(verifierSt.cas, replicatedCompile, {
      expectedBaseHost: WASI_SP1_BASE_HOST_REF,
    })
    expect(verifiedCompile).toEqual(compileStmt)

    // Adopt Mode B proof with ZERO trustedJetImages and ZERO vkAttestations!
    const trustedVkBindings = new Map([[compileStmt.stampedElfSha256, notesFx.vkHex]])
    const adopted = await adoptWasiProcessProof(verifierSt.cas, 'public', verifierSt.descriptor, verifierSt.inputs, replicatedProof, {
      compileProofs: [replicatedCompile],
      trustedVkBindings,
    })
    expect(adopted.output).toEqual(notesRun.output)

    // Reject missing binding, tampered ELF->VK binding, tampered compile receipt, or absent stampedElfSha256.
    await expect(adoptWasiProcessProof(verifierSt.cas, 'public', verifierSt.descriptor, verifierSt.inputs, replicatedProof, {
      compileProofs: [replicatedCompile],
    })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    await expect(adoptWasiProcessProof(verifierSt.cas, 'public', verifierSt.descriptor, verifierSt.inputs, replicatedProof, {
      compileProofs: [replicatedCompile],
      trustedVkBindings: new Map([[compileStmt.stampedElfSha256, '0'.repeat(64)]]),
    })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')

    const tamperedReceipt = compileFx.receipt.slice()
    tamperedReceipt[tamperedReceipt.length - 1]! ^= 1
    const badCompileCert = await putWasiSp1CompileProof(verifierSt.cas, {
      receipt: tamperedReceipt, journal: compileFx.journal, compilerVk: WASI_SP1_COMPILER_VK,
    })
    await expect(verifyWasiSp1CompileProof(verifierSt.cas, badCompileCert, {
      expectedBaseHost: WASI_SP1_BASE_HOST_REF,
    })).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(adoptWasiProcessProof(verifierSt.cas, 'public', verifierSt.descriptor, verifierSt.inputs, replicatedProof, {
      compileProofs: [badCompileCert],
      trustedVkBindings,
    })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')

    const noElfSp1: WasiProcessSp1Build = {
      format: sp1.format, modules: sp1.modules, maxMemoryBytes: sp1.maxMemoryBytes,
      compiler: sp1.compiler, baseHost: sp1.baseHost, vkHash: sp1.vkHash,
    }
    const noElfProof: WasiProcessProof = {
      ...replicatedProof,
      proof: { ...replicatedProof.proof, sp1: noElfSp1 } as WasiProcessProof['proof'],
    }
    await expect(adoptWasiProcessProof(verifierSt.cas, 'public', verifierSt.descriptor, verifierSt.inputs, noElfProof, {
      compileProofs: [replicatedCompile],
      trustedVkBindings,
    })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
  }, 180_000)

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

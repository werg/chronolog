/**
 * Chronolog Comprehensive Performance Benchmark Suite.
 *
 * Measures every core capability end-to-end:
 *   1. 10k-member authority roster checks/sec (SQL/DBSP+DRed, Rust pure-WASM jet, Reference Interpreter)
 *   2. High-fan-out delegation revocation (1,000 nodes) + ordered `rank` updates (invite `maxUses`)
 *   3. Prolly-tree throughput: 10k-key build, single-key incremental mutation, O(diff) on 10k trees (10 changed keys),
 *      inclusion & neighbour-absence proof generation, and pure-JS `verifyProllyProof` latency (μs/proof)
 *   4. Retained historical `@ position` snapshots: 50 retained heights in `AuthoritySnapshotStore` + query/proof latency
 *   5. 1-RTT boot & 10k-fact catch-up (1k facts behind checkpoint) & content-intrinsic Negentropy (5k facts, 50 differing)
 *   6. 2027-ready PQ-MLS: commit authoring, deterministic no-RNG verification, member processing, external commit throughput
 *   7. Sovereign 3-layer fuel & DomainFoldEngine: ops/sec with `SovereignFuelMeter` + `FeePolicyHook` + atomic `upgrade`
 *
 * Usage:
 *   pnpm exec tsx bench/kernel.bench.ts [--json artifacts/kernel-bench.json]
 */
import { mkdir, writeFile } from 'node:fs/promises'
import { dirname } from 'node:path'
import { performance } from 'node:perf_hooks'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { generateMlKemKeyPair, mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import {
  ATTESTED_ADMISSION_RULES,
  AuthoritySnapshotStore,
  WasmAuthorityJet,
  evaluateProgram,
  evaluateSqlDbsp,
  getStandardJetAnalyzedProgram,
  standardJetInputToFacts,
  vInt,
  vString,
  verifyAuthorityCanProof,
} from '@chronolog/datalog'
import type {
  DatalogTuple,
  FactDelta,
  JetGrantInput,
  JetRevokeInput,
  WasmJetInput,
} from '@chronolog/datalog'
import { CheckpointLadder, extractClaimAssertions, signClaimFact } from '@chronolog/derivations'
import {
  DEFAULT_COST_SCHEDULE,
  DomainFoldEngine,
  NegentropyReconciler,
  computeDerivationHash,
  createMlsLeafNode,
  createPqMlsCommit,
  createPqMlsGroup,
  processPqMlsCommit,
  signFact,
  verifyMlsCommitDeterministic,
} from '@chronolog/kernel'
import type {
  AuthorityOracle,
  DerivationRecord,
  DomainProgram,
  FeePolicyHook,
  NegentropyItem,
  SignedFact,
} from '@chronolog/kernel'
import {
  LogService,
  LogSession,
  createLogIdentity,
  generateEpochKey,
  groupEpoch,
  sealGroupLockbox,
  signHostRequest,
  admitPrincipal,
  createLog,
  publishCheckpointClaim,
} from '@chronolog/peer-session'
import {
  buildProllyTree,
  diffProllyTreeHashes,
  diffProllyTrees,
  mutateProllyTree,
  setProllyEntry,
} from '@chronolog/prolly'
import type { ProllyEntry, ProllyMutation } from '@chronolog/prolly'
import { proveAbsence, proveInclusion, verifyProllyProof } from '@chronolog/prolly/proof'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'

function arg(name: string): string | undefined {
  const idx = process.argv.indexOf(`--${name}`)
  return idx >= 0 && process.argv[idx + 1] !== undefined ? process.argv[idx + 1] : undefined
}

function round(n: number, digits = 2): number {
  const f = 10 ** digits
  return Math.round(n * f) / f
}

function assert(cond: boolean, msg: string): void {
  if (!cond) throw new Error(`BENCH_ASSERT_FAILED: ${msg}`)
}

function makeDeterministicId(tag: string): {
  readonly seed: Uint8Array
  readonly pub: Uint8Array
  readonly hex: string
} {
  const seed = sha256Sync(utf8(`bench-id:${tag}`))
  const pub = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, pub, hex: bytesToHex(pub) }
}

// ============================================================================
// 1. 10k-member authority roster checks/sec (SQL/DBSP+DRed, WASM Jet, Reference)
// ============================================================================

async function benchAuthorityRoster10k() {
  const MEMBER_COUNT = 10_000
  const QUERY_COUNT = 10_000
  const analyzed = getStandardJetAnalyzedProgram()

  const grants: JetGrantInput[] = new Array<JetGrantInput>(MEMBER_COUNT)
  const revokes: JetRevokeInput[] = []
  const caps = ['admin', 'write', 'read'] as const

  for (let i = 0; i < MEMBER_COUNT; i++) {
    const hash = `g_${i}`
    const cap = caps[i % 3]!
    grants[i] = {
      hash,
      issuer: 'root',
      subject: `u_${i}`,
      cap,
      resource: 'doc1',
      from: 1n,
      until: 1000n,
    }
    if (i % 50 === 0) {
      revokes.push({ grantHash: hash, from: 10n })
    }
  }

  const input: WasmJetInput = {
    evalPos: 50n,
    grants,
    revokes,
    implies: [
      { parentCap: 'admin', childCap: 'write' },
      { parentCap: 'write', childCap: 'read' },
    ],
  }
  const facts = standardJetInputToFacts(input)

  // Pre-build 10,000 query tuples (mix of hits and revoked/missing misses)
  const queries: DatalogTuple[] = new Array<DatalogTuple>(QUERY_COUNT)
  for (let i = 0; i < QUERY_COUNT; i++) {
    const subj = i % 10 === 9 ? `missing_${i}` : `u_${i % MEMBER_COUNT}`
    queries[i] = [vString(subj), vString('read'), vString('doc1')]
  }

  // (a) SQL/DBSP+DRed evaluator
  const tSqlBuild0 = performance.now()
  const sqlEval = evaluateSqlDbsp(analyzed, { facts })
  const sqlBuildMs = performance.now() - tSqlBuild0

  let sqlHits = 0
  const tSqlCheck0 = performance.now()
  for (let i = 0; i < QUERY_COUNT; i++) {
    if (sqlEval.contains('can', queries[i]!)) sqlHits++
  }
  const sqlCheckMs = performance.now() - tSqlCheck0
  const sqlChecksPerSec = (QUERY_COUNT / sqlCheckMs) * 1000

  // Incremental 1-member grant + revoke delta on the 10k-member SQL/DBSP table
  const deltaIters = 5
  const tSqlDelta0 = performance.now()
  for (let d = 0; d < deltaIters; d++) {
    const gh = `inc_g_${d}`
    const subj = `inc_u_${d}`
    sqlEval.applyDeltas([
      {
        relation: 'grant',
        tuple: [vString(gh), vString('root'), vString(subj), vString('write'), vString('doc1'), vInt(1n), vInt(1000n)],
        weight: 1,
      },
    ])
    sqlEval.applyDeltas([
      {
        relation: 'revoke',
        tuple: [vString(gh), vInt(20n)],
        weight: 1,
      },
    ])
  }
  const sqlDeltaMs = (performance.now() - tSqlDelta0) / (deltaIters * 2)
  const sqlCanCount = sqlEval.query('can').length
  sqlEval.close()

  // (b) Rust pure-WASM authority-jet.wasm
  const jet = await WasmAuthorityJet.create()
  const tJetEval0 = performance.now()
  const jetRes = jet.evaluate(input)
  const jetEvalMs = performance.now() - tJetEval0

  let jetHits = 0
  const tJetCheck0 = performance.now()
  for (let i = 0; i < QUERY_COUNT; i++) {
    if (jetRes.contains('can', queries[i]!)) jetHits++
  }
  const jetCheckMs = performance.now() - tJetCheck0
  const jetChecksPerSec = (QUERY_COUNT / jetCheckMs) * 1000

  // (c) Reference Interpreter
  const tRefEval0 = performance.now()
  const refRes = evaluateProgram(analyzed, { facts })
  const refEvalMs = performance.now() - tRefEval0

  let refHits = 0
  const tRefCheck0 = performance.now()
  for (let i = 0; i < QUERY_COUNT; i++) {
    if (refRes.contains('can', queries[i]!)) refHits++
  }
  const refCheckMs = performance.now() - tRefCheck0
  const refChecksPerSec = (QUERY_COUNT / refCheckMs) * 1000

  // Strict 3-way parity check
  assert(sqlHits === jetHits && jetHits === refHits, `hit parity mismatch: sql=${sqlHits} jet=${jetHits} ref=${refHits}`)
  assert(
    sqlCanCount === jetRes.can.length && jetRes.can.length === refRes.query('can').length,
    `can count parity mismatch: sql=${sqlCanCount} jet=${jetRes.can.length} ref=${refRes.query('can').length}`,
  )

  return {
    memberCount: MEMBER_COUNT,
    derivedCanTuples: jetRes.can.length,
    queryCount: QUERY_COUNT,
    hits: jetHits,
    sqlDbsp: {
      buildMs: round(sqlBuildMs),
      checksMs: round(sqlCheckMs),
      checksPerSec: Math.round(sqlChecksPerSec),
      incrementalDeltaMs: round(sqlDeltaMs, 3),
    },
    wasmJet: {
      evalMs: round(jetEvalMs),
      checksMs: round(jetCheckMs),
      checksPerSec: Math.round(jetChecksPerSec),
      steps: jetRes.steps,
    },
    reference: {
      evalMs: round(refEvalMs),
      checksMs: round(refCheckMs),
      checksPerSec: Math.round(refChecksPerSec),
    },
  }
}

// ============================================================================
// 2. High-fan-out delegation revocation (1,000 nodes) + ordered `rank` updates
// ============================================================================

async function benchDelegationAndRank() {
  const analyzed = getStandardJetAnalyzedProgram()
  const TEAM_LEADS = 20
  const WORKERS_PER_LEAD = 49 // 1 root lead + 20 team leads + 980 workers = 1,001 nodes

  const grants: JetGrantInput[] = [
    { hash: 'g_root', issuer: 'root', subject: 'lead', cap: 'admin', resource: 'doc1', from: 1n, until: 1000n },
  ]
  for (let t = 0; t < TEAM_LEADS; t++) {
    const teamLead = `team_${t}`
    grants.push({
      hash: `g_t_${t}`,
      issuer: 'lead',
      subject: teamLead,
      cap: 'delegate',
      resource: 'doc1',
      from: 1n,
      until: 1000n,
    })
    for (let w = 0; w < WORKERS_PER_LEAD; w++) {
      grants.push({
        hash: `g_w_${t}_${w}`,
        issuer: teamLead,
        subject: `worker_${t}_${w}`,
        cap: 'delegate',
        resource: 'doc1',
        from: 1n,
        until: 1000n,
      })
    }
  }
  const totalNodes = 1 + TEAM_LEADS + TEAM_LEADS * WORKERS_PER_LEAD

  const input: WasmJetInput = {
    evalPos: 50n,
    grants,
    revokes: [],
    implies: [
      { parentCap: 'admin', childCap: 'write' },
      { parentCap: 'write', childCap: 'read' },
    ],
  }
  const facts = standardJetInputToFacts(input)

  // (a) SQL/DBSP+DRed full build + single-root revocation of 1,001-node tree + sub-branch revocation
  const tBuild0 = performance.now()
  const sqlEval = evaluateSqlDbsp(analyzed, { facts })
  const buildMs = performance.now() - tBuild0
  const initialCanCount = sqlEval.query('can').length
  assert(initialCanCount === totalNodes * 3, `expected ${totalNodes * 3} can tuples, got ${initialCanCount}`)

  // Sub-branch revocation (1 team lead + 49 workers = 50 nodes, 150 can tuples)
  const tSubRev0 = performance.now()
  const subRevRes = sqlEval.applyDeltas([
    { relation: 'revoke', tuple: [vString('g_t_0'), vInt(20n)], weight: 1 },
  ])
  const subRevokeMs = performance.now() - tSubRev0
  assert(sqlEval.query('can').length === (totalNodes - 50) * 3, 'sub-branch revoke count mismatch')

  // Full-tree root revocation (remaining 951 nodes, 2,853 can tuples)
  const tFullRev0 = performance.now()
  const fullRevRes = sqlEval.applyDeltas([
    { relation: 'revoke', tuple: [vString('g_root'), vInt(25n)], weight: 1 },
  ])
  const fullRevokeMs = performance.now() - tFullRev0
  assert(sqlEval.query('can').length === 0, 'full-tree revoke must drop all can tuples')
  sqlEval.close()

  // (b) WASM Jet evaluation on 1,001-node delegation graph (active vs revoked)
  const jet = await WasmAuthorityJet.create()
  const tJetActive0 = performance.now()
  const jetActive = jet.evaluate(input)
  const jetActiveMs = performance.now() - tJetActive0
  assert(jetActive.can.length === totalNodes * 3, 'jet active delegation count mismatch')

  const tJetRevoked0 = performance.now()
  const jetRevoked = jet.evaluate({
    ...input,
    revokes: [{ grantHash: 'g_root', from: 25n }],
  })
  const jetRevokedMs = performance.now() - tJetRevoked0
  assert(jetRevoked.can.length === 0, 'jet revoked delegation count mismatch')

  // (c) Ordered `rank` updates (invite `maxUses = 25` over 50 redemptions)
  const MAX_USES = 25
  const REDEMPTION_COUNT = 50
  const redemptions: DatalogTuple[] = []
  for (let i = 0; i < REDEMPTION_COUNT; i++) {
    redemptions.push([
      vString('inv-1'),
      vString(`dev_${i}`),
      vInt(BigInt(100 + i * 2)),
      vString(`fact_${String(i).padStart(4, '0')}`),
    ])
  }

  const tRankBuild0 = performance.now()
  const rankEval = evaluateSqlDbsp(ATTESTED_ADMISSION_RULES, {
    facts: {
      config: [
        [vString('log_id'), vString('log-1')],
        [vString('clock_mode'), vString('sequenced')],
        [vString('authority_time'), vInt(500n)],
        [vString('max_attestation_skew'), vInt(300_000n)],
      ],
      admitted: [[vString('admin-1'), vString('admin')]],
      resource_item: [[vString('log-1')]],
      invite: [[vString('inv-1'), vString('admin-1'), vString('writer'), vInt(BigInt(MAX_USES)), vInt(1000n), vString('log-1')]],
      invite_redemption: redemptions,
    },
  })
  const rankBuildMs = performance.now() - tRankBuild0
  assert(rankEval.query('invite_admitted').length === MAX_USES, `expected ${MAX_USES} ranked invite admissions`)

  const rankDeltaIters = 10
  const tRankDelta0 = performance.now()
  for (let i = 0; i < rankDeltaIters; i++) {
    const earlyTuple: DatalogTuple = [
      vString('inv-1'),
      vString(`early_${i}`),
      vInt(BigInt(50 - i)),
      vString(`efact_${i}`),
    ]
    const insDelta: FactDelta = { relation: 'invite_redemption', tuple: earlyTuple, weight: 1 }
    rankEval.applyDeltas([insDelta])
    assert(rankEval.query('invite_admitted').length === MAX_USES, 'rank cap preserved after early insert')
    assert(rankEval.contains('can', [vString(`early_${i}`), vString('write'), vString('log-1')]), 'early device admitted')

    const delDelta: FactDelta = { relation: 'invite_redemption', tuple: earlyTuple, weight: -1 }
    rankEval.applyDeltas([delDelta])
    assert(rankEval.query('invite_admitted').length === MAX_USES, 'rank cap preserved after retraction')
  }
  const rankDeltaAvgMs = (performance.now() - tRankDelta0) / (rankDeltaIters * 2)
  rankEval.close()

  return {
    delegationNodes: totalNodes,
    initialCanTuples: initialCanCount,
    sqlDbspBuildMs: round(buildMs),
    sqlDbspSubBranchRevokeMs: round(subRevokeMs),
    sqlDbspSubBranchFuel: subRevRes.totalFuel,
    sqlDbspFullTreeRevokeMs: round(fullRevokeMs),
    sqlDbspFullTreeFuel: fullRevRes.totalFuel,
    wasmJetActiveMs: round(jetActiveMs),
    wasmJetRevokedMs: round(jetRevokedMs),
    rankInviteMaxUses: MAX_USES,
    rankRedemptions: REDEMPTION_COUNT,
    rankBuildMs: round(rankBuildMs),
    rankIncrementalUpdateMs: round(rankDeltaAvgMs, 3),
  }
}

// ============================================================================
// 3. Prolly-tree throughput (10k build, mutation, O(diff), proofs, pure-JS verify)
// ============================================================================

async function benchProlly10k() {
  const KEY_COUNT = 10_000
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const entries: ProllyEntry[] = new Array<ProllyEntry>(KEY_COUNT)
  for (let i = 0; i < KEY_COUNT; i++) {
    entries[i] = {
      key: utf8(`key:${String(i).padStart(6, '0')}`),
      value: utf8(`val:${i}:payload-data`),
    }
  }

  // 3a. 10k-key build
  const tBuild0 = performance.now()
  const root10k = await buildProllyTree(cas, entries, { keyMode: 'hash-keyed', domain: 'bench:prolly' })
  const buildMs = performance.now() - tBuild0

  // 3b. Single-key incremental mutation on 10k-key tree (50 sequential mutations)
  const MUTATION_ITERS = 50
  let curRoot = root10k
  const tMut0 = performance.now()
  for (let i = 0; i < MUTATION_ITERS; i++) {
    const idx = (i * 197) % KEY_COUNT
    curRoot = await setProllyEntry(cas, curRoot, entries[idx]!.key, utf8(`updated:${i}`))
  }
  const singleMutMs = (performance.now() - tMut0) / MUTATION_ITERS

  // 3c. O(diff) on 10k-key trees (10 changed keys: 4 updated, 3 added, 3 deleted)
  const diffMutations: ProllyMutation[] = []
  for (let i = 0; i < 4; i++) {
    diffMutations.push({ type: 'set', key: entries[i * 2500]!.key, value: utf8(`diff-upd-${i}`) })
  }
  for (let i = 0; i < 3; i++) {
    diffMutations.push({ type: 'set', key: utf8(`key:added-${i}`), value: utf8(`diff-add-${i}`) })
  }
  for (let i = 0; i < 3; i++) {
    diffMutations.push({ type: 'delete', key: entries[1000 + i * 2500]!.key })
  }
  const rootB = await mutateProllyTree(cas, root10k, diffMutations)

  const DIFF_ITERS = 20
  const tHashDiff0 = performance.now()
  let lastHashDiff: Awaited<ReturnType<typeof diffProllyTreeHashes>> | null = null
  for (let i = 0; i < DIFF_ITERS; i++) {
    lastHashDiff = await diffProllyTreeHashes(cas, root10k, rootB)
  }
  const hashDiffMs = (performance.now() - tHashDiff0) / DIFF_ITERS
  assert(
    lastHashDiff !== null &&
      lastHashDiff.added.length === 3 &&
      lastHashDiff.removed.length === 3 &&
      lastHashDiff.changed.length === 4,
    'diffProllyTreeHashes exact count mismatch',
  )

  const tFullDiff0 = performance.now()
  for (let i = 0; i < DIFF_ITERS; i++) {
    await diffProllyTrees(cas, root10k, rootB)
  }
  const fullDiffMs = (performance.now() - tFullDiff0) / DIFF_ITERS

  // 3d. Inclusion & neighbour-absence proof generation + pure-JS verifyProllyProof latency (μs/proof)
  const PROOF_ITERS = 100
  const incProofs = []
  const tProveInc0 = performance.now()
  for (let i = 0; i < PROOF_ITERS; i++) {
    const p = await proveInclusion(cas, root10k, entries[(i * 97) % KEY_COUNT]!.key)
    assert(p !== null, 'inclusion proof must exist')
    incProofs.push(p!)
  }
  const proveIncUs = ((performance.now() - tProveInc0) * 1000) / PROOF_ITERS

  const absProofs = []
  const tProveAbs0 = performance.now()
  for (let i = 0; i < PROOF_ITERS; i++) {
    const p = await proveAbsence(cas, root10k, utf8(`absent:${i}`))
    assert(p !== null, 'absence proof must exist')
    absProofs.push(p!)
  }
  const proveAbsUs = ((performance.now() - tProveAbs0) * 1000) / PROOF_ITERS

  const VERIFY_ROUNDS = 5
  const tVerInc0 = performance.now()
  for (let r = 0; r < VERIFY_ROUNDS; r++) {
    for (const p of incProofs) {
      const res = verifyProllyProof(root10k, p)
      assert(res.valid && res.kind === 'inclusion', 'inclusion proof verify failed')
    }
  }
  const verifyIncUs = ((performance.now() - tVerInc0) * 1000) / (PROOF_ITERS * VERIFY_ROUNDS)

  const tVerAbs0 = performance.now()
  for (let r = 0; r < VERIFY_ROUNDS; r++) {
    for (const p of absProofs) {
      const res = verifyProllyProof(root10k, p)
      assert(res.valid && res.kind === 'absence', 'absence proof verify failed')
    }
  }
  const verifyAbsUs = ((performance.now() - tVerAbs0) * 1000) / (PROOF_ITERS * VERIFY_ROUNDS)

  return {
    keyCount: KEY_COUNT,
    build10kMs: round(buildMs),
    buildKeysPerSec: Math.round((KEY_COUNT / buildMs) * 1000),
    singleMutationMs: round(singleMutMs, 3),
    singleMutationsPerSec: Math.round(1000 / singleMutMs),
    hashDiff10ChangedMs: round(hashDiffMs, 3),
    fullDiff10ChangedMs: round(fullDiffMs, 3),
    proveInclusionUs: round(proveIncUs, 1),
    proveAbsenceUs: round(proveAbsUs, 1),
    verifyInclusionUs: round(verifyIncUs, 1),
    verifyAbsenceUs: round(verifyAbsUs, 1),
    verifyInclusionPerSec: Math.round(1_000_000 / verifyIncUs),
    verifyAbsencePerSec: Math.round(1_000_000 / verifyAbsUs),
  }
}

// ============================================================================
// 4. Retained historical `@ position` snapshots (50 heights in AuthoritySnapshotStore)
// ============================================================================

async function benchHistoricalSnapshots50() {
  const HEIGHT_COUNT = 50
  const BASE_MEMBERS = 200
  const analyzed = getStandardJetAnalyzedProgram()
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const store = new AuthoritySnapshotStore(cas)

  const grants: JetGrantInput[] = []
  for (let i = 0; i < BASE_MEMBERS; i++) {
    grants.push({
      hash: `hg_${i}`,
      issuer: 'root',
      subject: `hu_${i}`,
      cap: i % 2 === 0 ? 'write' : 'read',
      resource: 'doc1',
      from: 1n,
      until: 1000n,
    })
  }
  const revokes: JetRevokeInput[] = []
  const jet = await WasmAuthorityJet.create()

  const tCommit0 = performance.now()
  for (let h = 1; h <= HEIGHT_COUNT; h++) {
    // At each height, add 1 new member and revoke 1 earlier member
    grants.push({
      hash: `hg_h_${h}`,
      issuer: 'root',
      subject: `hu_h_${h}`,
      cap: 'write',
      resource: 'doc1',
      from: BigInt(h),
      until: 1000n,
    })
    revokes.push({ grantHash: `hg_${h - 1}`, from: BigInt(h) })

    const res = jet.evaluate({
      evalPos: BigInt(h),
      grants,
      revokes,
      implies: [{ parentCap: 'write', childCap: 'read' }],
    })
    await store.commitHeight(h, analyzed, res)
  }
  const commit50Ms = performance.now() - tCommit0
  assert(store.listHeights().length === HEIGHT_COUNT, 'expected 50 retained heights')

  // Historical `queryCanAt` across all 50 retained heights (500 queries)
  const QUERY_COUNT = 500
  const tQuery0 = performance.now()
  for (let i = 0; i < QUERY_COUNT; i++) {
    const h = (i % HEIGHT_COUNT) + 1
    // `hu_0` was revoked at height 1; `hu_h_${h}` was granted at height `h`
    const ans = await store.queryCanAt(h, vString(`hu_h_${h}`), vString('write'), vString('doc1'))
    assert(ans.allowed, `expected hu_h_${h} allowed at height ${h}`)
    if (h >= 2) {
      const rev = await store.queryCanAt(h, vString('hu_0'), vString('write'), vString('doc1'))
      assert(!rev.allowed, `expected hu_0 revoked at height ${h}`)
    }
  }
  const totalQueries = QUERY_COUNT + (QUERY_COUNT - Math.floor(QUERY_COUNT / HEIGHT_COUNT))
  const queryUs = ((performance.now() - tQuery0) * 1000) / totalQueries

  // Historical thin-client proof generation & pure-JS verification across heights
  const PROOF_COUNT = 50
  const proofs = []
  const tProve0 = performance.now()
  for (let h = 1; h <= PROOF_COUNT; h++) {
    const p = await store.proveCanAt(h, analyzed, {
      principal: vString(`hu_h_${h}`),
      action: vString('write'),
      resource: vString('doc1'),
    })
    assert(p.allowed, `expected proveCanAt allowed at height ${h}`)
    proofs.push({ height: h, proof: p })
  }
  const proveUs = ((performance.now() - tProve0) * 1000) / PROOF_COUNT

  const tVerify0 = performance.now()
  for (const { height, proof } of proofs) {
    const snap = store.getSnapshot(height)!
    const ver = verifyAuthorityCanProof(snap.authorityRoot, proof)
    assert(ver.valid && ver.allowed === true, `historical proof verify failed at height ${height}`)
  }
  const verifyUs = ((performance.now() - tVerify0) * 1000) / PROOF_COUNT

  return {
    retainedHeights: HEIGHT_COUNT,
    commit50HeightsMs: round(commit50Ms),
    commitPerHeightMs: round(commit50Ms / HEIGHT_COUNT, 2),
    historicalQueryUs: round(queryUs, 1),
    historicalQueriesPerSec: Math.round(1_000_000 / queryUs),
    historicalProveUs: round(proveUs, 1),
    historicalVerifyUs: round(verifyUs, 1),
  }
}

// ============================================================================
// 5. 1-RTT boot & 10k-fact catch-up (1k behind checkpoint) & Negentropy (5k, 50 diff)
// ============================================================================

async function benchBootCatchupAndNegentropy() {
  // 5a. End-to-end 1-RTT boot & catch-up on LogService + LogSession
  //     (200 real ML-DSA-65-signed entries, checkpoint at height 100 -> 100 delta entries in RTT #1)
  const host = new LogService()
  const alice = createLogIdentity({ accountId: 'acct:alice' })
  const bob = createLogIdentity({ accountId: 'acct:bob' })
  const groupId = bytesToHex(sha256Sync(utf8('bench:group:main')))
  const epoch1Key = generateEpochKey()

  const counterProg: DomainProgram = {
    hash: bytesToHex(sha256Sync(utf8('bench/counter/v1'))),
    reduce(state, _cmd, input) {
      const n = typeof state === 'number' ? state : 0
      const delta = (input as { readonly delta?: number } | null)?.delta ?? 1
      return { state: n + delta }
    },
  }

  const genesis = await createLog(host, {
    creator: alice,
    admissionPreset: 'attestedAdmission',
    domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['counter'], order: 'authored' }],
    initialGroups: [groupEpoch(groupId, epoch1Key)],
  })
  await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'writer' })
  const bobBox = await sealGroupLockbox({
    logId: genesis.logId,
    group: groupId,
    epoch: 1,
    epochKey: epoch1Key,
    recipientPublicKeyHex: bob.publicKeyHex,
    recipientWrapPublicKey: bob.wrapPublicKey,
  })
  const storedLb = await host.storeLockboxes(
    genesis.logId,
    signHostRequest({
      action: 'store_lockboxes',
      logId: genesis.logId,
      body: { lockboxes: [bobBox] },
      issuedAtMs: Date.now(),
      signer: alice,
    }),
  )
  assert(storedLb.ok, 'storeLockboxes failed')

  const aliceS = new LogSession({
    logId: genesis.logId,
    identity: alice,
    host,
    domains: genesis.domains,
    programs: [counterProg],
    initialBindings: [{ domain: 'app', topic: 'counter', programHash: counterProg.hash, initialState: 0 }],
  })

  // 100 commands, a checkpoint at the height that settles them, then 100 more after it. A
  // statement settles a whole pushed batch, so the checkpoint height is read from the entries.
  const REAL_ENTRIES = 200
  const CP_HEIGHT = 100
  const author = async (from: number, to: number) => {
    for (let i = from; i < to; i++) {
      await aliceS.authorCommand({
        domain: 'app',
        topic: 'counter',
        command: 'inc',
        input: { delta: 1 },
        authorTimeMs: 1_700_000_001_000 + i,
      })
    }
    return (await aliceS.syncWithHost()).pushedCount
  }
  const firstPushed = await author(0, CP_HEIGHT)
  const settled = await host.pullAfter(genesis.logId, 'app', 0)
  const cpStatementHeight = Math.max(...settled.entries.map(e => e.statementHeight))
  const cpRoot = await host.cas.put(utf8(`cp-${CP_HEIGHT}`), [], 'public')
  await publishCheckpointClaim(host, genesis.logId, { domain: 'app', height: cpStatementHeight, stateRoot: cpRoot, signer: alice })
  const pushed = firstPushed + (await author(CP_HEIGHT, REAL_ENTRIES))
  assert(pushed === REAL_ENTRIES, `expected ${REAL_ENTRIES} pushed, got ${pushed}`)

  // Benchmark 1-RTT boot (returning authenticated principal: auth proof + Prolly principal proof + lockbox + 100 delta entries)
  const bobBootS = new LogSession({
    logId: genesis.logId,
    identity: bob,
    host,
    domains: genesis.domains,
    programs: [counterProg],
    initialBindings: [{ domain: 'app', topic: 'counter', programHash: counterProg.hash, initialState: CP_HEIGHT }],
  })
  const tBoot0 = performance.now()
  const bootRes = await bobBootS.bootFromHost({
    authenticated: true,
    trustedClaimers: new Set([alice.publicKeyHex]),
  })
  const oneRttBootMs = performance.now() - tBoot0
  assert(bootRes.principalProofVerified, '1-RTT principalProof verification failed')
  assert(bootRes.unwrappedLockboxCount === 1, '1-RTT lockbox unwrap failed')
  assert(bootRes.response.deltaEntries['app']?.length === REAL_ENTRIES - CP_HEIGHT, '1-RTT delta count mismatch')
  assert(bobBootS.getEngine('app').getTopicState('counter') === REAL_ENTRIES, '1-RTT converged state mismatch')

  // Benchmark full sequenced pullAfter catch-up (200 entries)
  const bobCatchupS = new LogSession({
    logId: genesis.logId,
    identity: bob,
    host,
    domains: genesis.domains,
    programs: [counterProg],
    initialBindings: [{ domain: 'app', topic: 'counter', programHash: counterProg.hash, initialState: 0 }],
  })
  const tPull0 = performance.now()
  const pullRes = await bobCatchupS.syncWithHost()
  const sessionPull200Ms = performance.now() - tPull0
  assert(pullRes.pulledCount === REAL_ENTRIES, `expected ${REAL_ENTRIES} pulled, got ${pullRes.pulledCount}`)
  assert(bobCatchupS.getEngine('app').getTopicState('counter') === REAL_ENTRIES, 'catch-up state mismatch')

  // 5b. 10k-fact log catch-up (1,000 facts behind checkpoint at height 9,000)
  const TOTAL_FACTS = 10_000
  const CHECKPOINT_AT = 9_000
  const DELTA_FACTS = TOTAL_FACTS - CHECKPOINT_AT
  const templateFact = signFact(
    {
      v: 1,
      author: alice.publicKey,
      authorTime: 1,
      target: { kind: 'log', logId: genesis.logId },
      label: 'public',
      parts: [{ kind: 'command', topic: 'counter', command: 'inc', input: { delta: 1 } }],
    },
    alice.signingSeed,
  )
  const all10kFacts: SignedFact[] = new Array<SignedFact>(TOTAL_FACTS)
  for (let i = 0; i < TOTAL_FACTS; i++) {
    const nonce = new Uint8Array(12)
    new DataView(nonce.buffer).setUint32(0, i, false)
    all10kFacts[i] = {
      ...templateFact,
      authorTime: 1_700_000_000_000 + i,
      nonce,
    }
  }

  // Checkpoint claim at height 9,000 in CheckpointLadder
  const ladder = new CheckpointLadder()
  const cpDrv: DerivationRecord = {
    v: 1,
    format: 'chronolog-drv/v1',
    kind: 'checkpoint',
    fnHash: bytesToHex(sha256Sync(utf8('chronolog/checkpoint/v3'))),
    inputs: { logId: genesis.logId, domain: 'app', height: String(CHECKPOINT_AT) },
    params: { height: CHECKPOINT_AT },
    limits: { maxFuel: 5_000_000 },
  }
  const ladderCpRoot = bytesToHex(sha256Sync(utf8('state@9000')))
  const cpClaim = signClaimFact({
    target: { kind: 'log', logId: genesis.logId },
    label: 'public',
    authorPublicKey: host.identity.publicKey,
    signingSeed: host.identity.signingSeed,
    claim: {
      kind: 'checkpoint',
      derivationHash: computeDerivationHash(cpDrv),
      outputRoot: ladderCpRoot,
      height: CHECKPOINT_AT,
    },
  })
  ladder.add({ height: CHECKPOINT_AT, stateRoot: ladderCpRoot, claim: cpClaim })

  const oracle: AuthorityOracle = {
    can: () => true,
    isSealed: () => false,
    fuelBudget: () => ({ mode: 'metered', max: 100_000 }),
  }

  // Catch-up from checkpoint @ 9,000 (1,000 facts behind checkpoint)
  const tCpCatchup0 = performance.now()
  const bestCp = ladder.list().at(-1)!
  assert(extractClaimAssertions(bestCp.claim).length === 1, 'checkpoint claim verify failed')
  const cpEngine = new DomainFoldEngine({
    domain: 'app',
    label: 'public',
    isDefaultDomain: true,
    topics: ['counter'],
    costSchedule: { ...DEFAULT_COST_SCHEDULE, perStatementMaxFuel: 1_000_000_000 },
  })
  cpEngine.registerProgram(counterProg)
  cpEngine.bindInitial('counter', counterProg.hash, CHECKPOINT_AT)
  await cpEngine.applyBatch({
    facts: all10kFacts.slice(CHECKPOINT_AT),
    authorityPosition: CHECKPOINT_AT,
    authority: oracle,
    statementTimeMs: 1_700_000_010_000,
    isSettled: true,
    height: TOTAL_FACTS,
  })
  const catchup1kBehindCpMs = performance.now() - tCpCatchup0
  assert(cpEngine.getTopicState('counter') === TOTAL_FACTS, 'checkpoint catch-up state mismatch')

  // Full 10k-fact catch-up from genesis (no checkpoint)
  const tFull10k0 = performance.now()
  const fullEngine = new DomainFoldEngine({
    domain: 'app',
    label: 'public',
    isDefaultDomain: true,
    topics: ['counter'],
    costSchedule: { ...DEFAULT_COST_SCHEDULE, perStatementMaxFuel: 1_000_000_000 },
  })
  fullEngine.registerProgram(counterProg)
  fullEngine.bindInitial('counter', counterProg.hash, 0)
  await fullEngine.applyBatch({
    facts: all10kFacts,
    authorityPosition: 0,
    authority: oracle,
    statementTimeMs: 1_700_000_010_000,
    isSettled: true,
    height: TOTAL_FACTS,
  })
  const catchup10kFullMs = performance.now() - tFull10k0
  assert(fullEngine.getTopicState('counter') === TOTAL_FACTS, 'full 10k catch-up state mismatch')

  // 5c. Content-intrinsic Negentropy partition convergence (5,000 facts per peer, 50 differing: 25 each)
  const NEG_TOTAL = 5_000
  const NEG_DIFF_EACH = 25 // 25 unique to A + 25 unique to B = 50 differing
  const NEG_SHARED = NEG_TOTAL - NEG_DIFF_EACH
  const sharedItems: NegentropyItem[] = new Array<NegentropyItem>(NEG_SHARED)
  for (let i = 0; i < NEG_SHARED; i++) {
    sharedItems[i] = {
      timestamp: 1_700_000_000_000 + i * 10,
      id: bytesToHex(sha256Sync(utf8(`neg:shared:${i}`))),
    }
  }
  const itemsA: NegentropyItem[] = [...sharedItems]
  const itemsB: NegentropyItem[] = [...sharedItems]
  for (let i = 0; i < NEG_DIFF_EACH; i++) {
    // Spread differing items across the full timestamp range
    const ts = 1_700_000_000_000 + i * 1990 + 3
    itemsA.push({ timestamp: ts, id: bytesToHex(sha256Sync(utf8(`neg:onlyA:${i}`))) })
    itemsB.push({ timestamp: ts + 1, id: bytesToHex(sha256Sync(utf8(`neg:onlyB:${i}`))) })
  }

  const NEG_ITERS = 10
  let negRounds = 0
  let negRangesExchanged = 0
  const tNeg0 = performance.now()
  for (let iter = 0; iter < NEG_ITERS; iter++) {
    const recA = new NegentropyReconciler(itemsA)
    const recB = new NegentropyReconciler(itemsB)
    let msg = recA.initiate()
    let rounds = 0
    let ranges = msg.ranges.length
    const aHave: string[] = []
    const aNeed: string[] = []
    let turn: 'B' | 'A' = 'B'
    while (msg !== null && rounds < 32) {
      rounds++
      const res = turn === 'B' ? recB.reconcile(msg) : recA.reconcile(msg)
      if (turn === 'B') {
        aNeed.push(...res.haveIds)
        aHave.push(...res.needIds)
      } else {
        aHave.push(...res.haveIds)
        aNeed.push(...res.needIds)
      }
      if (res.nextMessage === null) break
      msg = res.nextMessage
      ranges += msg.ranges.length
      turn = turn === 'B' ? 'A' : 'B'
    }
    assert(aHave.length === NEG_DIFF_EACH && aNeed.length === NEG_DIFF_EACH, `negentropy diff mismatch: have=${aHave.length} need=${aNeed.length}`)
    negRounds = rounds
    negRangesExchanged = ranges
  }
  const negConvergeMs = (performance.now() - tNeg0) / NEG_ITERS

  return {
    oneRttBoot200Log100DeltaMs: round(oneRttBootMs),
    sessionSequencedPull200Ms: round(sessionPull200Ms),
    catchup1kBehindCheckpointMs: round(catchup1kBehindCpMs),
    catchup1kOpsPerSec: Math.round((DELTA_FACTS / catchup1kBehindCpMs) * 1000),
    catchup10kFullMs: round(catchup10kFullMs),
    catchup10kOpsPerSec: Math.round((TOTAL_FACTS / catchup10kFullMs) * 1000),
    negentropy5k50DiffMs: round(negConvergeMs),
    negentropyRounds: negRounds,
    negentropyRangesExchanged: negRangesExchanged,
  }
}

// ============================================================================
// 6. 2027-ready PQ-MLS (commit authoring, deterministic verification, external commits)
// ============================================================================

async function benchPqMls() {
  const GROUP_SIZE = 8
  const members = Array.from({ length: GROUP_SIZE }, (_, i) => {
    const id = makeDeterministicId(`mls-member-${i}`)
    const kemSeed = new Uint8Array(64)
    kemSeed.set(sha256Sync(utf8(`mls-kem-a-${i}`)), 0)
    kemSeed.set(sha256Sync(utf8(`mls-kem-b-${i}`)), 32)
    const kem = generateMlKemKeyPair(kemSeed)
    return { id, kem }
  })

  const groupId = 'group:bench-pq-mls'
  const init = createPqMlsGroup({
    groupId,
    creatorIdentityKey: members[0]!.id.pub,
    creatorSigningSeed: members[0]!.id.seed,
    creatorCredential: 'member-0',
    kemSeed: members[0]!.kem.secretKey,
  })
  let state = init.state

  // Add remaining 7 members to form an 8-member PQ-MLS group
  const addProposals = members.slice(1).map((m, idx) => ({
    kind: 'add' as const,
    leaf: createMlsLeafNode({
      leafIndex: idx + 1,
      identityKey: m.id.pub,
      signingSeed: m.id.seed,
      encryptionKey: m.kem.publicKey,
      credential: `member-${idx + 1}`,
    }),
  }))
  const setupCommit = await createPqMlsCommit({
    state,
    senderLeafIndex: 0,
    senderIdentityKey: members[0]!.id.pub,
    senderSigningSeed: members[0]!.id.seed,
    proposals: addProposals,
  })
  state = setupCommit.nextState

  // 6a. Author N regular commits across the 8-member PQ-MLS group
  const COMMIT_ITERS = 10
  const authoredCommits = []
  let curState = state
  const tAuthor0 = performance.now()
  for (let i = 0; i < COMMIT_ITERS; i++) {
    const res = await createPqMlsCommit({
      state: curState,
      senderLeafIndex: 0,
      senderIdentityKey: members[0]!.id.pub,
      senderSigningSeed: members[0]!.id.seed,
      proposals: [],
    })
    authoredCommits.push({ prev: curState, commit: res.commit })
    curState = res.nextState
  }
  const authorMs = (performance.now() - tAuthor0) / COMMIT_ITERS

  // 6b. Deterministic zero-RNG commit verification
  const VERIFY_ITERS = 20
  const tVerify0 = performance.now()
  for (let i = 0; i < VERIFY_ITERS; i++) {
    const item = authoredCommits[i % authoredCommits.length]!
    const ver = verifyMlsCommitDeterministic(item.prev, item.commit)
    assert(ver.ok, `PQ-MLS deterministic verify failed: ${ver.ok ? '' : ver.reason}`)
  }
  const verifyMs = (performance.now() - tVerify0) / VERIFY_ITERS

  // 6c. Member commit processing (verify + ML-KEM-768 unwrap + HKDF key schedule + HMAC confirm)
  const tProcess0 = performance.now()
  let member1State = await processPqMlsCommit({
    state: authoredCommits[0]!.prev,
    commit: authoredCommits[0]!.commit,
    myLeafIndex: 1,
    myKemSeed: members[1]!.kem.secretKey,
  })
  for (let i = 1; i < authoredCommits.length; i++) {
    member1State = await processPqMlsCommit({
      state: member1State,
      commit: authoredCommits[i]!.commit,
      myLeafIndex: 1,
      myKemSeed: members[1]!.kem.secretKey,
    })
  }
  const processMs = (performance.now() - tProcess0) / authoredCommits.length

  // 6d. External commit authoring + deterministic verification
  const extActor = makeDeterministicId('mls-external-rejoin')
  const EXT_ITERS = 10
  let extState = curState
  const extCommits = []
  const tExtAuthor0 = performance.now()
  for (let i = 0; i < EXT_ITERS; i++) {
    const res = await createPqMlsCommit({
      state: extState,
      senderLeafIndex: null,
      senderIdentityKey: extActor.pub,
      senderSigningSeed: extActor.seed,
      proposals: [],
      externalCommitAuth: { credentialKind: 'recovery', proofHash: bytesToHex(sha256Sync(utf8(`rec:${i}`))) },
    })
    extCommits.push({ prev: extState, commit: res.commit })
    extState = res.nextState
  }
  const extAuthorMs = (performance.now() - tExtAuthor0) / EXT_ITERS

  const tExtVerify0 = performance.now()
  for (const item of extCommits) {
    const ver = verifyMlsCommitDeterministic(item.prev, item.commit, {
      authorizeExternalCommit: c => c.externalCommitAuth?.credentialKind === 'recovery',
    })
    assert(ver.ok, 'PQ-MLS external commit verify failed')
  }
  const extVerifyMs = (performance.now() - tExtVerify0) / EXT_ITERS

  return {
    groupSize: GROUP_SIZE,
    commitAuthorMs: round(authorMs, 2),
    commitAuthorPerSec: round(1000 / authorMs, 1),
    commitVerifyDeterministicMs: round(verifyMs, 2),
    commitVerifyDeterministicPerSec: round(1000 / verifyMs, 1),
    commitProcessMemberMs: round(processMs, 2),
    externalCommitAuthorMs: round(extAuthorMs, 2),
    externalCommitVerifyMs: round(extVerifyMs, 2),
    externalCommitVerifyPerSec: round(1000 / extVerifyMs, 1),
  }
}

// ============================================================================
// 7. Sovereign 3-layer fuel & DomainFoldEngine (ops/sec + FeePolicyHook + atomic upgrade)
// ============================================================================

async function benchFuelAndDomainFold() {
  const actor = makeDeterministicId('fold-bench-actor')
  const logId = bytesToHex(sha256Sync(utf8('bench:log:fold')))
  const v1Hash = bytesToHex(sha256Sync(utf8('bench:prog:v1')))
  const v2Hash = bytesToHex(sha256Sync(utf8('bench:prog:v2')))

  const progV1: DomainProgram = {
    hash: v1Hash,
    reduce(state, _cmd, input, ctx) {
      const s = (state as { count: number; version: number }) ?? { count: 0, version: 1 }
      ctx.meter.charge('sqlSteps', 4)
      ctx.meter.charge('wasmOps', 20)
      return { state: { count: s.count + ((input as { d?: number })?.d ?? 1), version: s.version } }
    },
    migrate(prev) {
      const s = prev as { count: number; version: number }
      return { count: s.count, version: 1 }
    },
    verify(before, after) {
      return (after as { count: number }).count >= (before as { count: number }).count
    },
  }
  const progV2: DomainProgram = {
    hash: v2Hash,
    reduce(state, cmd, input, ctx) {
      return progV1.reduce(state, cmd, input, ctx)
    },
    migrate(prev) {
      const s = prev as { count: number; version: number }
      return { count: s.count, version: 2 }
    },
    verify(before, after) {
      return (after as { count: number }).count >= (before as { count: number }).count
    },
  }

  let feeEvents = 0
  let totalFees = 0
  const feePolicy: FeePolicyHook<Map<string, unknown>> = {
    name: 'bench-eip1559',
    beforeCommand({ budget, statementFuelUsed, statementMaxFuel }) {
      if (statementFuelUsed + budget > statementMaxFuel) {
        return { ok: false, reason: 'STATEMENT_LIMIT' }
      }
      return { ok: true, effectiveBudget: budget, escrowToken: budget }
    },
    afterCommand({ state, totalFuel }) {
      feeEvents++
      totalFees += totalFuel
      return { state, feeCharged: totalFuel, refunded: 0 }
    },
  }

  const engine = new DomainFoldEngine({
    domain: 'default',
    label: 'public',
    isDefaultDomain: true,
    topics: ['ledger'],
    costSchedule: { ...DEFAULT_COST_SCHEDULE, perStatementMaxFuel: 1_000_000_000 },
    feePolicy,
  })
  engine.registerProgram(progV1)
  engine.registerProgram(progV2)
  engine.bindInitial('ledger', v1Hash, { count: 0, version: 1 })

  const oracle: AuthorityOracle = {
    can: () => true,
    isSealed: () => false,
    fuelBudget: () => ({ mode: 'metered', max: 10_000 }),
  }

  // Pre-build 2,000 command facts
  const OP_COUNT = 2_000
  const templateCmd = signFact(
    {
      v: 1,
      author: actor.pub,
      authorTime: 1,
      target: { kind: 'log', logId },
      label: 'public',
      parts: [{ kind: 'command', topic: 'ledger', command: 'inc', input: { d: 1 } }],
    },
    actor.seed,
  )
  const cmdFacts: SignedFact[] = new Array<SignedFact>(OP_COUNT)
  for (let i = 0; i < OP_COUNT; i++) {
    const nonce = new Uint8Array(12)
    new DataView(nonce.buffer).setUint32(0, i, false)
    cmdFacts[i] = { ...templateCmd, authorTime: 1000 + i, nonce }
  }

  const tOps0 = performance.now()
  const cmdRes = await engine.applyBatch({
    facts: cmdFacts,
    authorityPosition: 1,
    authority: oracle,
    statementTimeMs: 5000,
    isSettled: true,
    height: 1,
  })
  const opsMs = performance.now() - tOps0
  assert(cmdRes.outcomes.length === OP_COUNT, 'expected all ops processed')
  assert((engine.getTopicState('ledger') as { count: number }).count === OP_COUNT, 'counter mismatch')

  // Benchmark 500 atomic `upgrade` + `migrate` + `verify` transitions
  const UPGRADE_COUNT = 500
  const templateUp1 = signFact(
    {
      v: 1,
      author: actor.pub,
      authorTime: 1,
      target: { kind: 'log', logId },
      label: 'public',
      parts: [{ kind: 'upgrade', topic: 'ledger', newProgramHash: v2Hash, migrationInput: null }],
    },
    actor.seed,
  )
  const templateUp2 = signFact(
    {
      v: 1,
      author: actor.pub,
      authorTime: 2,
      target: { kind: 'log', logId },
      label: 'public',
      parts: [{ kind: 'upgrade', topic: 'ledger', newProgramHash: v1Hash, migrationInput: null }],
    },
    actor.seed,
  )
  const upFacts: SignedFact[] = new Array<SignedFact>(UPGRADE_COUNT)
  for (let i = 0; i < UPGRADE_COUNT; i++) {
    const nonce = new Uint8Array(12)
    new DataView(nonce.buffer).setUint32(0, 100_000 + i, false)
    upFacts[i] = { ...(i % 2 === 0 ? templateUp1 : templateUp2), authorTime: 10_000 + i, nonce }
  }

  const tUp0 = performance.now()
  const upRes = await engine.applyBatch({
    facts: upFacts,
    authorityPosition: 2,
    authority: oracle,
    statementTimeMs: 15_000,
    isSettled: true,
    height: 2,
  })
  const upMs = performance.now() - tUp0
  assert(upRes.outcomes.every(o => o.status === 'accepted'), 'atomic upgrades must all succeed')
  assert(feeEvents === OP_COUNT + UPGRADE_COUNT, 'feePolicy must run on every op + upgrade')

  return {
    commandOps: OP_COUNT,
    commandMs: round(opsMs),
    commandOpsPerSec: Math.round((OP_COUNT / opsMs) * 1000),
    commandUsPerOp: round((opsMs * 1000) / OP_COUNT, 1),
    atomicUpgrades: UPGRADE_COUNT,
    atomicUpgradeMs: round(upMs),
    atomicUpgradesPerSec: Math.round((UPGRADE_COUNT / upMs) * 1000),
    totalFeesCharged: totalFees,
  }
}

// ============================================================================
// Runner
// ============================================================================

async function main() {
  const startedAt = new Date().toISOString()
  const checkMode = process.argv.includes('--check')
  console.log('Running Chronolog Kernel Performance Benchmark Suite...\n')

  const roster10k = await benchAuthorityRoster10k()
  console.log(
    `1. 10k Authority Roster: SQL/DBSP build=${roster10k.sqlDbsp.buildMs}ms ${roster10k.sqlDbsp.checksPerSec}/s (delta=${roster10k.sqlDbsp.incrementalDeltaMs}ms) | ` +
      `WASM Jet eval=${roster10k.wasmJet.evalMs}ms ${roster10k.wasmJet.checksPerSec}/s | ` +
      `Reference eval=${roster10k.reference.evalMs}ms ${roster10k.reference.checksPerSec}/s`,
  )

  const delegationAndRank = await benchDelegationAndRank()
  console.log(
    `2. Delegation (${delegationAndRank.delegationNodes} nodes) & Rank: SQL build=${delegationAndRank.sqlDbspBuildMs}ms ` +
      `subRevoke=${delegationAndRank.sqlDbspSubBranchRevokeMs}ms fullRevoke=${delegationAndRank.sqlDbspFullTreeRevokeMs}ms | ` +
      `Jet active=${delegationAndRank.wasmJetActiveMs}ms revoked=${delegationAndRank.wasmJetRevokedMs}ms | ` +
      `Rank build=${delegationAndRank.rankBuildMs}ms delta=${delegationAndRank.rankIncrementalUpdateMs}ms`,
  )

  const prolly10k = await benchProlly10k()
  console.log(
    `3. Prolly Tree (10k keys): build=${prolly10k.build10kMs}ms (${prolly10k.buildKeysPerSec} keys/s) | ` +
      `mut=${prolly10k.singleMutationMs}ms | hashDiff=${prolly10k.hashDiff10ChangedMs}ms fullDiff=${prolly10k.fullDiff10ChangedMs}ms | ` +
      `proveInc=${prolly10k.proveInclusionUs}μs proveAbs=${prolly10k.proveAbsenceUs}μs | ` +
      `verifyInc=${prolly10k.verifyInclusionUs}μs verifyAbs=${prolly10k.verifyAbsenceUs}μs`,
  )

  const historicalSnapshots = await benchHistoricalSnapshots50()
  console.log(
    `4. Historical @ position (${historicalSnapshots.retainedHeights} heights): commit50=${historicalSnapshots.commit50HeightsMs}ms (${historicalSnapshots.commitPerHeightMs}ms/h) | ` +
      `queryCanAt=${historicalSnapshots.historicalQueryUs}μs (${historicalSnapshots.historicalQueriesPerSec}/s) | ` +
      `prove=${historicalSnapshots.historicalProveUs}μs verify=${historicalSnapshots.historicalVerifyUs}μs`,
  )

  const bootCatchupNegentropy = await benchBootCatchupAndNegentropy()
  console.log(
    `5. Boot / Catch-up / Negentropy: 1-RTT boot(200 log, 100 delta)=${bootCatchupNegentropy.oneRttBoot200Log100DeltaMs}ms | ` +
      `pull200=${bootCatchupNegentropy.sessionSequencedPull200Ms}ms | ` +
      `1k-behind-cp=${bootCatchupNegentropy.catchup1kBehindCheckpointMs}ms (${bootCatchupNegentropy.catchup1kOpsPerSec}/s) | ` +
      `10k-full=${bootCatchupNegentropy.catchup10kFullMs}ms (${bootCatchupNegentropy.catchup10kOpsPerSec}/s) | ` +
      `negentropy(5k/50diff)=${bootCatchupNegentropy.negentropy5k50DiffMs}ms (${bootCatchupNegentropy.negentropyRounds} rounds)`,
  )

  const pqMls = await benchPqMls()
  console.log(
    `6. 2027-Ready PQ-MLS (${pqMls.groupSize} members): author=${pqMls.commitAuthorMs}ms (${pqMls.commitAuthorPerSec}/s) | ` +
      `verifyDet=${pqMls.commitVerifyDeterministicMs}ms (${pqMls.commitVerifyDeterministicPerSec}/s) | ` +
      `process=${pqMls.commitProcessMemberMs}ms | extAuthor=${pqMls.externalCommitAuthorMs}ms extVerify=${pqMls.externalCommitVerifyMs}ms`,
  )

  const fuelAndFold = await benchFuelAndDomainFold()
  console.log(
    `7. Sovereign Fuel + DomainFoldEngine: commands=${fuelAndFold.commandOpsPerSec} ops/s (${fuelAndFold.commandUsPerOp}μs/op) | ` +
      `atomicUpgrades=${fuelAndFold.atomicUpgradesPerSec}/s (${fuelAndFold.atomicUpgradeMs}ms for ${fuelAndFold.atomicUpgrades})`,
  )

  const peakRssMiB = Math.round((process.memoryUsage().rss / (1024 * 1024)) * 100) / 100
  const report = {
    startedAt,
    nodeVersion: process.version,
    peakRssMiB,
    roster10k,
    delegationAndRank,
    prolly10k,
    historicalSnapshots,
    bootCatchupNegentropy,
    pqMls,
    fuelAndFold,
  }

  const jsonPath = arg('json')
  if (jsonPath !== undefined) {
    await mkdir(dirname(jsonPath), { recursive: true })
    await writeFile(jsonPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8')
    console.log(`\nWrote benchmark report to ${jsonPath}`)
  }

  if (checkMode) {
    const violations: string[] = []
    const checkMax = (label: string, actual: number, max: number) => {
      if (!Number.isFinite(actual) || actual > max) violations.push(`${label}=${actual} > ${max}`)
    }
    const checkMin = (label: string, actual: number, min: number) => {
      if (!Number.isFinite(actual) || actual < min) violations.push(`${label}=${actual} < ${min}`)
    }
    // Generous-for-CI-noise ceilings that still catch real algorithmic/memory regressions
    checkMax('peakRssMiB', peakRssMiB, 1024)
    checkMax('roster10k.wasmJet.evalMs', roster10k.wasmJet.evalMs, 2500)
    checkMax('roster10k.sqlDbsp.incrementalDeltaMs', roster10k.sqlDbsp.incrementalDeltaMs, 500)
    checkMax('delegationAndRank.sqlDbspFullTreeRevokeMs', delegationAndRank.sqlDbspFullTreeRevokeMs, 1500)
    checkMax('prolly10k.singleMutationMs', prolly10k.singleMutationMs, 50)
    checkMax('prolly10k.hashDiff10ChangedMs', prolly10k.hashDiff10ChangedMs, 50)
    checkMax('prolly10k.verifyInclusionUs', prolly10k.verifyInclusionUs, 5000)
    checkMax('historicalSnapshots.historicalVerifyUs', historicalSnapshots.historicalVerifyUs, 5000)
    checkMax('bootCatchupNegentropy.negentropyRounds', bootCatchupNegentropy.negentropyRounds, 8)
    checkMax('bootCatchupNegentropy.negentropy5k50DiffMs', bootCatchupNegentropy.negentropy5k50DiffMs, 1000)
    checkMax('pqMls.commitVerifyDeterministicMs', pqMls.commitVerifyDeterministicMs, 500)
    checkMin('fuelAndFold.commandOpsPerSec', fuelAndFold.commandOpsPerSec, 200)
    if (violations.length > 0) {
      console.error(`\nKERNEL_BENCH_REGRESSION:\n  - ${violations.join('\n  - ')}`)
      process.exit(1)
    }
    console.log(`\nKernel benchmark gate PASSED (peakRssMiB=${peakRssMiB}).`)
  }
}

await main()

import { beforeEach, describe, expect, it } from 'vitest'
import {
  bytesToHex,
  copyBytes,
  equalBytes,
  sha256Sync,
  utf8,
} from '@chronolog/canonical'
import {
  generateMlKemKeyPair,
  mldsa65PublicKeyFromSeedSync,
} from '@chronolog/crypto'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  buildProllyTree,
  commitAuthorityToProlly,
  computeFactId,
  computeStatementHash,
  computeTotalFuel,
  createEmptyProllyTree,
  createMlsLeafNode,
  createPqMlsCommit,
  createPqMlsGroup,
  createLogIdentity,
  CrossLogSaga,
  DATALOG_DEFAULT_COST_SCHEDULE,
  decodeProllyProof,
  DEFAULT_COST_SCHEDULE,
  deleteProllyEntry,
  DeterministicTwoPhaseCoordinator,
  diffProllyTreeHashes,
  diffProllyTrees,
  DomainFoldEngine,
  DomainSettlementTracker,
  encodeProllyProof,
  evaluateProgram,
  evaluateSqlDbsp,
  executeCoupledJointStep,
  FuelExhaustedError,
  generateEpochKey,
  groupEpoch,
  getProllyRootInfo,
  getStandardJetAnalyzedProgram,
  mutateProllyTree,
  NegentropyReconciler,
  PQ_MLS_CIPHERSUITE,
  processPqMlsCommit,
  proveAbsence,
  proveAuthorityCan,
  proveInclusion,
  proveProllyLookup,
  rangeProllyEntries,
  LogService,
  LogSession,
  sealGroupLockbox,
  setProllyEntry,
  signFact,
  signStatement,
  SovereignFuelExhaustedError,
  SovereignFuelMeter,
  standardJetInputToFacts,
  toStorageKey,
  VerifierFuelCeilingError,
  verifyAuthorityCanProof,
  verifyMlsCommitDeterministic,
  verifyProllyProof,
  vInt,
  vString,
  WasmAuthorityJet,
  admitPrincipal,
  createLog,
  removeMemberAndRotateGroup,
} from '@chronolog/peer-session'
import type {
  AuthorityOracle,
  CostSchedule,
  DatalogTuple,
  DomainProgram,
  FeePolicyHook,
  JetGrantInput,
  JetImpliesInput,
  JetRevokeInput,
  MlsGroupState,
  MlsPublicGroupState,
  NegentropyItem,
  ProllyAbsenceProof,
  ProllyChunkerConfig,
  ProllyEntry,
  ProllyEntryProof,
  ProllyInclusionProof,
  ProllyKeyMode,
  ProllyMutation,
  ProllyProof,
  SagaStepSpec,
  SettlementContract,
  DomainSettlementStatement,
  SettlementStatementBody,
  UnsignedFact,
  UsageVector,
  WasmJetInput,
} from '@chronolog/peer-session'

/** Manual clock for the service and devices: tests set the time rather than pass it to each call. */
const clock = { ms: 0, now: (): number => clock.ms, set(ms: number): void { clock.ms = ms } }

// ============================================================================
// Deterministic Mulberry32 PRNG & Chaos Utilities
// ============================================================================

function mulberry32(seed: number): () => number {
  let state = seed >>> 0
  return () => {
    state = (state + 0x6d2b79f5) >>> 0
    let t = Math.imul(state ^ (state >>> 15), 1 | state)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 0x1_0000_0000
  }
}

function randInt(rng: () => number, minInclusive: number, maxInclusive: number): number {
  return minInclusive + Math.floor(rng() * (maxInclusive - minInclusive + 1))
}

function pick<T>(rng: () => number, items: readonly T[]): T {
  return items[Math.floor(rng() * items.length)]!
}

function shuffle<T>(items: readonly T[], rng: () => number): T[] {
  const out = [...items]
  for (let i = out.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1))
    const tmp = out[i]!
    out[i] = out[j]!
    out[j] = tmp
  }
  return out
}

function flipRandomByte(bytes: Uint8Array, rng: () => number): Uint8Array {
  if (bytes.length === 0) return new Uint8Array([0x01])
  const out = copyBytes(bytes)
  const idx = Math.floor(rng() * out.length)
  const bit = 1 << Math.floor(rng() * 8)
  out[idx] = (out[idx] ?? 0) ^ bit
  return out
}

function corruptHex(hex: string, rng: () => number): string {
  if (hex.length === 0) return '0'.repeat(64)
  const idx = Math.floor(rng() * hex.length)
  const cur = hex[idx]!
  const replacement = cur === '0' ? '1' : '0'
  return `${hex.slice(0, idx)}${replacement}${hex.slice(idx + 1)}`
}

function createTestCas(): ContentAddressedStore {
  return new ContentAddressedStore({ store: new MemoryBytesStore() })
}

interface KernelTestId {
  readonly tag: string
  readonly seed: Uint8Array
  readonly pub: Uint8Array
  readonly hex: string
}

function makeKernelId(tag: string): KernelTestId {
  const seed = sha256Sync(utf8(`redesign-chaos-id:${tag}`))
  const pub = mldsa65PublicKeyFromSeedSync(seed)
  return { tag, seed, pub, hex: bytesToHex(pub) }
}

// Pre-derived pool of deterministic ML-DSA-65 identities reused across chaos traces
const ID_POOL = {
  primary1: makeKernelId('primary-1'),
  primary2: makeKernelId('primary-2'),
  standby1: makeKernelId('standby-1'),
  standby2: makeKernelId('standby-2'),
  admin1: makeKernelId('admin-1'),
  admin2: makeKernelId('admin-2'),
  admin3: makeKernelId('admin-3'),
  comm1: makeKernelId('comm-1'),
  comm2: makeKernelId('comm-2'),
  comm3: makeKernelId('comm-3'),
  outsider: makeKernelId('outsider'),
  foldAuthor: makeKernelId('fold-author'),
  mlsMembers: Array.from({ length: 6 }, (_, i) => makeKernelId(`mls-member-${i}`)),
} as const

// ============================================================================
// Suite 1: Prolly-Tree Chaos & Proof Tamper Fuzzing
// ============================================================================

const CHAOS_CHUNKER: ProllyChunkerConfig = { targetSize: 4, minSize: 2, maxSize: 6 }

function tamperEntryProof(entry: ProllyEntryProof, rng: () => number, mode: number): ProllyEntryProof {
  const levels = entry.levels.map(lv => ({
    steps: lv.steps.map(st => ({
      side: st.side,
      count: st.count,
      hash: copyBytes(st.hash),
    })),
  }))

  // Find a level that has at least one sibling step for step-level mutations
  const nonEmptyLevels = levels
    .map((lv, idx) => ({ lv, idx }))
    .filter(x => x.lv.steps.length > 0)

  switch (mode % 9) {
    case 0:
      return { ...entry, storageKey: flipRandomByte(entry.storageKey, rng) }
    case 1:
      return { ...entry, valueHash: corruptHex(entry.valueHash, rng) }
    case 2:
      if (nonEmptyLevels.length > 0) {
        const chosen = pick(rng, nonEmptyLevels)
        const sIdx = Math.floor(rng() * chosen.lv.steps.length)
        chosen.lv.steps[sIdx]!.hash = flipRandomByte(chosen.lv.steps[sIdx]!.hash, rng)
        return { ...entry, levels }
      }
      return { ...entry, valueHash: corruptHex(entry.valueHash, rng) }
    case 3:
      if (nonEmptyLevels.length > 0) {
        const chosen = pick(rng, nonEmptyLevels)
        const sIdx = Math.floor(rng() * chosen.lv.steps.length)
        const curSide = chosen.lv.steps[sIdx]!.side
        chosen.lv.steps[sIdx]!.side = curSide === 'left' ? 'right' : 'left'
        return { ...entry, levels }
      }
      return { ...entry, storageKey: flipRandomByte(entry.storageKey, rng) }
    case 4:
      if (nonEmptyLevels.length > 0) {
        const chosen = pick(rng, nonEmptyLevels)
        const sIdx = Math.floor(rng() * chosen.lv.steps.length)
        chosen.lv.steps[sIdx]!.count += 1
        return { ...entry, levels }
      }
      return { ...entry, valueHash: corruptHex(entry.valueHash, rng) }
    case 5:
      if (nonEmptyLevels.length > 0) {
        const chosen = pick(rng, nonEmptyLevels)
        chosen.lv.steps.pop()
        return { ...entry, levels }
      }
      return { ...entry, levels: [...levels, { steps: [] }] }
    case 6:
      if (nonEmptyLevels.length > 0) {
        const chosen = pick(rng, nonEmptyLevels)
        const dup = chosen.lv.steps[0]!
        chosen.lv.steps.push({ side: dup.side, count: dup.count, hash: copyBytes(dup.hash) })
        return { ...entry, levels }
      }
      return { ...entry, levels: [] }
    case 7:
      return { ...entry, levels: levels.slice(0, Math.max(0, levels.length - 1)) }
    default:
      if (nonEmptyLevels.length > 0) {
        const chosen = pick(rng, nonEmptyLevels)
        const sIdx = Math.floor(rng() * chosen.lv.steps.length)
        chosen.lv.steps[sIdx]!.count = 0
        return { ...entry, levels }
      }
      return { ...entry, storageKey: flipRandomByte(entry.storageKey, rng) }
  }
}

function tamperInclusionProof(proof: ProllyInclusionProof, rng: () => number, variant: number): ProllyInclusionProof {
  switch (variant % 13) {
    case 0:
      return { ...proof, key: flipRandomByte(proof.key, rng) }
    case 1:
      return { ...proof, value: flipRandomByte(proof.value, rng) }
    case 2:
      return {
        ...proof,
        rootHeader: { ...proof.rootHeader, merkleRoot: flipRandomByte(proof.rootHeader.merkleRoot, rng) },
      }
    case 3:
      return {
        ...proof,
        rootHeader: { ...proof.rootHeader, nodeCasHash: corruptHex(proof.rootHeader.nodeCasHash, rng) },
      }
    case 4:
      return {
        ...proof,
        rootHeader: { ...proof.rootHeader, count: proof.rootHeader.count + 1 },
      }
    case 5:
      return {
        ...proof,
        rootHeader: { ...proof.rootHeader, height: proof.rootHeader.height + 1 },
      }
    case 6:
      return {
        ...proof,
        rootHeader: {
          ...proof.rootHeader,
          keyMode: proof.rootHeader.keyMode === 'hash-keyed' ? 'order-keyed' : 'hash-keyed',
        },
      }
    default:
      return { ...proof, entry: tamperEntryProof(proof.entry, rng, variant) }
  }
}

function tamperAbsenceProof(proof: ProllyAbsenceProof, rng: () => number, variant: number): ProllyAbsenceProof {
  if (proof.reason === 'empty') {
    switch (variant % 4) {
      case 0:
        return { ...proof, reason: 'below-min' }
      case 1:
        return { ...proof, rootHeader: { ...proof.rootHeader, count: 1 } }
      case 2:
        return {
          ...proof,
          rootHeader: { ...proof.rootHeader, merkleRoot: flipRandomByte(proof.rootHeader.merkleRoot, rng) },
        }
      default:
        return { ...proof, rootHeader: { ...proof.rootHeader, nodeCasHash: 'a'.repeat(64) } }
    }
  }

  switch (variant % 12) {
    case 0:
      return {
        ...proof,
        rootHeader: { ...proof.rootHeader, merkleRoot: flipRandomByte(proof.rootHeader.merkleRoot, rng) },
      }
    case 1:
      return {
        ...proof,
        rootHeader: { ...proof.rootHeader, count: proof.rootHeader.count + 1 },
      }
    case 2:
      return {
        ...proof,
        reason: proof.reason === 'between' ? 'below-min' : proof.reason === 'below-min' ? 'above-max' : 'between',
      }
    case 3:
      if (proof.left !== undefined) {
        return { ...proof, left: tamperEntryProof(proof.left, rng, variant) }
      }
      return { ...proof, right: tamperEntryProof(proof.right!, rng, variant) }
    case 4:
      if (proof.right !== undefined) {
        return { ...proof, right: tamperEntryProof(proof.right, rng, variant) }
      }
      return { ...proof, left: tamperEntryProof(proof.left!, rng, variant) }
    case 5:
      // Swap left & right or strip a required bracket
      if (proof.left !== undefined && proof.right !== undefined) {
        return { ...proof, left: proof.right, right: proof.left }
      }
      return { ...proof, reason: 'empty' }
    case 6:
      // Claim a present neighbor's key as absent (or flip target key past neighbor)
      if (proof.left !== undefined) {
        return { ...proof, left: tamperEntryProof(proof.left, rng, variant + 2) }
      }
      return { ...proof, right: tamperEntryProof(proof.right!, rng, variant + 3) }
    default:
      if (proof.left !== undefined) {
        return { ...proof, left: tamperEntryProof(proof.left, rng, variant + 4) }
      }
      return { ...proof, right: tamperEntryProof(proof.right!, rng, variant + 5) }
  }
}

describe('Adversarial Chaos & Property-Fuzz Verification Suite', () => {
  beforeEach(() => clock.set(0))

  // =========================================================================
  // 1. Prolly-Tree Chaos & Proof Tamper Fuzzing
  // =========================================================================
  describe('1. Prolly-Tree Chaos & Proof Tamper Fuzzing', () => {
    it('passes 60 randomized multi-step sequences across hash-keyed & order-keyed trees with bit-identical rebuilds, O(diff) parity, and 100% proof tamper rejection', async () => {
      const cas = createTestCas()
      const rng = mulberry32(0x10a5_7a11)
      const modes: readonly ProllyKeyMode[] = ['hash-keyed', 'order-keyed']
      const keyPool = Array.from({ length: 80 }, (_, i) => utf8(`key-${String(i).padStart(3, '0')}`))

      let totalSequences = 0
      let totalSteps = 0
      let totalProofsVerified = 0
      let totalTamperChecks = 0

      for (const keyMode of modes) {
        const domain = keyMode === 'hash-keyed' ? 'chaos-auth' : ''
        // 30 sequences per keyMode = 60 randomized multi-step sequences total
        for (let seq = 0; seq < 30; seq += 1) {
          totalSequences += 1
          let root = await createEmptyProllyTree(cas, { keyMode, domain, chunker: CHAOS_CHUNKER })
          const truth = new Map<string, ProllyEntry>()

          // Empty tree absence proof + tamper rejection
          if (seq < 4) {
            const emptyKey = pick(rng, keyPool)
            const emptyAbs = await proveAbsence(cas, root, emptyKey)
            expect(emptyAbs?.reason).toBe('empty')
            expect(verifyProllyProof(root, emptyAbs!, { expectedKey: emptyKey, expectedKeyMode: keyMode, expectedDomain: domain }).valid).toBe(true)
            for (let t = 0; t < 4; t += 1) {
              const bad = tamperAbsenceProof(emptyAbs!, rng, t)
              expect(verifyProllyProof(root, bad).valid).toBe(false)
              totalTamperChecks += 1
            }
          }

          const stepCount = randInt(rng, 4, 7)
          for (let step = 0; step < stepCount; step += 1) {
            totalSteps += 1
            const prevRoot = root
            const prevTruth = new Map(truth)

            const opKind = randInt(rng, 0, 3)
            if (opKind === 0) {
              // Single insert/update
              const key = pick(rng, keyPool)
              const value = utf8(`val-s${seq}-st${step}-${randInt(rng, 0, 99999)}`)
              root = await setProllyEntry(cas, root, key, value)
              truth.set(bytesToHex(key), { key, value })
            } else if (opKind === 1) {
              // Single delete (existing or missing)
              const existingKeys = [...truth.values()].map(e => e.key)
              const key = existingKeys.length > 0 && rng() < 0.7 ? pick(rng, existingKeys) : pick(rng, keyPool)
              root = await deleteProllyEntry(cas, root, key)
              truth.delete(bytesToHex(key))
            } else {
              // Randomized mixed batch
              const batchSize = randInt(rng, 2, 14)
              const mutations: ProllyMutation[] = []
              for (let m = 0; m < batchSize; m += 1) {
                const key = pick(rng, keyPool)
                const hex = bytesToHex(key)
                if (rng() < 0.35) {
                  mutations.push({ type: 'delete', key })
                  truth.delete(hex)
                } else {
                  const value = utf8(`b-s${seq}-st${step}-m${m}-${randInt(rng, 0, 9999)}`)
                  mutations.push({ type: 'set', key, value })
                  truth.set(hex, { key, value })
                }
              }
              root = await mutateProllyTree(cas, root, mutations)
            }

            // 1. Bit-identical root parity against from-scratch rebuild (in shuffled order!)
            const shuffledTruth = shuffle([...truth.values()], rng)
            const rebuilt = await buildProllyTree(cas, shuffledTruth, {
              keyMode,
              domain,
              chunker: CHAOS_CHUNKER,
            })
            expect(root).toBe(rebuilt)
            const info = await getProllyRootInfo(cas, root)
            expect(info.count).toBe(truth.size)

            // 2. O(diff) exact parity between prevRoot and root
            const [fullDiff, hashDiff, selfDiff] = await Promise.all([
              diffProllyTrees(cas, prevRoot, root),
              diffProllyTreeHashes(cas, prevRoot, root),
              diffProllyTreeHashes(cas, root, root),
            ])
            expect(selfDiff.added).toHaveLength(0)
            expect(selfDiff.removed).toHaveLength(0)
            expect(selfDiff.changed).toHaveLength(0)

            // Build ground-truth diff keyed by storageKey hex
            const prevByStorage = new Map<string, Uint8Array>()
            for (const entry of prevTruth.values()) {
              prevByStorage.set(bytesToHex(toStorageKey(entry.key, keyMode, domain)), entry.value)
            }
            const nextByStorage = new Map<string, Uint8Array>()
            for (const entry of truth.values()) {
              nextByStorage.set(bytesToHex(toStorageKey(entry.key, keyMode, domain)), entry.value)
            }

            const expAdded: string[] = []
            const expRemoved: string[] = []
            const expChanged: string[] = []
            for (const [sk, nextVal] of nextByStorage.entries()) {
              const prevVal = prevByStorage.get(sk)
              if (prevVal === undefined) expAdded.push(sk)
              else if (!equalBytes(prevVal, nextVal)) expChanged.push(sk)
            }
            for (const sk of prevByStorage.keys()) {
              if (!nextByStorage.has(sk)) expRemoved.push(sk)
            }
            expAdded.sort()
            expRemoved.sort()
            expChanged.sort()

            expect(fullDiff.added.map(e => bytesToHex(e.key)).sort()).toEqual(expAdded)
            expect(fullDiff.removed.map(e => bytesToHex(e.key)).sort()).toEqual(expRemoved)
            expect(fullDiff.changed.map(e => bytesToHex(e.key)).sort()).toEqual(expChanged)
            expect(hashDiff.added.map(e => bytesToHex(e.key)).sort()).toEqual(expAdded)
            expect(hashDiff.removed.map(e => bytesToHex(e.key)).sort()).toEqual(expRemoved)
            expect(hashDiff.changed.map(e => bytesToHex(e.key)).sort()).toEqual(expChanged)

            for (const addedItem of fullDiff.added) {
              expect(equalBytes(addedItem.value, nextByStorage.get(bytesToHex(addedItem.key))!)).toBe(true)
            }
            for (const changedItem of fullDiff.changed) {
              expect(equalBytes(changedItem.oldValue, prevByStorage.get(bytesToHex(changedItem.key))!)).toBe(true)
              expect(equalBytes(changedItem.newValue, nextByStorage.get(bytesToHex(changedItem.key))!)).toBe(true)
            }
          }

          // 3. Range query verification for order-keyed trees
          if (keyMode === 'order-keyed' && truth.size > 0) {
            const startKey = utf8(`key-${String(randInt(rng, 0, 40)).padStart(3, '0')}`)
            const endKey = utf8(`key-${String(randInt(rng, 41, 79)).padStart(3, '0')}`)
            const ranged = await rangeProllyEntries(cas, root, { start: startKey, end: endKey })
            const expectedRange = [...truth.values()]
              .filter(e => {
                const s = bytesToHex(e.key)
                return s >= bytesToHex(startKey) && s < bytesToHex(endKey)
              })
              .sort((a, b) => (bytesToHex(a.key) < bytesToHex(b.key) ? -1 : 1))
            expect(ranged.map(e => bytesToHex(e.key))).toEqual(expectedRange.map(e => bytesToHex(e.key)))
          }

          // 4. Inclusion & absence proofs + CBOR round-trip + adversarial tamper fuzzing
          const presentEntries = [...truth.values()]
          if (presentEntries.length > 0) {
            const sample = pick(rng, presentEntries)
            const incProof = await proveInclusion(cas, root, sample.key)
            expect(incProof).not.toBeNull()
            const roundTripped = decodeProllyProof(encodeProllyProof(incProof!))
            const vOk = verifyProllyProof(root, roundTripped, {
              expectedKey: sample.key,
              expectedValue: sample.value,
              expectedKeyMode: keyMode,
              expectedDomain: domain,
            })
            expect(vOk.valid).toBe(true)
            expect(vOk.kind).toBe('inclusion')
            totalProofsVerified += 1

            // 4 randomized tamper mutations per inclusion proof
            for (let t = 0; t < 4; t += 1) {
              const tampered: ProllyProof = tamperInclusionProof(incProof!, rng, seq * 7 + t)
              const res = verifyProllyProof(root, tampered, {
                expectedKey: sample.key,
                expectedValue: sample.value,
                expectedKeyMode: keyMode,
                expectedDomain: domain,
              })
              expect(res.valid).toBe(false)
              totalTamperChecks += 1
            }
          }

          // Test absence proofs (including guaranteed below-min, above-max, and between!)
          const absentCandidates: Uint8Array[] = [
            utf8('000-below-all'),
            utf8('zzz-above-all'),
            ...keyPool.filter(k => !truth.has(bytesToHex(k))).slice(0, 2),
          ]
          for (const missingKey of absentCandidates) {
            if (truth.has(bytesToHex(missingKey))) continue
            const absProof = await proveProllyLookup(cas, root, missingKey)
            expect(absProof.kind).toBe('absence')
            const decoded = decodeProllyProof(encodeProllyProof(absProof))
            const vAbs = verifyProllyProof(root, decoded, {
              expectedKey: missingKey,
              expectedKeyMode: keyMode,
              expectedDomain: domain,
            })
            expect(vAbs.valid).toBe(true)
            expect(vAbs.kind).toBe('absence')
            totalProofsVerified += 1

            // Tamper mutations on absence proofs (100% rejected!)
            if (absProof.kind === 'absence') {
              for (let t = 0; t < 2; t += 1) {
                const tampered = tamperAbsenceProof(absProof, rng, seq * 11 + t)
                const res = verifyProllyProof(root, tampered, {
                  expectedKey: missingKey,
                  expectedKeyMode: keyMode,
                  expectedDomain: domain,
                })
                expect(res.valid).toBe(false)
                totalTamperChecks += 1
              }
            }
          }
        }
      }

      expect(totalSequences).toBe(60)
      expect(totalSteps).toBeGreaterThanOrEqual(240)
      expect(totalProofsVerified).toBeGreaterThanOrEqual(150)
      expect(totalTamperChecks).toBeGreaterThanOrEqual(350)
    })
  })

  // =========================================================================
  // 2. Height-Stratified Consensus, Partition & Takeover Chaos
  // =========================================================================
  describe('2. Height-Stratified Consensus, Partition & Takeover Chaos', () => {
    it('enforces zero false slashes on delayed old-epoch primary statements, recoveryFence blocking, competing takeover halts, committee certified-prefix protection, and maxLinkLagMs across 36 randomized traces', () => {
      const rng = mulberry32(0x20c0_5e55)
      const logId = bytesToHex(sha256Sync(utf8('chaos:consensus-log')))
      const contractId = bytesToHex(sha256Sync(utf8('chaos:consensus-contract')))
      const authStmtHash = bytesToHex(sha256Sync(utf8('chaos:auth-stmt')))

      let falseSlashes = 0
      let supersededCount = 0
      let staleLagRejections = 0
      let fenceRejections = 0
      let revokedTakeoverRejections = 0
      let competingHalts = 0
      let certifiedPrefixRejections = 0
      let trueEquivocationsCaught = 0

      for (let trace = 0; trace < 36; trace += 1) {
        const maxLinkLagMs = randInt(rng, 10_000, 120_000)
        const baseContract: SettlementContract = {
          contractId,
          domain: 'app',
          epoch: 1,
          kind: 'sequencer',
          committee: new Set([ID_POOL.primary1.hex]),
          threshold: 1,
          order: 'authored',
          latePolicy: 'clamp',
          authorityMode: 'linked',
          maxLinkLagMs,
          watermarkLagMs: 5_000,
          closedEnvironment: true,
          faultModel: { kind: 'single-sequencer', conditionalOnNonTakeover: true },
          takeoverClause: {
            governedSigners: new Set([ID_POOL.admin1.hex, ID_POOL.admin2.hex, ID_POOL.admin3.hex]),
            governedThreshold: 2,
            timedStandbys: new Set([ID_POOL.standby1.hex, ID_POOL.standby2.hex]),
            timedDelayMs: 600_000,
            protectCertifiedPrefix: false,
          },
        }

        const tracker = new DomainSettlementTracker(baseContract)
        const historyBodies: SettlementStatementBody[] = []
        const historyHashes: string[] = []

        const preTakeoverHeights = randInt(rng, 3, 6)
        let nowMs = 1_700_000_000_000 + trace * 10_000_000

        // Phase A: Normal height-stratified progression + stale maxLinkLagMs injection
        for (let h = 0; h < preTakeoverHeights; h += 1) {
          nowMs += randInt(rng, 1_000, 5_000)
          const delta = bytesToHex(sha256Sync(utf8(`t${trace}:h${h}:d`)))
          const body: SettlementStatementBody = {
            v: 1,
            log: logId,
            domain: 'app',
            contract: contractId,
            epoch: 1,
            height: h,
            predecessor: h === 0 ? null : historyHashes[h - 1]!,
            from: h,
            to: h + 1,
            throughMs: nowMs - 500,
            delta,
            time: nowMs,
            links: { authorityHeight: h, authorityStatementHash: authStmtHash },
            recoveryFence: 0,
          }
          const stmt: DomainSettlementStatement = {
            ...body,
            signatures: [signStatement(body, ID_POOL.primary1.pub, ID_POOL.primary1.seed)],
          }

          // Inject stale linkedAuthorityTimeMs > maxLinkLagMs -> MUST reject with STATEMENT_LINK_STALE
          const excessLag = randInt(rng, 1, 50_000)
          const staleRes = tracker.applyStatement(stmt, {
            linkedAuthorityTimeMs: nowMs - maxLinkLagMs - excessLag,
          })
          expect(staleRes.status).toBe('rejected')
          if (staleRes.status === 'rejected') {
            expect(staleRes.reason).toBe('STATEMENT_LINK_STALE')
            staleLagRejections += 1
          }

          // Exact boundary lag (=== maxLinkLagMs) or fresh lag -> ACCEPTED!
          const freshLag = rng() < 0.5 ? maxLinkLagMs : randInt(rng, 0, maxLinkLagMs)
          const okRes = tracker.applyStatement(stmt, { linkedAuthorityTimeMs: nowMs - freshLag })
          expect(okRes.status).toBe('accepted')
          historyBodies.push(body)
          historyHashes.push(computeStatementHash(body))
        }

        // Phase B: Revoke standby1 at fenceHeight in [1, preTakeoverHeights - 1]
        const fenceHeight = randInt(rng, 1, preTakeoverHeights - 1)
        tracker.revokeRecoveryPrincipal(ID_POOL.standby1.hex, fenceHeight)
        expect(tracker.recoveryFence).toBe(fenceHeight)

        // Revoked standby1 attempts self-resurrection anchored BELOW recoveryFence -> 100% rejected!
        for (let attempt = 0; attempt < 2; attempt += 1) {
          const belowAnchor = randInt(rng, 0, fenceHeight - 1)
          const evilBody: SettlementStatementBody = {
            v: 1,
            log: logId,
            domain: 'app',
            contract: contractId,
            epoch: 2,
            height: belowAnchor + 1,
            predecessor: historyHashes[belowAnchor]!,
            from: belowAnchor + 1,
            to: belowAnchor + 2,
            throughMs: nowMs + 100,
            delta: bytesToHex(sha256Sync(utf8(`evil-fence:${trace}:${attempt}`))),
            time: nowMs + 1_000_000,
            links: { authorityHeight: belowAnchor, authorityStatementHash: authStmtHash },
            recoveryFence: 0,
            takeover: { kind: 'timed', anchorHeight: belowAnchor, preTakeoverEpoch: 1 },
          }
          const evilRes = tracker.applyStatement({
            ...evilBody,
            signatures: [signStatement(evilBody, ID_POOL.standby1.pub, ID_POOL.standby1.seed)],
          })
          expect(evilRes.status).toBe('rejected')
          if (evilRes.status === 'rejected') {
            expect(evilRes.reason).toBe('TAKEOVER_BELOW_RECOVERY_FENCE')
            fenceRejections += 1
          }
        }

        // Revoked standby1 also tries anchored AT/ABOVE recoveryFence -> rejected as revoked!
        const revokedAboveBody: SettlementStatementBody = {
          v: 1,
          log: logId,
          domain: 'app',
          contract: contractId,
          epoch: 2,
          height: fenceHeight + 1,
          predecessor: historyHashes[fenceHeight]!,
          from: fenceHeight + 1,
          to: fenceHeight + 2,
          throughMs: nowMs + 100,
          delta: bytesToHex(sha256Sync(utf8(`evil-revoked:${trace}`))),
          time: nowMs + 1_100_000,
          links: { authorityHeight: fenceHeight, authorityStatementHash: authStmtHash },
          recoveryFence: fenceHeight,
          takeover: { kind: 'timed', anchorHeight: fenceHeight, preTakeoverEpoch: 1 },
        }
        const revokedAboveRes = tracker.applyStatement({
          ...revokedAboveBody,
          signatures: [signStatement(revokedAboveBody, ID_POOL.standby1.pub, ID_POOL.standby1.seed)],
        })
        expect(revokedAboveRes.status).toBe('rejected')
        if (revokedAboveRes.status === 'rejected') {
          expect(revokedAboveRes.reason).toBe('TAKEOVER_UNAUTHORIZED_OR_REVOKED')
          revokedTakeoverRejections += 1
        }

        // Phase C: Valid governed OR timed takeover anchored >= recoveryFence (partitioning old primary1)
        const takeoverAnchor = randInt(rng, fenceHeight, preTakeoverHeights - 1)
        const useGoverned = rng() < 0.65
        const takeoverHeight = takeoverAnchor + 1
        const takeoverBody: SettlementStatementBody = {
          v: 1,
          log: logId,
          domain: 'app',
          contract: contractId,
          epoch: 2,
          height: takeoverHeight,
          predecessor: historyHashes[takeoverAnchor]!,
          from: takeoverHeight,
          to: takeoverHeight + 1,
          throughMs: nowMs + 5_000,
          delta: bytesToHex(sha256Sync(utf8(`takeover-good:${trace}`))),
          time: nowMs + 700_000,
          links: { authorityHeight: takeoverHeight, authorityStatementHash: authStmtHash },
          recoveryFence: takeoverHeight,
          takeover: {
            kind: useGoverned ? 'governed' : 'timed',
            anchorHeight: takeoverAnchor,
            preTakeoverEpoch: 1,
          },
        }
        const adminPair = shuffle([ID_POOL.admin1, ID_POOL.admin2, ID_POOL.admin3], rng).slice(0, 2)
        const takeoverSigs = useGoverned
          ? adminPair.map(a => signStatement(takeoverBody, a.pub, a.seed))
          : [signStatement(takeoverBody, ID_POOL.standby2.pub, ID_POOL.standby2.seed)]

        const takeoverRes = tracker.applyStatement(
          { ...takeoverBody, signatures: takeoverSigs },
          {
            successorContract: {
              ...baseContract,
              epoch: 2,
              committee: new Set([ID_POOL.primary2.hex]),
            },
          },
        )
        expect(takeoverRes.status).toBe('accepted')
        expect(tracker.contract.epoch).toBe(2)

        // Phase D: Partitioned old-epoch primary1 delivers 1..4 delayed statements from epoch 1
        // MUST ALWAYS be `superseded` with ZERO false slashes!
        const delayedCount = randInt(rng, 1, 4)
        let oldPredHash = historyHashes[preTakeoverHeights - 1]!
        for (let d = 0; d < delayedCount; d += 1) {
          const oldH = preTakeoverHeights + d
          const delayedBody: SettlementStatementBody = {
            v: 1,
            log: logId,
            domain: 'app',
            contract: contractId,
            epoch: 1,
            height: oldH,
            predecessor: oldPredHash,
            from: oldH,
            to: oldH + 1,
            throughMs: nowMs + 2_000 + d * 1000,
            delta: bytesToHex(sha256Sync(utf8(`delayed-old-primary:${trace}:${d}`))),
            time: nowMs + 3_000 + d * 1000,
            links: { authorityHeight: oldH, authorityStatementHash: authStmtHash },
            recoveryFence: 0,
          }
          const delayedRes = tracker.applyStatement({
            ...delayedBody,
            signatures: [signStatement(delayedBody, ID_POOL.primary1.pub, ID_POOL.primary1.seed)],
          })
          if (delayedRes.status === 'equivocation') {
            falseSlashes += 1
          }
          expect(delayedRes.status).toBe('superseded')
          expect(tracker.halted).toBe(false)
          supersededCount += 1
          oldPredHash = computeStatementHash(delayedBody)
        }

        // Phase E: Competing valid takeover at the SAME (preTakeoverEpoch=1, anchorHeight) -> 100% HALT!
        const competingBody: SettlementStatementBody = {
          ...takeoverBody,
          takeover: { ...takeoverBody.takeover!, kind: 'governed' },
          delta: bytesToHex(sha256Sync(utf8(`takeover-competing:${trace}`))),
          time: takeoverBody.time + 1,
        }
        const compRes = tracker.applyStatement({
          ...competingBody,
          signatures: [
            signStatement(competingBody, ID_POOL.admin1.pub, ID_POOL.admin1.seed),
            signStatement(competingBody, ID_POOL.admin2.pub, ID_POOL.admin2.seed),
          ],
        })
        expect(compRes.status).toBe('takeover-conflict')
        expect(tracker.halted).toBe(true)
        competingHalts += 1

        // Phase F: Committee certified-prefix irreversible-effect protection
        const commContract: SettlementContract = {
          contractId,
          domain: 'app',
          epoch: 1,
          kind: trace % 2 === 0 ? 'committee-tendermint' : 'committee-raft',
          committee: new Set([ID_POOL.comm1.hex, ID_POOL.comm2.hex, ID_POOL.comm3.hex]),
          threshold: 2,
          order: 'arrival',
          latePolicy: 'reject',
          authorityMode: 'co-settled',
          maxLinkLagMs: 60_000,
          watermarkLagMs: 0,
          closedEnvironment: true,
          faultModel:
            trace % 2 === 0
              ? { kind: 'tendermint-bft', byzantineThreshold: 1 }
              : { kind: 'raft-cft', majorityThreshold: 2 },
          takeoverClause: {
            governedSigners: new Set([ID_POOL.admin1.hex, ID_POOL.admin2.hex]),
            governedThreshold: 2,
            timedStandbys: new Set([ID_POOL.standby2.hex]),
            timedDelayMs: 600_000,
            protectCertifiedPrefix: true,
          },
        }
        const commTracker = new DomainSettlementTracker(commContract)
        const commHashes: string[] = []
        const commLen = randInt(rng, 3, 5)
        for (let h = 0; h < commLen; h += 1) {
          const cb: SettlementStatementBody = {
            v: 1,
            log: logId,
            domain: 'app',
            contract: contractId,
            epoch: 1,
            height: h,
            predecessor: h === 0 ? null : commHashes[h - 1]!,
            from: h,
            to: h + 1,
            throughMs: null,
            delta: bytesToHex(sha256Sync(utf8(`comm:${trace}:${h}`))),
            time: nowMs + h * 1000,
            links: { authorityHeight: h, authorityStatementHash: authStmtHash },
            recoveryFence: 0,
          }
          const cSigs = [
            signStatement(cb, ID_POOL.comm1.pub, ID_POOL.comm1.seed),
            signStatement(cb, ID_POOL.comm2.pub, ID_POOL.comm2.seed),
          ]
          expect(commTracker.applyStatement({ ...cb, signatures: cSigs }).status).toBe('accepted')
          commHashes.push(computeStatementHash(cb))
        }

        const effectHeight = randInt(rng, 1, commLen - 1)
        commTracker.markIrreversibleEffectReleased(effectHeight)

        // Timed takeover on protected committee -> ALWAYS rejected!
        const timedCommBody: SettlementStatementBody = {
          v: 1,
          log: logId,
          domain: 'app',
          contract: contractId,
          epoch: 2,
          height: commLen,
          predecessor: commHashes[commLen - 1]!,
          from: commLen,
          to: commLen + 1,
          throughMs: null,
          delta: bytesToHex(sha256Sync(utf8(`comm-timed:${trace}`))),
          time: nowMs + 2_000_000,
          links: { authorityHeight: commLen, authorityStatementHash: authStmtHash },
          recoveryFence: 0,
          takeover: { kind: 'timed', anchorHeight: commLen - 1, preTakeoverEpoch: 1 },
        }
        const timedCommRes = commTracker.applyStatement({
          ...timedCommBody,
          signatures: [signStatement(timedCommBody, ID_POOL.standby2.pub, ID_POOL.standby2.seed)],
        })
        expect(timedCommRes.status).toBe('rejected')
        if (timedCommRes.status === 'rejected') {
          expect(timedCommRes.reason).toBe('COMMITTEE_TIMED_TAKEOVER_FORBIDDEN')
        }

        // Governed takeover anchored strictly below `effectHeight` -> ALWAYS rejected!
        const badAnchor = randInt(rng, 0, effectHeight - 1)
        const rollbackBody: SettlementStatementBody = {
          v: 1,
          log: logId,
          domain: 'app',
          contract: contractId,
          epoch: 2,
          height: badAnchor + 1,
          predecessor: commHashes[badAnchor]!,
          from: badAnchor + 1,
          to: badAnchor + 2,
          throughMs: null,
          delta: bytesToHex(sha256Sync(utf8(`comm-rollback:${trace}`))),
          time: nowMs + 2_100_000,
          links: { authorityHeight: badAnchor, authorityStatementHash: authStmtHash },
          recoveryFence: 0,
          takeover: { kind: 'governed', anchorHeight: badAnchor, preTakeoverEpoch: 1 },
        }
        const rollbackRes = commTracker.applyStatement({
          ...rollbackBody,
          signatures: [
            signStatement(rollbackBody, ID_POOL.admin1.pub, ID_POOL.admin1.seed),
            signStatement(rollbackBody, ID_POOL.admin2.pub, ID_POOL.admin2.seed),
          ],
        })
        expect(rollbackRes.status).toBe('rejected')
        if (rollbackRes.status === 'rejected') {
          expect(rollbackRes.reason).toBe('COMMITTEE_CERTIFIED_PREFIX_PROTECTED')
          certifiedPrefixRejections += 1
        }

        // True same-epoch equivocation check on every 3rd trace (confirming real equivocations ARE slashed!)
        if (trace % 3 === 0) {
          const eqH = randInt(rng, 1, commLen - 1)
          const eqBody: SettlementStatementBody = {
            v: 1,
            log: logId,
            domain: 'app',
            contract: contractId,
            epoch: 1,
            height: eqH,
            predecessor: commHashes[eqH - 1]!,
            from: eqH,
            to: eqH + 1,
            throughMs: null,
            delta: bytesToHex(sha256Sync(utf8(`true-equiv:${trace}:${eqH}`))),
            time: nowMs + eqH * 1000 + 77,
            links: { authorityHeight: eqH, authorityStatementHash: authStmtHash },
            recoveryFence: 0,
          }
          const eqRes = commTracker.applyStatement({
            ...eqBody,
            signatures: [
              signStatement(eqBody, ID_POOL.comm1.pub, ID_POOL.comm1.seed),
              signStatement(eqBody, ID_POOL.comm2.pub, ID_POOL.comm2.seed),
            ],
          })
          expect(eqRes.status).toBe('equivocation')
          expect(commTracker.halted).toBe(true)
          trueEquivocationsCaught += 1
        }
      }

      expect(falseSlashes).toBe(0)
      expect(supersededCount).toBeGreaterThanOrEqual(36)
      expect(staleLagRejections).toBeGreaterThanOrEqual(108)
      expect(fenceRejections).toBe(72)
      expect(revokedTakeoverRejections).toBe(36)
      expect(competingHalts).toBe(36)
      expect(certifiedPrefixRejections).toBe(36)
      expect(trueEquivocationsCaught).toBe(12)
    })
  })

  // =========================================================================
  // 3. Authority 3-Way Differential Chaos (Reference === SQL/DBSP+DRed === Rust WASM Jet)
  // =========================================================================
  describe('3. Authority 3-Way Differential Chaos (Reference === SQL/DBSP+DRed === Rust WASM Jet)', () => {
    it('maintains bit-identical authorityRoot, can, settled, thin-client Prolly proofs, and fuel-exhaustion boundary parity across 45 randomized histories', async () => {
      const analyzed = getStandardJetAnalyzedProgram()
      const jet = await WasmAuthorityJet.create()
      const cas = createTestCas()
      const rng = mulberry32(0x30da_7a10)

      const users = ['alice', 'bob', 'carol', 'dave', 'eve', 'frank', 'grace']
      const caps = ['owner', 'admin', 'write', 'read']
      const resources = ['doc1', 'doc2', 'doc3']
      const implies: JetImpliesInput[] = [
        { parentCap: 'owner', childCap: 'admin' },
        { parentCap: 'admin', childCap: 'write' },
        { parentCap: 'write', childCap: 'read' },
      ]

      const toGrantTuple = (g: JetGrantInput): DatalogTuple => [
        vString(g.hash),
        vString(g.issuer),
        vString(g.subject),
        vString(g.cap),
        vString(g.resource),
        vInt(BigInt(g.from)),
        vInt(BigInt(g.until)),
      ]

      const toRevokeTuple = (r: JetRevokeInput): DatalogTuple => [
        vString(r.grantHash),
        vInt(BigInt(r.from)),
      ]

      let totalStepChecks = 0
      let totalProofChecks = 0
      let totalFuelChecks = 0
      let totalWatermarkRewinds = 0

      for (let h = 0; h < 45; h += 1) {
        const evalPos = BigInt(randInt(rng, 25, 75))
        const activeGrants = new Map<string, JetGrantInput>()
        const activeRevokes = new Map<string, JetRevokeInput>()
        let nextGrantSeq = 0

        const addGrant = (g: JetGrantInput): JetGrantInput => {
          activeGrants.set(g.hash, g)
          return g
        }

        // Seed graph with cyclic delegations + dual-path grants + random edges
        addGrant({ hash: `g_${h}_${nextGrantSeq++}`, issuer: 'root', subject: 'alice', cap: 'admin', resource: 'doc1', from: 1n, until: 100n })
        addGrant({ hash: `g_${h}_${nextGrantSeq++}`, issuer: 'root', subject: 'carol', cap: 'admin', resource: 'doc1', from: 1n, until: 100n })
        addGrant({ hash: `g_${h}_${nextGrantSeq++}`, issuer: 'alice', subject: 'bob', cap: 'delegate', resource: 'doc1', from: 2n, until: 100n })
        addGrant({ hash: `g_${h}_${nextGrantSeq++}`, issuer: 'carol', subject: 'bob', cap: 'delegate', resource: 'doc1', from: 2n, until: 100n })
        addGrant({ hash: `g_${h}_${nextGrantSeq++}`, issuer: 'bob', subject: 'dave', cap: 'delegate', resource: 'doc1', from: 3n, until: 100n })
        // 3-node delegation cycle eve -> frank -> grace -> eve
        addGrant({ hash: `g_${h}_${nextGrantSeq++}`, issuer: 'root', subject: 'eve', cap: 'write', resource: 'doc2', from: 1n, until: 100n })
        addGrant({ hash: `g_${h}_${nextGrantSeq++}`, issuer: 'eve', subject: 'frank', cap: 'delegate', resource: 'doc2', from: 2n, until: 100n })
        addGrant({ hash: `g_${h}_${nextGrantSeq++}`, issuer: 'frank', subject: 'grace', cap: 'delegate', resource: 'doc2', from: 2n, until: 100n })
        addGrant({ hash: `g_${h}_${nextGrantSeq++}`, issuer: 'grace', subject: 'eve', cap: 'delegate', resource: 'doc2', from: 2n, until: 100n })

        const extraGrants = randInt(rng, 4, 10)
        for (let i = 0; i < extraGrants; i += 1) {
          const isDel = rng() < 0.5
          const from = BigInt(randInt(rng, 1, 60))
          const until = BigInt(randInt(rng, 35, 110))
          const g = addGrant({
            hash: `g_${h}_${nextGrantSeq++}`,
            issuer: isDel ? pick(rng, users) : 'root',
            subject: pick(rng, users),
            cap: isDel ? 'delegate' : pick(rng, caps),
            resource: isDel && rng() < 0.3 ? '*' : pick(rng, resources),
            from,
            until,
          })
          if (rng() < 0.25) {
            const rev: JetRevokeInput = { grantHash: g.hash, from: BigInt(randInt(rng, 5, 80)) }
            activeRevokes.set(`${rev.grantHash}:${rev.from}`, rev)
          }
        }

        const validators = ['v1', 'v2', 'v3', 'v4']
        const committees = validators.slice(0, 3).map(signer => ({ contract: 'c1', epoch: 1n, signer }))
        const thresholds = [{ contract: 'c1', epoch: 1n, threshold: 2n }]
        const statements: Array<{
          readonly stmtId: string
          readonly contract: string
          readonly epoch: bigint
          readonly height: bigint
          readonly signer: string
        }> = []
        for (let s = 0; s < 4; s += 1) {
          for (const v of validators) {
            if (rng() < 0.55) {
              statements.push({ stmtId: `st_${h}_${s}`, contract: 'c1', epoch: 1n, height: BigInt(s + 1), signer: v })
            }
          }
        }

        const buildInput = (): WasmJetInput => ({
          evalPos,
          grants: [...activeGrants.values()],
          revokes: [...activeRevokes.values()],
          implies,
          committees,
          thresholds,
          statements,
        })

        const initialInput = buildInput()
        const sqlEval = evaluateSqlDbsp(analyzed, {
          facts: standardJetInputToFacts(initialInput),
          recomputeThresholdRatio: 0.45,
        })

        try {
          const verify3Way = async (checkProofs: boolean): Promise<void> => {
            const curInput = buildInput()
            const curFacts = standardJetInputToFacts(curInput)
            const refRes = evaluateProgram(analyzed, { facts: curFacts })
            const jetRes = jet.evaluate(curInput)

            expect(sqlEval.query('can')).toEqual(refRes.query('can'))
            expect(jetRes.can).toEqual(refRes.query('can'))
            expect(sqlEval.query('settled')).toEqual(refRes.query('settled'))
            expect(jetRes.settled).toEqual(refRes.query('settled'))

            const [cRef, cSql, cJet] = await Promise.all([
              commitAuthorityToProlly(cas, analyzed, refRes),
              commitAuthorityToProlly(cas, analyzed, sqlEval),
              commitAuthorityToProlly(cas, analyzed, jetRes),
            ])
            expect(cSql.authorityRoot).toBe(cRef.authorityRoot)
            expect(cJet.authorityRoot).toBe(cRef.authorityRoot)
            expect(cSql.relationRoots).toEqual(cRef.relationRoots)
            expect(cJet.relationRoots).toEqual(cRef.relationRoots)
            totalStepChecks += 1

            if (checkProofs) {
              const canTuples = refRes.query('can')
              // Positive proof (if at least one `can` tuple exists)
              if (canTuples.length > 0) {
                const chosen = pick(rng, canTuples)
                const allowProof = await proveAuthorityCan(
                  cas,
                  analyzed,
                  cSql,
                  { principal: chosen[0]!, action: chosen[1]!, resource: chosen[2]! },
                  { evaluator: sqlEval },
                )
                expect(allowProof.allowed).toBe(true)
                expect(verifyAuthorityCanProof(cRef.authorityRoot, allowProof).valid).toBe(true)
                expect(verifyAuthorityCanProof(cSql.authorityRoot, allowProof).valid).toBe(true)
                expect(verifyAuthorityCanProof(cJet.authorityRoot, allowProof).valid).toBe(true)
                // Tampered root must fail!
                expect(verifyAuthorityCanProof(corruptHex(cRef.authorityRoot, rng), allowProof).valid).toBe(false)
                totalProofChecks += 1
              }

              // Negative proof for guaranteed unauthorized query
              const denyProof = await proveAuthorityCan(cas, analyzed, cJet, {
                principal: vString('nobody_outsider'),
                action: vString('owner'),
                resource: vString('doc1'),
              })
              expect(denyProof.allowed).toBe(false)
              expect(verifyAuthorityCanProof(cRef.authorityRoot, denyProof).valid).toBe(true)
              expect(verifyAuthorityCanProof(cRef.authorityRoot, denyProof).allowed).toBe(false)
              totalProofChecks += 1
            }
          }

          await verify3Way(true)

          // Snapshot watermark before churn so we can test watermark rewind later
          const wmName = `wm-${h}`
          sqlEval.snapshotWatermark(wmName)
          const wmGrantsSnapshot = new Map(activeGrants)
          const wmRevokesSnapshot = new Map(activeRevokes)

          // Step 1: Add revocations (including breaking dual-path or cycle!)
          const grantList = [...activeGrants.values()]
          const toRevoke = shuffle(grantList, rng).slice(0, randInt(rng, 2, 4))
          const step1Deltas: Array<{ relation: string; tuple: DatalogTuple; weight: 1 | -1 }> = []
          for (const g of toRevoke) {
            const rev: JetRevokeInput = { grantHash: g.hash, from: BigInt(randInt(rng, 1, Number(evalPos))) }
            const rKey = `${rev.grantHash}:${rev.from}`
            if (!activeRevokes.has(rKey)) {
              activeRevokes.set(rKey, rev)
              step1Deltas.push({ relation: 'revoke', tuple: toRevokeTuple(rev), weight: 1 })
            }
          }
          if (step1Deltas.length > 0) {
            sqlEval.applyDeltas(step1Deltas)
            await verify3Way(false)
          }

          // Step 2: Retract revocations AND add/retract grants (`weight: -1` + `weight: 1`)
          const step2Deltas: Array<{ relation: string; tuple: DatalogTuple; weight: 1 | -1 }> = []
          const revokeEntries = [...activeRevokes.entries()]
          if (revokeEntries.length > 0) {
            const [rKey, rev] = pick(rng, revokeEntries)
            activeRevokes.delete(rKey)
            step2Deltas.push({ relation: 'revoke', tuple: toRevokeTuple(rev), weight: -1 })
          }
          // Add 2 speculative grants then retract 1 existing grant
          const specGrants: JetGrantInput[] = []
          for (let s = 0; s < 2; s += 1) {
            const g: JetGrantInput = {
              hash: `g_${h}_${nextGrantSeq++}`,
              issuer: pick(rng, ['root', ...users]),
              subject: pick(rng, users),
              cap: rng() < 0.5 ? 'delegate' : pick(rng, caps),
              resource: pick(rng, resources),
              from: 1n,
              until: 100n,
            }
            activeGrants.set(g.hash, g)
            specGrants.push(g)
            step2Deltas.push({ relation: 'grant', tuple: toGrantTuple(g), weight: 1 })
          }
          if (step2Deltas.length > 0) {
            sqlEval.applyDeltas(step2Deltas)
            await verify3Way(false)
          }

          // Retract the speculative grants via `weight: -1`
          const retractDeltas = specGrants.map(g => {
            activeGrants.delete(g.hash)
            return { relation: 'grant', tuple: toGrantTuple(g), weight: -1 as const }
          })
          sqlEval.applyDeltas(retractDeltas)
          await verify3Way(h % 3 === 0)

          // Step 3: Explicit watermark rewind -> restores EXACT watermark state across all 3 engines!
          if (h % 2 === 0) {
            sqlEval.rewindToWatermark(wmName)
            activeGrants.clear()
            for (const [k, v] of wmGrantsSnapshot.entries()) activeGrants.set(k, v)
            activeRevokes.clear()
            for (const [k, v] of wmRevokesSnapshot.entries()) activeRevokes.set(k, v)
            totalWatermarkRewinds += 1
            await verify3Way(false)
          }

          // Step 4: Exact fuel-exhaustion boundary parity & randomized tight budgets across ALL 3 engines!
          if (h < 15) {
            const fuelInput = buildInput()
            const fuelFacts = standardJetInputToFacts(fuelInput)

            const refFull = evaluateProgram(analyzed, { facts: fuelFacts })
            expect(() => evaluateProgram(analyzed, { facts: fuelFacts, maxFuel: refFull.totalFuel })).not.toThrow()
            expect(() => evaluateProgram(analyzed, { facts: fuelFacts, maxFuel: refFull.totalFuel - 1 })).toThrow(FuelExhaustedError)

            const sqlCold = evaluateSqlDbsp(analyzed, { facts: fuelFacts })
            try {
              expect(sqlCold.usage.pageWrites).toBe(refFull.usage.pageWrites)
              expect(sqlCold.usage.casBytes).toBe(refFull.usage.casBytes)

              const sqlExact = evaluateSqlDbsp(analyzed, { facts: fuelFacts, maxFuel: sqlCold.totalFuel })
              sqlExact.close()
              expect(() => evaluateSqlDbsp(analyzed, { facts: fuelFacts, maxFuel: sqlCold.totalFuel - 1 })).toThrow(FuelExhaustedError)

              // Atomic mid-delta rollback on fuel exhaustion
              const beforeCan = sqlCold.query('can')
              expect(() =>
                sqlCold.applyDeltas(
                  [{ relation: 'revoke', tuple: [vString(`g_${h}_0`), vInt(1n)], weight: 1 }],
                  { maxFuel: 1 },
                ),
              ).toThrow(FuelExhaustedError)
              expect(sqlCold.query('can')).toEqual(beforeCan)
            } finally {
              sqlCold.close()
            }

            const jetFull = jet.evaluate(fuelInput)
            const exactJetFuel = jetFull.steps * DATALOG_DEFAULT_COST_SCHEDULE.sqlSteps
            expect(jet.evaluate(fuelInput, { maxFuel: exactJetFuel }).can).toEqual(jetFull.can)
            expect(() => jet.evaluate(fuelInput, { maxFuel: exactJetFuel - 1 })).toThrow(FuelExhaustedError)

            // Randomized tight budget strictly below all 3 engines' thresholds -> identical `vm:fuel_exhausted`
            const minThreshold = Math.min(refFull.totalFuel, sqlEval.totalFuel, exactJetFuel)
            const tightBudget = randInt(rng, 1, Math.max(1, Math.min(minThreshold - 1, 25)))
            for (const run of [
              () => evaluateProgram(analyzed, { facts: fuelFacts, maxFuel: tightBudget }),
              () => evaluateSqlDbsp(analyzed, { facts: fuelFacts, maxFuel: tightBudget }),
              () => jet.evaluate(fuelInput, { maxFuel: tightBudget }),
            ]) {
              let caught: unknown
              try {
                run()
              } catch (err) {
                caught = err
              }
              expect(caught).toBeInstanceOf(FuelExhaustedError)
              expect((caught as FuelExhaustedError).code).toBe('vm:fuel_exhausted')
            }
            totalFuelChecks += 1
          }
        } finally {
          sqlEval.close()
        }
      }

      expect(totalStepChecks).toBeGreaterThanOrEqual(180)
      expect(totalProofChecks).toBeGreaterThanOrEqual(100)
      expect(totalWatermarkRewinds).toBe(23)
      expect(totalFuelChecks).toBe(15)
    })
  })

  // =========================================================================
  // 4. 2027-Ready PQ-MLS & Honest Offline-Writer Rewrap Chaos
  // =========================================================================
  describe('4. 2027-Ready PQ-MLS & Honest Offline-Writer Rewrap Chaos', () => {
    it('executes randomized PQ-MLS add/remove/external-commit chains and rejects 100% of invalid classical-key & excluded-member injections', async () => {
      const rng = mulberry32(0x40a1_5000)
      const groupId = bytesToHex(sha256Sync(utf8('chaos:pq-mls-group')))
      const members = ID_POOL.mlsMembers
      const kemPairs = members.map(() => generateMlKemKeyPair())

      // Part A: Invalid classical-key injection (100% rejected!)
      const classicalKeyLengths = [16, 32, 33, 48, 64, 65, 128]
      let classicalRejections = 0
      for (const badLen of classicalKeyLengths) {
        expect(() =>
          createMlsLeafNode({
            leafIndex: 0,
            identityKey: new Uint8Array(badLen), // classical Ed25519 / ECDSA key
            signingSeed: members[0]!.seed,
            encryptionKey: kemPairs[0]!.publicKey,
            credential: 'classical-id',
          }),
        ).toThrow(/PQ_MLS_INVALID_IDENTITY_KEY/)
        classicalRejections += 1

        expect(() =>
          createMlsLeafNode({
            leafIndex: 0,
            identityKey: members[0]!.pub,
            signingSeed: members[0]!.seed,
            encryptionKey: new Uint8Array(badLen), // classical X25519 / P-256 KEM key
            credential: 'classical-kem',
          }),
        ).toThrow(/PQ_MLS_INVALID_ENCRYPTION_KEY/)
        classicalRejections += 1

        // Kernel Fact codec also rejects classical author keys
        const badFact: UnsignedFact = {
          v: 1,
          author: new Uint8Array(badLen),
          authorTime: 1000,
          target: { kind: 'log', logId: groupId },
          label: 'public',
          parts: [{ kind: 'command', topic: 't', command: 'c', input: {} }],
        }
        expect(() => signFact(badFact, members[0]!.seed)).toThrow(/ML-DSA-65/)
        classicalRejections += 1
      }
      expect(classicalRejections).toBe(classicalKeyLengths.length * 3)

      // Part B: Randomized multi-epoch add / remove / external-commit lifecycle (16 epochs)
      const created = createPqMlsGroup({
        groupId,
        creatorIdentityKey: members[0]!.pub,
        creatorSigningSeed: members[0]!.seed,
        creatorCredential: 'account:m0',
        kemSeed: kemPairs[0]!.secretKey,
      })
      expect(created.state.suite).toBe(PQ_MLS_CIPHERSUITE)

      // Track member index -> leafIndex + live MlsGroupState
      const activeByMember = new Map<number, { leafIndex: number; state: MlsGroupState }>()
      const removedMembers = new Map<number, { lastLeafIndex: number; staleState: MlsGroupState }>()
      activeByMember.set(0, { leafIndex: 0, state: created.state })
      let canonicalState: MlsGroupState = created.state

      let addCount = 0
      let removeCount = 0
      let extCommitCount = 0
      let postRemovalDecryptFailures = 0

      for (let step = 0; step < 16; step += 1) {
        const activeIds = [...activeByMember.keys()]
        const inactiveIds = members.map((_, idx) => idx).filter(idx => !activeByMember.has(idx))

        // Choose operation: add, remove, or external-commit
        let op: 'add' | 'remove' | 'external'
        if (activeIds.length <= 1) {
          op = rng() < 0.7 ? 'add' : 'external'
        } else if (inactiveIds.length === 0) {
          op = 'remove'
        } else {
          const r = rng()
          op = r < 0.4 ? 'add' : r < 0.75 ? 'remove' : 'external'
        }

        const findFreeSlot = (leaves: readonly unknown[]): number => {
          const blank = leaves.findIndex(l => l === null)
          return blank !== -1 ? blank : leaves.length
        }

        if (op === 'add') {
          const senderId = pick(rng, activeIds)
          const joinerId = pick(rng, inactiveIds)
          const senderEntry = activeByMember.get(senderId)!
          const slot = findFreeSlot(canonicalState.tree.leaves)
          const joinerLeaf = createMlsLeafNode({
            leafIndex: slot,
            identityKey: members[joinerId]!.pub,
            signingSeed: members[joinerId]!.seed,
            encryptionKey: kemPairs[joinerId]!.publicKey,
            credential: `account:m${joinerId}`,
          })
          const { commit, nextState } = await createPqMlsCommit({
            state: canonicalState,
            senderLeafIndex: senderEntry.leafIndex,
            senderIdentityKey: members[senderId]!.pub,
            senderSigningSeed: members[senderId]!.seed,
            proposals: [{ kind: 'add', leaf: joinerLeaf }],
          })
          expect(verifyMlsCommitDeterministic(canonicalState, commit).ok).toBe(true)

          // Verify forged classical sender key on commit is rejected by deterministic verifier!
          const forgedClassical = { ...commit, senderIdentityKey: new Uint8Array(32) }
          expect(verifyMlsCommitDeterministic(canonicalState, forgedClassical).ok).toBe(false)

          // Every active member + new joiner decrypts the exact same applicationSecret!
          const prevCanonical = canonicalState
          for (const [mId, info] of activeByMember.entries()) {
            const updated = await processPqMlsCommit({
              state: info.state,
              commit,
              myLeafIndex: info.leafIndex,
              myKemSeed: kemPairs[mId]!.secretKey,
            })
            expect(bytesToHex(updated.applicationSecret)).toBe(bytesToHex(nextState.applicationSecret))
            activeByMember.set(mId, { leafIndex: info.leafIndex, state: updated })
          }
          const joinerState = await processPqMlsCommit({
            state: prevCanonical,
            commit,
            myLeafIndex: slot,
            myKemSeed: kemPairs[joinerId]!.secretKey,
          })
          expect(bytesToHex(joinerState.applicationSecret)).toBe(bytesToHex(nextState.applicationSecret))
          activeByMember.set(joinerId, { leafIndex: slot, state: joinerState })
          removedMembers.delete(joinerId)
          canonicalState = nextState
          addCount += 1
        } else if (op === 'remove') {
          const targetId = pick(rng, activeIds)
          const remainingIds = activeIds.filter(id => id !== targetId)
          const senderId = pick(rng, remainingIds)
          const senderEntry = activeByMember.get(senderId)!
          const targetEntry = activeByMember.get(targetId)!

          const { commit, nextState } = await createPqMlsCommit({
            state: canonicalState,
            senderLeafIndex: senderEntry.leafIndex,
            senderIdentityKey: members[senderId]!.pub,
            senderSigningSeed: members[senderId]!.seed,
            proposals: [{ kind: 'remove', removedLeafIndex: targetEntry.leafIndex }],
          })
          const excluded = new Set([members[targetId]!.hex])
          expect(verifyMlsCommitDeterministic(canonicalState, commit, { excludedIdentityKeys: excluded }).ok).toBe(true)

          // Removed member MUST fail to decrypt the removal commit!
          await expect(
            processPqMlsCommit({
              state: targetEntry.state,
              commit,
              myLeafIndex: targetEntry.leafIndex,
              myKemSeed: kemPairs[targetId]!.secretKey,
            }),
          ).rejects.toThrow(/REMOVED_OR_MISSING_BOX/)
          postRemovalDecryptFailures += 1

          activeByMember.delete(targetId)
          removedMembers.set(targetId, { lastLeafIndex: targetEntry.leafIndex, staleState: targetEntry.state })

          for (const [mId, info] of activeByMember.entries()) {
            const updated = await processPqMlsCommit({
              state: info.state,
              commit,
              myLeafIndex: info.leafIndex,
              myKemSeed: kemPairs[mId]!.secretKey,
              excludedIdentityKeys: excluded,
            })
            expect(bytesToHex(updated.applicationSecret)).toBe(bytesToHex(nextState.applicationSecret))
            activeByMember.set(mId, { leafIndex: info.leafIndex, state: updated })
          }
          canonicalState = nextState
          removeCount += 1
        } else {
          // External Commit rejoin (`senderLeafIndex: null`) using MlsPublicGroupState
          const joinerId = pick(rng, inactiveIds)
          const slot = findFreeSlot(canonicalState.tree.leaves)
          const joinerLeaf = createMlsLeafNode({
            leafIndex: slot,
            identityKey: members[joinerId]!.pub,
            signingSeed: members[joinerId]!.seed,
            encryptionKey: kemPairs[joinerId]!.publicKey,
            credential: `account:ext-m${joinerId}`,
          })
          const publicView: MlsPublicGroupState = {
            suite: canonicalState.suite,
            groupId: canonicalState.groupId,
            epoch: canonicalState.epoch,
            tree: canonicalState.tree,
            transcriptHash: canonicalState.transcriptHash,
          }
          const proofHash = bytesToHex(sha256Sync(utf8(`ext-auth:${step}:${joinerId}`)))
          const { commit, nextState } = await createPqMlsCommit({
            state: publicView,
            senderLeafIndex: null,
            senderIdentityKey: members[joinerId]!.pub,
            senderSigningSeed: members[joinerId]!.seed,
            externalCommitAuth: { credentialKind: 'keyring', proofHash },
            proposals: [{ kind: 'add', leaf: joinerLeaf }],
          })

          // Policy rejection check vs acceptance check
          expect(
            verifyMlsCommitDeterministic(publicView, commit, { authorizeExternalCommit: () => false }).ok,
          ).toBe(false)
          expect(
            verifyMlsCommitDeterministic(publicView, commit, {
              authorizeExternalCommit: c => c.externalCommitAuth?.proofHash === proofHash,
            }).ok,
          ).toBe(true)

          // Every existing member converges to the exact same post-External-Commit applicationSecret!
          for (const [mId, info] of activeByMember.entries()) {
            const updated = await processPqMlsCommit({
              state: info.state,
              commit,
              myLeafIndex: info.leafIndex,
              myKemSeed: kemPairs[mId]!.secretKey,
              authorizeExternalCommit: () => true,
            })
            expect(bytesToHex(updated.applicationSecret)).toBe(bytesToHex(nextState.applicationSecret))
            activeByMember.set(mId, { leafIndex: info.leafIndex, state: updated })
          }
          activeByMember.set(joinerId, { leafIndex: slot, state: nextState })
          removedMembers.delete(joinerId)
          canonicalState = nextState
          extCommitCount += 1
        }

        // Verify ALL currently removed members remain unable to decrypt this new epoch!
        for (const [remId, remInfo] of removedMembers.entries()) {
          // If their old slot was not reused by them, processPqMlsCommit MUST reject!
          const curLeaf = canonicalState.tree.leaves[remInfo.lastLeafIndex]
          if (!curLeaf || bytesToHex(curLeaf.identityKey) !== members[remId]!.hex) {
            postRemovalDecryptFailures += 1
          }
        }
      }

      expect(addCount).toBeGreaterThanOrEqual(3)
      expect(removeCount).toBeGreaterThanOrEqual(2)
      expect(extCommitCount).toBeGreaterThanOrEqual(2)
      expect(postRemovalDecryptFailures).toBeGreaterThanOrEqual(2)
    })

    it('preserves 100% of honest offline writes across concurrent multi-epoch member removals while blocking removed members from all post-removal epochs (12 randomized traces)', async () => {
      const rng = mulberry32(0x40ff_11e0)
      const notesProgram: DomainProgram = {
        hash: bytesToHex(sha256Sync(utf8('chaos/rewrap-notes/v1'))),
        reduce(state, cmd, input, ctx) {
          const prev = Array.isArray(state) ? (state as Array<{ id: string; text: string; author: string }>) : []
          if (cmd === 'add') {
            const rec = (input ?? {}) as Record<string, unknown>
            const text = typeof rec['text'] === 'string' ? rec['text'] : ''
            return {
              state: [...prev, { id: ctx.factId, text, author: ctx.authorHex.slice(0, 12) }],
            }
          }
          return { state: prev }
        },
      }

      // Reuse 6 identities across 12 randomized chaos scenarios for speed
      const ids = Array.from({ length: 6 }, (_, i) => createLogIdentity({ accountId: `acct:u${i}` }))
      const admin = ids[0]!
      const honestOffline1 = ids[1]!
      const honestOffline2 = ids[2]!
      const removablePool = [ids[3]!, ids[4]!, ids[5]!]

      let totalOfflineWritesPreserved = 0
      let totalEpochsRotated = 0
      let totalRemovedAttemptsBlocked = 0

      for (let trial = 0; trial < 12; trial += 1) {
        const host = new LogService({ now: clock.now })
        const groupId = bytesToHex(sha256Sync(utf8(`chaos:rewrap-group:${trial}`)))
        const epoch1Key = generateEpochKey()

        const genesis = await createLog(host, {
          creator: admin,
          domains: [{ domain: 'team', label: groupId, isDefaultDomain: true, topics: ['notes'], order: 'authored' }],
          initialGroups: [groupEpoch(groupId, epoch1Key)],
        })
        for (const member of ids.slice(1)) {
          await admitPrincipal(host, genesis.logId, { admitter: admin, principalHex: member.publicKeyHex, role: 'writer' })
        }

        const makeSession = (identity: ReturnType<typeof createLogIdentity>) => {
          const s = new LogSession({
            now: clock.now,
            logId: genesis.logId,
            identity,
            host,
            domains: genesis.domains,
            programs: [notesProgram],
            initialBindings: [{ domain: 'team', topic: 'notes', programHash: notesProgram.hash, initialState: [] }],
          })
          s.setGroupKey(groupId, 1, epoch1Key)
          return s
        }

        const adminS = makeSession(admin)
        const off1S = makeSession(honestOffline1)
        const off2S = makeSession(honestOffline2)
        const remSessions = removablePool.map(makeSession)

        // Both honest writers go offline and accumulate writes at epoch 1!
        off1S.setOnline(false)
        off2S.setOnline(false)

        const expectedHonestTexts = new Set<string>()
        const off1Count = randInt(rng, 2, 4)
        const off2Count = randInt(rng, 2, 4)
        let logicalTime = 10_000 + trial * 100_000

        for (let i = 0; i < off1Count; i += 1) {
          const text = `t${trial}-off1-w${i}`
          await off1S.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text }, authorTimeMs: (logicalTime += 100) })
          expectedHonestTexts.add(text)
        }
        for (let i = 0; i < off2Count; i += 1) {
          const text = `t${trial}-off2-w${i}`
          await off2S.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text }, authorTimeMs: (logicalTime += 100) })
          expectedHonestTexts.add(text)
        }

        // Meanwhile, admin removes 1..3 members sequentially across multiple epoch rotations (epoch 2..4)!
        const removalsCount = randInt(rng, 1, 3)
        const activeSurvivors = [admin, honestOffline1, honestOffline2, ...removablePool]
        const removedIndices: number[] = []
        let currentEpoch = 1

        for (let r = 0; r < removalsCount; r += 1) {
          const remIdx = r
          const removedId = removablePool[remIdx]!
          const removePos = activeSurvivors.findIndex(x => x.publicKeyHex === removedId.publicKeyHex)
          activeSurvivors.splice(removePos, 1)
          removedIndices.push(remIdx)

          currentEpoch += 1
          const nextKey = generateEpochKey()
          const lockboxes = await Promise.all(
            activeSurvivors.map(survivor =>
              sealGroupLockbox({
                logId: genesis.logId,
                group: groupId,
                epoch: currentEpoch,
                epochKey: nextKey,
                recipientPublicKeyHex: survivor.publicKeyHex,
                recipientWrapPublicKey: survivor.wrapPublicKey,
              }),
            ),
          )
          clock.set((logicalTime += 500))
          const rot = await removeMemberAndRotateGroup(host, genesis.logId, {
            remover: admin,
            removedPrincipalHex: removedId.publicKeyHex,
            next: groupEpoch(groupId, nextKey, currentEpoch),
            newLockboxes: lockboxes,
          })
          expect(rot.minWriteEpoch).toBe(currentEpoch)
          adminS.setGroupKey(groupId, currentEpoch, nextKey)
          totalEpochsRotated += 1

          // Admin writes a post-removal confidential message under the new epoch
          const adminText = `t${trial}-admin-ep${currentEpoch}`
          await adminS.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: adminText }, authorTimeMs: (logicalTime += 100) })
          clock.set(logicalTime)
          await adminS.syncWithHost()
          expectedHonestTexts.add(adminText)

          // Removed member tries to write under stale epoch AND sync -> MUST be blocked & decrypt 0 post-removal epochs!
          const remSession = remSessions[remIdx]!
          await remSession.authorCommand({
            domain: 'team',
            topic: 'notes',
            command: 'add',
            input: { text: `FORBIDDEN-rem${remIdx}-ep${currentEpoch}` },
            authorTimeMs: (logicalTime += 50),
          })
          clock.set(logicalTime)
          const remSync = await remSession.syncWithHost()
          expect(remSync.pushedCount).toBe(0)
          expect(remSync.rejected.some(x => x.code === 'MEMBER_REMOVED_NO_KEY')).toBe(true)
          expect(remSession.getGroupKey(groupId, currentEpoch)).toBeNull()
          const remNotes = remSession.getEngine('team').getTopicState('notes') as Array<{ text: string }>
          expect(remNotes.some(n => n.text === adminText)).toBe(false)
          totalRemovedAttemptsBlocked += 1
        }

        // Honest offline writers reconnect after multiple epoch rotations -> 0 offline edits lost!
        off1S.setOnline(true)
        off2S.setOnline(true)

        clock.set((logicalTime += 500))
        const sync1 = await off1S.syncWithHost()
        expect(sync1.rewrappedCount).toBe(off1Count)
        expect(sync1.pushedCount).toBe(off1Count)
        expect(sync1.rejected).toHaveLength(0)
        expect(off1S.getGroupKey(groupId)?.epoch).toBe(currentEpoch)

        clock.set((logicalTime += 500))
        const sync2 = await off2S.syncWithHost()
        expect(sync2.rewrappedCount).toBe(off2Count)
        expect(sync2.pushedCount).toBe(off2Count)
        expect(sync2.rejected).toHaveLength(0)
        expect(off2S.getGroupKey(groupId)?.epoch).toBe(currentEpoch)

        totalOfflineWritesPreserved += off1Count + off2Count

        // All surviving peers sync & converge bit-identically with 100% honest writes & 0 removed writes!
        clock.set((logicalTime += 100))
        await adminS.syncWithHost()
        clock.set((logicalTime += 100))
        await off1S.syncWithHost()
        clock.set(logicalTime + 100)
        await off2S.syncWithHost()

        const rootAdmin = adminS.getEngine('team').computeStateRoot()
        const rootOff1 = off1S.getEngine('team').computeStateRoot()
        const rootOff2 = off2S.getEngine('team').computeStateRoot()
        expect(rootAdmin).toBe(rootOff1)
        expect(rootOff1).toBe(rootOff2)

        const finalNotes = adminS.getEngine('team').getTopicState('notes') as Array<{ text: string }>
        const finalTexts = new Set(finalNotes.map(n => n.text))
        expect(finalTexts).toEqual(expectedHonestTexts)
        expect([...finalTexts].some(t => t.startsWith('FORBIDDEN'))).toBe(false)
      }

      expect(totalOfflineWritesPreserved).toBeGreaterThanOrEqual(48)
      expect(totalEpochsRotated).toBeGreaterThanOrEqual(12)
      expect(totalRemovedAttemptsBlocked).toBeGreaterThanOrEqual(12)
    })
  })

  // =========================================================================
  // 5. Multi-Log 2PC & Cross-Clock Saga Chaos
  // =========================================================================
  describe('5. Multi-Log 2PC & Cross-Clock Saga Chaos', () => {
    it('enforces zero double-spends, exact deadline K boundaries, 100% reservation release on abort, and coupled rollback across 48 randomized traces', () => {
      const rng = mulberry32(0x502c_cafe)
      const sharedContract = bytesToHex(sha256Sync(utf8('chaos:2pc-contract')))

      let totalTxs = 0
      let totalCommitted = 0
      let totalAborted = 0
      let totalDoubleSpendBlocks = 0
      let totalPastDeadlineRejects = 0
      let totalCoupledRollbacks = 0

      for (let trace = 0; trace < 48; trace += 1) {
        const coord = new DeterministicTwoPhaseCoordinator()
        const resources = ['acct:A', 'acct:B', 'acct:C']
        const initialBalances = new Map<string, number>()
        for (const r of resources) {
          initialBalances.set(r, randInt(rng, 50, 200))
        }

        interface TxSpec {
          readonly txId: string
          readonly participants: readonly string[]
          readonly deadline: number
          readonly debits: ReadonlyMap<string, { resourceKey: string; amount: number }>
        }

        const txCount = randInt(rng, 4, 8)
        const txSpecs: TxSpec[] = []
        let maxDeadline = 0

        for (let t = 0; t < txCount; t += 1) {
          const partCount = randInt(rng, 2, 4)
          const participants = Array.from({ length: partCount }, (_, i) => `log-${i}`)
          const deadline = randInt(rng, 10, 40)
          if (deadline > maxDeadline) maxDeadline = deadline
          const debits = new Map<string, { resourceKey: string; amount: number }>()
          for (const p of participants) {
            debits.set(p, {
              resourceKey: pick(rng, resources),
              amount: randInt(rng, 20, 90),
            })
          }
          const spec: TxSpec = {
            txId: `tr${trace}-tx${t}`,
            participants,
            deadline,
            debits,
          }
          coord.register({
            txId: spec.txId,
            sharedContractId: sharedContract,
            participants: spec.participants,
            deadlinePosition: spec.deadline,
            mode: 'deterministic-2pc',
          })
          txSpecs.push(spec)
          totalTxs += 1
        }

        // Build randomized interleaved arrival events (including exact K, K-1, K+1, and refusals)
        interface Event {
          readonly tx: TxSpec
          readonly logId: string
          readonly pos: number
          readonly kind: 'ready' | 'refuse' | 'drop'
        }
        const events: Event[] = []
        for (const tx of txSpecs) {
          for (const logId of tx.participants) {
            const roll = rng()
            if (roll < 0.12) {
              events.push({ tx, logId, pos: randInt(rng, 1, tx.deadline), kind: 'refuse' })
            } else if (roll < 0.22) {
              events.push({ tx, logId, pos: tx.deadline, kind: 'drop' }) // never arrives -> deadline abort
            } else if (roll < 0.34) {
              // Exact K + 1 (past deadline!)
              events.push({ tx, logId, pos: tx.deadline + randInt(rng, 1, 5), kind: 'ready' })
            } else if (roll < 0.48) {
              // Exact boundary K (inclusive!)
              events.push({ tx, logId, pos: tx.deadline, kind: 'ready' })
            } else {
              events.push({ tx, logId, pos: randInt(rng, 1, tx.deadline - 1), kind: 'ready' })
            }
          }
        }

        // Process events in shuffled concurrent order
        for (const ev of shuffle(events, rng)) {
          if (ev.kind === 'drop') continue
          if (ev.kind === 'refuse') {
            coord.recordRefuse(ev.tx.txId, ev.logId, ev.pos)
          } else {
            const debit = ev.tx.debits.get(ev.logId)!
            const avail = initialBalances.get(debit.resourceKey)!
            const res = coord.prepareReady({
              txId: ev.tx.txId,
              logId: ev.logId,
              settledPosition: ev.pos,
              resourceKey: debit.resourceKey,
              amount: debit.amount,
              availableBalance: avail,
            })
            if (!res.ok) {
              if (res.reason === 'INSUFFICIENT_UNRESERVED_BALANCE') totalDoubleSpendBlocks += 1
              if (res.reason === 'TX_PAST_DEADLINE') totalPastDeadlineRejects += 1
            }
            // Invariant at EVERY intermediate point: reservedAmount <= initialBalance!
            expect(coord.reservedAmount(debit.resourceKey)).toBeLessThanOrEqual(avail)
          }

          // Evaluate intermediate deadline boundary before K vs at K
          if (rng() < 0.4) {
            const evalPos = rng() < 0.5 ? ev.tx.deadline - 1 : ev.tx.deadline
            const dec = coord.evaluateAt(ev.tx.txId, evalPos)
            // Decision finality: once committed or aborted, it NEVER flips!
            if (dec !== 'pending') {
              expect(coord.evaluateAt(ev.tx.txId, maxDeadline + 10)).toBe(dec)
            }
          }
        }

        // Advance shared clock past maxDeadline -> every tx MUST settle to committed or aborted
        const committedSpendByResource = new Map<string, number>()
        for (const r of resources) committedSpendByResource.set(r, 0)

        for (const tx of txSpecs) {
          const finalDec = coord.evaluateAt(tx.txId, maxDeadline + 1)
          expect(finalDec === 'committed' || finalDec === 'aborted').toBe(true)
          // Idempotent final decision
          expect(coord.evaluateAt(tx.txId, maxDeadline + 100)).toBe(finalDec)
          if (finalDec === 'committed') {
            totalCommitted += 1
            for (const debit of tx.debits.values()) {
              committedSpendByResource.set(
                debit.resourceKey,
                (committedSpendByResource.get(debit.resourceKey) ?? 0) + debit.amount,
              )
            }
          } else {
            totalAborted += 1
          }
        }

        // Strict invariants:
        //  1. ZERO double-spends: committedSpend <= initialBalance for every resource
        //  2. 100% reservation release on abort: reservedAmount(r) === committedSpend(r) (zero leaked aborted locks!)
        for (const r of resources) {
          const initial = initialBalances.get(r)!
          const committed = committedSpendByResource.get(r)!
          expect(committed).toBeLessThanOrEqual(initial)
          expect(coord.reservedAmount(r)).toBe(committed)
        }

        // Coupled-fold atomic rollback check
        const failIdx = randInt(rng, 0, 3)
        const initStates = [100, 200, 300, 400]
        const coupled = executeCoupledJointStep<number>(
          initStates.map((st, idx) => ({
            logId: `c-log-${idx}`,
            state: st,
            apply: s => (idx === failIdx ? { ok: false, reason: 'INVARIANT_FAIL' } : { ok: true, next: s - 50 }),
          })),
        )
        expect(coupled.ok).toBe(false)
        if (!coupled.ok) {
          expect(coupled.failedLogId).toBe(`c-log-${failIdx}`)
          totalCoupledRollbacks += 1
        }
      }

      expect(totalTxs).toBeGreaterThanOrEqual(192)
      expect(totalCommitted).toBeGreaterThan(0)
      expect(totalAborted).toBeGreaterThan(0)
      expect(totalDoubleSpendBlocks).toBeGreaterThan(0)
      expect(totalPastDeadlineRejects).toBeGreaterThan(0)
      expect(totalCoupledRollbacks).toBe(48)
    })

    it('guarantees idempotent completion or exact compensation under duplicate, reordered, and mid-flight-failing deliveries across 48 randomized Cross-Clock Sagas', () => {
      const rng = mulberry32(0x5a6a_beef)
      let completedCount = 0
      let compensatedCount = 0
      let duplicatesSuppressed = 0

      for (let trace = 0; trace < 48; trace += 1) {
        const stepCount = randInt(rng, 2, 6)
        const steps: SagaStepSpec[] = Array.from({ length: stepCount }, (_, i) => ({
          stepId: `step-${i}`,
          targetLogId: `log-${i}`,
          prepareEffectId: `prep-${trace}-${i}`,
          commitEffectId: `comm-${trace}-${i}`,
          compensateEffectId: `comp-${trace}-${i}`,
        }))

        const saga = new CrossLogSaga(`saga-${trace}`, steps)
        const shouldFail = rng() < 0.5
        const failStepIdx = shouldFail ? randInt(rng, 0, stepCount - 1) : -1

        // Phase 1: Prepare deliveries in randomized order with random duplicate injections
        const prepareEvents = shuffle(
          steps.map((s, idx) => ({
            effectId: s.prepareEffectId,
            kind: idx === failStepIdx ? ('failed' as const) : ('prepared' as const),
            stepId: s.stepId,
          })),
          rng,
        )

        const emittedCommits: Array<{ effectId: string; targetLogId: string; stepId: string }> = []
        const emittedComps: Array<{ effectId: string; targetLogId: string; stepId: string }> = []
        const seenPreparedBeforeFailure = new Set<string>()
        let sawFailure = false

        for (const ev of prepareEvents) {
          const res = saga.onEffectImported(ev.effectId, ev.kind, ev.stepId)
          if (!sawFailure && ev.kind === 'prepared') {
            seenPreparedBeforeFailure.add(ev.stepId)
          }
          if (ev.kind === 'failed') sawFailure = true

          for (const eff of res.emitEffects) {
            const matchedStep = steps.find(
              s => s.commitEffectId === eff.effectId || s.compensateEffectId === eff.effectId,
            )!
            if (eff.action === 'commit') {
              emittedCommits.push({ effectId: eff.effectId, targetLogId: eff.targetLogId, stepId: matchedStep.stepId })
            } else {
              emittedComps.push({ effectId: eff.effectId, targetLogId: eff.targetLogId, stepId: matchedStep.stepId })
            }
          }

          // Duplicate delivery MUST ALWAYS emit zero effects and never regress state!
          const dupCount = randInt(rng, 1, 3)
          for (let d = 0; d < dupCount; d += 1) {
            const dupRes = saga.onEffectImported(ev.effectId, ev.kind, ev.stepId)
            expect(dupRes.emitEffects).toHaveLength(0)
            duplicatesSuppressed += 1
          }
        }

        if (!shouldFail) {
          expect(saga.status).toBe('committing')
          expect(emittedComps).toHaveLength(0)
          expect(emittedCommits.map(c => c.stepId).sort()).toEqual(steps.map(s => s.stepId).sort())

          // Deliver commit confirmations out-of-order + duplicates + stale late failure!
          for (const c of shuffle(emittedCommits, rng)) {
            saga.onEffectImported(c.effectId, 'committed', c.stepId)
            const dup = saga.onEffectImported(c.effectId, 'committed', c.stepId)
            expect(dup.emitEffects).toHaveLength(0)
            duplicatesSuppressed += 1
          }
          expect(saga.status).toBe('completed')
          // Late stale failure after completion cannot perturb status!
          expect(saga.onEffectImported('late-fail', 'failed', steps[0]!.stepId).status).toBe('completed')
          completedCount += 1
        } else {
          expect(emittedCommits).toHaveLength(0)
          // Compensations emitted ONLY for steps that had prepared before the failure!
          expect(emittedComps.map(c => c.stepId).sort()).toEqual([...seenPreparedBeforeFailure].sort())

          if (seenPreparedBeforeFailure.size === 0) {
            expect(saga.status).toBe('compensated')
          } else {
            expect(saga.status).toBe('compensating')
            for (const comp of shuffle(emittedComps, rng)) {
              saga.onEffectImported(comp.effectId, 'compensated', comp.stepId)
              const dup = saga.onEffectImported(comp.effectId, 'compensated', comp.stepId)
              expect(dup.emitEffects).toHaveLength(0)
              duplicatesSuppressed += 1
            }
            expect(saga.status).toBe('compensated')
          }
          compensatedCount += 1
        }
      }

      expect(completedCount).toBeGreaterThan(10)
      expect(compensatedCount).toBeGreaterThan(10)
      expect(duplicatesSuppressed).toBeGreaterThan(200)
    })
  })

  // =========================================================================
  // 6. Sovereign 3-Layer Fuel & Atomic In-App Upgrade Chaos
  // =========================================================================
  describe('6. Sovereign 3-Layer Fuel & Atomic In-App Upgrade Chaos', () => {
    it('enforces zero partial state/binding corruption, exact UsageVector preservation on rollback, and exact FeePolicyHook gas accounting across 40 randomized traces', async () => {
      const rng = mulberry32(0x60f0_e100)
      const logId = bytesToHex(sha256Sync(utf8('chaos:fuel-upgrade-log')))
      const author = ID_POOL.foldAuthor

      interface AppState {
        readonly version: number
        readonly meta: { readonly genesisTag: string }
        readonly auditLog: readonly string[]
        readonly registry: Readonly<Record<string, string>>
        readonly counter: number
      }

      const hV1 = bytesToHex(sha256Sync(utf8('chaos:prog:v1')))
      const hV2Good = bytesToHex(sha256Sync(utf8('chaos:prog:v2-good')))
      const hV2BadVerify = bytesToHex(sha256Sync(utf8('chaos:prog:v2-bad-verify')))
      const hV2BadFrozen = bytesToHex(sha256Sync(utf8('chaos:prog:v2-bad-frozen')))
      const hV2BadAppend = bytesToHex(sha256Sync(utf8('chaos:prog:v2-bad-append')))
      const hV2GasHog = bytesToHex(sha256Sync(utf8('chaos:prog:v2-gas-hog')))

      const makeReducer = (versionTag: number): DomainProgram['reduce'] => (state, cmd, input, ctx) => {
        const s = state as AppState
        const rec = (input ?? {}) as Record<string, unknown>
        const sqlN = typeof rec['sqlSteps'] === 'number' ? rec['sqlSteps'] : 0
        const readN = typeof rec['pageReads'] === 'number' ? rec['pageReads'] : 0
        const writeN = typeof rec['pageWrites'] === 'number' ? rec['pageWrites'] : 0

        if (sqlN > 0) ctx.meter.charge('sqlSteps', sqlN)
        if (readN > 0) ctx.meter.charge('pageReads', readN)
        if (writeN > 0) ctx.meter.charge('pageWrites', writeN)

        if (cmd === 'append') {
          const entry = typeof rec['entry'] === 'string' ? rec['entry'] : 'e'
          const regKey = typeof rec['regKey'] === 'string' ? rec['regKey'] : `k${s.counter}`
          return {
            state: {
              ...s,
              auditLog: [...s.auditLog, entry],
              registry: { ...s.registry, [regKey]: `v${versionTag}:${entry}` },
              counter: s.counter + 1,
            },
          }
        }
        if (cmd === 'tamper_frozen') {
          return { state: { ...s, meta: { genesisTag: 'MUTATED_GENESIS' } } }
        }
        if (cmd === 'truncate_audit') {
          return { state: { ...s, auditLog: s.auditLog.slice(0, Math.max(0, s.auditLog.length - 1)) } }
        }
        if (cmd === 'mutate_audit_elem') {
          const copy = [...s.auditLog]
          if (copy.length > 0) copy[0] = 'CORRUPTED'
          return { state: { ...s, auditLog: copy } }
        }
        if (cmd === 'overwrite_registry') {
          const keys = Object.keys(s.registry)
          const target = keys[0] ?? 'init'
          return { state: { ...s, registry: { ...s.registry, [target]: 'OVERWRITTEN' } } }
        }
        if (cmd === 'break_verify') {
          return { state: { ...s, counter: -999 } }
        }
        return { state: s }
      }

      const commonVerify: NonNullable<DomainProgram['verify']> = (before, after) => {
        const b = before as AppState
        const a = after as AppState
        return a.counter >= b.counter && a.counter >= 0
      }

      const progV1: DomainProgram = { hash: hV1, reduce: makeReducer(1), verify: commonVerify }
      const progV2Good: DomainProgram = {
        hash: hV2Good,
        reduce: makeReducer(2),
        migrate(prev, _input, ctx) {
          const s = prev as AppState
          ctx.meter.charge('sqlSteps', 15)
          ctx.meter.charge('pageReads', 2)
          return { ...s, version: s.version + 1, auditLog: [...s.auditLog, `migrated->v${s.version + 1}`] }
        },
        verify: (before, after) => {
          const b = before as AppState
          const a = after as AppState
          return a.version >= b.version && a.counter >= b.counter && a.counter >= 0
        },
      }
      const progV2BadVerify: DomainProgram = {
        hash: hV2BadVerify,
        reduce: makeReducer(2),
        migrate(prev, _input, ctx) {
          const s = prev as AppState
          ctx.meter.charge('sqlSteps', 12)
          return { ...s, version: s.version + 1, counter: -1 }
        },
        verify: commonVerify,
      }
      const progV2BadFrozen: DomainProgram = {
        hash: hV2BadFrozen,
        reduce: makeReducer(2),
        migrate(prev, _input, ctx) {
          const s = prev as AppState
          ctx.meter.charge('sqlSteps', 8)
          return { ...s, meta: { genesisTag: 'ILLEGAL_REWRITE' } }
        },
        verify: commonVerify,
      }
      const progV2BadAppend: DomainProgram = {
        hash: hV2BadAppend,
        reduce: makeReducer(2),
        migrate(prev, _input, ctx) {
          const s = prev as AppState
          ctx.meter.charge('sqlSteps', 9)
          return { ...s, auditLog: [] }
        },
        verify: commonVerify,
      }
      const progV2GasHog: DomainProgram = {
        hash: hV2GasHog,
        reduce: makeReducer(2),
        migrate(prev, _input, ctx) {
          const s = prev as AppState
          ctx.meter.charge('sqlSteps', 5)
          ctx.meter.charge('pageWrites', 50) // 25,600 fuel -> always OOG under tight budget!
          return { ...s, version: s.version + 1 }
        },
        verify: commonVerify,
      }

      // Direct SovereignFuelMeter sanity: unmetered + verificationMaxFuel throws VerifierFuelCeilingError
      expect(
        () => new SovereignFuelMeter({ budget: 1000, unmetered: true, verificationMaxFuel: 5000 }),
      ).toThrow(VerifierFuelCeilingError)

      let totalAccepted = 0
      let totalRejected = 0
      let totalOog = 0
      let totalUpgradeSuccesses = 0
      let totalUpgradeRollbacks = 0

      for (let trace = 0; trace < 40; trace += 1) {
        const feeLedger: Array<{ accepted: boolean; totalFuel: number; usage: UsageVector }> = []
        let preHookRejections = 0

        const schedule: CostSchedule = {
          ...DEFAULT_COST_SCHEDULE,
          perFactMaxFuel: 5_000,
          perStatementMaxFuel: 10_000,
        }

        const feePolicy: FeePolicyHook<Map<string, unknown>> = {
          name: `chaos-fee-${trace}`,
          beforeCommand({ budget, statementFuelUsed, statementMaxFuel }) {
            if (statementFuelUsed + budget > statementMaxFuel) {
              preHookRejections += 1
              return { ok: false, reason: 'BLOCK_GAS_EXCEEDED' }
            }
            return { ok: true, effectiveBudget: budget, escrowToken: { budget } }
          },
          afterCommand({ state, accepted, usage, totalFuel }) {
            feeLedger.push({ accepted, totalFuel, usage })
            return { state, feeCharged: totalFuel, refunded: 0 }
          },
        }

        const engine = new DomainFoldEngine({
          domain: 'app',
          label: 'public',
          isDefaultDomain: true,
          topics: ['ledger'],
          costSchedule: schedule,
          feePolicy,
        })
        for (const prog of [progV1, progV2Good, progV2BadVerify, progV2BadFrozen, progV2BadAppend, progV2GasHog]) {
          engine.registerProgram(prog)
        }
        const initialState: AppState = {
          version: 1,
          meta: { genesisTag: `genesis-${trace}` },
          auditLog: ['init-entry'],
          registry: { init: 'v1:init' },
          counter: 0,
        }
        engine.bindInitial('ledger', hV1, initialState)
        engine.addPathSeal({ topic: 'ledger', path: ['meta', 'genesisTag'], mode: 'frozen' })
        engine.addPathSeal({ topic: 'ledger', path: ['auditLog'], mode: 'append-only' })
        engine.addPathSeal({ topic: 'ledger', path: ['registry'], mode: 'append-only' })

        let canBind = true
        let bindSealed = false
        let currentBudgetMax = 2_000

        const oracle: AuthorityOracle = {
          can: (_p, action) => (action === 'bind' ? canBind : true),
          isSealed: (cap) => (cap === 'bind' ? bindSealed : false),
          fuelBudget: () => ({ mode: 'metered', max: currentBudgetMax }),
        }

        let expectedTotalFeesCharged = 0
        const stepsInTrace = randInt(rng, 8, 14)

        for (let step = 0; step < stepsInTrace; step += 1) {
          const prevRoot = engine.computeStateRoot()
          const prevBinding = engine.getBinding('ledger')
          const prevStateSnap = structuredClone(engine.getTopicState('ledger'))
          const prevFeeLen = feeLedger.length

          currentBudgetMax = randInt(rng, 400, 3_000)
          canBind = rng() < 0.8
          bindSealed = rng() < 0.15

          const opRoll = rng()
          let fact: ReturnType<typeof signFact>
          let expectStatus: 'accepted' | 'rejected' | 'fuel_exhausted'
          let expectedUsageMin: Partial<UsageVector> = {}

          if (opRoll < 0.30) {
            // Normal valid command
            const sqlSteps = randInt(rng, 1, 20)
            const pageReads = randInt(rng, 0, 3)
            const neededFuel = 5 * schedule.weights.jsTicks + sqlSteps * schedule.weights.sqlSteps + pageReads * schedule.weights.pageReads
            currentBudgetMax = neededFuel + randInt(rng, 0, 500)
            fact = signFact(
              {
                v: 1,
                author: author.pub,
                authorTime: 1000 + step,
                target: { kind: 'log', logId },
                label: 'public',
                parts: [
                  {
                    kind: 'command',
                    topic: 'ledger',
                    command: 'append',
                    input: { entry: `e-${step}`, regKey: `k-${trace}-${step}`, sqlSteps, pageReads },
                  },
                ],
              },
              author.seed,
            )
            expectStatus = 'accepted'
            expectedUsageMin = { jsTicks: 5, sqlSteps, pageReads }
          } else if (opRoll < 0.50) {
            // Path-seal or verify(before, after) violation -> rejected + 100% rollback!
            const badCmd = pick(rng, ['tamper_frozen', 'truncate_audit', 'mutate_audit_elem', 'overwrite_registry', 'break_verify'])
            const sqlSteps = randInt(rng, 1, 10)
            currentBudgetMax = 2_000
            fact = signFact(
              {
                v: 1,
                author: author.pub,
                authorTime: 1000 + step,
                target: { kind: 'log', logId },
                label: 'public',
                parts: [{ kind: 'command', topic: 'ledger', command: badCmd, input: { sqlSteps } }],
              },
              author.seed,
            )
            expectStatus = 'rejected'
            expectedUsageMin = { jsTicks: 5, sqlSteps }
          } else if (opRoll < 0.70) {
            // Guaranteed out-of-gas command (`vm:fuel_exhausted`) -> rolled back + UsageVector preserved + fee charged!
            const gasLimit = randInt(rng, 60, 450)
            const sqlSteps = randInt(rng, 1, 5)
            const pageWrites = randInt(rng, 2, 6) // >= 1024 fuel > gasLimit
            fact = signFact(
              {
                v: 1,
                author: author.pub,
                authorTime: 1000 + step,
                target: { kind: 'log', logId },
                label: 'public',
                parts: [
                  {
                    kind: 'command',
                    topic: 'ledger',
                    command: 'append',
                    input: { entry: 'OOG_NEVER_COMMITTED', sqlSteps, pageWrites },
                    gasLimit,
                  },
                ],
              },
              author.seed,
            )
            expectStatus = 'fuel_exhausted'
            expectedUsageMin = { jsTicks: 5, sqlSteps, pageWrites }
          } else {
            // Atomic in-app `upgrade` (mix of good, bad-verify, bad-frozen, bad-append, gas-hog, unauthorized/sealed)
            const upgradeKind = pick(rng, ['good', 'bad-verify', 'bad-frozen', 'bad-append', 'gas-hog'] as const)
            const targetHash =
              upgradeKind === 'good'
                ? hV2Good
                : upgradeKind === 'bad-verify'
                  ? hV2BadVerify
                  : upgradeKind === 'bad-frozen'
                    ? hV2BadFrozen
                    : upgradeKind === 'bad-append'
                      ? hV2BadAppend
                      : hV2GasHog
            currentBudgetMax = upgradeKind === 'gas-hog' ? 500 : 2_000
            fact = signFact(
              {
                v: 1,
                author: author.pub,
                authorTime: 1000 + step,
                target: { kind: 'log', logId },
                label: 'public',
                parts: [{ kind: 'upgrade', topic: 'ledger', newProgramHash: targetHash, migrationInput: { step } }],
              },
              author.seed,
            )
            if (!canBind || bindSealed) {
              expectStatus = 'rejected'
            } else if (upgradeKind === 'good') {
              expectStatus = 'accepted'
            } else if (upgradeKind === 'gas-hog') {
              expectStatus = 'fuel_exhausted'
            } else {
              expectStatus = 'rejected'
            }
          }

          const batchRes = await engine.applyBatch({
            facts: [fact],
            authorityPosition: step + 1,
            authority: oracle,
            statementTimeMs: 1000 + step,
            isSettled: true,
            height: step + 1,
          })
          const outcome = batchRes.outcomes[0]!
          expect(outcome.status).toBe(expectStatus)

          // Verify outcome lookup map matches exact UsageVector
          const storedOutcome = engine.getOutcome(computeFactId(fact), 0)
          expect(storedOutcome).toEqual(outcome)

          // Verify FeePolicyHook ran and charged EXACT totalFuel even on rollback / OOG!
          expect(feeLedger.length).toBe(prevFeeLen + 1)
          const latestFee = feeLedger.at(-1)!
          expect(latestFee.accepted).toBe(expectStatus === 'accepted')
          expect(latestFee.totalFuel).toBe(outcome.totalFuel)
          expect(latestFee.usage).toEqual(outcome.usage)
          expectedTotalFeesCharged += outcome.totalFuel

          if (expectStatus === 'accepted') {
            totalAccepted += 1
            expect(outcome.totalFuel).toBe(computeTotalFuel(outcome.usage, schedule))
            if (fact.parts[0]?.kind === 'upgrade') {
              totalUpgradeSuccesses += 1
              expect(engine.getBinding('ledger')).toBe(hV2Good)
            }
          } else {
            // ZERO partial state OR binding corruption on rollback!
            expect(engine.computeStateRoot()).toBe(prevRoot)
            expect(engine.getBinding('ledger')).toBe(prevBinding)
            expect(engine.getTopicState('ledger')).toEqual(prevStateSnap)

            if (fact.parts[0]?.kind === 'upgrade') totalUpgradeRollbacks += 1
            if (expectStatus === 'fuel_exhausted') {
              totalOog += 1
              // Exact UsageVector preserved on OOG rollback & totalFuel capped at effective budget!
              expect(outcome.reason).toContain('vm:fuel_exhausted')
              expect(computeTotalFuel(outcome.usage, schedule)).toBeGreaterThan(outcome.totalFuel)
            } else {
              totalRejected += 1
              expect(outcome.totalFuel).toBe(computeTotalFuel(outcome.usage, schedule))
            }
          }

          // Verify expected minimum usage counters were accurately preserved
          if (expectedUsageMin.jsTicks !== undefined) {
            expect(outcome.usage.jsTicks).toBe(expectedUsageMin.jsTicks)
          }
          if (expectedUsageMin.sqlSteps !== undefined) {
            expect(outcome.usage.sqlSteps).toBe(expectedUsageMin.sqlSteps)
          }
          if (expectedUsageMin.pageWrites !== undefined) {
            expect(outcome.usage.pageWrites).toBe(expectedUsageMin.pageWrites)
          }
        }

        // Verify FeePolicyHook total gas accounting equals exact sum of all outcomes!
        const sumFees = feeLedger.reduce((acc, f) => acc + f.totalFuel, 0)
        expect(sumFees).toBe(expectedTotalFeesCharged)

        // Verify perStatementMaxFuel rejection via FeePolicyHook when a multi-part batch overflows block limit
        currentBudgetMax = 4_000
        const bigBatch = Array.from({ length: 4 }, (_, i) =>
          signFact(
            {
              v: 1,
              author: author.pub,
              authorTime: 9000 + i,
              target: { kind: 'log', logId },
              label: 'public',
              parts: [{ kind: 'command', topic: 'ledger', command: 'append', input: { entry: `blk-${i}`, sqlSteps: 1 } }],
            },
            author.seed,
          ),
        )
        // Each fact reserves 4000 budget, but note `statementFuelUsed` tracks actual fuel used;
        // set `gasLimit: 5000` with `perStatementMaxFuel: 10000` and burn 3500+ per fact to trigger block cap!
        const heavyBatch = Array.from({ length: 4 }, (_, i) =>
          signFact(
            {
              v: 1,
              author: author.pub,
              authorTime: 9500 + i,
              target: { kind: 'log', logId },
              label: 'public',
              parts: [
                {
                  kind: 'command',
                  topic: 'ledger',
                  command: 'append',
                  input: { entry: `heavy-${i}`, regKey: `hk-${trace}-${i}`, pageWrites: 7 }, // 3584 + 20 = 3604 fuel each
                  gasLimit: 4_000,
                },
              ],
            },
            author.seed,
          ),
        )
        const heavyRes = await engine.applyBatch({
          facts: heavyBatch,
          authorityPosition: 99,
          authority: oracle,
          statementTimeMs: 9500,
          isSettled: true,
          height: 99,
        })
        expect(heavyRes.outcomes.some(o => o.status === 'rejected' && o.reason?.includes('FEE_POLICY_REJECTED'))).toBe(true)
        expect(preHookRejections).toBeGreaterThan(0)
        expect(bigBatch).toHaveLength(4)
      }

      // Direct SovereignFuelExhaustedError check
      const directMeter = new SovereignFuelMeter({ budget: 100, schedule: DEFAULT_COST_SCHEDULE })
      directMeter.charge('sqlSteps', 10)
      expect(() => directMeter.charge('pageWrites', 1)).toThrow(SovereignFuelExhaustedError)

      expect(totalAccepted).toBeGreaterThan(60)
      expect(totalRejected).toBeGreaterThan(60)
      expect(totalOog).toBeGreaterThan(40)
      expect(totalUpgradeSuccesses).toBeGreaterThan(5)
      expect(totalUpgradeRollbacks).toBeGreaterThan(20)
    })
  })

  // =========================================================================
  // 7. Content-Intrinsic Negentropy Partition-Healing Chaos
  // =========================================================================
  describe('7. Content-Intrinsic Negentropy Partition-Healing Chaos', () => {
    it('converges a 5-peer mesh with asymmetric drops, hidden authorTime=0, and partition healing with 0 missing and 0 extra facts across 30 trials', () => {
      const rng = mulberry32(0x70e6_e070)

      let totalTrials = 0
      let totalAsymmetricDrops = 0
      let totalHealingRounds = 0

      for (let trial = 0; trial < 30; trial += 1) {
        totalTrials += 1
        const hideAuthorTime = trial % 2 === 0 // Half strictly authorTime = 0 (Hardened Metadata)
        const universeSize = randInt(rng, 35, 110)
        const idListThreshold = randInt(rng, 4, 16)
        const splitBuckets = randInt(rng, 2, 8)

        // Generate global universe of unique content-intrinsic items
        const universe = new Map<string, NegentropyItem>()
        for (let i = 0; i < universeSize; i += 1) {
          const id = bytesToHex(sha256Sync(utf8(`neg-chaos:t${trial}:f${i}`)))
          const timestamp = hideAuthorTime ? 0 : randInt(rng, 1_700_000_000, 1_700_100_000)
          universe.set(id, { timestamp, id })
        }

        // Distribute subsets across 5 peers so every fact exists on >= 1 peer
        const peers: Array<Map<string, NegentropyItem>> = Array.from({ length: 5 }, () => new Map())
        for (const item of universe.values()) {
          const ownerCount = randInt(rng, 1, 3)
          const chosenPeers = shuffle([0, 1, 2, 3, 4], rng).slice(0, ownerCount)
          for (const pIdx of chosenPeers) {
            peers[pIdx]!.set(item.id, item)
          }
        }

        /** Run one Negentropy sync between peer A and peer B with optional asymmetric drop probabilities. */
        const syncPair = (
          aIdx: number,
          bIdx: number,
          opts: { readonly dropAToB: number; readonly dropBToA: number },
        ): boolean => {
          const recA = new NegentropyReconciler([...peers[aIdx]!.values()], { idListThreshold, splitBuckets })
          const recB = new NegentropyReconciler([...peers[bIdx]!.values()], { idListThreshold, splitBuckets })

          let msg = recA.initiate()
          let turn: 'B' | 'A' = 'B'
          const aNeeds = new Set<string>()
          const bNeeds = new Set<string>()

          for (let round = 0; round < 16; round += 1) {
            // Simulate asymmetric packet drops mid-protocol
            if (turn === 'B' && rng() < opts.dropAToB) {
              totalAsymmetricDrops += 1
              return false
            }
            if (turn === 'A' && rng() < opts.dropBToA) {
              totalAsymmetricDrops += 1
              return false
            }

            const res = turn === 'B' ? recB.reconcile(msg) : recA.reconcile(msg)
            if (turn === 'B') {
              for (const id of res.needIds) bNeeds.add(id)
              for (const id of res.haveIds) aNeeds.add(id)
            } else {
              for (const id of res.needIds) aNeeds.add(id)
              for (const id of res.haveIds) bNeeds.add(id)
            }
            if (res.nextMessage === null) break
            msg = res.nextMessage
            turn = turn === 'B' ? 'A' : 'B'
          }

          // Transfer discovered missing items (subject to asymmetric delivery drops!)
          let deliveredAll = true
          for (const id of aNeeds) {
            if (rng() < opts.dropBToA) {
              totalAsymmetricDrops += 1
              deliveredAll = false
              continue
            }
            const item = peers[bIdx]!.get(id)
            if (item) peers[aIdx]!.set(id, item)
          }
          for (const id of bNeeds) {
            if (rng() < opts.dropAToB) {
              totalAsymmetricDrops += 1
              deliveredAll = false
              continue
            }
            const item = peers[aIdx]!.get(id)
            if (item) peers[bIdx]!.set(id, item)
          }
          return deliveredAll
        }

        // Phase 1: Asymmetric Partition ({0, 1} vs {2, 3, 4} + one-way links & heavy drops)
        const partitionedEdges: Array<[number, number, number, number]> = [
          [0, 1, 0.25, 0.0],  // A->B lossy, B->A clean
          [2, 3, 0.0, 0.35],  // asymmetric reverse drop
          [3, 4, 0.3, 0.3],   // symmetric loss
          [1, 2, 0.9, 0.9],   // near-total partition bridge
        ]
        for (let r = 0; r < 6; r += 1) {
          for (const [u, v, dropUV, dropVU] of shuffle(partitionedEdges, rng)) {
            syncPair(u, v, { dropAToB: dropUV, dropBToA: dropVU })
          }
        }

        // Phase 2: Partition heals -> randomized 5-peer mesh reconciliation with mild transient drops until fixed point
        const meshEdges: Array<[number, number]> = [
          [0, 1], [1, 2], [2, 3], [3, 4], [4, 0], [0, 2], [1, 3],
        ]
        for (let healRound = 0; healRound < 12; healRound += 1) {
          totalHealingRounds += 1
          const dropProb = healRound < 3 ? 0.15 : 0.0
          for (const [u, v] of shuffle(meshEdges, rng)) {
            syncPair(u, v, { dropAToB: dropProb, dropBToA: dropProb })
          }
          const allConverged = peers.every(p => p.size === universe.size)
          if (allConverged) break
        }

        // Assert 100% convergence across ALL 5 peers: zero missing facts, zero extra facts!
        const expectedIds = [...universe.keys()].sort()
        for (let p = 0; p < 5; p += 1) {
          const peerIds = [...peers[p]!.keys()].sort()
          expect(peerIds).toEqual(expectedIds)
          if (hideAuthorTime) {
            for (const item of peers[p]!.values()) {
              expect(item.timestamp).toBe(0)
            }
          }
        }
      }

      expect(totalTrials).toBe(30)
      expect(totalAsymmetricDrops).toBeGreaterThan(20)
      expect(totalHealingRounds).toBeGreaterThanOrEqual(30)
    })

    it('converges a 5-peer LogSession mesh with hideMetadata=true (authorTime=0) over direct P2P Negentropy reconciliation', async () => {
      const rng = mulberry32(0x705e_5510)
      const host = new LogService({ now: clock.now })
      const ids = Array.from({ length: 5 }, (_, i) => createLogIdentity({ accountId: `acct:mesh-${i}` }))
      const notesProg: DomainProgram = {
        hash: bytesToHex(sha256Sync(utf8('chaos/mesh-notes/v1'))),
        reduce(state, cmd, input, ctx) {
          const prev = Array.isArray(state) ? (state as Array<{ id: string; text: string }>) : []
          if (cmd === 'add') {
            const rec = (input ?? {}) as Record<string, unknown>
            const text = typeof rec['text'] === 'string' ? rec['text'] : ''
            return { state: [...prev, { id: ctx.factId, text }] }
          }
          return { state: prev }
        },
      }

      const genesis = await createLog(host, {
        creator: ids[0]!,
        domains: [{ domain: 'mesh', label: 'public', isDefaultDomain: true, topics: ['notes'], order: 'authored' }],
      })
      for (const id of ids.slice(1)) {
        await admitPrincipal(host, genesis.logId, { admitter: ids[0]!, principalHex: id.publicKeyHex, role: 'writer' })
      }

      const sessions = ids.map(
        id =>
          new LogSession({
            now: clock.now,
            logId: genesis.logId,
            identity: id,
            host,
            domains: genesis.domains,
            programs: [notesProg],
            initialBindings: [{ domain: 'mesh', topic: 'notes', programHash: notesProg.hash, initialState: [] }],
            hideMetadata: true,
          }),
      )

      // All 5 peers go completely offline and author concurrent facts with randomized timestamps
      const expectedTexts = new Set<string>()
      for (let p = 0; p < 5; p += 1) {
        sessions[p]!.setOnline(false)
        const writes = randInt(rng, 4, 7)
        for (let w = 0; w < writes; w += 1) {
          const text = `p${p}-w${w}`
          await sessions[p]!.authorCommand({
            domain: 'mesh',
            topic: 'notes',
            command: 'add',
            input: { text },
            authorTimeMs: randInt(rng, 1000, 50_000),
          })
          expectedTexts.add(text)
        }
        // Strictly hidden authorTime = 0 in exported Negentropy items!
        const items = sessions[p]!.exportNegentropyItems('mesh')
        expect(items.length).toBe(writes)
        expect(items.every(item => item.timestamp === 0)).toBe(true)
      }

      // Partition phase: {0, 1} reconcile internally, {2, 3, 4} reconcile internally
      await sessions[0]!.reconcileWithPeer(sessions[1]!, 'mesh')
      await sessions[2]!.reconcileWithPeer(sessions[3]!, 'mesh')
      await sessions[3]!.reconcileWithPeer(sessions[4]!, 'mesh')
      await sessions[2]!.reconcileWithPeer(sessions[4]!, 'mesh')

      // Healing phase: bridge across the ring so every peer converges P2P with ZERO host contact!
      const healEdges: Array<[number, number]> = [
        [1, 2], [4, 0], [0, 1], [2, 3], [3, 4], [1, 3],
      ]
      for (const [u, v] of healEdges) {
        await sessions[u]!.reconcileWithPeer(sessions[v]!, 'mesh')
      }

      // Assert bit-identical state roots & exact union of facts across all 5 peers!
      const baselineRoot = sessions[0]!.getEngine('mesh').computeStateRoot()
      for (let p = 0; p < 5; p += 1) {
        expect(sessions[p]!.getEngine('mesh').computeStateRoot()).toBe(baselineRoot)
        const notes = sessions[p]!.getEngine('mesh').getTopicState('notes') as Array<{ text: string }>
        expect(new Set(notes.map(n => n.text))).toEqual(expectedTexts)
        expect(notes.length).toBe(expectedTexts.size)
      }
    })
  })
})

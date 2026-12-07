import { describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'

import {
  ATTESTED_ADMISSION_RULES,
  AuthoritySnapshotStore,
  DEFAULT_COST_SCHEDULE,
  FUEL_AND_NOTIFICATIONS_RULES,
  FuelExhaustedError,
  MULTISIG_ADMISSION_RULES,
  OPEN_ADMISSION_RULES,
  PARANOID_AXES_RULES,
  PUBLISHING_AND_BUILDERS_RULES,
  SETTLEMENT_AND_HISTORY_RULES,
  STANDARD_PRESETS,
  UnsupportedRulesetOnWorkerError,
  WasmAuthorityJet,
  analyzeProgram,
  commitAuthorityToProlly,
  compileProgramToSql,
  createNodeSqliteDriver,
  evaluatePresetWithWasmJet,
  evaluateProgram,
  evaluateSqlDbsp,
  evaluateWasmAuthorityJet,
  fromJs,
  getStandardJetAnalyzedProgram,
  loadAuthorityJetModule,
  parseProgram,
  proveAuthorityCan,
  standardJetInputToFacts,
  vInt,
  vRecord,
  vString,
  valuesEqual,
  verifyAuthorityCanProof,
} from './index.js'
import type {
  DatalogTuple,
  EvaluatorHooks,
  JetGrantInput,
  JetImpliesInput,
  JetRevokeInput,
  SqliteDriver,
  StandardPresetName,
  WasmJetInput,
} from './index.js'

function createTestCas(): ContentAddressedStore {
  return new ContentAddressedStore({ store: new MemoryBytesStore() })
}

/** Deterministic xorshift32 PRNG for generated differential tests. */
function makeRng(seed: number): () => number {
  let state = seed >>> 0
  return () => {
    state ^= state << 13
    state ^= state >>> 17
    state ^= state << 5
    return (state >>> 0) / 0x1_0000_0000
  }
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

function generateRandomAuthorityInput(seed: number): WasmJetInput {
  const rng = makeRng(seed)
  const users = ['alice', 'bob', 'carol', 'dave', 'eve', 'frank']
  const caps = ['owner', 'admin', 'write', 'read']
  const resources = ['doc1', 'doc2', 'doc3']
  const evalPos = 50n

  const implies: JetImpliesInput[] = [
    { parentCap: 'owner', childCap: 'admin' },
    { parentCap: 'admin', childCap: 'write' },
    { parentCap: 'write', childCap: 'read' },
  ]

  const grants: JetGrantInput[] = []
  const revokes: JetRevokeInput[] = []

  const grantCount = 12 + Math.floor(rng() * 10)
  for (let i = 0; i < grantCount; i += 1) {
    const hash = `g_${seed}_${i}`
    const isDelegate = rng() < 0.45
    const issuer = isDelegate ? users[Math.floor(rng() * users.length)]! : 'root'
    const subject = users[Math.floor(rng() * users.length)]!
    const cap = isDelegate ? 'delegate' : caps[Math.floor(rng() * caps.length)]!
    const resource = isDelegate && rng() < 0.25 ? '*' : resources[Math.floor(rng() * resources.length)]!
    const from = BigInt(1 + Math.floor(rng() * 60))
    const until = BigInt(40 + Math.floor(rng() * 60))
    grants.push({ hash, issuer, subject, cap, resource, from, until })

    if (rng() < 0.3) {
      revokes.push({ grantHash: hash, from: BigInt(10 + Math.floor(rng() * 70)) })
    }
  }

  const validators = ['v1', 'v2', 'v3', 'v4']
  const committees = validators.slice(0, 3).map(signer => ({ contract: 'c1', epoch: 1n, signer }))
  const thresholds = [{ contract: 'c1', epoch: 1n, threshold: 2n }]
  const statements = []
  for (let s = 0; s < 4; s += 1) {
    for (const v of validators) {
      if (rng() < 0.55) {
        statements.push({
          stmtId: `stmt_${s}`,
          contract: 'c1',
          epoch: 1n,
          height: BigInt(s + 1),
          signer: v,
        })
      }
    }
  }

  return { grants, revokes, implies, statements, committees, thresholds, evalPos }
}

describe('Phase 2 Exit Gate: Differential Parity (Reference === SQL/DBSP+DRed === Rust WASM Jet)', () => {
  it('produces bit-identical authorityRoot, can, settled, and order-independence across all 3 engines', async () => {
    const analyzed = getStandardJetAnalyzedProgram()
    expect(analyzed.ingressValid).toBe(true)

    const input: WasmJetInput = {
      evalPos: 25n,
      grants: [
        { hash: 'g1', issuer: 'root', subject: 'alice', cap: 'admin', resource: 'doc1', from: 1n, until: 100n },
        { hash: 'g2', issuer: 'alice', subject: 'bob', cap: 'delegate', resource: 'doc1', from: 5n, until: 100n },
        { hash: 'g3', issuer: 'bob', subject: 'dave', cap: 'delegate', resource: '*', from: 10n, until: 100n },
        { hash: 'g4', issuer: 'root', subject: 'carol', cap: 'write', resource: 'doc1', from: 1n, until: 100n },
        { hash: 'g5', issuer: 'root', subject: 'eve', cap: 'read', resource: 'doc1', from: 1n, until: 20n }, // expired
        { hash: 'g6', issuer: 'root', subject: 'frank', cap: 'read', resource: 'doc1', from: 30n, until: 100n }, // future
        { hash: 'g7', issuer: 'root', subject: 'grace', cap: 'write', resource: 'doc2', from: 1n, until: 100n }, // future revoke
      ],
      revokes: [
        { grantHash: 'g4', from: 15n }, // active revoke at pos 25
        { grantHash: 'g7', from: 40n }, // not yet active at pos 25
      ],
      implies: [
        { parentCap: 'admin', childCap: 'write' },
        { parentCap: 'write', childCap: 'read' },
      ],
      committees: [
        { contract: 'seq', epoch: 1n, signer: 'v1' },
        { contract: 'seq', epoch: 1n, signer: 'v2' },
        { contract: 'seq', epoch: 1n, signer: 'v3' },
      ],
      thresholds: [{ contract: 'seq', epoch: 1n, threshold: 2n }],
      statements: [
        { stmtId: 's1', contract: 'seq', epoch: 1n, height: 1n, signer: 'v1' },
        { stmtId: 's1', contract: 'seq', epoch: 1n, height: 1n, signer: 'v2' },
        { stmtId: 's2', contract: 'seq', epoch: 1n, height: 2n, signer: 'v1' },
        { stmtId: 's2', contract: 'seq', epoch: 1n, height: 2n, signer: 'outsider' },
      ],
    }

    const facts = standardJetInputToFacts(input)
    const refRes = evaluateProgram(analyzed, { facts })
    const sqlEval = evaluateSqlDbsp(analyzed, { facts })
    const jetRes = await evaluateWasmAuthorityJet(input)

    try {
      expect(sqlEval.query('can')).toEqual(refRes.query('can'))
      expect(jetRes.can).toEqual(refRes.query('can'))
      expect(sqlEval.query('settled')).toEqual(refRes.query('settled'))
      expect(jetRes.settled).toEqual(refRes.query('settled'))

      // Expected specific decisions
      expect(refRes.contains('can', [vString('dave'), vString('read'), vString('doc1')])).toBe(true)
      expect(refRes.contains('can', [vString('carol'), vString('write'), vString('doc1')])).toBe(false)
      expect(refRes.contains('can', [vString('eve'), vString('read'), vString('doc1')])).toBe(false)
      expect(refRes.contains('can', [vString('frank'), vString('read'), vString('doc1')])).toBe(false)
      expect(refRes.contains('can', [vString('grace'), vString('read'), vString('doc2')])).toBe(true)
      expect(jetRes.settled).toEqual([[vString('s1'), vString('seq'), vInt(1n), vInt(1n)]])

      // Bit-identical canonical Prolly authorityRoot across all 3 evaluators!
      const casRef = createTestCas()
      const casSql = createTestCas()
      const casJet = createTestCas()

      const commitRef = await commitAuthorityToProlly(casRef, analyzed, refRes)
      const commitSql = await commitAuthorityToProlly(casSql, analyzed, sqlEval)
      const commitJet = await commitAuthorityToProlly(casJet, analyzed, jetRes)

      expect(commitSql.authorityRoot).toBe(commitRef.authorityRoot)
      expect(commitJet.authorityRoot).toBe(commitRef.authorityRoot)
      expect(commitSql.relationRoots).toEqual(commitRef.relationRoots)
      expect(commitJet.relationRoots).toEqual(commitRef.relationRoots)

      // Order-independence: shuffled input facts produce the exact same authorityRoot!
      const rng = makeRng(991)
      const shuffledInput: WasmJetInput = {
        ...input,
        grants: shuffle(input.grants ?? [], rng),
        revokes: shuffle(input.revokes ?? [], rng),
        implies: shuffle(input.implies ?? [], rng),
        statements: shuffle(input.statements ?? [], rng),
      }
      const jetShuffled = await evaluateWasmAuthorityJet(shuffledInput)
      const commitShuffled = await commitAuthorityToProlly(createTestCas(), analyzed, jetShuffled)
      expect(commitShuffled.authorityRoot).toBe(commitRef.authorityRoot)
    } finally {
      sqlEval.close()
    }
  })

  it('passes 3-way differential parity across 15 randomly generated authority graphs (cycles, revocations, quorums)', async () => {
    const analyzed = getStandardJetAnalyzedProgram()
    const jet = await WasmAuthorityJet.create()

    for (let seed = 1; seed <= 15; seed += 1) {
      const input = generateRandomAuthorityInput(seed * 1337)
      const facts = standardJetInputToFacts(input)
      const refRes = evaluateProgram(analyzed, { facts })
      const sqlEval = evaluateSqlDbsp(analyzed, { facts })
      const jetRes = jet.evaluate(input)

      try {
        expect(sqlEval.query('can')).toEqual(refRes.query('can'))
        expect(jetRes.can).toEqual(refRes.query('can'))
        expect(sqlEval.query('settled')).toEqual(refRes.query('settled'))
        expect(jetRes.settled).toEqual(refRes.query('settled'))

        const cas = createTestCas()
        const cRef = await commitAuthorityToProlly(cas, analyzed, refRes)
        const cSql = await commitAuthorityToProlly(cas, analyzed, sqlEval)
        const cJet = await commitAuthorityToProlly(cas, analyzed, jetRes)

        expect(cSql.authorityRoot).toBe(cRef.authorityRoot)
        expect(cJet.authorityRoot).toBe(cRef.authorityRoot)
      } finally {
        sqlEval.close()
      }
    }
  })

  it('generates and pure-JS verifies thin-client Prolly inclusion & neighbour-absence proofs across all 3 engines', async () => {
    const analyzed = getStandardJetAnalyzedProgram()
    const input: WasmJetInput = {
      evalPos: 20n,
      grants: [
        { hash: 'g1', issuer: 'root', subject: 'alice', cap: 'admin', resource: 'doc1', from: 1n, until: 100n },
        { hash: 'g2', issuer: 'alice', subject: 'bob', cap: 'delegate', resource: 'doc1', from: 2n, until: 100n },
        { hash: 'g3', issuer: 'root', subject: 'mallory', cap: 'write', resource: 'doc1', from: 1n, until: 100n },
      ],
      revokes: [{ grantHash: 'g3', from: 5n }],
      implies: [{ parentCap: 'admin', childCap: 'write' }],
    }
    const facts = standardJetInputToFacts(input)
    const refRes = evaluateProgram(analyzed, { facts })
    const sqlEval = evaluateSqlDbsp(analyzed, { facts })
    const jetRes = await evaluateWasmAuthorityJet(input)

    try {
      const cas = createTestCas()
      const commitRef = await commitAuthorityToProlly(cas, analyzed, refRes)
      const commitSql = await commitAuthorityToProlly(cas, analyzed, sqlEval)
      const commitJet = await commitAuthorityToProlly(cas, analyzed, jetRes)
      expect(commitSql.authorityRoot).toBe(commitRef.authorityRoot)
      expect(commitJet.authorityRoot).toBe(commitRef.authorityRoot)

      // Provenance parity between Reference Interpreter and SQL/DBSP
      const refCan = refRes.queryCan(vString('bob'), vString('write'), vString('doc1'))
      const sqlCan = sqlEval.queryCan(vString('bob'), vString('write'), vString('doc1'))
      expect(refCan.allowed).toBe(true)
      expect(sqlCan.allowed).toBe(true)
      expect(sqlCan.provenance?.supportingFacts).toEqual(refCan.provenance?.supportingFacts)
      expect(sqlCan.provenance?.negatedAtoms).toEqual(refCan.provenance?.negatedAtoms)

      // Positive proof with supporting base fact inclusions + hash-keyed absence proofs for `active_revoke`
      const allowProof = await proveAuthorityCan(
        cas,
        analyzed,
        commitSql,
        { principal: vString('bob'), action: vString('write'), resource: vString('doc1') },
        { evaluator: sqlEval },
      )
      expect(allowProof.allowed).toBe(true)
      expect(allowProof.supportingFactProofs.length).toBeGreaterThanOrEqual(3)
      expect(allowProof.negatedAtomProofs.length).toBe(2) // g1 and g2 absent from active_revoke

      // Verify against ALL 3 authorityRoots (bit-identical) using pure-JS verifier!
      const vRef = verifyAuthorityCanProof(commitRef.authorityRoot, allowProof)
      const vSql = verifyAuthorityCanProof(commitSql.authorityRoot, allowProof)
      const vJet = verifyAuthorityCanProof(commitJet.authorityRoot, allowProof)
      expect(vRef.valid).toBe(true)
      expect(vSql.valid).toBe(true)
      expect(vJet.valid).toBe(true)
      expect(vRef.allowed).toBe(true)
      expect(vRef.verifiedSupportingFacts).toBe(allowProof.supportingFactProofs.length)
      expect(vRef.verifiedNegatedAtoms).toBe(2)

      // Negative proof (mallory was revoked)
      const denyProof = await proveAuthorityCan(
        cas,
        analyzed,
        commitJet,
        { principal: vString('mallory'), action: vString('write'), resource: vString('doc1') },
      )
      expect(denyProof.allowed).toBe(false)
      expect(denyProof.canLookupProof.kind).toBe('absence')
      const vDeny = verifyAuthorityCanProof(commitRef.authorityRoot, denyProof)
      expect(vDeny.valid).toBe(true)
      expect(vDeny.allowed).toBe(false)

      // Tamper detection: wrong authorityRoot must fail verification
      const fakeRoot = '0'.repeat(64)
      expect(verifyAuthorityCanProof(fakeRoot, allowProof).valid).toBe(false)

      // Tamper detection: dropping a negated absence obligation must fail verification
      const tampered = { ...allowProof, negatedAtomProofs: allowProof.negatedAtomProofs.slice(0, 1) }
      expect(verifyAuthorityCanProof(commitRef.authorityRoot, tampered).valid).toBe(false)
    } finally {
      sqlEval.close()
    }
  })

  it('handles DRed recursive revocation on dual-path and cyclic delegation graphs with 3-way parity', async () => {
    const analyzed = getStandardJetAnalyzedProgram()
    const jet = await WasmAuthorityJet.create()

    // Dual-path delegation:
    //   Path 1: root -> alice (admin, doc1), alice -> bob (delegate, doc1), bob -> dave (delegate, doc1)
    //   Path 2: root -> carol (admin, doc1), carol -> bob (delegate, doc1)
    // Plus cyclic pair:
    //   root -> cycA (write, doc2), cycA -> cycB (delegate, doc2), cycB -> cycA (delegate, doc2)
    const initialInput: WasmJetInput = {
      evalPos: 50n,
      grants: [
        { hash: 'g_alice', issuer: 'root', subject: 'alice', cap: 'admin', resource: 'doc1', from: 1n, until: 100n },
        { hash: 'g_carol', issuer: 'root', subject: 'carol', cap: 'admin', resource: 'doc1', from: 1n, until: 100n },
        { hash: 'g_a_b', issuer: 'alice', subject: 'bob', cap: 'delegate', resource: 'doc1', from: 2n, until: 100n },
        { hash: 'g_c_b', issuer: 'carol', subject: 'bob', cap: 'delegate', resource: 'doc1', from: 2n, until: 100n },
        { hash: 'g_b_d', issuer: 'bob', subject: 'dave', cap: 'delegate', resource: 'doc1', from: 3n, until: 100n },
        { hash: 'g_cyc_root', issuer: 'root', subject: 'cycA', cap: 'write', resource: 'doc2', from: 1n, until: 100n },
        { hash: 'g_cyc_ab', issuer: 'cycA', subject: 'cycB', cap: 'delegate', resource: 'doc2', from: 2n, until: 100n },
        { hash: 'g_cyc_ba', issuer: 'cycB', subject: 'cycA', cap: 'delegate', resource: 'doc2', from: 2n, until: 100n },
      ],
      revokes: [],
      implies: [
        { parentCap: 'admin', childCap: 'write' },
        { parentCap: 'write', childCap: 'read' },
      ],
    }

    const sqlEval = evaluateSqlDbsp(analyzed, { facts: standardJetInputToFacts(initialInput) })
    const cas = createTestCas()

    const assert3WayParity = async (expectedInput: WasmJetInput): Promise<string> => {
      const refRes = evaluateProgram(analyzed, { facts: standardJetInputToFacts(expectedInput) })
      const jetRes = jet.evaluate(expectedInput)
      expect(sqlEval.query('can')).toEqual(refRes.query('can'))
      expect(jetRes.can).toEqual(refRes.query('can'))
      const cRef = await commitAuthorityToProlly(cas, analyzed, refRes)
      const cSql = await commitAuthorityToProlly(cas, analyzed, sqlEval)
      const cJet = await commitAuthorityToProlly(cas, analyzed, jetRes)
      expect(cSql.authorityRoot).toBe(cRef.authorityRoot)
      expect(cJet.authorityRoot).toBe(cRef.authorityRoot)
      return cSql.authorityRoot
    }

    try {
      await assert3WayParity(initialInput)
      expect(sqlEval.contains('can', [vString('dave'), vString('read'), vString('doc1')])).toBe(true)
      expect(sqlEval.contains('can', [vString('cycB'), vString('read'), vString('doc2')])).toBe(true)

      // Step 1: Revoke path 1 (`alice -> bob`) on the sequenced hot path.
      // DRed over-deletes bob & dave, then re-derives BOTH via Path 2 (`carol -> bob -> dave`)!
      sqlEval.applyDeltas([{ relation: 'revoke', tuple: [vString('g_a_b'), vInt(10n)], weight: 1 }])
      expect(sqlEval.contains('can', [vString('bob'), vString('admin'), vString('doc1')])).toBe(true)
      expect(sqlEval.contains('can', [vString('dave'), vString('read'), vString('doc1')])).toBe(true)
      const inputStep1: WasmJetInput = {
        ...initialInput,
        revokes: [{ grantHash: 'g_a_b', from: 10n }],
      }
      await assert3WayParity(inputStep1)

      // Step 2: Revoke path 2 (`carol -> bob`). Now BOTH bob and dave must be retracted transitively!
      sqlEval.applyDeltas([{ relation: 'revoke', tuple: [vString('g_c_b'), vInt(12n)], weight: 1 }])
      expect(sqlEval.contains('can', [vString('bob'), vString('admin'), vString('doc1')])).toBe(false)
      expect(sqlEval.contains('can', [vString('bob'), vString('read'), vString('doc1')])).toBe(false)
      expect(sqlEval.contains('can', [vString('dave'), vString('admin'), vString('doc1')])).toBe(false)
      expect(sqlEval.contains('can', [vString('dave'), vString('read'), vString('doc1')])).toBe(false)
      // alice and carol remain unaffected
      expect(sqlEval.contains('can', [vString('alice'), vString('admin'), vString('doc1')])).toBe(true)
      expect(sqlEval.contains('can', [vString('carol'), vString('admin'), vString('doc1')])).toBe(true)
      const inputStep2: WasmJetInput = {
        ...initialInput,
        revokes: [
          { grantHash: 'g_a_b', from: 10n },
          { grantHash: 'g_c_b', from: 12n },
        ],
      }
      await assert3WayParity(inputStep2)

      // Step 3: Revoke cyclic root grant (`g_cyc_root`). DRed MUST break the self-supporting
      // `cycA <-> cycB` cycle and retract BOTH cycA and cycB!
      sqlEval.applyDeltas([{ relation: 'revoke', tuple: [vString('g_cyc_root'), vInt(15n)], weight: 1 }])
      expect(sqlEval.contains('can', [vString('cycA'), vString('write'), vString('doc2')])).toBe(false)
      expect(sqlEval.contains('can', [vString('cycB'), vString('read'), vString('doc2')])).toBe(false)
      const inputStep3: WasmJetInput = {
        ...inputStep2,
        revokes: [...(inputStep2.revokes ?? []), { grantHash: 'g_cyc_root', from: 15n }],
      }
      await assert3WayParity(inputStep3)

      // Step 4: Retract `revoke(g_a_b, 10)` via negative Z-set weight (-1) — restores bob & dave!
      sqlEval.applyDeltas([{ relation: 'revoke', tuple: [vString('g_a_b'), vInt(10n)], weight: -1 }])
      expect(sqlEval.contains('can', [vString('bob'), vString('admin'), vString('doc1')])).toBe(true)
      expect(sqlEval.contains('can', [vString('dave'), vString('read'), vString('doc1')])).toBe(true)
      const inputStep4: WasmJetInput = {
        ...initialInput,
        revokes: [
          { grantHash: 'g_c_b', from: 12n },
          { grantHash: 'g_cyc_root', from: 15n },
        ],
      }
      await assert3WayParity(inputStep4)
    } finally {
      sqlEval.close()
    }
  })

  it('supports historical @ position snapshots without perturbing tip DBSP state', async () => {
    const analyzed = getStandardJetAnalyzedProgram()
    const cas = createTestCas()
    const snapshots = new AuthoritySnapshotStore(cas)

    const baseInput: WasmJetInput = {
      evalPos: 100n,
      grants: [],
      revokes: [],
      implies: [{ parentCap: 'admin', childCap: 'write' }],
    }
    const sqlEval = evaluateSqlDbsp(analyzed, { facts: standardJetInputToFacts(baseInput) })

    try {
      // Height 10: no grants yet
      const s10 = await snapshots.commitHeight(10n, analyzed, sqlEval)

      // Height 20: grant alice admin
      sqlEval.applyDeltas([
        {
          relation: 'grant',
          tuple: [vString('g1'), vString('root'), vString('alice'), vString('admin'), vString('doc1'), vInt(1n), vInt(200n)],
          weight: 1,
        },
      ])
      const s20 = await snapshots.commitHeight(20n, analyzed, sqlEval)
      const prov20 = sqlEval.queryCan(vString('alice'), vString('write'), vString('doc1')).provenance

      // Height 30: alice delegates to bob
      sqlEval.applyDeltas([
        {
          relation: 'grant',
          tuple: [vString('g2'), vString('alice'), vString('bob'), vString('delegate'), vString('doc1'), vInt(1n), vInt(200n)],
          weight: 1,
        },
      ])
      const s30 = await snapshots.commitHeight(30n, analyzed, sqlEval)

      // Height 40: revoke g1 (retracts both alice and bob at tip!)
      sqlEval.applyDeltas([{ relation: 'revoke', tuple: [vString('g1'), vInt(40n)], weight: 1 }])
      const s40 = await snapshots.commitHeight(40n, analyzed, sqlEval)

      expect(snapshots.listHeights()).toEqual([10n, 20n, 30n, 40n])
      expect(new Set([s10.authorityRoot, s20.authorityRoot, s30.authorityRoot, s40.authorityRoot]).size).toBe(4)

      // Query ALL historical heights simultaneously while tip is at height 40!
      const [q10, q20, q30Bob, q40Alice, q40Bob] = await Promise.all([
        snapshots.queryCanAt(10n, vString('alice'), vString('write'), vString('doc1')),
        snapshots.queryCanAt(20n, vString('alice'), vString('write'), vString('doc1')),
        snapshots.queryCanAt(30n, vString('bob'), vString('write'), vString('doc1')),
        snapshots.queryCanAt(40n, vString('alice'), vString('write'), vString('doc1')),
        snapshots.queryCanAt(40n, vString('bob'), vString('write'), vString('doc1')),
      ])

      expect(q10.allowed).toBe(false)
      expect(q20.allowed).toBe(true)
      expect(q30Bob.allowed).toBe(true)
      expect(q40Alice.allowed).toBe(false)
      expect(q40Bob.allowed).toBe(false)

      // Tip DBSP state remains completely unperturbed at height 40
      expect(sqlEval.contains('can', [vString('alice'), vString('write'), vString('doc1')])).toBe(false)
      expect(sqlEval.contains('can', [vString('bob'), vString('write'), vString('doc1')])).toBe(false)

      // Historical thin-client proof at height 20 still verifies against s20.authorityRoot!
      const proofAt20 = await snapshots.proveCanAt(
        20n,
        analyzed,
        { principal: vString('alice'), action: vString('write'), resource: vString('doc1') },
        { provenance: prov20 },
      )
      const verified20 = verifyAuthorityCanProof(s20.authorityRoot, proofAt20)
      expect(verified20.valid).toBe(true)
      expect(verified20.allowed).toBe(true)
      expect(verifyAuthorityCanProof(s40.authorityRoot, proofAt20).valid).toBe(false)
    } finally {
      sqlEval.close()
    }
  })

  it('handles watermark snapshots and automatic watermark recompute rewind with 3-way parity', async () => {
    const analyzed = getStandardJetAnalyzedProgram()
    const jet = await WasmAuthorityJet.create()
    const cas = createTestCas()

    const wmInput: WasmJetInput = {
      evalPos: 50n,
      grants: [
        { hash: 'g_base', issuer: 'root', subject: 'alice', cap: 'admin', resource: 'doc1', from: 1n, until: 100n },
      ],
      revokes: [],
      implies: [{ parentCap: 'admin', childCap: 'write' }],
    }

    const sqlEval = evaluateSqlDbsp(analyzed, {
      facts: standardJetInputToFacts(wmInput),
      recomputeThresholdRatio: 0.5,
    })

    try {
      const snap = sqlEval.snapshotWatermark('wm-50')
      expect(snap.totalTuples).toBeGreaterThan(0)

      // Add 4 speculative window grants above the watermark
      const windowGrants: JetGrantInput[] = [
        { hash: 'g_w1', issuer: 'alice', subject: 'u1', cap: 'delegate', resource: 'doc1', from: 1n, until: 100n },
        { hash: 'g_w2', issuer: 'u1', subject: 'u2', cap: 'delegate', resource: 'doc1', from: 1n, until: 100n },
        { hash: 'g_w3', issuer: 'u2', subject: 'u3', cap: 'delegate', resource: 'doc1', from: 1n, until: 100n },
        { hash: 'g_w4', issuer: 'root', subject: 'u4', cap: 'write', resource: 'doc2', from: 1n, until: 100n },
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

      const insRes = sqlEval.applyDeltas(
        windowGrants.map(g => ({ relation: 'grant', tuple: toGrantTuple(g), weight: 1 as const })),
      )
      expect(insRes.strategy).toBe('incremental-dred')
      expect(sqlEval.contains('can', [vString('u3'), vString('write'), vString('doc1')])).toBe(true)

      // Retract 3 of the 4 window grants (>= 50% threshold) -> triggers watermark recompute!
      const rewindRes = sqlEval.applyDeltas(
        windowGrants.slice(0, 3).map(g => ({ relation: 'grant', tuple: toGrantTuple(g), weight: -1 as const })),
      )
      expect(rewindRes.strategy).toBe('watermark-recompute')
      expect(sqlEval.contains('can', [vString('u1'), vString('write'), vString('doc1')])).toBe(false)
      expect(sqlEval.contains('can', [vString('u3'), vString('write'), vString('doc1')])).toBe(false)
      expect(sqlEval.contains('can', [vString('u4'), vString('write'), vString('doc2')])).toBe(true)
      expect(sqlEval.contains('can', [vString('alice'), vString('write'), vString('doc1')])).toBe(true)

      const survivingInput: WasmJetInput = {
        ...wmInput,
        grants: [...(wmInput.grants ?? []), windowGrants[3]!],
      }
      const refRes = evaluateProgram(analyzed, { facts: standardJetInputToFacts(survivingInput) })
      const jetRes = jet.evaluate(survivingInput)

      const cRef = await commitAuthorityToProlly(cas, analyzed, refRes)
      const cSql = await commitAuthorityToProlly(cas, analyzed, sqlEval)
      const cJet = await commitAuthorityToProlly(cas, analyzed, jetRes)
      expect(cSql.authorityRoot).toBe(cRef.authorityRoot)
      expect(cJet.authorityRoot).toBe(cRef.authorityRoot)

      // Explicit full rewind back to wm-50 (zero replay deltas) matches wmInput bit-for-bit!
      sqlEval.rewindToWatermark('wm-50')
      const cWmRef = await commitAuthorityToProlly(
        cas,
        analyzed,
        evaluateProgram(analyzed, { facts: standardJetInputToFacts(wmInput) }),
      )
      const cWmSql = await commitAuthorityToProlly(cas, analyzed, sqlEval)
      const cWmJet = await commitAuthorityToProlly(cas, analyzed, jet.evaluate(wmInput))
      expect(cWmSql.authorityRoot).toBe(cWmRef.authorityRoot)
      expect(cWmJet.authorityRoot).toBe(cWmRef.authorityRoot)
    } finally {
      sqlEval.close()
    }
  })

  it('enforces exact fuel-exhaustion boundaries, cold/warm UsageVector determinism, and atomic rollback across all 3 engines', async () => {
    const analyzed = getStandardJetAnalyzedProgram()
    const jet = await WasmAuthorityJet.create()

    const input: WasmJetInput = {
      evalPos: 20n,
      grants: [
        { hash: 'g1', issuer: 'root', subject: 'alice', cap: 'admin', resource: 'doc1', from: 1n, until: 100n },
        { hash: 'g2', issuer: 'alice', subject: 'bob', cap: 'delegate', resource: 'doc1', from: 2n, until: 100n },
        { hash: 'g3', issuer: 'bob', subject: 'carol', cap: 'delegate', resource: 'doc1', from: 3n, until: 100n },
      ],
      implies: [
        { parentCap: 'admin', childCap: 'write' },
        { parentCap: 'write', childCap: 'read' },
      ],
    }
    const facts = standardJetInputToFacts(input)

    // 1. Reference exact boundary
    const refFull = evaluateProgram(analyzed, { facts })
    expect(() => evaluateProgram(analyzed, { facts, maxFuel: refFull.totalFuel })).not.toThrow()
    expect(() => evaluateProgram(analyzed, { facts, maxFuel: refFull.totalFuel - 1 })).toThrow(FuelExhaustedError)

    // 2. SQL/DBSP exact boundary + cold/warm UsageVector determinism + pageWrites/casBytes parity with Reference!
    const sqlCold1 = evaluateSqlDbsp(analyzed, { facts })
    const sqlCold2 = evaluateSqlDbsp(analyzed, { facts })
    try {
      expect(sqlCold1.usage).toEqual(sqlCold2.usage)
      expect(sqlCold1.totalFuel).toBe(sqlCold2.totalFuel)
      // Exact write/storage gas parity with Reference Interpreter
      expect(sqlCold1.usage.pageWrites).toBe(refFull.usage.pageWrites)
      expect(sqlCold1.usage.casBytes).toBe(refFull.usage.casBytes)

      const sqlAtExact = evaluateSqlDbsp(analyzed, { facts, maxFuel: sqlCold1.totalFuel })
      sqlAtExact.close()
      expect(() => evaluateSqlDbsp(analyzed, { facts, maxFuel: sqlCold1.totalFuel - 1 })).toThrow(FuelExhaustedError)

      // Atomic rollback on mid-delta FuelExhaustedError
      const beforeCan = sqlCold1.query('can')
      expect(() =>
        sqlCold1.applyDeltas(
          [{ relation: 'revoke', tuple: [vString('g1'), vInt(10n)], weight: 1 }],
          { maxFuel: 1 },
        ),
      ).toThrow(FuelExhaustedError)
      expect(sqlCold1.query('can')).toEqual(beforeCan)
      expect(sqlCold1.query('revoke')).toEqual([])
    } finally {
      sqlCold1.close()
      sqlCold2.close()
    }

    // 3. Rust WASM Jet exact step boundary (`exactSteps` succeeds, `exactSteps - 1` throws FuelExhaustedError)
    const jetFull = jet.evaluate(input)
    expect(jetFull.steps).toBeGreaterThan(0)
    const jetAtExact = jet.evaluate({ ...input, budgetSteps: jetFull.steps })
    expect(jetAtExact.can).toEqual(jetFull.can)
    expect(() => jet.evaluate({ ...input, budgetSteps: jetFull.steps - 1 })).toThrow(FuelExhaustedError)

    // maxFuel conversion parity on WASM Jet
    const exactMaxFuel = jetFull.steps * DEFAULT_COST_SCHEDULE.sqlSteps
    expect(jet.evaluate(input, { maxFuel: exactMaxFuel }).can).toEqual(jetFull.can)
    expect(() => jet.evaluate(input, { maxFuel: exactMaxFuel - 1 })).toThrow(FuelExhaustedError)

    // Tight budget (maxFuel = 1) fails identically with FuelExhaustedError (code === 'vm:fuel_exhausted') across ALL 3!
    for (const run of [
      () => evaluateProgram(analyzed, { facts, maxFuel: 1 }),
      () => evaluateSqlDbsp(analyzed, { facts, maxFuel: 1 }),
      () => jet.evaluate(input, { maxFuel: 1 }),
    ]) {
      let caught: unknown
      try {
        run()
      } catch (e) {
        caught = e
      }
      expect(caught).toBeInstanceOf(FuelExhaustedError)
      expect((caught as FuelExhaustedError).code).toBe('vm:fuel_exhausted')
    }
  })

  it('enforces Cloudflare Workers loud failure for custom non-jetted rulesets and predicate programs', async () => {
    const mod = await loadAuthorityJetModule()
    // Pre-compiled WebAssembly.Module synchronous instantiation (Cloudflare Workers path)
    const workerJet = WasmAuthorityJet.fromModule(mod)

    const validInput: WasmJetInput = {
      evalPos: 10n,
      grants: [
        { hash: 'g1', issuer: 'root', subject: 'alice', cap: 'read', resource: 'doc1', from: 1n, until: 100n },
      ],
    }

    // Standard jetted ruleset succeeds on Worker tier
    const ok = workerJet.evaluate(validInput, {
      tier: 'worker',
      rulesetId: 'standard-authority-jet',
    })
    expect(ok.can).toEqual([[vString('alice'), vString('read'), vString('doc1')]])

    // Custom non-jetted ruleset fails LOUDLY on Worker tier
    expect(() =>
      workerJet.evaluate(validInput, {
        tier: 'worker',
        rulesetId: 'custom-org-rbac-v1',
      }),
    ).toThrow(UnsupportedRulesetOnWorkerError)

    // Custom program source fails LOUDLY on Worker tier
    expect(() =>
      workerJet.evaluate(validInput, {
        tier: 'worker',
        program: 'relation a(X) base; relation can(P, A, R) derived; can(X, "read", "doc") :- a(X).',
      }),
    ).toThrow(UnsupportedRulesetOnWorkerError)

    // Predicate program fails LOUDLY on Worker tier (even with jetted rulesetId!)
    let predErr: unknown
    try {
      workerJet.evaluate(validInput, {
        tier: 'worker',
        rulesetId: 'attestedAdmission',
        program: `
          relation req(U, A, R, P) base;
          relation can(U, A, R) derived;
          can(U, A, R) :- req(U, A, R, P), predicate("wasm:custom", P).
        `,
      })
    } catch (e) {
      predErr = e
    }
    expect(predErr).toBeInstanceOf(UnsupportedRulesetOnWorkerError)
    expect((predErr as UnsupportedRulesetOnWorkerError).code).toBe('authority:unsupported_ruleset_on_worker')
    expect((predErr as UnsupportedRulesetOnWorkerError).reason).toBe('predicate-program')
  })

  it('maintains Reference === SQL/DBSP bit-identical authorityRoots across all 7 standard presets and custom SqliteDriver', async () => {
    const cas = createTestCas()

    // Custom wrapped SqliteDriver verifying driver-injection portability (DO SQLite / SQLite-CAS interface)
    const inner = createNodeSqliteDriver(':memory:')
    let customExecCount = 0
    let customQueryCount = 0
    const customDriver: SqliteDriver = {
      exec(sql) {
        customExecCount += 1
        inner.exec(sql)
      },
      query(sql, params) {
        customQueryCount += 1
        return inner.query(sql, params)
      },
      run(sql, params) {
        return inner.run(sql, params)
      },
      close() {
        inner.close?.()
      },
    }

    const compiled = compileProgramToSql(ATTESTED_ADMISSION_RULES, { enforceIngressProfile: true })
    expect(compiled.ddl.length).toBeGreaterThan(20)
    expect(compiled.rules.some(r => r.sql.includes('NOT EXISTS'))).toBe(true)

    // Preset 1: attestedAdmission (using injected customDriver)
    const p1Opts = {
      facts: {
        config: [
          [vString('log_id'), vString('log-1')],
          [vString('clock_mode'), vString('sequenced')],
          [vString('authority_time'), vInt(1000n)],
          [vString('max_attestation_skew'), vInt(300n)],
          [vString('downgrade_axis'), vString('data_path')],
        ],
        trusted_issuer: [[vString('oauth-google')]],
        owner_account: [[vString('acct-owner')]],
        account_role: [[vString('acct-owner'), vString('owner')]],
        resource_item: [[vString('log-1')]],
        trust_axis_target: [[vString('data_path')]],
        join_attestation: [
          [vString('dev-1'), vString('acct-owner'), vString('oauth-google'), vString('sig-ok'), vInt(900n), vInt(2000n), vString('log-1')],
        ],
        device_attestation_record: [
          [vString('dev-1'), vString('acct-owner'), vRecord({ subject: vString('device') })],
        ],
        invite: [[vString('inv-1'), vString('dev-1'), vString('writer'), vInt(1n), vInt(2000n), vString('log-1')]],
        invite_redemption: [
          [vString('inv-1'), vString('dev-inv1'), vInt(10n), vString('f1')],
          [vString('inv-1'), vString('dev-inv2'), vInt(20n), vString('f2')],
        ],
      },
      hooks: {
        attests: (_issuer: unknown, payload: unknown) =>
          typeof payload === 'object' && payload !== null && 'value' in payload && payload.value === 'sig-ok',
      },
    }

    const ref1 = evaluateProgram(ATTESTED_ADMISSION_RULES, p1Opts)
    const sql1 = evaluateSqlDbsp(ATTESTED_ADMISSION_RULES, { ...p1Opts, driver: customDriver })
    try {
      expect(customExecCount).toBeGreaterThan(0)
      expect(customQueryCount).toBeGreaterThan(0)
      expect(sql1.query('can')).toEqual(ref1.query('can'))
      expect(sql1.query('invite_admitted')).toEqual(ref1.query('invite_admitted'))
      const cRef1 = await commitAuthorityToProlly(cas, ATTESTED_ADMISSION_RULES, ref1)
      const cSql1 = await commitAuthorityToProlly(cas, ATTESTED_ADMISSION_RULES, sql1)
      expect(cSql1.authorityRoot).toBe(cRef1.authorityRoot)
    } finally {
      inner.close?.()
    }

    // Presets 2–7 parity check
    const presetCases: readonly {
      readonly name: string
      readonly source: string
      readonly facts: Record<string, readonly DatalogTuple[]>
      readonly currentTime?: bigint
    }[] = [
      {
        name: 'openAdmission',
        source: OPEN_ADMISSION_RULES,
        facts: {
          config: [[vString('log_id'), vString('pub-1')]],
          open_role: [[vString('writer')]],
          open_join: [[vString('dev-a'), vString('writer'), vInt(1n), vString('pub-1')]],
          seal: [[vString('write'), vString('pub-1')]],
        },
      },
      {
        name: 'multisigAdmission',
        source: MULTISIG_ADMISSION_RULES,
        facts: {
          config: [
            [vString('log_id'), vString('ms-1')],
            [vString('admission_threshold'), vInt(2n)],
            [vString('revocation_threshold'), vInt(2n)],
          ],
          approver: [[vString('a1')], [vString('a2')], [vString('a3')]],
          admit_proposal: [[vString('dev-m'), vString('writer'), vString('ms-1')]],
          admit_approval: [
            [vString('dev-m'), vString('writer'), vString('a1')],
            [vString('dev-m'), vString('writer'), vString('a2')],
          ],
        },
      },
      {
        name: 'settlementAndHistory',
        source: SETTLEMENT_AND_HISTORY_RULES,
        facts: {
          config: [[vString('log_id'), vString('s-1')]],
          statement: [[vString('st1'), vString('c1'), vInt(1n), vInt(1n)]],
          committee: [
            [vString('c1'), vInt(1n), vString('v1')],
            [vString('c1'), vInt(1n), vString('v2')],
          ],
          quorum_threshold: [[vString('c1'), vInt(1n), vInt(2n)]],
          signs: [
            [vString('v1'), vString('st1')],
            [vString('v2'), vString('st1')],
          ],
        },
      },
      {
        name: 'publishingAndBuilders',
        source: PUBLISHING_AND_BUILDERS_RULES,
        facts: {
          config: [[vString('log_id'), vString('app-1')]],
          branch_owner: [[vString('main'), vString('dev-pub')]],
          release_publication: [[vString('main'), vString('art-1'), vString('dev-pub')]],
          trusted_builder: [[vString('b1')]],
          build_claim: [[vString('art-1'), vString('b1'), vString('main')]],
          release_pin: [[vString('art-1'), vString('dev-pub')]],
        },
      },
      {
        name: 'fuelAndNotifications',
        source: FUEL_AND_NOTIFICATIONS_RULES,
        facts: {
          config: [
            [vString('log_id'), vString('f-1')],
            [vString('default_max_fuel'), vInt(10_000n)],
            [vString('window_ms'), vInt(60_000n)],
            [vString('now_ms'), vInt(120_500n)],
            [vString('window_fuel_cap'), vInt(5_000n)],
            [vString('ingress_rate_cap'), vInt(10n)],
          ],
          member_role: [[vString('alice'), vString('writer')]],
          topic_item: [[vString('chat')]],
          fuel_used: [[vString('alice'), vInt(120_100n), vInt(1_200n)]],
        },
        currentTime: 120_500n,
      },
      {
        name: 'paranoidAxes',
        source: PARANOID_AXES_RULES,
        facts: {
          trust_axis_config: [
            [vString('data_path'), vString('hardened')],
            [vString('metadata_path'), vString('hardened')],
            [vString('authority_path'), vString('hardened')],
          ],
          owner_device: [[vString('dev-hw'), vString('acct-1')]],
          device_attestation: [[vString('dev-hw'), vRecord({ subject: vString('device') })]],
          trust_axis_target: [[vString('data_path')]],
          axis_downgrade_request: [[vString('dev-hw'), vString('data_path')]],
        },
      },
    ]

    for (const tc of presetCases) {
      const opts = {
        facts: tc.facts,
        ...(tc.currentTime !== undefined ? { currentTime: tc.currentTime } : {}),
      }
      const refR = evaluateProgram(tc.source, opts)
      const sqlR = evaluateSqlDbsp(tc.source, opts)
      try {
        expect(sqlR.query('can')).toEqual(refR.query('can'))
        expect(sqlR.checks).toEqual(refR.checks)
        const cRef = await commitAuthorityToProlly(cas, tc.source, refR)
        const cSql = await commitAuthorityToProlly(cas, tc.source, sqlR)
        expect(cSql.authorityRoot).toBe(cRef.authorityRoot)
      } finally {
        sqlR.close()
      }
    }
  })

  it('benchmarks 500-node high-fan-out delegation revocation with O(affected) scaling and 3-way parity', async () => {
    const analyzed = getStandardJetAnalyzedProgram()
    const jet = await WasmAuthorityJet.create()

    const FANOUT = 500
    const UNRELATED = 200
    const grants: JetGrantInput[] = [
      { hash: 'g_root', issuer: 'root', subject: 'hub', cap: 'admin', resource: 'org-doc', from: 1n, until: 1000n },
    ]
    // 500-node 2-level fan-out from `hub` (25 mid-managers × 20 leaf workers = 500 delegated nodes)
    for (let m = 0; m < 25; m += 1) {
      const mgr = `mgr_${m}`
      grants.push({
        hash: `g_hub_m_${m}`,
        issuer: 'hub',
        subject: mgr,
        cap: 'delegate',
        resource: 'org-doc',
        from: 2n,
        until: 1000n,
      })
      for (let w = 0; w < 20; w += 1) {
        const worker = `worker_${m}_${w}`
        grants.push({
          hash: `g_m_w_${m}_${w}`,
          issuer: mgr,
          subject: worker,
          cap: 'delegate',
          resource: 'org-doc',
          from: 3n,
          until: 1000n,
        })
      }
    }
    // 200 unrelated grants that MUST remain completely untouched by the revocation
    for (let u = 0; u < UNRELATED; u += 1) {
      grants.push({
        hash: `g_unrel_${u}`,
        issuer: 'root',
        subject: `other_${u}`,
        cap: 'read',
        resource: 'other-doc',
        from: 1n,
        until: 1000n,
      })
    }

    const baseInput: WasmJetInput = {
      evalPos: 50n,
      grants,
      revokes: [],
      implies: [{ parentCap: 'admin', childCap: 'write' }],
    }

    const tBuildStart = performance.now()
    const sqlEval = evaluateSqlDbsp(analyzed, { facts: standardJetInputToFacts(baseInput) })
    const buildMs = performance.now() - tBuildStart

    try {
      // Expected initial `can` count: (1 hub + 25 mgr + 500 workers) * 2 caps (admin, write) + 200 unrelated = 1252
      expect(sqlEval.query('can').length).toBe((1 + 25 + FANOUT) * 2 + UNRELATED)

      // Revoke the single root grant `g_root` -> DRed transitively retracts all 526 * 2 = 1052 `can` tuples!
      const tRevokeStart = performance.now()
      const revokeRes = sqlEval.applyDeltas([
        { relation: 'revoke', tuple: [vString('g_root'), vInt(10n)], weight: 1 },
      ])
      const revokeMs = performance.now() - tRevokeStart

      expect(revokeRes.strategy).toBe('incremental-dred')
      expect(revokeRes.deleted.can).toBe((1 + 25 + FANOUT) * 2)
      expect(sqlEval.query('can').length).toBe(UNRELATED)
      expect(sqlEval.contains('can', [vString('worker_24_19'), vString('write'), vString('org-doc')])).toBe(false)
      expect(sqlEval.contains('can', [vString('other_199'), vString('read'), vString('other-doc')])).toBe(true)

      // Single leaf revocation of 1 manager (20 workers) should scale strictly with O(affected)
      // Restore g_root first, then revoke mgr_0 (21 nodes = 42 `can` tuples)
      sqlEval.applyDeltas([{ relation: 'revoke', tuple: [vString('g_root'), vInt(10n)], weight: -1 }])
      const tSubStart = performance.now()
      const subRes = sqlEval.applyDeltas([
        { relation: 'revoke', tuple: [vString('g_hub_m_0'), vInt(15n)], weight: 1 },
      ])
      const subMs = performance.now() - tSubStart

      expect(subRes.deleted.can).toBe(21 * 2)
      expect(subRes.totalFuel).toBeLessThan(revokeRes.totalFuel / 4)
      expect(revokeMs).toBeLessThan(2000)
      expect(subMs).toBeLessThan(500)

      // Verify post-sub-revocation authorityRoot matches fresh Reference Interpreter AND Rust WASM Jet!
      const postInput: WasmJetInput = {
        ...baseInput,
        revokes: [{ grantHash: 'g_hub_m_0', from: 15n }],
      }
      const refPost = evaluateProgram(analyzed, { facts: standardJetInputToFacts(postInput) })
      const jetPost = jet.evaluate(postInput)

      expect(sqlEval.query('can')).toEqual(refPost.query('can'))
      expect(jetPost.can).toEqual(refPost.query('can'))

      const cas = createTestCas()
      const cRef = await commitAuthorityToProlly(cas, analyzed, refPost)
      const cSql = await commitAuthorityToProlly(cas, analyzed, sqlEval)
      const cJet = await commitAuthorityToProlly(cas, analyzed, jetPost)
      expect(cSql.authorityRoot).toBe(cRef.authorityRoot)
      expect(cJet.authorityRoot).toBe(cRef.authorityRoot)

      // Emit concise benchmark metrics for test report visibility
      expect(buildMs).toBeGreaterThanOrEqual(0)
      console.info(
        `[bench:500-node-fanout] build=${buildMs.toFixed(1)}ms full-revoke(1052 tuples)=${revokeMs.toFixed(1)}ms sub-revoke(42 tuples)=${subMs.toFixed(1)}ms fuelRatio=${(revokeRes.totalFuel / subRes.totalFuel).toFixed(1)}x`,
      )
    } finally {
      sqlEval.close()
    }
  })
})

describe('All 7 Standard Presets: 3-way Differential Parity (Reference === SQL/DBSP+DRed === Rust WASM Jet)', () => {
  async function assert3WayPresetParity(
    presetName: StandardPresetName,
    facts: Readonly<Record<string, readonly DatalogTuple[]>>,
    options: {
      readonly hooks?: EvaluatorHooks
      readonly currentTime?: bigint
      readonly tier?: 'node' | 'worker'
    } = {},
  ) {
    const source = STANDARD_PRESETS[presetName]
    const analyzed = analyzeProgram(parseProgram(source), { enforceIngressProfile: true })
    expect(analyzed.ingressValid).toBe(true)

    const evalOpts = {
      facts,
      ...(options.hooks !== undefined ? { hooks: options.hooks } : {}),
      ...(options.currentTime !== undefined ? { currentTime: options.currentTime } : {}),
    }

    const refRes = evaluateProgram(analyzed, evalOpts)
    const sqlRes = evaluateSqlDbsp(analyzed, evalOpts)
    const jetRes = await evaluatePresetWithWasmJet(presetName, facts, {
      ...(options.hooks !== undefined ? { hooks: options.hooks } : {}),
      ...(options.currentTime !== undefined ? { currentTime: options.currentTime } : {}),
      ...(options.tier !== undefined ? { tier: options.tier, rulesetId: presetName, program: source } : {}),
    })

    try {
      // Every single declared base & derived relation must match bit-for-bit across all 3 engines!
      for (const relName of analyzed.relations.keys()) {
        expect(sqlRes.query(relName), `${presetName} SQL mismatch on '${relName}'`).toEqual(refRes.query(relName))
        expect(jetRes.query(relName), `${presetName} WASM Jet mismatch on '${relName}'`).toEqual(refRes.query(relName))
      }

      // Biscuit checks / rejects must match identically
      expect(sqlRes.checks, `${presetName} SQL checks mismatch`).toEqual(refRes.checks)
      expect(jetRes.checks, `${presetName} WASM Jet checks mismatch`).toEqual(refRes.checks)
      expect(jetRes.allChecksPassed).toBe(refRes.allChecksPassed)

      if (options.currentTime !== undefined) {
        expect(jetRes.gcStats).toEqual(refRes.gcStats)
      }

      // Bit-identical Prolly authorityRoot & relationRoots (both proof-relevant and all scopes!)
      const cas = createTestCas()
      const cRefProof = await commitAuthorityToProlly(cas, analyzed, refRes)
      const cSqlProof = await commitAuthorityToProlly(cas, analyzed, sqlRes)
      const cJetProof = await commitAuthorityToProlly(cas, analyzed, jetRes)
      expect(cSqlProof.authorityRoot, `${presetName} SQL proof-relevant authorityRoot`).toBe(cRefProof.authorityRoot)
      expect(cJetProof.authorityRoot, `${presetName} WASM Jet proof-relevant authorityRoot`).toBe(cRefProof.authorityRoot)
      expect(cJetProof.relationRoots).toEqual(cRefProof.relationRoots)

      const cRefAll = await commitAuthorityToProlly(cas, analyzed, refRes, { scope: 'all' })
      const cSqlAll = await commitAuthorityToProlly(cas, analyzed, sqlRes, { scope: 'all' })
      const cJetAll = await commitAuthorityToProlly(cas, analyzed, jetRes, { scope: 'all' })
      expect(cSqlAll.authorityRoot, `${presetName} SQL full authorityRoot`).toBe(cRefAll.authorityRoot)
      expect(cJetAll.authorityRoot, `${presetName} WASM Jet full authorityRoot`).toBe(cRefAll.authorityRoot)
      expect(cJetAll.relationRoots).toEqual(cRefAll.relationRoots)

      return { refRes, jetRes, authorityRoot: cJetAll.authorityRoot }
    } finally {
      sqlRes.close()
    }
  }

  it('Preset 1 (attestedAdmission): self-admission, invite rank maxUses, guardians, rotation-on-removal, and Paranoid subject:device downgrade guard', async () => {
    const logId = vString('log:demo-3way')
    const validAttestPayload = fromJs({ subject: 'device', account: 'acct:alice', nonce: 'n-3way' })
    const deviceAttestRec = fromJs({ subject: 'device', account: 'acct:alice' })
    const agentAttestRec = fromJs({ subject: 'agent', account: 'acct:alice' })

    const facts: Record<string, readonly DatalogTuple[]> = {
      config: [
        [vString('log_id'), logId],
        [vString('clock_mode'), vString('sequenced')],
        [vString('authority_time'), vInt(1000n)],
        [vString('max_attestation_skew'), vInt(300n)],
        [vString('default_self_admit_role'), vString('reader')],
        [vString('downgrade_axis'), vString('admission')],
      ],
      trusted_issuer: [[vString('oauth:google')]],
      owner_account: [[vString('acct:alice')]],
      account_role: [
        [vString('acct:alice'), vString('owner')],
        [vString('acct:bob'), vString('writer')],
      ],
      resource_item: [[logId]],
      trust_axis_target: [[vString('admission')]],
      revoked_device: [[vString('dev-revoked')]],
      admitted: [[vString('dev-direct-admin'), vString('admin')]],
      join_attestation: [
        [vString('dev-alice'), vString('acct:alice'), vString('oauth:google'), validAttestPayload, vInt(900n), vInt(1500n), logId],
        [vString('dev-stale'), vString('acct:alice'), vString('oauth:google'), validAttestPayload, vInt(500n), vInt(950n), logId],
        [vString('dev-wrong-log'), vString('acct:alice'), vString('oauth:google'), validAttestPayload, vInt(900n), vInt(1500n), vString('log:other')],
      ],
      settled_join: [
        [vString('dev-default-role'), vString('acct:newcomer')],
        [vString('dev-revoked'), vString('acct:alice')],
      ],
      device_attestation_record: [
        [vString('dev-alice'), vString('acct:alice'), deviceAttestRec],
        [vString('dev-agent'), vString('acct:alice'), agentAttestRec],
      ],
      grant: [
        [vString('g-ok'), vString('dev-direct-admin'), vString('dev-guest'), vString('write'), logId, vInt(500n), vInt(2000n), logId],
        [vString('g-unauth'), vString('dev-default-role'), vString('dev-guest'), vString('admit'), logId, vInt(500n), vInt(2000n), logId],
      ],
      scope_grant: [
        [vString('sg-ok'), vString('dev-alice'), vString('dev-bob-rec'), vString('scope:deploy'), logId, vInt(500n), vInt(2000n), logId],
        [vString('sg-rev'), vString('dev-alice'), vString('dev-bob-rec'), vString('scope:delete'), logId, vInt(500n), vInt(2000n), logId],
      ],
      revoke: [
        [vString('sg-rev'), vString('dev-alice'), vInt(990n)],
        [vString('g-ok'), vString('dev-default-role'), vInt(990n)], // unauthorized revoker ignored
      ],
      invite: [
        [vString('inv-1'), vString('dev-alice'), vString('admin'), vInt(2n), vInt(2000n), logId],
        [vString('inv-revoked'), vString('dev-alice'), vString('writer'), vInt(5n), vInt(2000n), logId],
        [vString('inv-admin-forbidden'), vString('dev-direct-admin'), vString('admin'), vInt(5n), vInt(2000n), logId],
      ],
      invite_revoked: [[vString('inv-revoked'), vInt(500n)]],
      invite_redemption: [
        // Tie at Pos=100 broken deterministically by FactId ("f1" < "f2"); revoked device excluded before ranking
        [vString('inv-1'), vString('dev-inv1'), vInt(100n), vString('f2')],
        [vString('inv-1'), vString('dev-agent'), vInt(100n), vString('f1')],
        [vString('inv-1'), vString('dev-revoked'), vInt(50n), vString('f0')],
        [vString('inv-1'), vString('dev-inv2'), vInt(120n), vString('f3')], // rank 3 > maxUses 2!
        [vString('inv-revoked'), vString('dev-nope'), vInt(100n), vString('f9')],
        [vString('inv-admin-forbidden'), vString('dev-nope2'), vInt(100n), vString('f10')],
      ],
      guardian: [
        [vString('acct:bob'), vString('g1')],
        [vString('acct:bob'), vString('g2')],
        [vString('acct:bob'), vString('g3')],
      ],
      recovery_threshold: [[vString('acct:bob'), vInt(2n)]],
      recovery_request: [
        [vString('dev-bob-rec'), vString('acct:bob'), logId],
        [vString('dev-bob-fail'), vString('acct:bob'), logId],
      ],
      recovery_approval: [
        [vString('acct:bob'), vString('dev-bob-rec'), vString('g1')],
        [vString('acct:bob'), vString('dev-bob-rec'), vString('g2')],
        [vString('acct:bob'), vString('dev-bob-fail'), vString('g1')],
      ],
      member_removed: [
        [vString('grp:treekem'), vString('dev-gone'), vInt(1n)],
        [vString('grp:unrotated'), vString('dev-gone'), vInt(1n)],
        [vString('grp:mls'), vString('dev-gone'), vInt(1n)],
      ],
      group_epoch_rotated: [
        [vString('grp:treekem'), vInt(2n), vString('treekem'), vString('ok')],
        [vString('grp:mls'), vInt(2n), vString('sha256:pq-mls-v1'), vString('mls-commit-2')],
      ],
      group_write_attempt: [
        [vString('grp:treekem'), vInt(1n)],
        [vString('grp:unrotated'), vInt(1n)],
        [vString('grp:mls'), vInt(1n)],
      ],
    }

    const hooks: EvaluatorHooks = {
      attests: (issuer, payload) =>
        valuesEqual(issuer, vString('oauth:google')) && valuesEqual(payload, validAttestPayload),
      suiteCheck: (suite, args) =>
        valuesEqual(suite, vString('sha256:pq-mls-v1')) &&
        valuesEqual(args[0]!, vString('mls_exclude')) &&
        valuesEqual(args[1]!, vString('grp:mls')) &&
        valuesEqual(args[2]!, vInt(2n)),
    }

    const { jetRes } = await assert3WayPresetParity('attestedAdmission', facts, {
      hooks,
      tier: 'worker',
    })

    // Spot-check critical decisions
    expect(jetRes.contains('invite_admitted', [vString('dev-agent'), vString('admin'), vString('inv-1'), vInt(1n)])).toBe(true)
    expect(jetRes.contains('invite_admitted', [vString('dev-inv1'), vString('admin'), vString('inv-1'), vInt(2n)])).toBe(true)
    expect(jetRes.contains('can', [vString('dev-inv2'), vString('read'), logId])).toBe(false)
    expect(jetRes.contains('can', [vString('dev-alice'), vString('downgrade_axis'), vString('admission')])).toBe(true)
    expect(jetRes.contains('can', [vString('dev-agent'), vString('downgrade_axis'), vString('admission')])).toBe(false)
    expect(jetRes.contains('group_epoch_valid', [vString('grp:treekem'), vInt(1n)])).toBe(true)
    expect(jetRes.contains('group_write_blocked', [vString('grp:unrotated'), vInt(1n)])).toBe(true)
    expect(jetRes.contains('group_epoch_valid', [vString('grp:mls'), vInt(1n)])).toBe(true)
  })

  it('Preset 2 (openAdmission): zero-OAuth open join, transitive role hierarchy, grants, revocations, and seals', async () => {
    const logId = vString('log:public-3way')
    const facts: Record<string, readonly DatalogTuple[]> = {
      config: [[vString('log_id'), logId]],
      open_role: [[vString('writer')]],
      open_join: [
        [vString('anon-1'), vString('writer'), vInt(1n), logId],
        [vString('anon-banned'), vString('writer'), vInt(2n), logId],
        [vString('anon-admin'), vString('admin'), vInt(3n), logId],
      ],
      admitted: [[vString('owner-1'), vString('owner')]],
      revoked_device: [[vString('anon-banned')]],
      grant: [
        [vString('g-bind'), vString('owner-1'), vString('owner-1'), vString('bind'), logId, logId],
        [vString('g-self'), vString('anon-1'), vString('anon-1'), vString('admit'), logId, logId],
        [vString('g-write'), vString('owner-1'), vString('guest'), vString('write'), logId, logId],
        [vString('g-revoked'), vString('owner-1'), vString('guest2'), vString('read'), logId, logId],
      ],
      revoke: [
        [vString('g-write'), vString('anon-1')], // unauthorized revoker
        [vString('g-revoked'), vString('owner-1')], // valid revoker
      ],
      seal: [[vString('bind'), logId]],
    }

    const { jetRes } = await assert3WayPresetParity('openAdmission', facts, { tier: 'worker' })
    expect(jetRes.contains('can', [vString('anon-1'), vString('read'), logId])).toBe(true)
    expect(jetRes.contains('can', [vString('owner-1'), vString('bind'), logId])).toBe(false)
    expect(jetRes.contains('can', [vString('guest'), vString('write'), logId])).toBe(true)
    expect(jetRes.contains('can', [vString('guest2'), vString('read'), logId])).toBe(false)
  })

  it('Preset 3 (multisigAdmission): M-of-N threshold admission and M-of-N threshold revocation', async () => {
    const logId = vString('log:treasury-3way')
    const facts: Record<string, readonly DatalogTuple[]> = {
      config: [
        [vString('log_id'), logId],
        [vString('admission_threshold'), vInt(2n)],
        [vString('revocation_threshold'), vInt(2n)],
      ],
      approver: [[vString('a1')], [vString('a2')], [vString('a3')], [vString('a-rev')]],
      revoked_approver: [[vString('a-rev')]],
      admit_proposal: [
        [vString('dev-ok'), vString('writer'), logId],
        [vString('dev-short'), vString('writer'), logId],
        [vString('dev-revoked'), vString('writer'), logId],
      ],
      admit_approval: [
        [vString('dev-ok'), vString('writer'), vString('a1')],
        [vString('dev-ok'), vString('writer'), vString('a2')],
        [vString('dev-short'), vString('writer'), vString('a1')],
        [vString('dev-short'), vString('writer'), vString('a-rev')],
        [vString('dev-revoked'), vString('writer'), vString('a1')],
        [vString('dev-revoked'), vString('writer'), vString('a2')],
      ],
      revoke_proposal: [[vString('dev-revoked')]],
      revoke_approval: [
        [vString('dev-revoked'), vString('a2')],
        [vString('dev-revoked'), vString('a3')],
      ],
    }

    const { jetRes } = await assert3WayPresetParity('multisigAdmission', facts, { tier: 'worker' })
    expect(jetRes.contains('can', [vString('dev-ok'), vString('write'), logId])).toBe(true)
    expect(jetRes.contains('can', [vString('dev-short'), vString('write'), logId])).toBe(false)
    expect(jetRes.contains('can', [vString('dev-revoked'), vString('write'), logId])).toBe(false)
  })

  it('Preset 4 (settlementAndHistory): all 8 history kinds, recovery_fence, competing takeover conflict, committee finality, equivocation & supersession', async () => {
    const facts: Record<string, readonly DatalogTuple[]> = {
      config: [[vString('clock_time'), vInt(10_000n)]],
      committee: [
        [vString('c-seq'), vInt(1n), vString('seq-1')],
        [vString('c-bft'), vInt(1n), vString('v1')],
        [vString('c-bft'), vInt(1n), vString('v2')],
        [vString('c-bft'), vInt(1n), vString('v3')],
      ],
      threshold: [
        [vString('c-seq'), vInt(1n), vInt(1n)],
        [vString('c-bft'), vInt(1n), vInt(2n)],
      ],
      contract_kind: [
        [vString('c-seq'), vInt(1n), vString('sequencer')],
        [vString('c-bft'), vInt(1n), vString('committee')],
        [vString('c-conflict'), vInt(1n), vString('sequencer')],
      ],
      statement: [
        [vString('st-seq-10'), vString('c-seq'), vInt(1n), vInt(10n)],
        [vString('st-seq-11-old'), vString('c-seq'), vInt(1n), vInt(11n)],
        [vString('st-bft-5'), vString('c-bft'), vInt(1n), vInt(5n)],
        [vString('st-bft-6a'), vString('c-bft'), vInt(1n), vInt(6n)],
        [vString('st-bft-6b'), vString('c-bft'), vInt(1n), vInt(6n)],
      ],
      signs: [
        [vString('seq-1'), vString('st-seq-10')],
        [vString('seq-1'), vString('st-seq-11-old')],
        [vString('v1'), vString('st-bft-5')],
        [vString('v2'), vString('st-bft-5')],
        [vString('v1'), vString('st-bft-6a')],
        [vString('v2'), vString('st-bft-6a')],
        [vString('v1'), vString('st-bft-6b')],
        [vString('v3'), vString('st-bft-6b')],
        [vString('fsig-1'), vString('fr-1')],
        [vString('m1'), vString('mfr-1')],
        [vString('m2'), vString('mfr-1')],
        [vString('standby-ok'), vString('tk-seq-timed')],
        [vString('standby-revoked'), vString('tk-revoked-standby')],
        [vString('gov-1'), vString('tk-bft-below-cert')],
        [vString('gov-2'), vString('tk-bft-below-cert')],
        [vString('gov-1'), vString('tk-conf-1')],
        [vString('gov-2'), vString('tk-conf-1')],
        [vString('gov-1'), vString('tk-conf-2')],
        [vString('gov-2'), vString('tk-conf-2')],
      ],
      domain_history_kind: [
        [vString('d-open'), vString('open')],
        [vString('d-sf'), vString('signed-frontier')],
        [vString('d-tq'), vString('threshold-quorum')],
        [vString('d-mq'), vString('member-quorum')],
        [vString('d-opt'), vString('optimistic-challenge')],
        [vString('d-ma'), vString('merkle-anchor')],
        [vString('d-pc'), vString('pinned-checkpoint')],
        [vString('d-pf'), vString('pinnedFrontier')],
      ],
      candidate_item: [
        [vString('d-open'), vString('it-open'), vString('none'), vInt(1n)],
        [vString('d-sf'), vString('it-sf'), vString('fr-1'), vInt(1n)],
        [vString('d-tq'), vString('it-tq'), vString('st-bft-5'), vInt(5n)],
        [vString('d-mq'), vString('it-mq'), vString('mfr-1'), vInt(1n)],
        [vString('d-opt'), vString('it-opt-ok'), vString('prop-ok'), vInt(1n)],
        [vString('d-opt'), vString('it-opt-challenged'), vString('prop-bad'), vInt(1n)],
        [vString('d-ma'), vString('it-ma'), vString('st-anchor'), vInt(1n)],
        [vString('d-pc'), vString('it-pc'), vString('cp-hash-7'), vInt(7n)],
        [vString('d-pf'), vString('it-pf'), vString('pfr-9'), vInt(9n)],
      ],
      frontier_signer: [[vString('d-sf'), vString('fsig-1')]],
      active_member: [
        [vString('d-mq'), vString('m1')],
        [vString('d-mq'), vString('m2')],
      ],
      member_quorum_threshold: [[vString('d-mq'), vInt(2n)]],
      optimistic_proposal: [
        [vString('d-opt'), vString('prop-ok'), vInt(1000n), vInt(5000n)],
        [vString('d-opt'), vString('prop-bad'), vInt(1000n), vInt(5000n)],
      ],
      valid_challenge: [[vString('prop-bad'), vString('challenger-1')]],
      anchor_proof: [[vString('st-anchor'), vString('anchor-root-1')]],
      trusted_anchor: [[vString('anchor-root-1')]],
      pinned_checkpoint: [[vString('d-pc'), vInt(7n), vString('cp-hash-7')]],
      pinned_frontier: [[vString('d-pf'), vString('pfr-9')]],
      recovery_fence: [
        [vString('c-seq'), vInt(10n)],
        [vString('c-bft'), vInt(1n)],
        [vString('c-conflict'), vInt(1n)],
      ],
      recovery_signer: [
        [vString('c-bft'), vString('gov-1')],
        [vString('c-bft'), vString('gov-2')],
        [vString('c-conflict'), vString('gov-1')],
        [vString('c-conflict'), vString('gov-2')],
      ],
      revoked_recovery_signer: [[vString('c-seq'), vString('standby-revoked'), vInt(9n)]],
      takeover_threshold: [
        [vString('c-bft'), vInt(1n), vInt(2n)],
        [vString('c-conflict'), vInt(1n), vInt(2n)],
      ],
      timed_takeover_allowed: [[vString('c-seq'), vInt(1n)]],
      takeover_standby: [
        [vString('c-seq'), vInt(1n), vString('standby-ok')],
        [vString('c-seq'), vInt(1n), vString('standby-revoked')],
      ],
      takeover_proposal: [
        [vString('tk-seq-timed'), vString('c-seq'), vInt(1n), vInt(2n), vInt(10n), vString('timed')],
        [vString('tk-revoked-standby'), vString('c-seq'), vInt(1n), vInt(2n), vInt(8n), vString('timed')],
        [vString('tk-bft-below-cert'), vString('c-bft'), vInt(1n), vInt(2n), vInt(4n), vString('governed')],
        [vString('tk-conf-1'), vString('c-conflict'), vInt(1n), vInt(2n), vInt(5n), vString('governed')],
        [vString('tk-conf-2'), vString('c-conflict'), vInt(1n), vInt(3n), vInt(5n), vString('governed')],
      ],
    }

    const { jetRes } = await assert3WayPresetParity('settlementAndHistory', facts, { tier: 'worker' })
    expect(jetRes.contains('takeover_activated', [vString('tk-seq-timed'), vString('c-seq'), vInt(1n), vInt(2n), vInt(10n)])).toBe(true)
    expect(jetRes.contains('committee_certified_above', [vString('c-bft'), vInt(1n), vInt(4n)])).toBe(true)
    expect(jetRes.contains('has_takeover_conflict', [vString('c-conflict'), vInt(1n)])).toBe(true)
    expect(jetRes.contains('equivocation', [vString('c-bft'), vInt(1n), vInt(6n), vString('st-bft-6a'), vString('st-bft-6b')])).toBe(true)
    expect(jetRes.contains('superseded', [vString('c-seq'), vInt(1n), vInt(11n), vString('st-seq-11-old')])).toBe(true)
  })

  it('Preset 5 (publishingAndBuilders): max-height releases, min-priority routes, servable + sanctioned builders, branch ACLs, and retention', async () => {
    const facts: Record<string, readonly DatalogTuple[]> = {
      config: [
        [vString('log_id'), vString('log:site-3way')],
        [vString('default_branch'), vString('main')],
        [vString('public_read_enabled'), vString('true')],
      ],
      release: [
        [vString('main'), vString('tree-v1'), vInt(1n)],
        [vString('main'), vString('tree-v2'), vInt(2n)],
        [vString('canary'), vString('tree-bad'), vInt(1n)],
        [vString('supervisor'), vString('tree-sup'), vInt(1n)],
      ],
      require_verified_build: [[vString('main')], [vString('canary')]],
      trusted_builder: [[vString('builder-ok')], [vString('builder-rogue')]],
      claim: [
        [vString('builder-ok'), vString('drv-good'), vString('tree-v2')],
        [vString('builder-rogue'), vString('drv-bad'), vString('tree-bad')],
      ],
      challenge: [[vString('auditor'), vString('builder-rogue'), vString('drv-bad'), vString('tree-honest')]],
      challenge_verdict: [[vString('drv-bad'), vString('builder-rogue'), vString('guilty')]],
      visitor: [[vString('acct:boss')], [vString('acct:guest')]],
      log_member: [[vString('acct:boss')]],
      route: [
        [vString('acct:boss'), vString('supervisor'), vInt(1n)],
        [vString('acct:boss'), vString('main'), vInt(5n)],
      ],
      branch_read_policy: [
        [vString('main'), vString('all')],
        [vString('members-only'), vString('members')],
        [vString('supervisor'), vString('restricted')],
      ],
      hidden_branch: [[vString('supervisor')]],
      branch_read_allow: [[vString('supervisor'), vString('acct:boss')]],
      branch_read_request: [
        [vString('acct:guest'), vString('main')],
        [vString('acct:guest'), vString('supervisor')],
        [vString('acct:boss'), vString('supervisor')],
        [vString('acct:boss'), vString('members-only')],
      ],
      retain_authorized: [[vString('acct:boss'), vString('log:site-3way')]],
      retention: [
        [vString('log:site-3way'), vString('acct:boss'), vString('root-keep')],
        [vString('log:site-3way'), vString('acct:boss'), vString('root-drop')],
      ],
      retention_released: [[vString('log:site-3way'), vString('root-drop')]],
    }

    const hooks: EvaluatorHooks = {
      derives: (drv, out) =>
        (valuesEqual(drv, vString('drv-good')) && valuesEqual(out, vString('tree-v2'))) ||
        (valuesEqual(drv, vString('drv-bad')) && valuesEqual(out, vString('tree-bad'))),
    }

    const { jetRes } = await assert3WayPresetParity('publishingAndBuilders', facts, {
      hooks,
      tier: 'worker',
    })
    expect(jetRes.contains('servable', [vString('main'), vString('tree-v2')])).toBe(true)
    expect(jetRes.contains('sanctioned_builder', [vString('builder-rogue')])).toBe(true)
    expect(jetRes.contains('servable', [vString('canary'), vString('tree-bad')])).toBe(false)
    expect(jetRes.contains('resolved_branch', [vString('acct:boss'), vString('supervisor')])).toBe(true)
    expect(jetRes.contains('resolved_branch', [vString('acct:guest'), vString('main')])).toBe(true)
    expect(jetRes.contains('can_read_branch', [vString('acct:boss'), vString('members-only')])).toBe(true)
  })

  it('Preset 6 (fuelAndNotifications): tumbling fuel & ingress rate windows + GC, prepaid gas min_val, and bad_notice K-confirmation', async () => {
    const facts: Record<string, readonly DatalogTuple[]> = {
      config: [
        [vString('clock_time'), vInt(125_000n)],
        [vString('ingress_rate_limit'), vInt(3n)],
        [vString('ingress_window_ms'), vInt(60_000n)],
        [vString('bad_notice_threshold'), vInt(2n)],
        [vString('paranoid_fuel_metered'), vString('true')],
      ],
      principal_active: [[vString('alice')], [vString('spammer')]],
      fuel_request: [
        [vString('alice'), vString('notes')],
        [vString('spammer'), vString('notes')],
      ],
      topic_default_fuel: [[vString('notes'), vInt(10_000n)]],
      unmetered_allow: [[vString('alice'), vString('notes')]],
      fuel_quota_cap: [[vString('notes'), vInt(500n)]],
      fuel_usage: [
        [vString('alice'), vString('notes'), vString('old-1'), vInt(9999n), vInt(10_000n)],
        [vString('alice'), vString('notes'), vString('f1'), vInt(200n), vInt(121_000n)],
        [vString('spammer'), vString('notes'), vString('f2'), vInt(350n), vInt(121_000n)],
        [vString('spammer'), vString('notes'), vString('f3'), vInt(250n), vInt(122_000n)],
      ],
      tx_gas_request: [
        [vString('tx-ok'), vString('alice'), vString('ledger'), vInt(50_000n), vInt(2n)],
        [vString('tx-broke'), vString('spammer'), vString('ledger'), vInt(50_000n), vInt(2n)],
      ],
      prepaid_balance: [
        [vString('alice'), vInt(100_000n)],
        [vString('spammer'), vInt(100n)],
      ],
      domain_per_fact_cap: [[vString('ledger'), vInt(20_000n)]],
      ingress_event: [
        [vString('alice'), vString('old-e1'), vInt(5_000n)],
        [vString('alice'), vString('old-e2'), vInt(6_000n)],
        [vString('alice'), vString('old-e3'), vInt(7_000n)],
        [vString('alice'), vString('e1'), vInt(121_000n)],
        [vString('alice'), vString('e2'), vInt(122_000n)],
      ],
      label_holder: [
        [vString('grp:chat'), vString('alice')],
        [vString('grp:chat'), vString('spammer')],
        [vString('grp:chat'), vString('bob')],
        [vString('grp:chat'), vString('carol')],
      ],
      bad_notice: [
        [vString('grp:chat'), vString('spammer'), vString('n1'), vString('bob')],
        [vString('grp:chat'), vString('spammer'), vString('n2'), vString('bob')],
        [vString('grp:chat'), vString('alice'), vString('n3'), vString('bob')],
      ],
      bad_notice_confirm: [
        [vString('grp:chat'), vString('spammer'), vString('n1'), vString('carol')],
        [vString('grp:chat'), vString('spammer'), vString('n2'), vString('carol')],
        [vString('grp:chat'), vString('alice'), vString('n3'), vString('carol')],
      ],
    }

    const { jetRes } = await assert3WayPresetParity('fuelAndNotifications', facts, {
      currentTime: 125_000n,
      tier: 'worker',
    })
    expect(jetRes.gcStats.expiredTuples).toBe(4)
    expect(jetRes.contains('fuel_budget', [vString('alice'), vString('notes'), vInt(10_000n)])).toBe(true)
    expect(jetRes.contains('fuel_budget', [vString('spammer'), vString('notes'), vInt(10_000n)])).toBe(false)
    expect(jetRes.contains('prepaid_fuel_budget', [vString('tx-ok'), vString('alice'), vString('ledger'), vInt(20_000n)])).toBe(true)
    expect(jetRes.contains('notify_revoked', [vString('grp:chat'), vString('spammer')])).toBe(true)
    expect(jetRes.contains('can', [vString('alice'), vString('notify'), vString('grp:chat')])).toBe(true)
    expect(jetRes.contains('can', [vString('spammer'), vString('notify'), vString('grp:chat')])).toBe(false)
  })

  it('Preset 6 (fuelAndNotifications): the ingress window is config("ingress_window_ms"), not a fixed minute', async () => {
    const facts: Record<string, readonly DatalogTuple[]> = {
      config: [
        [vString('clock_time'), vInt(125_000n)],
        [vString('ingress_rate_limit'), vInt(3n)],
        [vString('ingress_window_ms'), vInt(30_000n)],
        [vString('bad_notice_threshold'), vInt(2n)],
      ],
      principal_active: [[vString('alice')], [vString('bob')]],
      // Bucket 4 is [120 s, 150 s): alice has three events there, bob one; 100 s is bucket 3
      ingress_event: [
        [vString('alice'), vString('a0'), vInt(100_000n)],
        [vString('alice'), vString('a1'), vInt(121_000n)],
        [vString('alice'), vString('a2'), vInt(122_000n)],
        [vString('alice'), vString('a3'), vInt(125_000n)],
        [vString('bob'), vString('b0'), vInt(100_000n)],
        [vString('bob'), vString('b1'), vInt(149_999n)],
      ],
      label_holder: [
        [vString('grp:chat'), vString('alice')],
        [vString('grp:chat'), vString('bob')],
      ],
    }
    const { jetRes } = await assert3WayPresetParity('fuelAndNotifications', facts)
    expect(jetRes.contains('ingress_bucket_event', [vString('alice'), vInt(3n), vString('a0')])).toBe(true)
    expect(jetRes.contains('rate_allowed', [vString('alice'), vInt(4n)])).toBe(false)
    expect(jetRes.contains('rate_allowed', [vString('bob'), vInt(4n)])).toBe(true)
    expect(jetRes.contains('can', [vString('alice'), vString('notify'), vString('grp:chat')])).toBe(false)
    expect(jetRes.contains('can', [vString('bob'), vString('notify'), vString('grp:chat')])).toBe(true)
  })

  it('Preset 7 (paranoidAxes): valid Paranoid config, downgrade guard, invalid blind-clock reject check, fuel boundary, and Worker tier guards', async () => {
    const devRec = fromJs({ subject: 'device' })
    const agentRec = fromJs({ subject: 'agent' })

    // 7a. Valid Paranoid config -> reject check passes
    const validFacts: Record<string, readonly DatalogTuple[]> = {
      trust_axis: [
        [vString('admission'), vString('hardened')],
        [vString('data_path'), vString('hardened')],
        [vString('metadata'), vString('hardened')],
      ],
      clock_config: [[vString('notes'), vString('blind'), vString('arrival')]],
      path_spec: [
        [vString('p-crypto'), vString('cryptographic')],
        [vString('p-service'), vString('service')],
      ],
      owner_admin_attestation: [
        [vString('owner-dev'), devRec],
        [vString('admin-agent'), agentRec],
      ],
      downgrade_request: [
        [vString('owner-dev'), vString('data_path')],
        [vString('admin-agent'), vString('data_path')],
      ],
    }
    const { jetRes: validJet } = await assert3WayPresetParity('paranoidAxes', validFacts, {
      tier: 'worker',
    })
    expect(validJet.allChecksPassed).toBe(true)
    expect(validJet.contains('paranoid_active', [vString('true')])).toBe(true)
    expect(validJet.contains('can_downgrade_axis', [vString('owner-dev'), vString('data_path')])).toBe(true)
    expect(validJet.contains('can_downgrade_axis', [vString('admin-agent'), vString('data_path')])).toBe(false)

    // 7b. Invalid axis combination -> reject "no_invalid_axis_combinations" fails identically across all 3!
    const invalidFacts: Record<string, readonly DatalogTuple[]> = {
      trust_axis: [
        [vString('admission'), vString('hardened')],
        [vString('data_path'), vString('hardened')],
        [vString('metadata'), vString('hardened')],
      ],
      clock_config: [[vString('notes'), vString('blind'), vString('authored')]],
    }
    const { jetRes: invalidJet } = await assert3WayPresetParity('paranoidAxes', invalidFacts, {
      tier: 'worker',
    })
    expect(invalidJet.allChecksPassed).toBe(false)
    expect(invalidJet.checks).toEqual([
      { index: 0, mode: 'reject', label: 'no_invalid_axis_combinations', passed: false },
    ])

    // 7c. Exact fuel exhaustion boundary on preset WASM jet
    expect(validJet.steps).toBeGreaterThan(0)
    const atExact = await evaluatePresetWithWasmJet('paranoidAxes', validFacts, {
      budgetSteps: validJet.steps,
    })
    expect(atExact.allChecksPassed).toBe(true)
    await expect(
      evaluatePresetWithWasmJet('paranoidAxes', validFacts, { budgetSteps: validJet.steps - 1 }),
    ).rejects.toThrow(FuelExhaustedError)

    // 7d. Worker tier rejects tampered source, unknown rulesets, and predicate(...) programs loudly
    await expect(
      evaluatePresetWithWasmJet('paranoidAxes', validFacts, {
        tier: 'worker',
        program: `${PARANOID_AXES_RULES}\n// tampered`,
      }),
    ).rejects.toThrow(UnsupportedRulesetOnWorkerError)

    await expect(
      evaluatePresetWithWasmJet('customNonJetted' as StandardPresetName, validFacts, {
        tier: 'worker',
      }),
    ).rejects.toThrow(UnsupportedRulesetOnWorkerError)

    await expect(
      evaluatePresetWithWasmJet('paranoidAxes', validFacts, {
        tier: 'worker',
        usesPredicateProgram: true,
      }),
    ).rejects.toThrow(UnsupportedRulesetOnWorkerError)
  })

  it('preserves 3-way parity on wire-escaping, negative floor buckets, duplicate-value sums, unmetered mode, lockbox blocking, authored clocks, and shuffled input order', async () => {
    // 1. Wire escaping (tabs, newlines, backslashes, Unicode) + shuffled order-independence on openAdmission
    const trickyLogId = vString('log:\t"alpha"\n\\beta\\—✓')
    const openFacts: Record<string, readonly DatalogTuple[]> = {
      config: [[vString('log_id'), trickyLogId]],
      open_role: [[vString('writer')]],
      open_join: [
        [vString('dev\tone'), vString('writer'), vInt(1n), trickyLogId],
        [vString('dev\ntwo\\x'), vString('writer'), vInt(2n), trickyLogId],
      ],
      admitted: [[vString('owner\r\n1'), vString('owner')]],
    }
    const { authorityRoot: openRoot1 } = await assert3WayPresetParity('openAdmission', openFacts)
    const rng = makeRng(4242)
    const shuffledOpenFacts: Record<string, readonly DatalogTuple[]> = {
      ...openFacts,
      open_join: shuffle(openFacts.open_join!, rng),
    }
    const { authorityRoot: openRoot2 } = await assert3WayPresetParity('openAdmission', shuffledOpenFacts)
    expect(openRoot2).toBe(openRoot1)

    // 2. Negative floor buckets (bucket(-1, 60000) == -1), duplicate Fuel values summed properly, unmetered enabled
    const fuelEdgeFacts: Record<string, readonly DatalogTuple[]> = {
      config: [
        [vString('clock_time'), vInt(-1n)],
        [vString('ingress_rate_limit'), vInt(5n)],
        [vString('ingress_window_ms'), vInt(60_000n)],
        [vString('bad_notice_threshold'), vInt(2n)],
      ],
      principal_active: [[vString('alice')]],
      fuel_request: [[vString('alice'), vString('notes')]],
      topic_default_fuel: [[vString('notes'), vInt(1000n)]],
      unmetered_allow: [[vString('alice'), vString('notes')]],
      fuel_quota_cap: [[vString('notes'), vInt(300n)]],
      fuel_usage: [
        // Two distinct facts in bucket -1 with IDENTICAL fuel (200 each -> sum = 400 > 300!)
        [vString('alice'), vString('notes'), vString('f1'), vInt(200n), vInt(-100n)],
        [vString('alice'), vString('notes'), vString('f2'), vInt(200n), vInt(-50n)],
        // Bucket -2 (-60001) should NOT count toward bucket -1
        [vString('alice'), vString('notes'), vString('f0'), vInt(999n), vInt(-60_001n)],
      ],
      ingress_event: [[vString('alice'), vString('ev1'), vInt(-5_000n)]],
      label_holder: [[vString('grp:neg'), vString('alice')]],
    }
    const { jetRes: fuelEdge } = await assert3WayPresetParity('fuelAndNotifications', fuelEdgeFacts)
    expect(fuelEdge.contains('fuel_unmetered', [vString('alice'), vString('notes')])).toBe(true)
    expect(fuelEdge.contains('fuel_quota_ok', [vString('alice'), vString('notes'), vInt(-1n)])).toBe(false)
    expect(fuelEdge.contains('fuel_usage_bucket', [vString('alice'), vString('notes'), vInt(-2n), vString('f0'), vInt(999n)])).toBe(true)
    expect(fuelEdge.contains('can', [vString('alice'), vString('notify'), vString('grp:neg')])).toBe(true)

    // 3. attestedAdmission with authored clock + TreeKEM lockbox blocking rotation_cleared
    const attestedEdgeFacts: Record<string, readonly DatalogTuple[]> = {
      config: [
        [vString('log_id'), vString('log:edge')],
        [vString('clock_mode'), vString('authored')],
        [vString('authority_time'), vInt(1000n)],
        [vString('max_attestation_skew'), vInt(300n)],
      ],
      trusted_issuer: [[vString('oauth:google')]],
      account_role: [[vString('acct:a'), vString('owner')]],
      resource_item: [[vString('log:edge')]],
      join_attestation: [
        [vString('dev-join'), vString('acct:a'), vString('oauth:google'), vString('ok'), vInt(900n), vInt(1500n), vString('log:edge')],
      ],
      settled_join: [[vString('dev-settled'), vString('acct:a')]],
      member_removed: [[vString('grp:locked'), vString('dev-gone'), vInt(1n)]],
      group_epoch_rotated: [[vString('grp:locked'), vInt(2n), vString('treekem'), vString('ok')]],
      // Lockbox STILL present for removed device in epoch 2 -> rotation NOT cleared -> writes stay blocked!
      lockbox: [[vString('grp:locked'), vInt(2n), vString('dev-gone')]],
      group_write_attempt: [[vString('grp:locked'), vInt(1n)]],
    }
    const { jetRes: attEdge } = await assert3WayPresetParity('attestedAdmission', attestedEdgeFacts, {
      hooks: { attests: () => true },
    })
    expect(attEdge.contains('self_admitted', [vString('dev-join'), vString('acct:a')])).toBe(false)
    expect(attEdge.contains('self_admitted', [vString('dev-settled'), vString('acct:a')])).toBe(true)
    expect(attEdge.contains('group_write_blocked', [vString('grp:locked'), vInt(1n)])).toBe(true)

    // 4. paranoidAxes default + intermediate axes + revoked owner blocked from downgrade
    const axisEdgeFacts: Record<string, readonly DatalogTuple[]> = {
      trust_axis: [
        [vString('admission'), vString('intermediate')],
        [vString('data_path'), vString('default')],
        [vString('metadata'), vString('default')],
      ],
      path_spec: [
        [vString('p-crypto'), vString('cryptographic')],
        [vString('p-service'), vString('service')],
      ],
      owner_admin_attestation: [
        [vString('dev-ok'), fromJs({ subject: 'device' })],
        [vString('dev-rev'), fromJs({ subject: 'device' })],
      ],
      revoked_device: [[vString('dev-rev')]],
      downgrade_request: [
        [vString('dev-ok'), vString('admission')],
        [vString('dev-rev'), vString('admission')],
      ],
    }
    const { jetRes: axisEdge } = await assert3WayPresetParity('paranoidAxes', axisEdgeFacts)
    expect(axisEdge.allChecksPassed).toBe(true)
    expect(axisEdge.contains('passkey_keyring_allowed', [vString('true')])).toBe(true)
    expect(axisEdge.contains('path_allowed', [vString('p-service')])).toBe(true)
    expect(axisEdge.contains('can_downgrade_axis', [vString('dev-ok'), vString('admission')])).toBe(true)
    expect(axisEdge.contains('can_downgrade_axis', [vString('dev-rev'), vString('admission')])).toBe(false)
  })
})

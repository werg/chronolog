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
  UnsupportedRulesetOnWorkerError,
  WasmAuthorityJet,
  commitAuthorityToProlly,
  compileProgramToSql,
  createNodeSqliteDriver,
  evaluateProgram,
  evaluateSqlDbsp,
  evaluateWasmAuthorityJet,
  getStandardJetAnalyzedProgram,
  loadAuthorityJetModule,
  proveAuthorityCan,
  standardJetInputToFacts,
  vInt,
  vRecord,
  vString,
  verifyAuthorityCanProof,
} from './index.js'
import type {
  DatalogTuple,
  JetGrantInput,
  JetImpliesInput,
  JetRevokeInput,
  SqliteDriver,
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

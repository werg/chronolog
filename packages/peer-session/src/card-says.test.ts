/**
 * Refusal-first and end-to-end tests for `card-says` (S3): evidence Merkle tree, selective
 * openings (S2), statement/witness validation, `readCardSays`, real `card-says.wasm` execution,
 * real `wasm-native/v1` hiding proofs, cross-root/case/predicate refusals, and proof-size invariance.
 *
 * Build `packages/peer-session/wasm/card-says.wasm` first with `node tools/build-card-says.ts`.
 */
import { readFileSync } from 'node:fs'
import { base64ToBytes, bytesToBase64, bytesToHex, hexToBytes, PROCESS_RULES, runArgs, runOutcome, sha256Sync, sliceOutcome, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, computeBlobDagHash } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { showWasiProcessRun, type OpenFields } from '../../materializer/src/wasi-process-proof.js'
import {
  bornBeforePredicate, buildEvidenceTree, CARD_SAYS_EVIDENCE_DEPTH, CARD_SAYS_FORMAT, CARD_SAYS_MAX_FIELDS,
  CARD_SAYS_MAX_VALUE_BYTES, CARD_SAYS_OPENS, CARD_SAYS_REF, CARD_SAYS_WASM_SHA256, CARD_SAYS_WITNESS_BYTES,
  cardNameHash, cardSaysArgs, cardSaysPlace, CardSaysError, countryInPredicate, encodeCardSaysWitness,
  evidenceEmptyLeaf, evidenceLeafHash, evidenceNodeHash, nameEqPredicate, openEvidenceField, proveCardSays,
  readCardSays, runCardSays, validateCardSaysStatement, verifyCardSaysProof, verifyEvidenceOpening,
  type CardSaysProofBundle, type CardSaysStatement, type EvidenceField,
} from './card-says.js'

// A proof computes for tens of seconds without giving the worker a turn, in which it reads what vitest answers; after
// 60 s without one the run is given up (`Timeout calling "onTaskUpdate"`). Two turns pass through one read of messages
const turn = (): Promise<void> => new Promise(resolve => { setImmediate(() => { setImmediate(resolve) }) })
const prove = async (input: Parameters<typeof proveCardSays>[0]) => {
  await turn()
  const proved = await proveCardSays(input)
  await turn()
  return proved
}

const salt = (seed: number): Uint8Array => {
  const out = new Uint8Array(32)
  for (let i = 0; i < 32; i++) out[i] = ((seed + i * 7) & 0xff) | 1
  return out
}
const caseId = (byte: number): string => byte.toString(16).padStart(2, '0').repeat(32)

const containsBytes = (haystack: Uint8Array, needle: Uint8Array): boolean => {
  if (needle.length === 0 || needle.length > haystack.length) return false
  for (let i = 0; i <= haystack.length - needle.length; i++) {
    let match = true
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) { match = false; break }
    }
    if (match) return true
  }
  return false
}

const sampleFields = (): readonly EvidenceField[] => [
  { name: 'birth_date', value: '2000-02-29', salt: salt(1) },
  { name: 'birthplace', value: 'FR', salt: salt(2) },
  { name: 'doc_country', value: 'DE', salt: salt(3) },
  { name: 'doc_kind', value: 'national_id', salt: salt(4) },
  { name: 'known_how_long', value: '3_years', salt: salt(5) },
  { name: 'legal_name', value: 'Élodie 佐藤-Müller', salt: salt(6) },
  { name: 'met_how', value: 'in_person', salt: salt(7) },
  { name: 'met_when', value: '1980-01-01', salt: salt(8) },
  { name: 'met_where', value: 'Berlin', salt: salt(9) },
]

const expectCode = (fn: () => unknown, code: string): void => {
  try {
    fn()
    expect.unreachable(`expected ${code}`)
  } catch (error) {
    expect(error).toBeInstanceOf(CardSaysError)
    expect((error as CardSaysError).code).toBe(code)
  }
}

const expectAsyncCode = async (fn: () => Promise<unknown>, code: string): Promise<void> => {
  try {
    await fn()
    expect.unreachable(`expected ${code}`)
  } catch (error) {
    expect(error).toBeInstanceOf(CardSaysError)
    expect((error as CardSaysError).code).toBe(code)
  }
}

// ---------------------------------------------------------------------------
// 1. Evidence Merkle tree & S2 selective opening (refusals first)
// ---------------------------------------------------------------------------

describe('evidence tree and S2 selective opening', () => {
  it('refuses invalid tree inputs and tampered openings', () => {
    expectCode(() => buildEvidenceTree([]), 'CARD_SAYS_WITNESS')
    expectCode(() => buildEvidenceTree(Array.from({ length: CARD_SAYS_MAX_FIELDS + 1 }, (_, i) => ({ name: `f${i}`, value: 'v', salt: salt(i + 1) }))), 'CARD_SAYS_WITNESS')
    expectCode(() => buildEvidenceTree([
      { name: 'birth_date', value: '1990-01-01', salt: salt(1) },
      { name: 'birth_date', value: '1991-01-01', salt: salt(2) },
    ]), 'CARD_SAYS_WITNESS')
    expectCode(() => buildEvidenceTree([{ name: '', value: 'v', salt: salt(1) }]), 'CARD_SAYS_WITNESS')
    expectCode(() => buildEvidenceTree([{ name: 'a'.repeat(33), value: 'v', salt: salt(1) }]), 'CARD_SAYS_WITNESS')
    expectCode(() => buildEvidenceTree([{ name: 'birth_date', value: '1990-01-01', salt: new Uint8Array(32) }]), 'CARD_SAYS_WITNESS')
    expectCode(() => buildEvidenceTree([{ name: 'birth_date', value: '1990-01-01', salt: new Uint8Array(31).fill(1) }]), 'CARD_SAYS_WITNESS')
    expectCode(() => buildEvidenceTree([{ name: 'birth_date', value: '', salt: salt(1) }]), 'CARD_SAYS_WITNESS')
    expectCode(() => buildEvidenceTree([{ name: 'birth_date', value: 'x'.repeat(CARD_SAYS_MAX_VALUE_BYTES + 1), salt: salt(1) }]), 'CARD_SAYS_WITNESS')
    expectCode(() => buildEvidenceTree([{ name: 'birth_date', value: 'a\0b', salt: salt(1) }]), 'CARD_SAYS_WITNESS')

    const tree = buildEvidenceTree(sampleFields())
    expectCode(() => openEvidenceField(tree, 'nonexistent'), 'CARD_SAYS_WITNESS')

    const opening = openEvidenceField(tree, 'birth_date')
    expect(verifyEvidenceOpening('ff'.repeat(32), opening)).toBe(false)
    expect(verifyEvidenceOpening('not-hex', opening)).toBe(false)
    expect(verifyEvidenceOpening(tree.root, { ...opening, name: 'met_when' })).toBe(false)
    expect(verifyEvidenceOpening(tree.root, { ...opening, value: '1999-02-29' })).toBe(false)
    expect(verifyEvidenceOpening(tree.root, { ...opening, salt: opening.salt.with(0, opening.salt[0]! ^ 1) })).toBe(false)
    expect(verifyEvidenceOpening(tree.root, { ...opening, salt: new Uint8Array(32) })).toBe(false)
    expect(verifyEvidenceOpening(tree.root, { ...opening, index: opening.index ^ 1 })).toBe(false)
    expect(verifyEvidenceOpening(tree.root, { ...opening, index: CARD_SAYS_MAX_FIELDS })).toBe(false)
    expect(verifyEvidenceOpening(tree.root, { ...opening, index: -1 })).toBe(false)
    expect(verifyEvidenceOpening(tree.root, { ...opening, siblings: opening.siblings.slice(0, CARD_SAYS_EVIDENCE_DEPTH - 1) })).toBe(false)
    for (let level = 0; level < CARD_SAYS_EVIDENCE_DEPTH; level++) {
      const tampered = opening.siblings.map((s, i) => (i === level ? s.with(0, s[0]! ^ 1) : s))
      expect(verifyEvidenceOpening(tree.root, { ...opening, siblings: tampered })).toBe(false)
    }
  })

  it('verifies every leaf independently without other leaves or salts, and is order-independent by default', () => {
    const fields = sampleFields()
    const tree = buildEvidenceTree(fields)
    const reversed = buildEvidenceTree([...fields].reverse())
    expect(tree.root).toBe(reversed.root)
    expect(evidenceEmptyLeaf().length).toBe(32)
    expect(evidenceNodeHash(evidenceEmptyLeaf(), evidenceEmptyLeaf()).length).toBe(32)
    for (const f of fields) {
      const opened = openEvidenceField(tree, f.name)
      expect(verifyEvidenceOpening(tree.root, opened)).toBe(true)
      expect(bytesToHex(evidenceLeafHash(f.name, f.salt, f.value))).toBe(bytesToHex(tree.leaves[opened.index]!))
    }
  })
})

// ---------------------------------------------------------------------------
// 2. Statement validation, fixed witness size, and readCardSays refusals
// ---------------------------------------------------------------------------

describe('statement validation, witness encoding, and readCardSays refusals', () => {
  const tree = buildEvidenceTree(sampleFields())
  const fakeProgramRef = `cas:sha256-${'ab'.repeat(32)}`

  it('refuses invalid statements and predicates', () => {
    const okRoot = tree.root, okCase = caseId(0xab)
    expectCode(() => validateCardSaysStatement({ root: 'AA'.repeat(32), case: okCase, predicate: bornBeforePredicate('2000-01-01') }), 'CARD_SAYS_STATEMENT')
    expectCode(() => validateCardSaysStatement({ root: okRoot, case: 'AB'.repeat(32), predicate: bornBeforePredicate('2000-01-01') }), 'CARD_SAYS_STATEMENT')
    expectCode(() => validateCardSaysStatement({ root: okRoot, case: '1234', predicate: bornBeforePredicate('2000-01-01') }), 'CARD_SAYS_STATEMENT')
    for (const badDate of ['0000-01-01', '1900-02-29', '2023-02-29', '2000-02-30', '2000-13-01', '2000-04-31', '2000-1-01', '2000/01/01']) {
      expectCode(() => bornBeforePredicate(badDate), 'CARD_SAYS_STATEMENT')
    }
    expect(bornBeforePredicate('2000-02-29')).toEqual({ kind: 'born_before', before: '2000-02-29' })

    expectCode(() => countryInPredicate([]), 'CARD_SAYS_STATEMENT')
    expectCode(() => countryInPredicate(['de']), 'CARD_SAYS_STATEMENT')
    expectCode(() => countryInPredicate(['DEU']), 'CARD_SAYS_STATEMENT')
    expectCode(() => countryInPredicate(['D1']), 'CARD_SAYS_STATEMENT')
    expectCode(() => countryInPredicate(['DE', 'DE']), 'CARD_SAYS_STATEMENT')
    // Unsorted list is accepted by countryInPredicate (which sorts), but refused directly by validateCardSaysStatement
    expect(countryInPredicate(['FR', 'AT', 'DE'])).toEqual({ kind: 'country_in', countries: ['AT', 'DE', 'FR'] })
    expectCode(() => validateCardSaysStatement({ root: okRoot, case: okCase, predicate: { kind: 'country_in', countries: ['FR', 'DE'] } }), 'CARD_SAYS_STATEMENT')
    expectCode(() => validateCardSaysStatement({ root: okRoot, case: okCase, predicate: { kind: 'country_in', countries: ['DE', 'DE'] } }), 'CARD_SAYS_STATEMENT')

    expectCode(() => nameEqPredicate(''), 'CARD_SAYS_WITNESS')
    expectCode(() => nameEqPredicate('a\0b'), 'CARD_SAYS_WITNESS')
    expectCode(() => nameEqPredicate('a'.repeat(CARD_SAYS_MAX_VALUE_BYTES + 1)), 'CARD_SAYS_WITNESS')
    expectCode(() => validateCardSaysStatement({ root: okRoot, case: okCase, predicate: { kind: 'name_eq', nameHash: 'A'.repeat(64) } }), 'CARD_SAYS_STATEMENT')
    // Domain-separated name digest differs from raw SHA-256 of the name
    expect(cardNameHash('Ada Lovelace')).not.toBe(bytesToHex(sha256Sync(utf8('Ada Lovelace'))))
    expect(nameEqPredicate('Ada Lovelace')).toEqual({ kind: 'name_eq', nameHash: cardNameHash('Ada Lovelace') })
  })

  it('encodes every valid opening into the exact same 456-byte witness length', () => {
    const tShort = buildEvidenceTree([{ name: 'legal_name', value: 'A', salt: salt(10) }])
    const tLong = buildEvidenceTree([
      ...Array.from({ length: 15 }, (_, i) => ({ name: `a${String(i).padStart(2, '0')}`, value: 'x', salt: salt(20 + i) })),
      { name: 'legal_name', value: 'Z'.repeat(CARD_SAYS_MAX_VALUE_BYTES), salt: salt(40) },
    ])
    const wShort = encodeCardSaysWitness(openEvidenceField(tShort, 'legal_name'))
    const wLong = encodeCardSaysWitness(openEvidenceField(tLong, 'legal_name'))
    expect(wShort.length).toBe(CARD_SAYS_WITNESS_BYTES)
    expect(wLong.length).toBe(CARD_SAYS_WITNESS_BYTES)
  })

  it('refuses opened fields with wrong case, rules, program, root, predicate, exit, stdout, or leaked input', () => {
    const stmt: CardSaysStatement = { root: tree.root, case: caseId(0x21), predicate: bornBeforePredicate('2001-01-01') }
    const goodStdout = utf8(`${canonicalJson({ format: CARD_SAYS_FORMAT, ...stmt } as unknown as JsonValue)}\n`)
    const goodOpen: OpenFields = {
      place: cardSaysPlace(stmt.case),
      rules: utf8(PROCESS_RULES),
      program: hexToBytes(fakeProgramRef.slice('cas:sha256-'.length)),
      args: runArgs(cardSaysArgs(stmt)),
      outcome: runOutcome('exit'),
      stdout: goodStdout,
    }
    expect(readCardSays(goodOpen, stmt, { programRef: fakeProgramRef })).toEqual({ format: CARD_SAYS_FORMAT, ...stmt })

    // Wrong case (place mismatch)
    expectCode(() => readCardSays(goodOpen, { ...stmt, case: caseId(0x22) }, { programRef: fakeProgramRef }), 'CARD_SAYS_CASE')
    const { place: _noPlace, ...withoutPlace } = goodOpen
    expectCode(() => readCardSays(withoutPlace, stmt, { programRef: fakeProgramRef }), 'CARD_SAYS_CASE')
    // Wrong rules / missing rules
    expectCode(() => readCardSays({ ...goodOpen, rules: utf8('other rules') }, stmt, { programRef: fakeProgramRef }), 'CARD_SAYS_RULES')
    const { rules: _noRules, ...withoutRules } = goodOpen
    expectCode(() => readCardSays(withoutRules, stmt, { programRef: fakeProgramRef }), 'CARD_SAYS_RULES')
    // Wrong program
    expectCode(() => readCardSays(goodOpen, stmt, { programRef: `cas:sha256-${'cd'.repeat(32)}` }), 'CARD_SAYS_PROGRAM')
    // Malformed / non-JSON stdout
    expectCode(() => readCardSays({ ...goodOpen, stdout: utf8('not json') }, stmt, { programRef: fakeProgramRef }), 'CARD_SAYS_ANSWER')
    // Wrong card root
    expectCode(() => readCardSays(goodOpen, { ...stmt, root: '99'.repeat(32) }, { programRef: fakeProgramRef }), 'CARD_SAYS_STATEMENT')
    // Wrong predicate (same kind, different date; different kind)
    expectCode(() => readCardSays(goodOpen, { ...stmt, predicate: bornBeforePredicate('2002-01-01') }, { programRef: fakeProgramRef }), 'CARD_SAYS_STATEMENT')
    expectCode(() => readCardSays(goodOpen, { ...stmt, predicate: countryInPredicate(['DE']) }, { programRef: fakeProgramRef }), 'CARD_SAYS_STATEMENT')
    expectCode(() => readCardSays(goodOpen, { ...stmt, predicate: nameEqPredicate('Élodie 佐藤-Müller') }, { programRef: fakeProgramRef }), 'CARD_SAYS_STATEMENT')
    // Non-zero exit / trapped / slice outcome
    expectCode(() => readCardSays({ ...goodOpen, outcome: runOutcome('exit', 1) }, stmt, { programRef: fakeProgramRef }), 'CARD_SAYS_REFUSED')
    expectCode(() => readCardSays({ ...goodOpen, outcome: runOutcome('trapped') }, stmt, { programRef: fakeProgramRef }), 'CARD_SAYS_REFUSED')
    expectCode(() => readCardSays({ ...goodOpen, outcome: sliceOutcome('exit') }, stmt, { programRef: fakeProgramRef }), 'CARD_SAYS_REFUSED')
    // Forged stdout (extra whitespace or altered JSON)
    expectCode(() => readCardSays({ ...goodOpen, stdout: utf8(` ${canonicalJson({ format: CARD_SAYS_FORMAT, ...stmt } as unknown as JsonValue)}\n`) }, stmt, { programRef: fakeProgramRef }), 'CARD_SAYS_ANSWER')
    // Secret input accidentally opened
    expectCode(() => readCardSays({ ...goodOpen, input: new Uint8Array(CARD_SAYS_WITNESS_BYTES) }, stmt, { programRef: fakeProgramRef }), 'CARD_SAYS_HIDDEN')
  })
})

// ---------------------------------------------------------------------------
// 3. Real `card-says.wasm` execution and real `wasm-native/v1` hiding proofs
// ---------------------------------------------------------------------------

describe('card-says.wasm execution and hiding wasm-native/v1 proofs', () => {
  const loadModule = (): Uint8Array => {
    const bytes = new Uint8Array(readFileSync(new URL('../wasm/card-says.wasm', import.meta.url)))
    expect(CARD_SAYS_REF, 'run `node tools/build-card-says.ts` to populate CARD_SAYS_REF').not.toBe('')
    expect(bytesToHex(sha256Sync(bytes))).toBe(CARD_SAYS_WASM_SHA256)
    expect(casRef(computeBlobDagHash(bytes))).toBe(CARD_SAYS_REF)
    return bytes
  }

  it('refuses false statements, field substitutions, and wrong roots in card-says.wasm before accepting true ones', async () => {
    const module = loadModule()
    const tree = buildEvidenceTree(sampleFields())
    const otherTree = buildEvidenceTree([{ name: 'birth_date', value: '1980-01-01', salt: salt(99) }])
    const c = caseId(0x31)

    // Refusals for born_before: equal date, earlier cutoff, met_when substitution, wrong root, corrupted sibling
    const birthOpening = openEvidenceField(tree, 'birth_date')
    await expectAsyncCode(() => runCardSays({ module, statement: { root: tree.root, case: c, predicate: bornBeforePredicate('2000-02-29') }, opening: birthOpening }), 'CARD_SAYS_REFUSED')
    await expectAsyncCode(() => runCardSays({ module, statement: { root: tree.root, case: c, predicate: bornBeforePredicate('2000-02-28') }, opening: birthOpening }), 'CARD_SAYS_REFUSED')
    await expectAsyncCode(() => runCardSays({ module, statement: { root: tree.root, case: c, predicate: bornBeforePredicate('2000-01-01') }, opening: openEvidenceField(tree, 'met_when') }), 'CARD_SAYS_REFUSED')
    await expectAsyncCode(() => runCardSays({ module, statement: { root: otherTree.root, case: c, predicate: bornBeforePredicate('2005-01-01') }, opening: birthOpening }), 'CARD_SAYS_REFUSED')
    await expectAsyncCode(() => runCardSays({
      module,
      statement: { root: tree.root, case: c, predicate: bornBeforePredicate('2005-01-01') },
      opening: { ...birthOpening, siblings: birthOpening.siblings.map((s, i) => (i === 0 ? s.with(0, s[0]! ^ 1) : s)) },
    }), 'CARD_SAYS_REFUSED')

    // Refusals for country_in: country absent, birthplace substitution
    const countryOpening = openEvidenceField(tree, 'doc_country')
    await expectAsyncCode(() => runCardSays({ module, statement: { root: tree.root, case: c, predicate: countryInPredicate(['AT', 'CH', 'FR']) }, opening: countryOpening }), 'CARD_SAYS_REFUSED')
    await expectAsyncCode(() => runCardSays({ module, statement: { root: tree.root, case: c, predicate: countryInPredicate(['FR']) }, opening: openEvidenceField(tree, 'birthplace') }), 'CARD_SAYS_REFUSED')

    // Refusals for name_eq: different name, case difference, doc_country substitution
    const nameOpening = openEvidenceField(tree, 'legal_name')
    await expectAsyncCode(() => runCardSays({ module, statement: { root: tree.root, case: c, predicate: nameEqPredicate('Elodie Sato-Muller') }, opening: nameOpening }), 'CARD_SAYS_REFUSED')
    await expectAsyncCode(() => runCardSays({ module, statement: { root: tree.root, case: c, predicate: nameEqPredicate('élodie 佐藤-Müller') }, opening: nameOpening }), 'CARD_SAYS_REFUSED')
    await expectAsyncCode(() => runCardSays({ module, statement: { root: tree.root, case: c, predicate: nameEqPredicate('DE') }, opening: countryOpening }), 'CARD_SAYS_REFUSED')

    // True runs for all three predicates; verify shown certificate hides input and secret bytes
    for (const [statement, opening, secretText] of [
      [{ root: tree.root, case: c, predicate: bornBeforePredicate('2000-03-01') }, birthOpening, '2000-02-29'],
      [{ root: tree.root, case: c, predicate: countryInPredicate(['AT', 'CH', 'DE', 'NL']) }, countryOpening, 'DE'],
      [{ root: tree.root, case: c, predicate: nameEqPredicate('Élodie 佐藤-Müller') }, nameOpening, 'Élodie 佐藤-Müller'],
    ] as const) {
      const run = await runCardSays({ module, statement, opening, expectedProgramRef: CARD_SAYS_REF })
      const shown = showWasiProcessRun(run, CARD_SAYS_OPENS)
      if (secretText.length > 2) {
        expect(containsBytes(shown, utf8(secretText))).toBe(false)
      }
      expect(containsBytes(shown, opening.salt)).toBe(false)
    }
  }, 60_000)

  it('produces real hiding wasm-native/v1 proofs for all three predicates and refuses wrong root, case, predicate, or tampered bytes', async () => {
    const module = loadModule()
    const tree = buildEvidenceTree(sampleFields())
    const otherTree = buildEvidenceTree([{ name: 'birth_date', value: '1980-01-01', salt: salt(88) }])
    const c = caseId(0x41)
    const otherCase = caseId(0x42)

    const cases: readonly { readonly statement: CardSaysStatement; readonly opening: ReturnType<typeof openEvidenceField>; readonly wrongPredicate: CardSaysStatement['predicate'] }[] = [
      {
        statement: { root: tree.root, case: c, predicate: bornBeforePredicate('2000-03-01') },
        opening: openEvidenceField(tree, 'birth_date'),
        wrongPredicate: bornBeforePredicate('2000-03-02'),
      },
      {
        statement: { root: tree.root, case: c, predicate: countryInPredicate(['AT', 'CH', 'DE', 'NL']) },
        opening: openEvidenceField(tree, 'doc_country'),
        wrongPredicate: countryInPredicate(['AT', 'CH', 'DE']),
      },
      {
        statement: { root: tree.root, case: c, predicate: nameEqPredicate('Élodie 佐藤-Müller') },
        opening: openEvidenceField(tree, 'legal_name'),
        wrongPredicate: nameEqPredicate('Other Person'),
      },
    ]

    for (const item of cases) {
      const proved = await prove({ module, statement: item.statement, opening: item.opening, expectedProgramRef: CARD_SAYS_REF })
      expect(await verifyCardSaysProof(proved.bundle, item.statement)).toEqual({
        format: CARD_SAYS_FORMAT,
        ...item.statement,
      })

      // Refused for another card's root
      await expectAsyncCode(() => verifyCardSaysProof(proved.bundle, { ...item.statement, root: otherTree.root }), 'CARD_SAYS_STATEMENT')
      // Refused for another case
      await expectAsyncCode(() => verifyCardSaysProof(proved.bundle, { ...item.statement, case: otherCase }), 'CARD_SAYS_CASE')
      // Refused for another predicate (same kind different params, and different kind)
      await expectAsyncCode(() => verifyCardSaysProof(proved.bundle, { ...item.statement, predicate: item.wrongPredicate }), 'CARD_SAYS_STATEMENT')
      const crossKind = item.statement.predicate.kind === 'born_before'
        ? countryInPredicate(['DE'])
        : bornBeforePredicate('2000-03-01')
      await expectAsyncCode(() => verifyCardSaysProof(proved.bundle, { ...item.statement, predicate: crossKind }), 'CARD_SAYS_STATEMENT')
      // Refused for another expected program ref
      await expectAsyncCode(() => verifyCardSaysProof(proved.bundle, item.statement, { programRef: `cas:sha256-${'11'.repeat(32)}` }), 'CARD_SAYS_PROGRAM')

      // Refused when receipt proof bytes are flipped (re-hashed into bundle so blob check passes and cryptographic verifier rejects)
      const receiptRef = proved.bundle.certificate.proof.receiptRef
      const flippedReceipt = base64ToBytes(proved.bundle.blobs[receiptRef]!)
      const mid = flippedReceipt.length >> 1
      flippedReceipt[mid] = flippedReceipt[mid]! ^ 1
      const newReceiptRef = casRef(computeBlobDagHash(flippedReceipt))
      const tamperedProof: CardSaysProofBundle = {
        certificate: {
          ...proved.bundle.certificate,
          proof: { ...proved.bundle.certificate.proof, receiptRef: newReceiptRef },
        },
        blobs: {
          ...Object.fromEntries(Object.entries(proved.bundle.blobs).filter(([k]) => k !== receiptRef)),
          [newReceiptRef]: bytesToBase64(flippedReceipt),
        },
      }
      await expectAsyncCode(() => verifyCardSaysProof(tamperedProof, item.statement), 'CARD_SAYS_PROOF')

      // Refused when bundle claims hidden-program or tampers blob without updating hash
      const asHidden: CardSaysProofBundle = {
        ...proved.bundle,
        certificate: {
          ...proved.bundle.certificate,
          proof: { ...proved.bundle.certificate.proof, engine: 'hidden-program' },
        },
      }
      await expectAsyncCode(() => verifyCardSaysProof(asHidden, item.statement), 'CARD_SAYS_BUNDLE')
      const badBlob: CardSaysProofBundle = {
        ...proved.bundle,
        blobs: { ...proved.bundle.blobs, [receiptRef]: bytesToBase64(flippedReceipt) },
      }
      await expectAsyncCode(() => verifyCardSaysProof(badBlob, item.statement), 'CARD_SAYS_BUNDLE')
      const missingRun: CardSaysProofBundle = {
        ...proved.bundle,
        blobs: Object.fromEntries(Object.entries(proved.bundle.blobs).filter(([k]) => k !== proved.bundle.certificate.runRef)),
      }
      await expectAsyncCode(() => verifyCardSaysProof(missingRun, item.statement), 'CARD_SAYS_BUNDLE')
    }
  }, 300_000)

  it('produces identical proof, run, and bundle sizes regardless of field length, value, or leaf position', async () => {
    const module = loadModule()
    const c = caseId(0x51)

    // 1. name_eq: 2-byte name at index 0 vs 200-byte multi-script name at index 15
    const shortName = 'Li'
    const longName = `${'Álexander-佐藤-'.repeat(11)}End` // ~190 UTF-8 bytes
    expect(utf8(longName).length).toBeGreaterThan(150)
    expect(utf8(longName).length).toBeLessThanOrEqual(CARD_SAYS_MAX_VALUE_BYTES)
    const tShortName = buildEvidenceTree([{ name: 'legal_name', value: shortName, salt: salt(60) }], { preserveOrder: true })
    const tLongName = buildEvidenceTree([
      ...Array.from({ length: 15 }, (_, i) => ({ name: `pad_${i}`, value: 'x', salt: salt(70 + i) })),
      { name: 'legal_name', value: longName, salt: salt(90) },
    ], { preserveOrder: true })
    expect(openEvidenceField(tShortName, 'legal_name').index).toBe(0)
    expect(openEvidenceField(tLongName, 'legal_name').index).toBe(15)

    const pShortName = await prove({
      module,
      statement: { root: tShortName.root, case: c, predicate: nameEqPredicate(shortName) },
      opening: openEvidenceField(tShortName, 'legal_name'),
      expectedProgramRef: CARD_SAYS_REF,
    })
    const pLongName = await prove({
      module,
      statement: { root: tLongName.root, case: c, predicate: nameEqPredicate(longName) },
      opening: openEvidenceField(tLongName, 'legal_name'),
      expectedProgramRef: CARD_SAYS_REF,
    })
    expect(pShortName.proofBytes).toBe(pLongName.proofBytes)
    expect(pShortName.runBytes).toBe(pLongName.runBytes)
    expect(pShortName.bundleBytes).toBe(pLongName.bundleBytes)
    expect(await verifyCardSaysProof(pShortName.bundle, { root: tShortName.root, case: c, predicate: nameEqPredicate(shortName) })).toBeTruthy()
    expect(await verifyCardSaysProof(pLongName.bundle, { root: tLongName.root, case: c, predicate: nameEqPredicate(longName) })).toBeTruthy()

    // 2. country_in: first country at index 0 vs last country at index 13
    const list = countryInPredicate(['AT', 'BE', 'CH', 'DE', 'ES', 'FR', 'IT', 'NL'])
    const tFirst = buildEvidenceTree([{ name: 'doc_country', value: 'AT', salt: salt(100) }], { preserveOrder: true })
    const tLast = buildEvidenceTree([
      ...Array.from({ length: 13 }, (_, i) => ({ name: `pad_${i}`, value: 'x', salt: salt(110 + i) })),
      { name: 'doc_country', value: 'NL', salt: salt(130) },
    ], { preserveOrder: true })
    const pFirst = await prove({
      module,
      statement: { root: tFirst.root, case: c, predicate: list },
      opening: openEvidenceField(tFirst, 'doc_country'),
      expectedProgramRef: CARD_SAYS_REF,
    })
    const pLast = await prove({
      module,
      statement: { root: tLast.root, case: c, predicate: list },
      opening: openEvidenceField(tLast, 'doc_country'),
      expectedProgramRef: CARD_SAYS_REF,
    })
    expect(pFirst.proofBytes).toBe(pLast.proofBytes)
    expect(pFirst.runBytes).toBe(pLast.runBytes)
    expect(pFirst.bundleBytes).toBe(pLast.bundleBytes)

    // 3. born_before: early date at index 0 vs late date at index 14
    const before = bornBeforePredicate('2000-01-01')
    const tEarly = buildEvidenceTree([{ name: 'birth_date', value: '1920-01-01', salt: salt(140) }], { preserveOrder: true })
    const tLate = buildEvidenceTree([
      ...Array.from({ length: 14 }, (_, i) => ({ name: `pad_${i}`, value: 'x', salt: salt(150 + i) })),
      { name: 'birth_date', value: '1999-12-31', salt: salt(170) },
    ], { preserveOrder: true })
    const pEarly = await prove({
      module,
      statement: { root: tEarly.root, case: c, predicate: before },
      opening: openEvidenceField(tEarly, 'birth_date'),
      expectedProgramRef: CARD_SAYS_REF,
    })
    const pLate = await prove({
      module,
      statement: { root: tLate.root, case: c, predicate: before },
      opening: openEvidenceField(tLate, 'birth_date'),
      expectedProgramRef: CARD_SAYS_REF,
    })
    expect(pEarly.proofBytes).toBe(pLate.proofBytes)
    expect(pEarly.runBytes).toBe(pLate.runBytes)
    expect(pEarly.bundleBytes).toBe(pLate.bundleBytes)
    // Also cross-predicate: cardNameHash makes name_eq fixed-size regardless of name length, and
    // constant SHA-256 block budget keeps born_before / country_in / name_eq in the same wasm-native class.
    expect(pEarly.proofBytes).toBe(pShortName.proofBytes)
    expect(pFirst.proofBytes).toBe(pShortName.proofBytes)
  }, 300_000)
})

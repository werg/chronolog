// Comprehensive tests for Step 2 of docs/specs/28-WHAT-IS-LEFT-TO-BUILD.md:
// Unified Chronolog `Law` + `shown` (law-pinned LawChecker WASI verification, program-bound proofs,
// L+1 commit-reveal claims, lemmas, conviction), adversarial rejection, and real enforcement on `bindTopic` / `rebindTopic`.
import binaryen from 'binaryen'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer/wasi-proc-v3'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { afterAll, describe, expect, it, onTestFinished } from 'vitest'
import {
  admitAs,
  committeePolicy,
  createLog,
  createLogIdentity,
  isLaw,
  isLawChecker,
  lawId,
  lawProofKey,
  lemmaProgramId,
  LogService,
  LogSession,
  parseLawPolicy,
  putLawChecker,
  signLawClaim,
  signLawRefutation,
  type Law,
} from './index.js'

const digest = (label: string): string => bytesToHex(sha256Sync(utf8(label)))
const sandbox = new QuickJsSandbox()
afterAll(() => { sandbox.dispose() })

/**
 * Real WASI P1 proof-checker module compiled with binaryen:
 * - Reads `/pkg/program/hash` (64 ASCII hex bytes) via `path_open` + `fd_read`
 * - Reads `stdin` (fd 0, proof bytes) via `fd_read`
 * - Checks `args_sizes_get` + `args_get` that `argc >= 2` and `argv[1]` starts with `'v'` (`verify`)
 * - Exits 0 ONLY when proof equals the exact 64-byte hex hash of `/pkg/program/hash` AND `argv[1]` starts with `'v'`;
 *   otherwise exits 1.
 */
function buildProgramProofCheckerWasm(): Uint8Array {
  const wat = `(module
    (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "args_sizes_get" (func $args_sizes_get (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "args_get" (func $args_get (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
    (memory (export "memory") 1)
    ;; "pkg/program/hash" (16 bytes) at offset 0
    (data (i32.const 0) "pkg/program/hash")
    (func (export "_start")
      (local $fd i32)
      (local $i i32)
      (local $n1 i32)
      (local $n2 i32)
      (local $arg1 i32)
      ;; Check argv: args_sizes_get(argc@256, buf_size@260)
      (if (call $args_sizes_get (i32.const 256) (i32.const 260))
        (then (call $proc_exit (i32.const 2))))
      (if (i32.lt_u (i32.load (i32.const 256)) (i32.const 2))
        (then (call $proc_exit (i32.const 3))))
      ;; args_get(argv_ptrs@300, argv_buf@400)
      (if (call $args_get (i32.const 300) (i32.const 400))
        (then (call $proc_exit (i32.const 4))))
      ;; Require argv[1][0] == 'v' (118) — i.e. law-pinned 'verify', NOT submitter 'skip'
      (local.set $arg1 (i32.load (i32.const 304)))
      (if (i32.ne (i32.load8_u (local.get $arg1)) (i32.const 118))
        (then (call $proc_exit (i32.const 5))))
      ;; Open /pkg/program/hash from root preopen fd 3 -> fd stored at 100
      (if (call $path_open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 16) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 100))
        (then (call $proc_exit (i32.const 6))))
      (local.set $fd (i32.load (i32.const 100)))
      ;; iov at 112: buf=1024, len=128 -> nread at 104
      (i32.store (i32.const 112) (i32.const 1024))
      (i32.store (i32.const 116) (i32.const 128))
      (if (call $fd_read (local.get $fd) (i32.const 112) (i32.const 1) (i32.const 104))
        (then (call $proc_exit (i32.const 7))))
      (local.set $n1 (i32.load (i32.const 104)))
      (if (i32.ne (local.get $n1) (i32.const 64))
        (then (call $proc_exit (i32.const 8))))
      ;; Read stdin (fd 0) into 2048 (up to 128 bytes) -> nread at 108
      (i32.store (i32.const 120) (i32.const 2048))
      (i32.store (i32.const 124) (i32.const 128))
      (if (call $fd_read (i32.const 0) (i32.const 120) (i32.const 1) (i32.const 108))
        (then (call $proc_exit (i32.const 9))))
      (local.set $n2 (i32.load (i32.const 108)))
      (if (i32.ne (local.get $n2) (i32.const 64))
        (then (call $proc_exit (i32.const 10))))
      ;; Compare all 64 bytes: stdin must match /pkg/program/hash
      (local.set $i (i32.const 0))
      (block $done
        (loop $cmp
          (br_if $done (i32.ge_u (local.get $i) (i32.const 64)))
          (if (i32.ne
                (i32.load8_u (i32.add (i32.const 1024) (local.get $i)))
                (i32.load8_u (i32.add (i32.const 2048) (local.get $i))))
            (then (call $proc_exit (i32.const 11))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $cmp)))
      (call $proc_exit (i32.const 0))))`
  const mod = binaryen.parseText(wat)
  try {
    return mod.emitBinary()
  } finally {
    mod.dispose()
  }
}

describe('Step 2: Unified Laws (part 1 — law, shown, law-pinned WASI proof checks, commit-reveal claims, lemmas, conviction, bind enforcement)', () => {
  it('computes canonical Law ids, validates Law / LawPolicy / LawChecker shapes, and binds lawProofKey to program and law', () => {
    const law: Law = {
      checker: digest('rattle-checker'),
      asks: ['forall q a, run ', ' q = a -> valid q a'],
      shell: digest('fund-shell'),
      of: 'answer',
    }
    expect(isLaw(law)).toBe(true)
    expect(isLaw({ ...law, of: 'other' })).toBe(false)
    expect(isLaw({ ...law, shell: 'not-a-hash' })).toBe(false)
    expect(lawId(law)).toBe(lawId({ ...law }))
    expect(lawId(law)).not.toBe(lawId({ ...law, of: 'whole' }))
    expect(lawId(law)).not.toBe(lawId({ ...law, shell: null }))

    expect(isLawChecker({
      format: 'chronolog/law-checker/1',
      binding: 'program',
      steps: [{ descriptor: casRef(digest('d')), args: ['checker', 'verify'] }],
    })).toBe(true)
    expect(isLawChecker({ format: 'chronolog/law-checker/1', binding: 'other', steps: [] })).toBe(false)

    // lawProofKey MUST depend on program, law, AND proof
    const pA = digest('prog-a'), pB = digest('prog-b'), l1 = digest('law-1'), l2 = digest('law-2'), pr = digest('proof-1')
    expect(lawProofKey({ program: pA, law: l1, proof: pr })).not.toBe(lawProofKey({ program: pB, law: l1, proof: pr }))
    expect(lawProofKey({ program: pA, law: l1, proof: pr })).not.toBe(lawProofKey({ program: pA, law: l2, proof: pr }))
    expect(lawProofKey({ program: pA, law: l1, proof: pr })).not.toBe(lawProofKey({ program: pA, law: l1, proof: digest('proof-2') }))

    const c1 = createLogIdentity(), c2 = createLogIdentity()
    const policy = parseLawPolicy({ liars: 1, checkers: [c2.publicKeyHex, c1.publicKeyHex] })
    expect(policy).not.toBeNull()
    expect(policy!.checkers).toEqual([c1.publicKeyHex, c2.publicKeyHex].sort())
    expect(parseLawPolicy({ liars: 2, checkers: [c1.publicKeyHex, c2.publicKeyHex] })).toBeNull()
    expect(parseLawPolicy({ liars: 0, checkers: [c1.publicKeyHex, c1.publicKeyHex] })).toBeNull()
  })

  it('rejects proof-less or unverified showLaw({ by: "proof" }), binds proofs to program with real WASI checker, and enforces shown on bindTopic/rebindTopic + commit-reveal + lemmas + conviction', async () => {
    const owner = createLogIdentity()
    const c1 = createLogIdentity()
    const c2 = createLogIdentity()
    const c3 = createLogIdentity()
    const writer = createLogIdentity()
    const clock = { t: 1_800_000_000_000 }
    const now = () => clock.t

    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
    const genesis = await createLog(service, {
      creator: owner,
      createdAtMs: clock.t,
      finality: committeePolicy([owner.publicKeyHex], 1, { quietMs: 0, intervalMs: 0 }),
      initialAuthority: [
        ...admitAs(c1.id, 'writer'),
        ...admitAs(c2.id, 'writer'),
        ...admitAs(c3.id, 'writer'),
        ...admitAs(writer.id, 'writer'),
      ],
    })

    const open = async (identity: ReturnType<typeof createLogIdentity>) => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const s = new LogSession({ logId: genesis.logId, genesis, identity, host: service, modules: { cas, sandbox }, now })
      onTestFinished(() => s.close())
      await s.bootFromHost()
      await s.syncWithHost()
      return { s, cas }
    }

    const { s: sOwner, cas: ownerCas } = await open(owner)
    const { s: s1 } = await open(c1)
    const { s: s2 } = await open(c2)
    const { s: s3 } = await open(c3)
    const { s: sWriter } = await open(writer)
    const syncAll = async () => {
      clock.t += 100
      for (const s of [sOwner, s1, s2, s3, sWriter]) await s.syncWithHost()
    }

    // ---- Adversarial PoC 1: "proved" without proof/checker MUST FAIL! ----
    await expect(sOwner.showLaw({
      program: 'aa'.repeat(32),
      law: 'bb'.repeat(32),
      by: 'proof',
    } as never)).rejects.toThrow(/AUTHORITY_MALFORMED|AUTHORITY_LAW_PROOF_INVALID/)
    expect(sOwner.isLawShown('aa'.repeat(32), 'bb'.repeat(32))).toBe(false)

    // Raw authority assertion without proof/lawSpec is ALSO rejected at wire & service!
    expect(await sOwner.submitAuthority([{
      relation: 'law_show', program: 'aa'.repeat(32), law: 'bb'.repeat(32), by: 'proof',
    }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })

    // A checker that isn't there is no verdict: nothing is written, and the same may be shown once it is
    const fakeLawSpec: Law = { checker: digest('missing-law-checker'), asks: ['a', 'b'], shell: null, of: 'whole' }
    await expect(sOwner.showLaw({
      program: 'aa'.repeat(32),
      law: lawId(fakeLawSpec),
      lawSpec: fakeLawSpec,
      by: 'proof',
      from: digest('missing-proof'),
    })).rejects.toThrow('AUTHORITY_LAW_PROOF_MISSING')
    expect(sOwner.isLawShown('aa'.repeat(32), lawId(fakeLawSpec))).toBe(false)

    // ---- Real WASI 'program'-mode contract checker: proof MUST match the exact contract, args come from the law ----
    const checkerWasm = buildProgramProofCheckerWasm()
    const checkerProg = await putBlobDag(ownerCas, checkerWasm, 'public')
    const checkerDesc = await putWasiProcV3Descriptor(ownerCas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      program: casRef(checkerProg.hash),
      maxMemoryBytes: 16 * 1024 * 1024,
      maxFuel: 10_000_000,
    })
    const contractCheckerHash = await putLawChecker(ownerCas, {
      binding: 'program',
      steps: [{ descriptor: checkerDesc, args: ['contract-checker', 'verify'] }],
    })
    const contractLaw: Law = {
      checker: contractCheckerHash,
      asks: ['forall s cmd, safe ', ' s cmd'],
      shell: null,
      of: 'answer',
    }
    const contractLawId = lawId(contractLaw)

    const contractA = await ownerCas.put(utf8('export default { reduce(s) { return { ok: true, state: (s ?? 0) + 10 } }, query(s) { return s } }'), [], 'public')
    const contractB = await ownerCas.put(utf8('export default { reduce(s) { return { ok: true, state: (s ?? 0) + 99 } }, query(s) { return s } }'), [], 'public')
    // A law is shown of all that decides what a topic runs, so the proof is about that
    const runsA = sOwner.programToBind({ module: casRef(contractA) }), runsB = sOwner.programToBind({ module: casRef(contractB) })
    const proofForA = (await putBlobDag(ownerCas, utf8(runsA.program), 'public')).hash
    const badProof = (await putBlobDag(ownerCas, utf8('00'.repeat(32)), 'public')).hash
    await sOwner.publishContent([contractCheckerHash, contractA, contractB, proofForA, badProof])

    // Contract WITHOUT its proof is refused by bindTopic
    expect(await sOwner.bindTopic({ topic: 'contract-a', module: casRef(contractA), laws: [contractLawId] }))
      .toMatchObject({ ok: false, code: 'AUTHORITY_LAW_NOT_SHOWN' })

    // Bad proof is refused by showLaw (even if attacker tries passing fake submitter args via `as never`)
    await expect(sOwner.showLaw({
      ...runsA,
      law: contractLawId,
      lawSpec: contractLaw,
      by: 'proof',
      from: badProof,
      args: [['contract-checker', 'skip']],
    } as never)).rejects.toThrow('AUTHORITY_LAW_PROOF_INVALID')

    // Valid proof of contractA is accepted by showLaw and verified independently on every syncing peer!
    const shownA = await sOwner.showLaw({
      ...runsA,
      law: contractLawId,
      lawSpec: contractLaw,
      by: 'proof',
      from: proofForA,
    })
    expect(shownA).toMatchObject({ program: runsA.program, law: contractLawId, by: 'proof', from: proofForA, convicted: null })
    await syncAll()
    expect(sWriter.isLawShown(runsA.program, contractLawId)).toBe(true)

    // Proof of contractA MUST BE REFUSED for contractB (both in showLaw AND in bindTopic, with zero cache leak)!
    await expect(sOwner.showLaw({
      ...runsB,
      law: contractLawId,
      lawSpec: contractLaw,
      by: 'proof',
      from: proofForA,
    })).rejects.toThrow('AUTHORITY_LAW_PROOF_INVALID')
    expect(sOwner.isLawShown(runsB.program, contractLawId)).toBe(false)
    expect(await sOwner.bindTopic({ topic: 'contract-b', module: casRef(contractB), laws: [contractLawId] }))
      .toMatchObject({ ok: false, code: 'AUTHORITY_LAW_NOT_SHOWN' })

    // contractA IS allowed in bindTopic and runs!
    expect(await sOwner.bindTopic({ topic: 'contract-a', module: casRef(contractA), laws: [contractLawId] })).toMatchObject({ ok: true })

    // ---- Enrolled checker claims (every ability of deleted `crates/ledger/src/admission.rs`) ----
    // Configure L = 1 over 3 enrolled checkers -> need L + 1 = 2 distinct checkers to claim or convict
    const checkers = [c1.publicKeyHex, c2.publicKeyHex, c3.publicKeyHex].sort()
    const policyRes = await sOwner.setLawPolicy({ liars: 1, checkers })
    expect(policyRes).toMatchObject({ ok: true })
    await syncAll()
    expect(sWriter.lawPolicy()).toEqual({ liars: 1, checkers })

    const lawA = lawId({ checker: digest('rattle-checker'), asks: ['lawA(', ')'], shell: digest('shell-1'), of: 'answer' })
    const lawB = lawId({ checker: digest('rattle-checker'), asks: ['lawB(', ')'], shell: digest('shell-1'), of: 'answer' })

    const modV1 = (await putBlobDag(ownerCas, utf8('export default { reduce(s) { return { ok: true, state: (s ?? 0) + 1 } }, query(s) { return s } }'), 'public')).hash
    const modV2 = (await putBlobDag(ownerCas, utf8('export default { reduce(s) { return { ok: true, state: (s ?? 0) + 2 } }, query(s) { return s } }'), 'public')).hash
    const contractP = sOwner.programToBind({ module: casRef(modV1) }).program
    const contractQ = sOwner.programToBind({ module: casRef(modV2) }).program

    // Helper to let (program, law) in cleanly via L + 1 commit-reveal claims
    const showByClaims = async (program: string, law: string, proof: string, marks: string) => {
      expect(await s1.commitLawCheck({ program, law, proof, marks })).toMatchObject({ ok: true })
      expect(await s2.commitLawCheck({ program, law, proof, marks })).toMatchObject({ ok: true })
      await syncAll()
      const k1 = signLawClaim(genesis.logId, c1, { law, program, proof, marks })
      const k2 = signLawClaim(genesis.logId, c2, { law, program, proof, marks })
      return await sWriter.showLaw({ program, law, by: 'claims', from: proof, marks, claims: [k1, k2] })
    }

    // ---- Real enforcement: bindTopic with `laws: [lawA]` REFUSES an unshown program! ----
    const refusedBind = await sOwner.bindTopic({ topic: 'governed', module: casRef(modV1), laws: [lawA] })
    expect(refusedBind).toMatchObject({ ok: false, code: 'AUTHORITY_LAW_NOT_SHOWN' })

    // 1. Commit-reveal letting-in rules
    const proofP = digest('proof-p-lawA')
    const marksP = digest('marks-p-lawA')
    const claim1 = signLawClaim(genesis.logId, c1, { law: lawA, program: contractP, proof: proofP, marks: marksP })
    const claim2 = signLawClaim(genesis.logId, c2, { law: lawA, program: contractP, proof: proofP, marks: marksP })

    // Fails before commits
    await expect(sWriter.showLaw({
      program: contractP, law: lawA, by: 'claims', from: proofP, marks: marksP, claims: [claim1, claim2],
    })).rejects.toThrow('AUTHORITY_LAW_UNCOMMITTED')

    // Non-checker cannot commit
    expect(await sWriter.commitLawCheck({ program: contractP, law: lawA, proof: proofP, marks: marksP })).toMatchObject({
      ok: false, code: 'AUTHORITY_LAW_NOT_CHECKER',
    })

    // Phase 1: c1 and c2 commit to identical marks
    expect(await s1.commitLawCheck({ program: contractP, law: lawA, proof: proofP, marks: marksP })).toMatchObject({ ok: true })
    expect(await s1.commitLawCheck({ program: contractP, law: lawA, proof: proofP, marks: marksP })).toMatchObject({
      ok: false, code: 'AUTHORITY_LAW_ALREADY_COMMITTED',
    })
    expect(await s2.commitLawCheck({ program: contractP, law: lawA, proof: proofP, marks: marksP })).toMatchObject({ ok: true })
    await syncAll()

    // Too few claims (1 < L + 1 = 2) refused
    await expect(sWriter.showLaw({
      program: contractP, law: lawA, by: 'claims', from: proofP, marks: marksP, claims: [claim1],
    })).rejects.toThrow('AUTHORITY_LAW_TOO_FEW_CLAIMS')

    // Wrong marks refused
    const wrongMarks = digest('wrong-marks')
    await expect(sWriter.showLaw({
      program: contractP, law: lawA, by: 'claims', from: proofP, marks: wrongMarks,
      claims: [
        signLawClaim(genesis.logId, c1, { law: lawA, program: contractP, proof: proofP, marks: wrongMarks }),
        signLawClaim(genesis.logId, c2, { law: lawA, program: contractP, proof: proofP, marks: wrongMarks }),
      ],
    })).rejects.toThrow('AUTHORITY_LAW_INVALID_CLAIM')

    // Forged signature refused
    const badSig = `${claim2.signatureHex.slice(0, -2)}${claim2.signatureHex.endsWith('00') ? 'ff' : '00'}`
    await expect(sWriter.showLaw({
      program: contractP, law: lawA, by: 'claims', from: proofP, marks: marksP,
      claims: [claim1, { checker: c2.id, signatureHex: badSig }],
    })).rejects.toThrow('AUTHORITY_LAW_INVALID_CLAIM')

    // Phase 2: valid L + 1 reveal lets contractP in under lawA!
    const shownP = await sWriter.showLaw({
      program: contractP, law: lawA, by: 'claims', from: proofP, marks: marksP, claims: [claim1, claim2],
    })
    expect(shownP).toMatchObject({ program: contractP, law: lawA, by: 'claims', from: proofP, marks: marksP, convicted: null })
    expect(shownP.claims).toEqual([c1.id, c2.id].sort())
    await syncAll()
    expect(sOwner.isLawShown(contractP, lawA)).toBe(true)

    // ---- Now bindTopic with `laws: [lawA]` SUCCEEDS! ----
    expect(await sOwner.bindTopic({ topic: 'governed', module: casRef(modV1), laws: [lawA] })).toMatchObject({ ok: true })
    // Rebinding to unshown contractQ (even without re-passing `laws`) MUST BE REFUSED because existing binding laws stay!
    expect(await sOwner.rebindTopic({ topic: 'governed', module: casRef(modV2) })).toMatchObject({ ok: false, code: 'AUTHORITY_LAW_NOT_SHOWN' })

    // 2. Lemma (lawA -> lawB): shown once by L + 1 claims, then applied to contractP and contractQ without re-proving!
    const lemmaId = lemmaProgramId(lawA, lawB)
    const lemmaProof = digest('proof-lemma-A-to-B')
    await showByClaims(lemmaId, lawB, lemmaProof, digest('marks-lemma'))
    await showByClaims(contractQ, lawA, digest('proof-q-lawA'), digest('marks-q-A'))
    await syncAll()

    // Now rebinding `governed` to `contractQ` succeeds because `contractQ` is shown under `lawA`!
    expect(await sOwner.rebindTopic({ topic: 'governed', module: casRef(modV2) })).toMatchObject({ ok: true })

    const shownPB = await sWriter.showLaw({ program: contractP, law: lawB, by: 'lemma', from: lawA })
    expect(shownPB).toMatchObject({ program: contractP, law: lawB, by: 'lemma', from: lawA, convicted: null })
    await sWriter.showLaw({ program: contractQ, law: lawB, by: 'lemma', from: lawA })
    await syncAll()
    expect(sOwner.isLawShown(contractP, lawB)).toBe(true)
    expect(sOwner.isLawShown(contractQ, lawB)).toBe(true)

    // 3. Conviction of (contractP, lawA) by L + 1 checkers (c2, c3) stops BOTH (contractP, lawA) AND transitive (contractP, lawB)!
    const refute = signLawRefutation(genesis.logId, [c2, c3], {
      law: lawA, program: contractP, proof: proofP, reason: 'checker counterexample on step 7',
    })
    const convicted = await sWriter.convictLaw({
      program: contractP, law: lawA, proof: proofP, reason: 'checker counterexample on step 7',
      refuters: refute.refuters, signatures: refute.signatures,
    })
    expect(convicted.convicted).not.toBeNull()
    expect(convicted.convicted!.guilty).toEqual([c1.id, c2.id].sort())
    expect(convicted.convicted!.refuters).toEqual([c2.id, c3.id].sort())
    await syncAll()

    expect(sOwner.isLawShown(contractP, lawA)).toBe(false)
    expect(sOwner.isLawShown(contractP, lawB)).toBe(false)
    expect(sOwner.isLawShown(contractQ, lawB)).toBe(true)
    // Binding a new topic to convicted contractP under lawA MUST BE REFUSED!
    expect(await sOwner.bindTopic({ topic: 'governed-2', module: casRef(modV1), laws: [lawA] })).toMatchObject({ ok: false, code: 'AUTHORITY_LAW_NOT_SHOWN' })

    // Directly convicted (contractP, lawA) can NEVER be re-shown (even by L+1 claims)
    expect(await s3.commitLawCheck({ program: contractP, law: lawA, proof: digest('retry'), marks: digest('m') })).toMatchObject({
      ok: false, code: 'AUTHORITY_LAW_CONVICTED',
    })

    // (contractP, lawB) WAS only via lemma — so showing it directly restores it (Spec 17 §13)!
    const directPB = await showByClaims(contractP, lawB, digest('direct-proof-p-B'), digest('marks-p-B'))
    expect(directPB).toMatchObject({ by: 'claims', convicted: null })
    await syncAll()
    expect(sWriter.isLawShown(contractP, lawB)).toBe(true)

    // Convicting the lemma (lawA -> lawB) invalidates (contractQ, lawB), while direct (contractP, lawB) stays!
    const refuteLemma = signLawRefutation(genesis.logId, [c1, c3], {
      law: lawB, program: lemmaId, proof: lemmaProof, reason: 'lemma unsound',
    })
    await sWriter.convictLaw({
      program: lemmaId, law: lawB, proof: lemmaProof, reason: 'lemma unsound',
      refuters: refuteLemma.refuters, signatures: refuteLemma.signatures,
    })
    await syncAll()
    expect(sOwner.isLawShown(contractQ, lawB)).toBe(false)
    expect(sOwner.isLawShown(contractP, lawB)).toBe(true)
  })
})

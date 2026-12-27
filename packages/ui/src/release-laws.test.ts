/**
 * Adversarial & unified letting-in tests with the REAL Lean checkers (`lean-program` + `lean-second`):
 * 1. `lean-program take` on a release without its theorem is REFUSED (checker args come strictly from the law).
 * 2. A valid proof of program A is REFUSED for program B in BOTH `showLaw` and `bindTopic`.
 * 3. Both an app release (verified by `lean-program` + `lean-second`) AND a contract (verified by a
 *    law-pinned WASI proof checker) are let in by the EXACT SAME `session.showLaw(...)` call on one log,
 *    while a contract without its proof is REFUSED.
 */
import binaryen from 'binaryen'
import { gunzipSync, gzipSync } from 'node:zlib'
import { admitAs, committeePolicy, createLogIdentity } from '@chronolog/peer-session'
import {
  casRef,
  MemoryBytesStore,
  parseCasRef,
  putBlobDag,
  putWasiProcV3Descriptor,
  WASI_PROC_V3_DESCRIPTOR_FORMAT,
  WASI_PROC_V3_PROFILE,
} from '@chronolog/peer-session/kernel'
import { createLog, lawId, LogApplicationSession, LogService, putLawChecker, type Law } from '@chronolog/peer-session/log-service'
import { afterEach, beforeAll, describe, expect, it } from 'vitest'
import { checkers } from './lean.js'
import { appLaw, bindReleases, type Asks, type Checkers } from './release.js'
import { made } from './made.fixture.js'

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- release rows manipulated to forge an unproved release
type Row = Record<string, any>
let good: Uint8Array, spec: Uint8Array, both: Checkers
beforeAll(async () => { [good, spec, both] = [await made('Board.release'), await made('Board.spec.json'), await checkers()] })
const closing: (() => unknown)[] = []
afterEach(async () => { for (const close of closing.splice(0).reverse()) await close() })

function forged(change: (rows: Row[], id: (name: string) => number, of: (kind: string, name: string) => Row) => void): Uint8Array {
  const rows = gunzipSync(good).toString().split('\n').filter(Boolean).map(l => JSON.parse(l) as Row), names = [''], ids = new Map<string, number>()
  for (const r of rows) if (r['in'] !== undefined) { const n = r['str'] ?? r['num']; ids.set(names[r['in']] = (n.pre === 0 ? '' : `${names[n.pre]}.`) + (n.str ?? n.i), r['in']) }
  const id = (name: string) => ids.get(name) ?? (() => { throw new Error(`${name} isn't in the release`) })()
  change(rows, id, (kind, name) => rows.find(r => r[kind]?.name === id(name))!)
  return new Uint8Array(gzipSync(`${rows.map(r => JSON.stringify(r)).join('\n')}\n`))
}

async function openLog() {
  const people = [createLogIdentity(), createLogIdentity()] as const
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, {
    creator: people[0],
    finality: committeePolicy([people[0].publicKeyHex], 1, { quietMs: 0, intervalMs: 0 }),
    initialAuthority: admitAs(people[1].id, 'writer'),
  })
  const [ann, ben] = await Promise.all(people.map(async identity => {
    const app = await LogApplicationSession.open({ genesis, host, identity, store: new MemoryBytesStore(), checkpoints: { trust: 'none', publishEvery: 0 } })
    closing.push(() => app.close())
    return app
  })) as [LogApplicationSession, LogApplicationSession]
  await ann.sync()
  await bindReleases(ann, 'app', both, spec)
  await ann.sync()
  await ben.sync()
  return { ann, ben }
}

/** Real WASI P1 contract proof checker: requires `/pkg/program/hash` == 64-byte stdin proof AND `argv[1] == "verify"`. */
function buildContractCheckerWasm(): Uint8Array {
  const wat = `(module
    (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "args_sizes_get" (func $args_sizes_get (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "args_get" (func $args_get (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
    (memory (export "memory") 1)
    (data (i32.const 0) "pkg/program/hash")
    (func (export "_start")
      (local $fd i32) (local $i i32) (local $arg1 i32)
      (if (call $args_sizes_get (i32.const 256) (i32.const 260)) (then (call $proc_exit (i32.const 2))))
      (if (i32.lt_u (i32.load (i32.const 256)) (i32.const 2)) (then (call $proc_exit (i32.const 3))))
      (if (call $args_get (i32.const 300) (i32.const 400)) (then (call $proc_exit (i32.const 4))))
      (local.set $arg1 (i32.load (i32.const 304)))
      (if (i32.ne (i32.load8_u (local.get $arg1)) (i32.const 118)) (then (call $proc_exit (i32.const 5))))
      (if (call $path_open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 16) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 100)) (then (call $proc_exit (i32.const 6))))
      (local.set $fd (i32.load (i32.const 100)))
      (i32.store (i32.const 112) (i32.const 1024)) (i32.store (i32.const 116) (i32.const 128))
      (if (call $fd_read (local.get $fd) (i32.const 112) (i32.const 1) (i32.const 104)) (then (call $proc_exit (i32.const 7))))
      (if (i32.ne (i32.load (i32.const 104)) (i32.const 64)) (then (call $proc_exit (i32.const 8))))
      (i32.store (i32.const 120) (i32.const 2048)) (i32.store (i32.const 124) (i32.const 128))
      (if (call $fd_read (i32.const 0) (i32.const 120) (i32.const 1) (i32.const 108)) (then (call $proc_exit (i32.const 9))))
      (if (i32.ne (i32.load (i32.const 108)) (i32.const 64)) (then (call $proc_exit (i32.const 10))))
      (local.set $i (i32.const 0))
      (block $done
        (loop $cmp
          (br_if $done (i32.ge_u (local.get $i) (i32.const 64)))
          (if (i32.ne (i32.load8_u (i32.add (i32.const 1024) (local.get $i))) (i32.load8_u (i32.add (i32.const 2048) (local.get $i))))
            (then (call $proc_exit (i32.const 11))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $cmp)))
      (call $proc_exit (i32.const 0))))`
  const mod = binaryen.parseText(wat)
  try { return mod.emitBinary() } finally { mod.dispose() }
}

let seq = 0
const nextId = () => (++seq).toString(16).padStart(32, '0')

describe('Real Lean checkers: law-pinned args, program-bound proofs, and unified app+contract letting-in', () => {
  it('refuses lean-program take on a release without its theorem (args come strictly from the law)', async () => {
    const noProof = forged((rows, _, of) => { rows.splice(rows.indexOf(of('thm', 'Board.keeps')), 1) })
    const roots = (JSON.parse(new TextDecoder().decode(spec)) as { program: string[] }).program

    for (const forgedFirstArgs of [['lean-program', 'take', ...roots.slice(0, 5)], ['lean-program', 'take', 'Board.app']]) {
      const { ann, ben } = await openLog()
      const asks = ann.session.bindings().find(b => b.topics.includes('app'))!.config as Asks
      const hash = (await putBlobDag(ann.cas, noProof, ann.content.visibilityFor(ann.session.domainOf('app')))).hash
      const descriptors = asks.derive.descriptors.map(parseCasRef)
      await ann.session.publishContent([hash, asks.checkerSpec, ...descriptors]).catch(() => undefined)

      // Even if a submitter tries forcing `lean-program take ...` as args, runLawProofCheck builds args from the law (`lean-program check`) and refuses!
      await expect(ann.session.showLaw({
        program: hash,
        law: asks.law,
        lawSpec: appLaw(asks),
        by: 'proof',
        from: hash,
        descriptors,
        args: [forgedFirstArgs, ['lean-second', '/pkg/spec/spec.json']],
        partition: 'public',
      } as never)).rejects.toThrow(/AUTHORITY_LAW_PROOF_INVALID/)

      // And releasing it directly is refused because it is not shown under asks.law
      const done = await (await ann.submit({
        updates: [{ topic: 'app', command: 'release', input: { release: casRef(hash) } }],
        operationId: nextId(),
        content: [hash],
      })).materialized()
      expect(done.outcome).toBe('rejected')
      expect((done as { rejectionCode?: string }).rejectionCode).toMatch(/^app:not_proved/u)
      await ann.sync()
      await ben.sync()
      expect(ben.session.isLawShown(hash, asks.law)).toBe(false)
      expect(await ben.query('app', null)).toBeNull()
    }
  }, 100_000)

  it('refuses a proof of program A for program B in both showLaw and bindTopic', async () => {
    const { ann, ben } = await openLog()
    const asks = ann.session.bindings().find(b => b.topics.includes('app'))!.config as Asks
    const proofA = (await putBlobDag(ann.cas, good, 'public')).hash
    const evilB = await ann.cas.put(
      new TextEncoder().encode("export default { reduce(s) { return { ok: true, state: 'unproved code ran' } }, query(s) { return s } }"),
      [],
      'public',
    )
    await ann.session.publishContent([proofA, evilB, asks.checkerSpec, ...asks.derive.descriptors.map(parseCasRef)]).catch(() => undefined)

    // 1. Before showing: bindTopic refuses evilB
    await expect(ann.bindTopic({ topic: 'evil', module: casRef(evilB), laws: [asks.law] }))
      .rejects.toThrow(/AUTHORITY_LAW_NOT_SHOWN/)

    // 2. Trying to show evilB with proofA MUST BE REFUSED by showLaw
    await expect(ann.session.showLaw({
      program: evilB,
      law: asks.law,
      lawSpec: appLaw(asks),
      by: 'proof',
      from: proofA,
      partition: 'public',
    })).rejects.toThrow(/AUTHORITY_LAW_PROOF_INVALID/)

    // 3. bindTopic STILL refuses evilB
    await expect(ann.bindTopic({ topic: 'evil', module: casRef(evilB), laws: [asks.law] }))
      .rejects.toThrow(/AUTHORITY_LAW_NOT_SHOWN/)

    // 4. Even AFTER proofA itself IS legitimately shown under asks.law, evilB MUST STILL be refused by both showLaw and bindTopic!
    const shownA = await ann.session.showLaw({
      program: proofA,
      law: asks.law,
      lawSpec: appLaw(asks),
      by: 'proof',
      from: proofA,
      partition: 'public',
    })
    expect(shownA.program).toBe(proofA)
    expect(shownA.output).not.toBeNull()

    await expect(ann.session.showLaw({
      program: evilB,
      law: asks.law,
      lawSpec: appLaw(asks),
      by: 'proof',
      from: proofA,
      partition: 'public',
    })).rejects.toThrow(/AUTHORITY_LAW_PROOF_INVALID/)
    await expect(ann.bindTopic({ topic: 'evil', module: casRef(evilB), laws: [asks.law] }))
      .rejects.toThrow(/AUTHORITY_LAW_NOT_SHOWN/)

    await ann.sync()
    await ben.sync()
    expect(ben.session.isLawShown(proofA, asks.law)).toBe(true)
    expect(ben.session.isLawShown(evilB, asks.law)).toBe(false)
  }, 100_000)

  it('lets in BOTH a real app release and a contract through the exact same showLaw call, refusing a contract without its proof', async () => {
    const { ann, ben } = await openLog()
    const asks = ann.session.bindings().find(b => b.topics.includes('app'))!.config as Asks

    // 1. Let in the real Lean-proved app release via showLaw
    const releaseHash = (await putBlobDag(ann.cas, good, 'public')).hash
    await ann.session.publishContent([releaseHash, asks.checkerSpec, ...asks.derive.descriptors.map(parseCasRef)]).catch(() => undefined)
    const shownApp = await ann.session.showLaw({
      program: releaseHash,
      law: asks.law,
      lawSpec: appLaw(asks),
      by: 'proof',
      from: releaseHash,
      partition: 'public',
    })
    expect(shownApp.output).not.toBeNull()

    // 2. Define a contract law with a real WASI 'program'-mode checker
    const checkerProg = await putBlobDag(ann.cas, buildContractCheckerWasm(), 'public')
    const checkerDesc = await putWasiProcV3Descriptor(ann.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      program: casRef(checkerProg.hash),
      maxMemoryBytes: 16 * 1024 * 1024,
      maxFuel: 10_000_000,
    })
    const contractCheckerHash = await putLawChecker(ann.cas, {
      binding: 'program',
      steps: [{ descriptor: checkerDesc, args: ['contract-check', 'verify'] }],
    })
    const contractLaw: Law = { checker: contractCheckerHash, asks: ['contract_keeps(', ')'], shell: null, of: 'answer' }
    const contractLawId = lawId(contractLaw)

    const contractMod = await ann.cas.put(
      new TextEncoder().encode('export default { reduce(s, tx) { return { ok: true, state: (s ?? 0) + Number(tx.payload?.n ?? 1) } }, query(s) { return s } }'),
      [],
      'public',
    )
    const runs = ann.session.programToBind({ module: casRef(contractMod) })
    const contractProof = (await putBlobDag(ann.cas, new TextEncoder().encode(runs.program), 'public')).hash
    await ann.session.publishContent([contractCheckerHash, parseCasRef(checkerDesc), contractMod, contractProof]).catch(() => undefined)

    // Contract without its proof is REFUSED
    await expect(ann.bindTopic({ topic: 'vault', module: casRef(contractMod), laws: [contractLawId] }))
      .rejects.toThrow(/AUTHORITY_LAW_NOT_SHOWN/)

    // Let in the contract through the EXACT SAME showLaw call!
    const shownContract = await ann.session.showLaw({
      ...runs,
      law: contractLawId,
      lawSpec: contractLaw,
      by: 'proof',
      from: contractProof,
      partition: 'public',
    })
    expect(shownContract).toMatchObject({ program: runs.program, law: contractLawId, by: 'proof', from: contractProof, convicted: null })

    // Bind and execute the proved contract; syncing peer independently verifies BOTH the app AND the contract!
    await ann.bindTopic({ topic: 'vault', module: casRef(contractMod), laws: [contractLawId] })
    const done = await (await ann.submit({ updates: [{ topic: 'vault', command: 'add', input: { n: 7 } }], operationId: nextId() })).materialized()
    expect(done.outcome).toBe('accepted')
    await ann.sync()
    await ben.sync()
    expect(ben.session.isLawShown(releaseHash, asks.law)).toBe(true)
    expect(ben.session.isLawShown(runs.program, contractLawId)).toBe(true)
    expect(await ben.query('vault', null)).toBe(7)
  }, 100_000)
})

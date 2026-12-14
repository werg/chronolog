import { execFileSync } from 'node:child_process'
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import process from 'node:process'
import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { createDerivationChallenge, signClaim, type JsonValue, type TopicUpdate } from '@chronolog/protocol'
import {
  ContentAddressedStore,
  decodeVerifyResultNode,
  MemoryBytesStore,
  putDerivationNode,
  putPackageDag,
  putTreeDag,
} from '@chronolog/records'
import {
  compileInstrumentedWasiModule,
  createWasiCasRunner,
  effectiveBindingIdentity,
  evaluateDerivation,
  QuickJsSandbox,
  saltDerivationInput,
} from '@chronolog/materializer'
import { createApplicationSession, createLogGenesis, openApplicationDevice, type ApplicationSession } from '@chronolog/peer-session'
import {
  buildProofCertBundle,
  createLeanCertDerivationRunner,
  DEFAULT_NANODA_MAX_FUEL,
  DEFAULT_NANODA_MAX_MEMORY_BYTES,
  extractLemmaScriptArtifacts,
  loadCompiledNanodaKernel,
  NANODA_VERIFIER_REF,
  NANODA_VERIFIER_VERSION,
  NANODA_WASM_SHA256,
  runNanodaKernelWasi,
  verifyLeanCertificate,
} from './lean.js'

const closes: Array<() => Promise<void>> = []
afterEach(async () => {
  for (const c of closes.splice(0).reverse()) {
    try { await c() } catch { /* ignore */ }
  }
})

async function submitAndOutcome(session: ApplicationSession, updates: readonly TopicUpdate[]) {
  const op = await session.submit({ updates, awaitMaterialized: true })
  return op.materialized({ timeoutMs: 2000 })
}

const VERIFIED_LEDGER_TS = `
//@ requires Number.isSafeInteger(state) && state >= 0
//@ ensures res.ok => res.state >= 0
export const ledger = {
  reduce(state, tx) {
    const d = Number.isSafeInteger(tx.payload?.delta) ? tx.payload.delta : 0;
    if (state + d < 0) return { ok: false, code: 'overdraft' };
    return { ok: true, state: state + d };
  }
};
`

const VERIFIED_LEDGER_V2_TS = `
//@ requires Number.isSafeInteger(state) && state >= 0
//@ ensures res.ok => res.state >= 0
export const ledger = {
  reduce(state, tx) {
    const raw = tx.payload?.delta;
    const delta = Number.isSafeInteger(raw) ? raw : 0;
    const next = state + delta;
    if (next < 0) return { ok: false, code: 'insufficient_funds' };
    return { ok: true, state: next };
  }
};
`

const BUILD_ENGINE_REF = `cas:sha256-${'ab'.repeat(32)}`

describe('Phase 4 — Real Rust nanoda_lib Lean 4 Dependent-Type WASI Kernel & On-Log lean-cert Seals', () => {
  const repoRoot = resolve(import.meta.dirname, '../../..')
  const inventory = JSON.parse(execFileSync(process.execPath, [
    resolve(repoRoot, 'tools/export-core-proof.mjs'), '--inventory',
  ], { encoding: 'utf8' })) as Record<string, string[]>

  it('extracts deterministic Stage A contracts & body hashes across real pure Chronolog modules', async () => {
    for (const rel of [
      'packages/materializer/src/fuel-policy.ts',
      'packages/protocol/src/keyed-map.ts',
      'packages/protocol/src/seals-schema.ts',
    ]) {
      const src = await readFile(resolve(repoRoot, rel), 'utf8')
      const a = extractLemmaScriptArtifacts(src, 'default')
      const b = extractLemmaScriptArtifacts(src, 'default')
      expect(a).toEqual(b)
      expect(a.contractHash).toMatch(/^[0-9a-f]{64}$/u)
      expect(a.bodyHash).toMatch(/^[0-9a-f]{64}$/u)
    }

    const e1 = extractLemmaScriptArtifacts(VERIFIED_LEDGER_TS, 'ledger')
    const reformatted = VERIFIED_LEDGER_TS.replace('&& state >= 0', '&&   state >= 0   ')
    const e2 = extractLemmaScriptArtifacts(reformatted, 'ledger')
    expect(e1.contractHash).toBe(e2.contractHash)

    const weakened = VERIFIED_LEDGER_TS.replace('res.state >= 0', 'true')
    const e3 = extractLemmaScriptArtifacts(weakened, 'ledger')
    expect(e3.contractHash).not.toBe(e1.contractHash)
  })

  it('runs real nanoda-lean4.wasm dependent-type kernel on chronolog-core.export (pins binary hash, checks every core theorem, rejects ill-typed proof terms, def-as-thm, disallowed axioms, and low fuel)', async () => {
    const wasmBytesOnDisk = await readFile(resolve(repoRoot, 'packages/verify/wasm/nanoda-lean4.wasm'))
    expect(bytesToHex(sha256Sync(wasmBytesOnDisk))).toBe(NANODA_WASM_SHA256)

    const realExport = await readFile(resolve(repoRoot, 'specs/lean/chronolog-core.export'))
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })

    const coreTheorems = inventory['chronolog-core.export']!
    expect(coreTheorems.length).toBeGreaterThanOrEqual(63)
    expect(coreTheorems).toEqual(expect.arrayContaining([
      'Chronolog.Core.zero_key_fold_noninterference',
      'Chronolog.Core.revoked_standby_takeover_permanently_rejected',
      'Chronolog.Core.dependency_cut_trace_preserves_settled',
      'Chronolog.Core.healed_page_agrees_with_uninterrupted_fold',
    ]))
    // 1. Require the entire source inventory inside fuel-metered WASI.
    const valid = await runNanodaKernelWasi({
      cas,
      leanExportBytes: realExport,
      requiredTheorems: coreTheorems,
      allowedAxioms: ['propext'],
    })
    expect(valid.verdict.ok, JSON.stringify(valid.verdict)).toBe(true)
    expect(valid.verdict.reason).toBeNull()
    expect(valid.verdict.declCount).toBeGreaterThanOrEqual(492)
    expect(valid.verdict.axioms).toEqual(['propext'])
    expect(valid.verdict.checkedTheorems).toEqual([...coreTheorems].sort())

    // 2. Identical outputRef with explicitly injected precompiled instrumented kernel (workerd path:
    //    never stores raw wasm bytes in CAS or reads fs)!
    const precompiled = await loadCompiledNanodaKernel()
    const freshCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const valid2 = await runNanodaKernelWasi({
      cas: freshCas,
      leanExportBytes: realExport,
      requiredTheorems: coreTheorems,
      allowedAxioms: ['propext'],
      precompiledKernel: precompiled,
    })
    expect(valid2.outputRef).toBe(valid.outputRef)
    expect(await freshCas.get(NANODA_WASM_SHA256, 'public')).toBeNull()

    // 3. Subtly ILL-TYPED proof term (valid NDJSON syntax & valid expr indices, but theorem `value` swapped to another theorem's proof!)
    //    MUST be caught by nanoda_lib's dependent-type defeq checker!
    const lines = new TextDecoder().decode(realExport).split('\n')
    const thmIndices: number[] = []
    for (let i = 0; i < lines.length; i++) {
      if (lines[i]!.startsWith('{"thm":')) thmIndices.push(i)
    }
    expect(thmIndices.length).toBeGreaterThanOrEqual(2)
    const idxA = thmIndices[thmIndices.length - 1]!
    const idxB = thmIndices[thmIndices.length - 2]!
    const parsedA = JSON.parse(lines[idxA]!) as { thm: { name: number; levelParams: number[]; type: number; value: number } }
    const parsedB = JSON.parse(lines[idxB]!) as { thm: { name: number; levelParams: number[]; type: number; value: number } }
    const corruptedLines = [...lines]
    corruptedLines[idxA] = JSON.stringify({ thm: { ...parsedA.thm, value: parsedB.thm.value } })
    const illTyped = await runNanodaKernelWasi({
      cas,
      leanExportBytes: utf8(corruptedLines.join('\n')),
      requiredTheorems: coreTheorems,
      allowedAxioms: ['propext'],
    })
    expect(illTyped.verdict.ok).toBe(false)
    expect(illTyped.verdict.reason).toContain('typecheck_failed')

    // 4. Disallowed axiom (`propext` omitted from allowedAxioms) -> rejected!
    const badAxiom = await runNanodaKernelWasi({
      cas,
      leanExportBytes: realExport,
      requiredTheorems: ['Chronolog.Core.snapshot_safety_invariants'],
      allowedAxioms: [],
    })
    expect(badAxiom.verdict.ok).toBe(false)
    expect(badAxiom.verdict.reason).toBe('disallowed_axiom:propext')

    // 5. Declaring a `def` as a required theorem (`Chronolog.Core.OpKey.Lt`) -> rejected!
    const defAsThm = await runNanodaKernelWasi({
      cas,
      leanExportBytes: realExport,
      requiredTheorems: ['Chronolog.Core.OpKey.Lt'],
      allowedAxioms: ['propext'],
    })
    expect(defAsThm.verdict.ok).toBe(false)
    expect(defAsThm.verdict.reason).toBe('required_theorem_not_thm:Chronolog.Core.OpKey.Lt')

    // 6. Tight fuel budget MUST halt deterministically with WASI_FUEL_EXHAUSTED!
    await expect(runNanodaKernelWasi({
      cas,
      leanExportBytes: realExport,
      requiredTheorems: ['Chronolog.Core.snapshot_safety_invariants'],
      allowedAxioms: ['propext'],
      maxFuel: 10,
    })).rejects.toThrow(/WASI_FUEL_EXHAUSTED/u)
  }, 60_000)

  it('checks every reducer proof and reports the missing obligation after a partial success', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    for (const version of [1, 2]) {
      expect(inventory[`ledger-v${version}.export`]).toContain('Chronolog.Verified.ledger.noOverdraft')
    }
    for (const [target, names] of Object.entries(inventory)) {
      if (target === 'chronolog-core.export') continue
      const leanExportBytes = await readFile(resolve(repoRoot, 'specs/lean', target))
      const { verdict } = await runNanodaKernelWasi({ cas, leanExportBytes, requiredTheorems: names })
      expect(verdict).toMatchObject({ ok: true, checkedTheorems: [...names].sort() })
      const absent = 'Chronolog.Verified.ledger.zzMissing'
      const incomplete = await runNanodaKernelWasi({
        cas, leanExportBytes, requiredTheorems: [...names, absent],
      })
      expect(incomplete.verdict).toMatchObject({
        ok: false,
        reason: `missing_required_theorem:${absent}`,
        checkedTheorems: [...names].filter(name => name < absent).sort(),
      })
    }
  }, 60_000)

  it('credits only the theorems actually checked before a missing ledger obligation', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const tree = await putTreeDag(cas, { 'ledger.ts': VERIFIED_LEDGER_TS })
    const present = 'Chronolog.Verified.ledger.noOverdraft'
    const absent = 'Chronolog.Verified.ledger.zzMissing'
    const { certRef, extracted } = await buildProofCertBundle({
      cas, srcRef: tree.ref, entrySource: VERIFIED_LEDGER_TS, exportName: 'ledger',
      leanExportBytes: await readFile(resolve(repoRoot, 'specs/lean/ledger-v1.export')),
      theorems: [present],
    })
    const { result } = await verifyLeanCertificate({
      cas, certRef, srcRef: tree.ref, entryPath: 'ledger.ts', exportName: 'ledger',
      expectedContractHash: extracted.contractHash, requiredTheorems: [absent, present],
    })
    expect(result).toMatchObject({
      verdict: 'refuted', reason: `missing_required_theorem:${absent}`,
      obligations: [{ name: present, status: 'proved' }, { name: absent, status: 'failed' }],
    })
  })

  it.each(['public', 'private'] as const)('refutes a %s certificate reused against another tree with identical entry bytes', async partition => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const source = { 'ledger.ts': VERIFIED_LEDGER_TS }
    const original = await putTreeDag(cas, source, partition)
    const changed = await putTreeDag(cas, { ...source, 'extra.ts': 'export const x = 1' }, partition)
    const requiredTheorems = ['Chronolog.Verified.ledger.noOverdraft']
    const { certRef, extracted } = await buildProofCertBundle({
      cas, partition, srcRef: original.ref, entrySource: VERIFIED_LEDGER_TS, exportName: 'ledger',
      leanExportBytes: await readFile(resolve(repoRoot, 'specs/lean/ledger-v1.export')),
      theorems: requiredTheorems,
    })
    const options = {
      cas, partition, certRef, srcRef: changed.ref, entryPath: 'ledger.ts', exportName: 'ledger',
      expectedContractHash: extracted.contractHash, requiredTheorems,
    }
    const { result } = await verifyLeanCertificate(options)
    expect(result).toMatchObject({
      verdict: 'refuted', reason: 'source_ref_mismatch', targetRef: changed.ref,
      obligations: [{ name: requiredTheorems[0], status: 'failed' }],
    })
    const empty = await verifyLeanCertificate({ ...options, srcRef: original.ref, requiredTheorems: [] })
    expect(empty.result).toMatchObject({ verdict: 'inconclusive', reason: 'no_required_theorems', obligations: [] })
  })

  it('enforces on-log lean-cert $seals.specs with real ledger proof (BIND_CONST, namespace check, contract-pinned upgrades v1->v2, and exportName check)', async () => {
    const ledgerExportV1 = await readFile(resolve(repoRoot, 'specs/lean/ledger-v1.export'))
    const ledgerExportV2 = await readFile(resolve(repoRoot, 'specs/lean/ledger-v2.export'))
    const coreExport = await readFile(resolve(repoRoot, 'specs/lean/chronolog-core.export'))
    const precompiled = await loadCompiledNanodaKernel()
    const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const prover = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })

    const srcTree1 = await putTreeDag(cas, { 'ledger.ts': VERIFIED_LEDGER_TS })
    const pkg1 = await putPackageDag(cas, {
      name: 'verified-ledger-v1',
      files: { 'index.js': utf8(VERIFIED_LEDGER_TS) },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const buildDrv1 = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'wasi-cas-v1',
      fn: BUILD_ENGINE_REF,
      inputs: [{ name: 'src', ref: srcTree1.ref }],
      params: { entry: 'ledger.ts' },
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1 },
      verifiable: true,
    })

    const created = await createLogGenesis({
      creator: {
        publicKey: admin.identity.publicKey,
        wrapKey: admin.wrapKey.publicKey,
        reader: true,
        writer: true,
        administrator: true,
        publisher: true,
      },
      members: [
        { publicKey: prover.identity.publicKey, wrapKey: prover.wrapKey.publicKey, reader: true, writer: true },
      ],
      privateLog: false,
      builders: { builders: [admin.identity.publicKey, prover.identity.publicKey] },
      topics: {
        ledger: { module: pkg1.ref, export: 'ledger', closedImports: true, derivation: buildDrv1.ref },
      },
    })

    const { extracted: ext1, certRef: certRef1 } = await buildProofCertBundle({
      cas,
      srcRef: srcTree1.ref,
      entrySource: VERIFIED_LEDGER_TS,
      exportName: 'ledger',
      leanExportBytes: ledgerExportV1,
      theorems: ['Chronolog.Verified.ledger.noOverdraft'],
    })

    // 1. Passing an unrelated theorem (`Chronolog.Core.snapshot_safety_invariants`) to certify `ledger` MUST be refuted!
    const unrelatedBundle = await buildProofCertBundle({
      cas,
      srcRef: srcTree1.ref,
      entrySource: VERIFIED_LEDGER_TS,
      exportName: 'ledger',
      leanExportBytes: coreExport,
      theorems: ['Chronolog.Core.snapshot_safety_invariants'],
    })
    const unrelatedCheck = await verifyLeanCertificate({
      cas,
      certRef: unrelatedBundle.certRef,
      srcRef: srcTree1.ref,
      entryPath: 'ledger.ts',
      exportName: 'ledger',
      expectedContractHash: ext1.contractHash,
      requiredTheorems: ['Chronolog.Core.snapshot_safety_invariants'],
      precompiledKernel: precompiled,
    })
    expect(unrelatedCheck.result.verdict).toBe('refuted')
    expect(unrelatedCheck.result.reason).toContain('theorem_namespace_mismatch')

    // 2. Passing v2's compiled Lean export for v1's source MUST be refuted by nanoda-lean4.wasm (`bound_const_mismatch`)!
    const wrongBodyBundle = await buildProofCertBundle({
      cas,
      srcRef: srcTree1.ref,
      entrySource: VERIFIED_LEDGER_TS,
      exportName: 'ledger',
      leanExportBytes: ledgerExportV2,
      theorems: ['Chronolog.Verified.ledger.noOverdraft'],
    })
    const wrongBodyCheck = await verifyLeanCertificate({
      cas,
      certRef: wrongBodyBundle.certRef,
      srcRef: srcTree1.ref,
      entryPath: 'ledger.ts',
      exportName: 'ledger',
      expectedContractHash: ext1.contractHash,
      requiredTheorems: ['Chronolog.Verified.ledger.noOverdraft'],
      precompiledKernel: precompiled,
    })
    expect(wrongBodyCheck.result.verdict).toBe('refuted')
    expect(wrongBodyCheck.result.reason).toBe('bound_const_mismatch:Chronolog.Verified.ledger.bodyHash')

    // 3. Valid real `ledger-v1.export` passes nanoda-lean4.wasm and pins immutable `specRef === ext1.contractRef`!
    const initialReducers = created.genesis.initialTopics.$reducers!
    const bindingId1 = effectiveBindingIdentity(initialReducers, 'ledger')
    const verifyDrv1 = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'wasi-cas-v1',
      fn: NANODA_VERIFIER_REF,
      inputs: [
        { name: 'cert', ref: certRef1 },
        { name: 'src', ref: srcTree1.ref },
      ],
      params: {
        entryPath: 'ledger.ts',
        exportName: 'ledger',
        contractHash: ext1.contractHash,
        buildEngineRef: BUILD_ENGINE_REF,
        bindingIdentity: bindingId1,
        theorems: ['Chronolog.Verified.ledger.noOverdraft'],
      },
      limits: { maxMemoryBytes: DEFAULT_NANODA_MAX_MEMORY_BYTES, maxFuel: DEFAULT_NANODA_MAX_FUEL },
      verifiable: true,
    })

    const sandbox = new QuickJsSandbox()
    const runner = createLeanCertDerivationRunner({ precompiledKernel: precompiled })
    const evalRes1 = await evaluateDerivation({
      drvRefOrHash: verifyDrv1.ref,
      cas,
      sandbox,
      runners: { 'wasi-cas-v1': { [NANODA_VERIFIER_REF]: runner } },
    })

    const verifiedResult1 = decodeVerifyResultNode((await cas.get(evalRes1.outputHash, 'public'))!.bytes)
    expect(verifiedResult1.verdict).toBe('proved')
    expect(verifiedResult1.specRef).toBe(ext1.contractRef)
    expect(verifiedResult1.scope.certRef).toBe(certRef1)

    // 4. Genuine source revision (v2: same `//@` contract, revised body + fresh `certRef2` from `ledger-v2.export`)
    const srcTree2 = await putTreeDag(cas, { 'ledger.ts': VERIFIED_LEDGER_V2_TS })
    const pkg2 = await putPackageDag(cas, {
      name: 'verified-ledger-v2',
      files: { 'index.js': utf8(VERIFIED_LEDGER_V2_TS) },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const buildDrv2 = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'wasi-cas-v1',
      fn: BUILD_ENGINE_REF,
      inputs: [{ name: 'src', ref: srcTree2.ref }],
      params: { entry: 'ledger.ts' },
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1 },
      verifiable: true,
    })
    const { extracted: ext2, certRef: certRef2 } = await buildProofCertBundle({
      cas,
      srcRef: srcTree2.ref,
      entrySource: VERIFIED_LEDGER_V2_TS,
      exportName: 'ledger',
      leanExportBytes: ledgerExportV2,
      theorems: ['Chronolog.Verified.ledger.noOverdraft'],
    })
    expect(ext2.contractRef).toBe(ext1.contractRef)
    expect(certRef2).not.toBe(certRef1)

    const reducersV2 = {
      ...(initialReducers as Record<string, JsonValue>),
      topics: {
        ...((initialReducers as { topics: Record<string, JsonValue> }).topics),
        ledger: { module: pkg2.ref, export: 'ledger', closedImports: true, derivation: buildDrv2.ref },
      },
    }
    const bindingId2 = effectiveBindingIdentity(reducersV2, 'ledger')
    const verifyDrv2 = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'wasi-cas-v1',
      fn: NANODA_VERIFIER_REF,
      inputs: [
        { name: 'cert', ref: certRef2 },
        { name: 'src', ref: srcTree2.ref },
      ],
      params: {
        entryPath: 'ledger.ts',
        exportName: 'ledger',
        contractHash: ext2.contractHash,
        buildEngineRef: BUILD_ENGINE_REF,
        bindingIdentity: bindingId2,
        theorems: ['Chronolog.Verified.ledger.noOverdraft'],
      },
      limits: { maxMemoryBytes: DEFAULT_NANODA_MAX_MEMORY_BYTES, maxFuel: DEFAULT_NANODA_MAX_FUEL },
      verifiable: true,
    })
    const evalRes2 = await evaluateDerivation({
      drvRefOrHash: verifyDrv2.ref,
      cas,
      sandbox,
      runners: { 'wasi-cas-v1': { [NANODA_VERIFIER_REF]: runner } },
    })
    sandbox.dispose()
    const verifiedResult2 = decodeVerifyResultNode((await cas.get(evalRes2.outputHash, 'public'))!.bytes)
    expect(verifiedResult2.verdict).toBe('proved')
    expect(verifiedResult2.specRef).toBe(ext1.contractRef)

    // Verify verifyLeanCertificate refuses bogus non-Lean-export JSON with verdict: 'refuted'!
    const bogusBundle = await buildProofCertBundle({
      cas,
      srcRef: srcTree1.ref,
      entrySource: VERIFIED_LEDGER_TS,
      exportName: 'ledger',
      leanExportBytes: '{"fake":true,"sorryFree":true}',
      theorems: ['Chronolog.Verified.ledger.noOverdraft'],
    })
    const bogusCheck = await verifyLeanCertificate({
      cas,
      certRef: bogusBundle.certRef,
      srcRef: srcTree1.ref,
      entryPath: 'ledger.ts',
      exportName: 'ledger',
      expectedContractHash: ext1.contractHash,
      requiredTheorems: ['Chronolog.Verified.ledger.noOverdraft'],
      precompiledKernel: precompiled,
    })
    expect(bogusCheck.result.verdict).toBe('refuted')

    const claim1 = await signClaim({
      kind: 'verify',
      drvRef: verifyDrv1.ref,
      outputRef: evalRes1.outputRef,
      runtime: `nanoda-lean4/${NANODA_VERIFIER_VERSION}`,
    }, prover.identity.publicKey, prover.identity.privateKey)
    const buildClaim1 = await signClaim({
      kind: 'build',
      drvRef: buildDrv1.ref,
      outputRef: pkg1.ref,
      runtime: 'esbuild-wasm/0.28.2',
    }, prover.identity.publicKey, prover.identity.privateKey)
    const claim2 = await signClaim({
      kind: 'verify',
      drvRef: verifyDrv2.ref,
      outputRef: evalRes2.outputRef,
      runtime: `nanoda-lean4/${NANODA_VERIFIER_VERSION}`,
    }, prover.identity.publicKey, prover.identity.privateKey)
    const buildClaim2 = await signClaim({
      kind: 'build',
      drvRef: buildDrv2.ref,
      outputRef: pkg2.ref,
      runtime: 'esbuild-wasm/0.28.2',
    }, prover.identity.publicKey, prover.identity.privateKey)

    const allNodes = await cas.collectSubgraph([
      pkg1.hash, buildDrv1.hash, verifyDrv1.hash, evalRes1.outputHash,
      pkg2.hash, buildDrv2.hash, verifyDrv2.hash, evalRes2.outputHash,
    ])
    const session = await createApplicationSession({
      device: admin,
      genesis: created.genesisBytes,
      casNodes: [...created.casNodes, ...allNodes],
    })
    closes.push(() => session.close())

    const attach = await submitAndOutcome(session, [{
      topic: '$reducers',
      input: {
        topics: {
          ledger: {
            module: pkg1.ref,
            export: 'ledger',
            closedImports: true,
            derivation: buildDrv1.ref,
            verifications: { 'lean-core': { drvRef: verifyDrv1.ref, outputRef: evalRes1.outputRef } },
          },
        },
      },
    }])
    expect(attach.outcome).toBe('accepted')

    // 4b. Installing a lean-cert seal WITHOUT a `kind: 'build'` attestation proving `buildDrv1`
    //     actually produced `pkg1` MUST reject (`seal:spec_build_attestation_unmet`)!
    const missingBuildClaim = await submitAndOutcome(session, [{
      topic: '$seals',
      input: {
        action: 'sealSpec',
        topic: 'ledger',
        specId: 'lean-core',
        kind: 'lean-cert',
        specRef: ext1.contractRef,
        engineRef: NANODA_VERIFIER_REF,
        buildEngineRef: BUILD_ENGINE_REF,
        obligations: ['Chronolog.Verified.ledger.noOverdraft'],
        requireVerifiable: true,
        governance: 'sealed',
        onRefuted: 'freeze',
        verifierKeys: [prover.identity.publicKey],
        threshold: 1,
        attestations: [claim1 as unknown as JsonValue],
      },
    }])
    expect(missingBuildClaim.outcome).toBe('rejected')
    expect(missingBuildClaim.rejectionCode).toBe('seal:spec_build_attestation_unmet')

    const sealOk = await submitAndOutcome(session, [{
      topic: '$seals',
      input: {
        action: 'sealSpec',
        topic: 'ledger',
        specId: 'lean-core',
        kind: 'lean-cert',
        specRef: ext1.contractRef,
        engineRef: NANODA_VERIFIER_REF,
        buildEngineRef: BUILD_ENGINE_REF,
        obligations: ['Chronolog.Verified.ledger.noOverdraft'],
        requireVerifiable: true,
        governance: 'sealed',
        onRefuted: 'freeze',
        verifierKeys: [prover.identity.publicKey],
        threshold: 1,
        attestations: [claim1 as unknown as JsonValue, buildClaim1 as unknown as JsonValue],
      },
    }])
    expect(sealOk.outcome).toBe('accepted')

    // 4c. Constitutional invariant (#1): installing `governance: 'sealed'` automatically seals BOTH
    //     `$builders` and `$seals` reducers so a compromised admin CANNOT replace `$builders` to wipe freezes!
    const sealsAfter = (await session.readView()).topic('$seals') as { reducers: Record<string, boolean> }
    expect(sealsAfter.reducers.$builders).toBe(true)
    expect(sealsAfter.reducers.$seals).toBe(true)
    const replaceBuilders = await submitAndOutcome(session, [{
      topic: '$reducers',
      input: { topics: { $builders: { module: pkg1.ref, export: 'ledger' } } },
    }])
    expect(replaceBuilders.outcome).toBe('rejected')
    expect(replaceBuilders.rejectionCode).toBe('seal:reducer_locked')

    // 4c-ii. Auto-sealing `$builders` & `$seals` MUST NOT freeze unrelated `$reducers.imports` additions (#2)!
    const addUnrelatedImport = await submitAndOutcome(session, [{
      topic: '$reducers',
      input: { imports: { '@app/unrelated-helper': pkg1.ref } },
    }])
    expect(addUnrelatedImport.outcome).toBe('accepted')

    // 4d. `buildEngineRef` immutability (#3): removing or mutating `buildEngineRef` on a `governance: 'sealed'`
    //     seal MUST reject (`seal_cannot_weaken`)!
    const dropBuildEngine = await submitAndOutcome(session, [{
      topic: '$seals',
      input: {
        action: 'sealSpec',
        topic: 'ledger',
        specId: 'lean-core',
        kind: 'lean-cert',
        specRef: ext1.contractRef,
        engineRef: NANODA_VERIFIER_REF,
        obligations: ['Chronolog.Verified.ledger.noOverdraft'],
        requireVerifiable: true,
        governance: 'sealed',
        onRefuted: 'freeze',
        verifierKeys: [prover.identity.publicKey],
        threshold: 1,
        attestations: [claim1 as unknown as JsonValue, buildClaim1 as unknown as JsonValue],
      },
    }])
    expect(dropBuildEngine.outcome).toBe('rejected')
    expect(dropBuildEngine.rejectionCode).toBe('seal_cannot_weaken')

    // 5. Genuine source revision v1 -> v2 with fresh verify + build attestations for the SAME contract SUCCEEDS under the immutable seal!
    const upgradeV2 = await submitAndOutcome(session, [{
      topic: '$reducers',
      input: {
        topics: {
          ledger: {
            module: pkg2.ref,
            export: 'ledger',
            closedImports: true,
            derivation: buildDrv2.ref,
            verifications: { 'lean-core': { drvRef: verifyDrv2.ref, outputRef: evalRes2.outputRef } },
          },
        },
        attestations: [claim2 as unknown as JsonValue, buildClaim2 as unknown as JsonValue],
      },
    }])
    expect(upgradeV2.outcome).toBe('accepted')

    // 5b. Provenance-only change to `binding.derivation` MUST NOT skip the gate (#2)!
    const swapDerivation = await submitAndOutcome(session, [{
      topic: '$reducers',
      input: {
        topics: {
          ledger: {
            module: pkg2.ref,
            export: 'ledger',
            closedImports: true,
            derivation: buildDrv1.ref,
            verifications: { 'lean-core': { drvRef: verifyDrv2.ref, outputRef: evalRes2.outputRef } },
          },
        },
        attestations: [claim2 as unknown as JsonValue, buildClaim2 as unknown as JsonValue],
      },
    }])
    expect(swapDerivation.outcome).toBe('rejected')

    // 6. Trying to change `export` to a different symbol while reusing the same module & proof MUST reject!
    const badExport = await submitAndOutcome(session, [{
      topic: '$reducers',
      input: {
        topics: {
          ledger: {
            module: pkg2.ref,
            export: 'default',
            closedImports: true,
            derivation: buildDrv2.ref,
            verifications: { 'lean-core': { drvRef: verifyDrv2.ref, outputRef: evalRes2.outputRef } },
          },
        },
        attestations: [claim2 as unknown as JsonValue, buildClaim2 as unknown as JsonValue],
      },
    }])
    expect(badExport.outcome).toBe('rejected')
    expect(badExport.rejectionCode).toBe('seal:spec_binding_mismatch')

    // 7. Refuting the required `kind: 'build'` claim `(buildDrv2, pkg2)` in `$builders` MUST freeze
    //    writes to `ledger` (`verification_refuted`) AND report in `status.refutedBindings` (#2)!
    const otherBuilder = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    expect((await submitAndOutcome(session, [{ topic: '$builders', input: { action: 'addBuilder', publicKey: otherBuilder.identity.publicKey } }])).outcome).toBe('accepted')
    const altPkg = `cas:sha256-${'7'.repeat(64)}`
    const otherBuildClaim = await signClaim({ kind: 'build', drvRef: buildDrv2.ref, outputRef: pkg2.ref, runtime: 'esbuild-wasm/0.28.2' }, otherBuilder.identity.publicKey, otherBuilder.identity.privateKey)
    expect((await submitAndOutcome(session, [{ topic: '$builders', input: createDerivationChallenge(otherBuildClaim, altPkg, admin.identity.publicKey) as unknown as JsonValue }])).outcome).toBe('accepted')
    const chId = Object.keys(((await session.readView()).topic('$builders') as { challenges: Record<string, unknown> }).challenges)[0]!
    const extraVoter = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    expect((await submitAndOutcome(session, [{ topic: '$builders', input: { action: 'addBuilder', publicKey: extraVoter.identity.publicKey } }])).outcome).toBe('accepted')
    const refVote1 = await signClaim({ kind: 'build', drvRef: buildDrv2.ref, outputRef: altPkg, runtime: 'v1' }, prover.identity.publicKey, prover.identity.privateKey)
    const refVote2 = await signClaim({ kind: 'build', drvRef: buildDrv2.ref, outputRef: altPkg, runtime: 'v1' }, extraVoter.identity.publicKey, extraVoter.identity.privateKey)
    expect((await submitAndOutcome(session, [{ topic: '$builders', input: { action: 'attest', challenge: chId, claims: [refVote1 as unknown as JsonValue, refVote2 as unknown as JsonValue] } }])).outcome).toBe('accepted')

    expect(session.status.refutedBindings?.some(r => r.topic === 'ledger' && r.drvRef === buildDrv2.ref && r.frozen)).toBe(true)
    const frozenWrite = await submitAndOutcome(session, [{ topic: 'ledger', input: { delta: 5 } }])
    expect(frozenWrite.outcome).toBe('rejected')
    expect(frozenWrite.rejectionCode).toBe('verification_refuted')

    // 7b. Build refutation fault recovery MUST match `seal.buildEngineRef`, NOT `seal.engineRef` (#3)!
    const wrongEngineFault = await submitAndOutcome(session, [{
      topic: '$builders',
      input: { action: 'fault', fn: NANODA_VERIFIER_REF, challenges: [chId], notes: 'wrong engine (verifier not builder)' },
    }])
    expect(wrongEngineFault.outcome).toBe('rejected')
    expect(wrongEngineFault.rejectionCode).toBe('fault_engine_mismatch')

    const rightBuildFault = await submitAndOutcome(session, [{
      topic: '$builders',
      input: { action: 'fault', fn: BUILD_ENGINE_REF, challenges: [chId], notes: 'known builder bug' },
    }])
    expect(rightBuildFault.outcome).toBe('accepted')
    const unfrozenWrite = await submitAndOutcome(session, [{ topic: 'ledger', input: { delta: 5 } }])
    expect(unfrozenWrite.outcome).toBe('accepted')
  }, 90_000)

  it('enforces NANODA_WASM_SHA256 at runtime and supports salted private Lean inputs with contract-stable specRef across v1->v2 upgrades', async () => {
    const ledgerExportV1 = await readFile(resolve(repoRoot, 'specs/lean/ledger-v1.export'))
    const ledgerExportV2 = await readFile(resolve(repoRoot, 'specs/lean/ledger-v2.export'))
    const precompiled = await loadCompiledNanodaKernel()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })

    // 1. Tampered wasmBytes MUST be rejected at runtime with NANODA_WASM_DIGEST_MISMATCH!
    await expect(runNanodaKernelWasi({
      cas,
      leanExportBytes: ledgerExportV1,
      requiredTheorems: ['Chronolog.Verified.ledger.noOverdraft'],
      wasmBytes: new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
    })).rejects.toThrow(/NANODA_WASM_DIGEST_MISMATCH/u)

    // 2. Store src + cert ONLY in `'private'`, salt `src`, `cert`, AND `contract` in `'public'`
    //    derivations for BOTH v1 and v2 -> `specRef` stays IDENTICAL across the v1->v2 upgrade
    //    while `scope.certRef` stays sanitized to `salted:sha256-...` and zero private bytes leak!
    const srcTreePriv1 = await putTreeDag(cas, { 'ledger.ts': VERIFIED_LEDGER_TS }, 'private')
    const { extracted: ext1, certRef: certRefPriv1 } = await buildProofCertBundle({
      cas,
      srcRef: srcTreePriv1.ref,
      entrySource: VERIFIED_LEDGER_TS,
      exportName: 'ledger',
      leanExportBytes: ledgerExportV1,
      theorems: ['Chronolog.Verified.ledger.noOverdraft'],
      partition: 'private',
    })
    const srcTreePriv2 = await putTreeDag(cas, { 'ledger.ts': VERIFIED_LEDGER_V2_TS }, 'private')
    const epochKey = new Uint8Array(32).fill(0x42)
    const saltedSrc2 = await saltDerivationInput('src', srcTreePriv2.ref, { group: 'default', epoch: 0, epochKey })
    // A private certificate can pin the opened tree (v1) or its authenticated commitment (v2).
    const { extracted: ext2, certRef: certRefPriv2 } = await buildProofCertBundle({
      cas,
      srcRef: `salted:sha256-${saltedSrc2.salted}`,
      entrySource: VERIFIED_LEDGER_V2_TS,
      exportName: 'ledger',
      leanExportBytes: ledgerExportV2,
      theorems: ['Chronolog.Verified.ledger.noOverdraft'],
      partition: 'private',
    })
    expect(ext2.contractRef).toBe(ext1.contractRef)
    const saltedContract = await saltDerivationInput('contract', ext1.contractRef, { group: 'default', epoch: 0, epochKey })
    const saltedSrc1 = await saltDerivationInput('src', srcTreePriv1.ref, { group: 'default', epoch: 0, epochKey })
    const saltedCert1 = await saltDerivationInput('cert', certRefPriv1, { group: 'default', epoch: 0, epochKey })
    const saltedCert2 = await saltDerivationInput('cert', certRefPriv2, { group: 'default', epoch: 0, epochKey })

    const drvPub1 = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'wasi-cas-v1',
      fn: NANODA_VERIFIER_REF,
      inputs: [saltedCert1, saltedContract, saltedSrc1],
      params: {
        entryPath: 'ledger.ts',
        exportName: 'ledger',
        contractHash: ext1.contractHash,
        theorems: ['Chronolog.Verified.ledger.noOverdraft'],
      },
      limits: { maxMemoryBytes: DEFAULT_NANODA_MAX_MEMORY_BYTES, maxFuel: DEFAULT_NANODA_MAX_FUEL },
      verifiable: true,
    }, 'public')
    const drvPub2 = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'wasi-cas-v1',
      fn: NANODA_VERIFIER_REF,
      inputs: [saltedCert2, saltedContract, saltedSrc2],
      params: {
        entryPath: 'ledger.ts',
        exportName: 'ledger',
        contractHash: ext2.contractHash,
        theorems: ['Chronolog.Verified.ledger.noOverdraft'],
      },
      limits: { maxMemoryBytes: DEFAULT_NANODA_MAX_MEMORY_BYTES, maxFuel: DEFAULT_NANODA_MAX_FUEL },
      verifiable: true,
    }, 'public')

    const sandbox = new QuickJsSandbox()
    try {
      const saltKeys = (group: string, epoch: number) => (group === 'default' && epoch === 0 ? epochKey : undefined)
      const runner = createLeanCertDerivationRunner({ precompiledKernel: precompiled })
      const previousDriver = 'cas:sha256-011c65e7f43f945a416324bea04a4ef97e148155409d72b272215925a91f36dc'
      await expect(runner({ ...drvPub1.derivation, fn: previousDriver }, {}, cas, 'public')).rejects.toThrow(/NANODA_ENGINE_MISMATCH/u)
      const ev1 = await evaluateDerivation({ drvRefOrHash: drvPub1.ref, cas, sandbox, partition: 'public', saltKeys, runners: { 'wasi-cas-v1': { [NANODA_VERIFIER_REF]: runner } } })
      const ev2 = await evaluateDerivation({ drvRefOrHash: drvPub2.ref, cas, sandbox, partition: 'public', saltKeys, runners: { 'wasi-cas-v1': { [NANODA_VERIFIER_REF]: runner } } })
      const pubRes1 = decodeVerifyResultNode((await cas.get(ev1.outputHash, 'public'))!.bytes)
      const pubRes2 = decodeVerifyResultNode((await cas.get(ev2.outputHash, 'public'))!.bytes)
      expect(pubRes1.verdict).toBe('proved')
      expect(pubRes2.verdict).toBe('proved')
      expect(pubRes1.targetRef).toBe(`salted:sha256-${saltedSrc1.salted}`)
      expect(pubRes2.targetRef).toBe(`salted:sha256-${saltedSrc2.salted}`)
      // Salted `specRef` is pinned to the immutable contract commitment — IDENTICAL across v1 -> v2!
      expect(pubRes1.specRef).toBe(`salted:sha256-${saltedContract.salted}`)
      expect(pubRes2.specRef).toBe(pubRes1.specRef)
      // Per-revision `scope.certRef` stays sanitized and distinct!
      expect(pubRes1.scope.certRef).toBe(`salted:sha256-${saltedCert1.salted}`)
      expect(pubRes2.scope.certRef).toBe(`salted:sha256-${saltedCert2.salted}`)
      expect(pubRes1.scope.certRef).not.toBe(pubRes2.scope.certRef)

      const differentTree = await putTreeDag(cas, {
        'ledger.ts': VERIFIED_LEDGER_V2_TS, 'extra.ts': 'export const x = 1',
      }, 'private')
      const differentSrc = await saltDerivationInput('src', differentTree.ref, { group: 'default', epoch: 0, epochKey })
      const mismatched = await putDerivationNode(cas, {
        ...drvPub2.derivation, inputs: [saltedCert2, saltedContract, differentSrc],
      })
      const rejected = await evaluateDerivation({
        drvRefOrHash: mismatched.ref, cas, sandbox, partition: 'public', saltKeys,
        runners: { 'wasi-cas-v1': { [NANODA_VERIFIER_REF]: runner } },
      })
      const result = decodeVerifyResultNode((await cas.get(rejected.outputHash, 'public'))!.bytes)
      expect(result).toMatchObject({
        verdict: 'refuted', reason: 'source_ref_mismatch', targetRef: `salted:sha256-${differentSrc.salted}`,
        specRef: pubRes2.specRef, scope: { certRef: pubRes2.scope.certRef }, counterexampleRef: null,
      })
      expect(JSON.stringify(result)).not.toContain(differentTree.hash)
      // Private contract bytes & certs MUST NOT leak into public partition!
      expect(await cas.get(certRefPriv1.slice('cas:sha256-'.length), 'public')).toBeNull()
      expect(await cas.get(ext1.contractRef.slice('cas:sha256-'.length), 'public')).toBeNull()
    } finally {
      sandbox.dispose()
    }
  }, 90_000)

  it('createWasiCasRunner enforces maxMemoryBytes on static precompiled instrumented WebAssembly.Module', async () => {
    const minimalWasm = new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
      0x03, 0x02, 0x01, 0x00,
      0x05, 0x03, 0x01, 0x00, 0x02,
      0x07, 0x13, 0x02,
      0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
      0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x00,
      0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
    ])
    // A module whose minimum memory (2 pages) exceeds the limit is refused when it is compiled
    await expect(compileInstrumentedWasiModule(minimalWasm, { maxMemoryBytes: 64 * 1024 })).rejects.toThrow(/memory_limit/u)
    // and by the runner, for a derivation that sets the same limit over a module compiled with a larger one
    const precompiled = await compileInstrumentedWasiModule(minimalWasm, { maxMemoryBytes: 128 * 1024 })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const wasmHash = await cas.put(minimalWasm, [], 'public')
    const drv = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'wasi-cas-v1',
      fn: `cas:sha256-${wasmHash}`,
      inputs: [],
      params: {},
      limits: { maxMemoryBytes: 64 * 1024, maxFuel: 1000 },
      verifiable: true,
    })

    const runner = createWasiCasRunner({ precompiledModules: { [wasmHash]: precompiled } })
    const sandbox = new QuickJsSandbox()
    try {
      await expect(evaluateDerivation({
        drvRefOrHash: drv.ref,
        cas,
        sandbox,
        runners: { 'wasi-cas-v1': { [`cas:sha256-${wasmHash}`]: runner } },
      })).rejects.toThrow(/WASI_MEMORY_LIMIT_EXCEEDED/u)
    } finally {
      sandbox.dispose()
    }
  })
})

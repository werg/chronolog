import { execFileSync } from 'node:child_process'
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import process from 'node:process'
import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  ContentAddressedStore,
  decodeVerifyResultNode,
  MemoryBytesStore,
  putDerivationNode,
  putTreeDag,
} from '@chronolog/records'
import {
  compileInstrumentedWasiModule,
  createWasiCasRunner,
  evaluateDerivation,
  QuickJsSandbox,
  saltDerivationInput,
} from '@chronolog/materializer'
import {
  buildProofCertBundle,
  createLeanCertDerivationRunner,
  DEFAULT_NANODA_MAX_FUEL,
  DEFAULT_NANODA_MAX_MEMORY_BYTES,
  extractLemmaScriptArtifacts,
  loadCompiledNanodaKernel,
  NANODA_VERIFIER_REF,
  NANODA_WASM_SHA256,
  runNanodaKernelWasi,
  verifyLeanCertificate,
} from './lean.js'
import { ledgerPolicy, VERIFIED_LEDGER_TS } from './lean.fixture.js'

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


describe('Phase 4 — Real Rust nanoda_lib Lean 4 Dependent-Type WASI Kernel & On-Log lean-cert Seals', () => {
  const repoRoot = resolve(import.meta.dirname, '../../..')
  const inventory = JSON.parse(execFileSync(process.execPath, [
    resolve(repoRoot, 'tools/export-core-proof.mjs'), '--inventory',
  ], { encoding: 'utf8' })) as Record<string, string[]>

  it('extracts deterministic Stage A contracts & body hashes across real pure Chronolog modules', async () => {
    for (const rel of [
      'packages/protocol/src/branch-policy.ts',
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
      environment: 'trusted',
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
      environment: 'trusted',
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
      environment: 'trusted',
      cas,
      leanExportBytes: utf8(corruptedLines.join('\n')),
      requiredTheorems: coreTheorems,
      allowedAxioms: ['propext'],
    })
    expect(illTyped.verdict.ok).toBe(false)
    expect(illTyped.verdict.reason).toContain('typecheck_failed')

    // 4. Disallowed axiom (`propext` omitted from allowedAxioms) -> rejected!
    const badAxiom = await runNanodaKernelWasi({
      environment: 'trusted',
      cas,
      leanExportBytes: realExport,
      requiredTheorems: ['Chronolog.Core.snapshot_safety_invariants'],
      allowedAxioms: [],
    })
    expect(badAxiom.verdict.ok).toBe(false)
    expect(badAxiom.verdict.reason).toBe('disallowed_axiom:propext')

    // 5. Declaring a `def` as a required theorem (`Chronolog.Core.OpKey.Lt`) -> rejected!
    const defAsThm = await runNanodaKernelWasi({
      environment: 'trusted',
      cas,
      leanExportBytes: realExport,
      requiredTheorems: ['Chronolog.Core.OpKey.Lt'],
      allowedAxioms: ['propext'],
    })
    expect(defAsThm.verdict.ok).toBe(false)
    expect(defAsThm.verdict.reason).toBe('required_theorem_not_thm:Chronolog.Core.OpKey.Lt')

    // 6. Tight fuel budget MUST halt deterministically with WASI_FUEL_EXHAUSTED!
    await expect(runNanodaKernelWasi({
      environment: 'trusted',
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
      const { verdict } = await runNanodaKernelWasi({ environment: 'trusted', cas, leanExportBytes, requiredTheorems: names })
      expect(verdict).toMatchObject({ ok: true, checkedTheorems: [...names].sort() })
      const absent = 'Chronolog.Verified.ledger.zzMissing'
      const incomplete = await runNanodaKernelWasi({
        environment: 'trusted',
        cas, leanExportBytes, requiredTheorems: [...names, absent],
      })
      expect(incomplete.verdict).toMatchObject({
        ok: false,
        reason: `missing_required_theorem:${absent}`,
        checkedTheorems: [...names].filter(name => name < absent).sort(),
      })
    }
  }, 60_000)

  it('withholds proof credit when a required proposition is missing', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const tree = await putTreeDag(cas, { 'ledger.ts': VERIFIED_LEDGER_TS })
    const leanExportBytes = await readFile(resolve(repoRoot, 'specs/lean/ledger-v1.export'))
    const policy = await ledgerPolicy(cas, leanExportBytes)
    const present = policy.requiredTheorems[0]!
    const absent = { ...present, name: 'Chronolog.Verified.ledger.zzMissing' }
    const { certRef, extracted } = await buildProofCertBundle({
      cas, srcRef: tree.ref, entrySource: VERIFIED_LEDGER_TS, exportName: 'ledger',
      leanExportBytes, theorems: [present], axioms: policy.axioms,
    })
    const { result } = await verifyLeanCertificate({
      cas, certRef, srcRef: tree.ref, entryPath: 'ledger.ts', exportName: 'ledger',
      expectedContractHash: extracted.contractHash, expectedEnvHash: policy.expectedEnvHash,
      requiredTheorems: [absent, present],
    })
    expect(result).toMatchObject({
      verdict: 'refuted', reason: `missing_required_theorem:${absent.name}`,
      obligations: [{ name: present.name, status: 'failed' }, { name: absent.name, status: 'failed' }],
    })
  })

  it.each(['public', 'private'] as const)('refutes a %s certificate reused against another tree with identical entry bytes', async partition => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const source = { 'ledger.ts': VERIFIED_LEDGER_TS }
    const original = await putTreeDag(cas, source, partition)
    const changed = await putTreeDag(cas, { ...source, 'extra.ts': 'export const x = 1' }, partition)
    const leanExportBytes = await readFile(resolve(repoRoot, 'specs/lean/ledger-v1.export'))
    const { requiredTheorems, expectedEnvHash, axioms } = await ledgerPolicy(cas, leanExportBytes, undefined, partition)
    const { certRef, extracted } = await buildProofCertBundle({
      cas, partition, srcRef: original.ref, entrySource: VERIFIED_LEDGER_TS, exportName: 'ledger',
      leanExportBytes, theorems: requiredTheorems, axioms,
    })
    const options = {
      cas, partition, certRef, srcRef: changed.ref, entryPath: 'ledger.ts', exportName: 'ledger',
      expectedContractHash: extracted.contractHash, expectedEnvHash, requiredTheorems,
    }
    const { result } = await verifyLeanCertificate(options)
    expect(result).toMatchObject({
      verdict: 'refuted', reason: 'source_ref_mismatch', targetRef: changed.ref,
      obligations: [{ name: requiredTheorems[0]!.name, status: 'failed' }],
    })
    const empty = await verifyLeanCertificate({ ...options, srcRef: original.ref, requiredTheorems: [] })
    expect(empty.result).toMatchObject({ verdict: 'inconclusive', reason: 'no_required_theorems', obligations: [] })
  })

  it('binds a certificate to its source contract, body hash and theorem namespace', async () => {
    const ledgerExportV1 = await readFile(resolve(repoRoot, 'specs/lean/ledger-v1.export'))
    const ledgerExportV2 = await readFile(resolve(repoRoot, 'specs/lean/ledger-v2.export'))
    const coreExport = await readFile(resolve(repoRoot, 'specs/lean/chronolog-core.export'))
    const precompiled = await loadCompiledNanodaKernel()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const srcTree = await putTreeDag(cas, { 'ledger.ts': VERIFIED_LEDGER_TS })
    const check = async (leanExportBytes: Uint8Array, theorem: string) => {
      const policy = await ledgerPolicy(cas, leanExportBytes, theorem)
      const bundle = await buildProofCertBundle({
        cas, srcRef: srcTree.ref, entrySource: VERIFIED_LEDGER_TS, exportName: 'ledger',
        leanExportBytes, theorems: policy.requiredTheorems, axioms: policy.axioms,
      })
      const checked = await verifyLeanCertificate({
        cas, certRef: bundle.certRef, srcRef: srcTree.ref, entryPath: 'ledger.ts', exportName: 'ledger',
        expectedContractHash: bundle.extracted.contractHash, ...policy, precompiledKernel: precompiled,
      })
      return checked.result
    }
    // The ledger's own export proves its theorem over this exact body
    expect(await check(ledgerExportV1, 'Chronolog.Verified.ledger.noOverdraft')).toMatchObject({ verdict: 'proved' })
    // A theorem outside the export's namespace certifies nothing about it
    const unrelated = await check(coreExport, 'Chronolog.Core.snapshot_safety_invariants')
    expect(unrelated.verdict).toBe('refuted')
    expect(unrelated.reason).toContain('theorem_namespace_mismatch')
    // v2's export proves the same theorem about another body: the driver refuses the bound body hash
    const wrongBody = await check(ledgerExportV2, 'Chronolog.Verified.ledger.noOverdraft')
    expect(wrongBody.verdict).toBe('refuted')
    expect(wrongBody.reason).toBe('bound_const_mismatch:Chronolog.Verified.ledger.bodyHash')
  }, 90_000)

  it('enforces NANODA_WASM_SHA256 at runtime and supports salted private Lean inputs with contract-stable specRef across v1->v2 upgrades', async () => {
    const ledgerExportV1 = await readFile(resolve(repoRoot, 'specs/lean/ledger-v1.export'))
    const ledgerExportV2 = await readFile(resolve(repoRoot, 'specs/lean/ledger-v2.export'))
    const precompiled = await loadCompiledNanodaKernel()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })

    // 1. Tampered wasmBytes MUST be rejected at runtime with NANODA_WASM_DIGEST_MISMATCH!
    await expect(runNanodaKernelWasi({
      environment: 'trusted',
      cas,
      leanExportBytes: ledgerExportV1,
      requiredTheorems: ['Chronolog.Verified.ledger.noOverdraft'],
      wasmBytes: new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
    })).rejects.toThrow(/NANODA_WASM_DIGEST_MISMATCH/u)

    // 2. Store src + cert ONLY in `'private'`, salt `src`, `cert`, AND `contract` in `'public'`
    //    derivations for BOTH v1 and v2 -> `specRef` stays IDENTICAL across the v1->v2 upgrade
    //    while `scope.certRef` stays sanitized to `salted:sha256-...` and zero private bytes leak!
    const srcTreePriv1 = await putTreeDag(cas, { 'ledger.ts': VERIFIED_LEDGER_TS }, 'private')
    const policy1 = await ledgerPolicy(cas, ledgerExportV1, undefined, 'private')
    const { extracted: ext1, certRef: certRefPriv1 } = await buildProofCertBundle({
      cas,
      srcRef: srcTreePriv1.ref,
      entrySource: VERIFIED_LEDGER_TS,
      exportName: 'ledger',
      leanExportBytes: ledgerExportV1,
      theorems: policy1.requiredTheorems, axioms: policy1.axioms,
      partition: 'private',
    })
    const srcTreePriv2 = await putTreeDag(cas, { 'ledger.ts': VERIFIED_LEDGER_V2_TS }, 'private')
    const epochKey = new Uint8Array(32).fill(0x42)
    const saltedSrc2 = await saltDerivationInput('src', srcTreePriv2.ref, { group: 'default', epoch: 0, epochKey })
    // A private certificate can pin the opened tree (v1) or its authenticated commitment (v2).
    const policy2 = await ledgerPolicy(cas, ledgerExportV2, undefined, 'private')
    const { extracted: ext2, certRef: certRefPriv2 } = await buildProofCertBundle({
      cas,
      srcRef: `salted:sha256-${saltedSrc2.salted}`,
      entrySource: VERIFIED_LEDGER_V2_TS,
      exportName: 'ledger',
      leanExportBytes: ledgerExportV2,
      theorems: policy2.requiredTheorems, axioms: policy2.axioms,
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
        theorems: policy1.requiredTheorems, envHash: policy1.expectedEnvHash,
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
        theorems: policy2.requiredTheorems, envHash: policy2.expectedEnvHash,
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

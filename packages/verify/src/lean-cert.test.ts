import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { signClaim, type JsonValue, type TopicUpdate } from '@chronolog/protocol'
import {
  ContentAddressedStore,
  MemoryBytesStore,
  putDerivationNode,
  putPackageDag,
  putTreeDag,
} from '@chronolog/records'
import {
  createWasiCasRunner,
  effectiveBindingIdentity,
  evaluateDerivation,
  QuickJsSandbox,
} from '@chronolog/materializer'
import { createApplicationSession, createLogGenesis, openApplicationDevice, type ApplicationSession } from '@chronolog/peer-session'
import {
  buildProofCertBundle,
  createLeanCertDerivationRunner,
  extractLemmaScriptArtifacts,
  NANODA_VERIFIER_REF,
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
//@ ensures res.ok => Number.isSafeInteger(res.state) && res.state >= 0
export const ledger = {
  reduce(state, tx) {
    const cur = Number.isSafeInteger(state) && state >= 0 ? state : 0;
    const d = tx.payload && Number.isSafeInteger(tx.payload.delta) ? tx.payload.delta : 0;
    if (cur + d < 0) return { ok: false, code: 'overdraft' };
    return { ok: true, state: cur + d };
  },
  query(state) { return typeof state === 'number' ? state : 0; }
};
`

const BUILD_ENGINE_REF = `cas:sha256-${'ab'.repeat(32)}`

describe('Phase 4 — Proof-Carrying Lean / LemmaScript Pipeline & Static Precompiled WASI Runner', () => {
  it('extracts deterministic Stage A contracts & body hashes across real pure Chronolog modules', async () => {
    const root = resolve(import.meta.dirname, '../../..')
    for (const rel of [
      'packages/materializer/src/fuel-policy.ts',
      'packages/peer-session/src/keyed-map.ts',
      'packages/materializer/src/std/seals.ts',
    ]) {
      const src = await readFile(resolve(root, rel), 'utf8')
      const a = extractLemmaScriptArtifacts(src, 'default')
      const b = extractLemmaScriptArtifacts(src, 'default')
      expect(a).toEqual(b)
      expect(a.contractHash).toMatch(/^[0-9a-f]{64}$/u)
      expect(a.bodyHash).toMatch(/^[0-9a-f]{64}$/u)
    }

    // Formatting shifts in `//@` clauses do NOT change contractHash, while weakening a clause DOES!
    const e1 = extractLemmaScriptArtifacts(VERIFIED_LEDGER_TS, 'ledger')
    const reformatted = VERIFIED_LEDGER_TS.replace('&& state >= 0', '&&   state >= 0   ')
    const e2 = extractLemmaScriptArtifacts(reformatted, 'ledger')
    expect(e1.contractHash).toBe(e2.contractHash)

    const weakened = VERIFIED_LEDGER_TS.replace('res.state >= 0', 'true')
    const e3 = extractLemmaScriptArtifacts(weakened, 'ledger')
    expect(e3.contractHash).not.toBe(e1.contractHash)
  })

  it('enforces on-log lean-cert $seals.specs with build-chain (src -> build drv -> module) and deployed exportName check', async () => {
    const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const prover = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })

    const srcTree = await putTreeDag(cas, { 'ledger.ts': VERIFIED_LEDGER_TS })
    const pkg = await putPackageDag(cas, {
      name: 'verified-ledger',
      files: { 'index.js': utf8(VERIFIED_LEDGER_TS) },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const buildDrv = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'wasi-cas-v1',
      fn: BUILD_ENGINE_REF,
      inputs: [{ name: 'src', ref: srcTree.ref }],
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
      builders: { builders: [admin.identity.publicKey] },
      topics: {
        ledger: { module: pkg.ref, export: 'ledger', closedImports: true, derivation: buildDrv.ref },
      },
    })

    const { extracted, certRef } = await buildProofCertBundle({
      cas,
      srcRef: srcTree.ref,
      entrySource: VERIFIED_LEDGER_TS,
      exportName: 'ledger',
      theorems: [{ name: 'Ledger.noOverdraft', statement: 'non-negative balance', proofDigest: 'c'.repeat(64), sorryFree: true }],
    })

    const initialReducers = created.genesis.initialTopics.$reducers!
    const bindingId = effectiveBindingIdentity(initialReducers, 'ledger')

    const verifyDrv = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'wasi-cas-v1',
      fn: NANODA_VERIFIER_REF,
      inputs: [
        { name: 'cert', ref: certRef },
        { name: 'src', ref: srcTree.ref },
      ],
      params: {
        entryPath: 'ledger.ts',
        exportName: 'ledger',
        contractHash: extracted.contractHash,
        buildEngineRef: BUILD_ENGINE_REF,
        bindingIdentity: bindingId,
        theorems: ['Ledger.noOverdraft'],
      },
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1_000_000 },
      verifiable: true,
    })

    const sandbox = new QuickJsSandbox()
    const evalRes = await evaluateDerivation({
      drvRefOrHash: verifyDrv.ref,
      cas,
      sandbox,
      wasiRunners: { [NANODA_VERIFIER_REF]: createLeanCertDerivationRunner() },
    })
    sandbox.dispose()

    const claim = await signClaim({
      kind: 'verify',
      drvRef: verifyDrv.ref,
      outputRef: evalRes.outputRef,
      runtime: 'nanoda-lean4/v1',
    }, prover.identity.publicKey, prover.identity.privateKey)

    const allNodes = await cas.collectSubgraph([pkg.hash, buildDrv.hash, verifyDrv.hash, evalRes.outputHash])
    const session = await createApplicationSession({
      device: admin,
      genesis: created.genesisBytes,
      casNodes: [...created.casNodes, ...allNodes],
    })
    closes.push(() => session.close())

    // Attach verification ref to ledger binding, then seal with constitutional governance: 'sealed'!
    const attach = await submitAndOutcome(session, [{
      topic: '$reducers',
      input: {
        topics: {
          ledger: {
            module: pkg.ref,
            export: 'ledger',
            closedImports: true,
            derivation: buildDrv.ref,
            verifications: { 'lean-no-overdraft': { drvRef: verifyDrv.ref, outputRef: evalRes.outputRef } },
          },
        },
      },
    }])
    expect(attach.outcome).toBe('accepted')

    const sealOk = await submitAndOutcome(session, [{
      topic: '$seals',
      input: {
        action: 'sealSpec',
        topic: 'ledger',
        specId: 'lean-no-overdraft',
        kind: 'lean-cert',
        specRef: certRef,
        engineRef: NANODA_VERIFIER_REF,
        buildEngineRef: BUILD_ENGINE_REF,
        obligations: ['Ledger.noOverdraft'],
        requireVerifiable: true,
        governance: 'sealed',
        onRefuted: 'freeze',
        verifierKeys: [prover.identity.publicKey],
        threshold: 1,
        attestations: [claim as unknown as JsonValue],
      },
    }])
    expect(sealOk.outcome).toBe('accepted')

    // Trying to change `export` to a different symbol while reusing the same module & proof MUST reject!
    const badExport = await submitAndOutcome(session, [{
      topic: '$reducers',
      input: {
        topics: {
          ledger: {
            module: pkg.ref,
            export: 'default',
            closedImports: true,
            derivation: buildDrv.ref,
            verifications: { 'lean-no-overdraft': { drvRef: verifyDrv.ref, outputRef: evalRes.outputRef } },
          },
        },
        attestations: [claim as unknown as JsonValue],
      },
    }])
    expect(badExport.outcome).toBe('rejected')
    expect(badExport.rejectionCode).toBe('seal:spec_binding_mismatch')
  })

  it('createWasiCasRunner supports static precompiled WebAssembly.Module injection (workerd) and enforces maxMemoryBytes', async () => {
    // Minimal valid WASI module exporting 1 page (64 KiB) memory and `_start` calling `proc_exit(0)`.
    // Wait: we test memory limit enforcement before `_start` runs!
    const minimalWasm = new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      // type section: () -> ()
      0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
      // function section: 1 func of type 0
      0x03, 0x02, 0x01, 0x00,
      // memory section: min 2 pages (128 KiB)
      0x05, 0x03, 0x01, 0x00, 0x02,
      // export section: "memory" (mem 0) and "_start" (func 0)
      0x07, 0x13, 0x02,
      0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
      0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x00,
      // code section: empty body
      0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
    ])
    const precompiled = await WebAssembly.compile(minimalWasm)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const wasmHash = await cas.put(minimalWasm, [], 'public')
    const drv = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'wasi-cas-v1',
      fn: `cas:sha256-${wasmHash}`,
      inputs: [],
      params: {},
      limits: { maxMemoryBytes: 64 * 1024, maxFuel: 1000 }, // 64 KiB < 128 KiB exported memory!
      verifiable: true,
    })

    const runner = createWasiCasRunner({ precompiledModules: { [wasmHash]: precompiled } })
    const sandbox = new QuickJsSandbox()
    try {
      await expect(evaluateDerivation({
        drvRefOrHash: drv.ref,
        cas,
        sandbox,
        wasiRunners: { [`cas:sha256-${wasmHash}`]: runner },
      })).rejects.toThrow(/WASI_MEMORY_LIMIT_EXCEEDED/u)
    } finally {
      sandbox.dispose()
    }
  })
})

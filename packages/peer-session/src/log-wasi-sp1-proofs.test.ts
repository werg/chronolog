import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { importSigningPrivateKey } from '@chronolog/protocol'
import {
  adoptWasiProcessProof, computeMerkleRamRoot4KiB, createSp1ProverClient, DerivationClaimIndex, DerivationTable,
  parseWasiProcessChainJournal, parseWasiSp1CompileJournal, proveQuantumChainViaClient,
  putWasiProcessBatchProof, putWasiProcessChainProof, putWasiProcessProof, putWasiSp1CompileProof,
  QuickJsSandbox, runWasiProcessForProof, signWasiSp1VkAttestation, verifyWasiProcessChainProof,
  wasiProcessBatchProofClaimNote, wasiProcessChainProofClaimNote, wasiProcessProofClaimNote,
  wasiSp1CompileProofClaimNote, wasiSp1VkClaimNote, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
  WASI_SP1_AGGREGATOR_VK, WASI_SP1_BASE_HOST_REF, WASI_SP1_COMPILER_VK, WASI_SP1_QUANTUM_VK,
  type WasiProcessSp1Build,
} from '@chronolog/materializer'
import { DeriveKeyMemo } from '../../materializer/src/derive-bridge.js'
import { scenarioStore, type Case } from '../../materializer/src/wasi-process-proof-fixture.js'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, putPackageDag } from '@chronolog/records'
import { entryBy } from '../../kernel/src/entry.fixture.js'
import { written } from './entries.fixture.js'
import { createLogIdentity } from './log-session-identity.js'
import { createLog, LogService, LogSession } from './log-session.js'

const FIXTURES = new URL('../../../proofs/wasi/fixtures/', import.meta.url)
const CASES = JSON.parse(readFileSync(new URL('cases.json', FIXTURES), 'utf8')) as Case[]
const COMPILER_ID = 'chronolog-wasm-compiler/0.1.0+rv64im-sp1-v6.10.0'

const NOTES_REDUCER = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({
      fn: ctx.config.derive.descriptors[0],
      inputs: tx.payload.inputs,
      context: tx.payload.context,
    });
    if (out.rejected) return { ok: false, code: out.rejected };
    return { ok: true, state: { count: (state?.count ?? 0) + 1, out } };
  },
  query(state) { return state; },
};
`

function readSp1Fixture(name: string) {
  const dir = new URL(`proofs-sp1/${name}/`, FIXTURES)
  return {
    receipt: new Uint8Array(readFileSync(new URL('receipt.bin', dir))),
    vkHex: bytesToHex(new Uint8Array(readFileSync(new URL('vk.bin', dir)))),
    journal: readFileSync(new URL('journal.json', dir), 'utf8'),
  }
}

describe('DerivationClaimIndex automatic SP1 VK attestation & batch proof ingestion for LogSession', () => {
  it('ingests on-log VK attestation + single/batch proof notes and resolves claims-only DerivationTable with zero manual trustedJetImages', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const authority = createLogIdentity()
    const authorityKey = await importSigningPrivateKey(authority.signingSeed)

    const items = await Promise.all((['notes', 'pipeline', 'call-fork'] as const).map(async name => {
      const c = CASES.find(x => x.name === name)!
      const st = await scenarioStore(c.scenario, cas)
      const run = await runWasiProcessForProof({
        cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', queryTopic: st.queryTopic,
      })
      const fx = readSp1Fixture(name)
      const sp1: WasiProcessSp1Build = {
        format: 'chronolog-wasi-sp1-build/v1',
        modules: [...new Set([run.statement.module, ...run.invocation.executables.map(e => e.module)])].sort(),
        maxMemoryBytes: run.statement.maxMemoryBytes,
        compiler: COMPILER_ID,
        baseHost: WASI_SP1_BASE_HOST_REF,
        vkHash: fx.vkHex,
      }
      const req = { fn: st.fn, inputs: st.inputs, context: st.context }
      const drvHash = new DeriveKeyMemo().keys(req, {
        profile: st.descriptor.profile, maxFuel: st.descriptor.maxFuel, maxMemoryBytes: st.descriptor.maxMemoryBytes,
      }).drvHash
      const vkClaim = await signWasiSp1VkAttestation(sp1, authority.publicKeyHex, authorityKey)
      return { name, st, run, fx, sp1, req, drvHash, vkClaim }
    }))

    // 1. Build a single proof (for notes) and a 3-in-1 recursive batch proof (for notes + pipeline + call-fork).
    const singleProof = await putWasiProcessProof(cas, {
      profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: items[0]!.fx.vkHex, sp1: items[0]!.sp1,
      receipt: items[0]!.fx.receipt, journal: items[0]!.fx.journal,
      executables: items[0]!.run.invocation.executables, output: items[0]!.run.output, reads: items[0]!.run.observed,
    })
    const batchFx = readSp1Fixture('batch-3')
    const batchProof = await putWasiProcessBatchProof(cas, {
      receipt: batchFx.receipt, batchJournal: batchFx.journal, aggregatorVk: WASI_SP1_AGGREGATOR_VK,
      entries: items.map(i => ({
        engine: 'aot' as const, image: i.fx.vkHex, journal: i.fx.journal,
        executables: i.run.invocation.executables, output: i.run.output, reads: i.run.observed, sp1: i.sp1,
      })),
    })

    // 2. Author signed log entries carrying the VK attestations and the batch proof note — exactly as LogSession.ingestClaims sees them.
    const vkEntry = entryBy(authority.signingSeed, 1000, {
      notes: items.map(i => wasiSp1VkClaimNote(i.vkClaim)),
    })

    const batchEntry = entryBy(authority.signingSeed, 1001, {
      notes: [
        wasiProcessBatchProofClaimNote(items.map(i => i.drvHash), batchProof),
        wasiProcessProofClaimNote(items[0]!.drvHash, singleProof),
      ],
    })

    const index = new DerivationClaimIndex()
    index.ingest(vkEntry, 'public')
    index.ingest(batchEntry, 'public')

    expect(index.vkAttestations('public')).toHaveLength(3)
    expect(index.vkAttestations('public', ({ signerHex, factId }) => signerHex === authority.id && factId === vkEntry.id)).toHaveLength(3)
    expect(index.vkAttestations('public', ({ signerHex }) => signerHex !== authority.id)).toHaveLength(0)
    expect(index.vkAttestations('public', ({ factId }) => factId !== vkEntry.id)).toHaveLength(0)
    expect(index.proofs(items[0]!.drvHash, 'public')).toHaveLength(2) // batch + single
    expect(index.proofs(items[1]!.drvHash, 'public')).toHaveLength(1) // batch
    expect(index.proofs(items[2]!.drvHash, 'public')).toHaveLength(1) // batch
    // Proof notes must not pollute ordinary execution claim lists!
    expect(index.claims(items[0]!.drvHash, 'public')).toHaveLength(0)

    // 3. DerivationTable wired exactly like LogSession.deriveHost settles all 3 derivations in claims-only mode!
    const table = new DerivationTable({
      cas,
      partition: 'public',
      sandbox: { invoke: () => Promise.reject(new Error('should not execute')) },
      allowed: new Set(items.map(i => i.st.fn)),
      policy: { mode: 'claims-only', trustedSigners: new Set([authority.id]), threshold: 1 },
      proofs: drvHash => index.proofs(drvHash, 'public'),
      vkAttestations: () => index.vkAttestations('public'),
    })
    for (const item of items) {
      await table.resolve(item.req)
      const ans = table.known(item.req)
      expect(ans?.basis).toBe('proven')
      expect(ans?.output).toEqual(item.run.output)
    }
  }, 120_000)

  it('cold LogSession adopts SP1 Mode B proof over LogService with empty CAS and rejects untrusted VK signers', async () => {
    const sandbox = new QuickJsSandbox()
    try {
      const notesCase = CASES.find(x => x.name === 'notes')!
      const writerStore = new MemoryBytesStore()
      const writerCas = new ContentAddressedStore({ store: writerStore })
      const st = await scenarioStore(notesCase.scenario, writerCas)
      const run = await runWasiProcessForProof({
        cas: writerCas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', queryTopic: st.queryTopic,
      })
      const fx = readSp1Fixture('notes')
      const sp1: WasiProcessSp1Build = {
        format: 'chronolog-wasi-sp1-build/v1',
        modules: [...new Set([run.statement.module, ...run.invocation.executables.map(e => e.module)])].sort(),
        maxMemoryBytes: run.statement.maxMemoryBytes,
        compiler: COMPILER_ID,
        baseHost: WASI_SP1_BASE_HOST_REF,
        vkHash: fx.vkHex,
      }
      const req = { fn: st.fn, inputs: st.inputs, context: st.context }
      const drvHash = new DeriveKeyMemo().keys(req, {
        profile: st.descriptor.profile, maxFuel: st.descriptor.maxFuel, maxMemoryBytes: st.descriptor.maxMemoryBytes,
      }).drvHash
      const proof = await putWasiProcessProof(writerCas, {
        profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: fx.vkHex, sp1,
        receipt: fx.receipt, journal: fx.journal,
        executables: run.invocation.executables, output: run.output, reads: run.observed,
      })
      const reducerPkg = await putPackageDag(writerCas, {
        name: 'test/notes-sp1-reducer', version: '1.0.0', runtime: 'esm-quickjs',
        files: { 'index.mjs': NOTES_REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'],
      }, 'public')

      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const owner = createLogIdentity()
      const ownerKey = await importSigningPrivateKey(owner.signingSeed)
      const vkClaim = await signWasiSp1VkAttestation(sp1, owner.publicKeyHex, ownerKey)

      const genesis = await createLog(host, {
        creator: owner, creatorAccountId: 'owner',
        domains: [{ domain: 'os', isDefaultDomain: true, topics: ['process'] }],
      })
      const writer = new LogSession({
        logId: genesis.logId, identity: owner, host, domains: genesis.domains,
        modules: { cas: writerCas, sandbox },
      })
      await writer.bootFromHost()
      expect((await writer.bindTopic({
        domain: 'os', topic: 'process', module: reducerPkg.ref, imports: {},
        config: { derive: { descriptors: [st.fn] } },
      })).ok).toBe(true)

      // Publish descriptor (+ wasm), reducer, drive tree, and all SP1 proof blob DAGs to LogService.
      const driveRoot = (st.context.drive as { readonly treeRoot: string }).treeRoot
      await writer.publishContent([
        parseCasRef(st.fn),
        parseCasRef(reducerPkg.ref),
        parseCasRef(driveRoot),
        parseCasRef(proof.proof.receiptRef),
        parseCasRef(proof.proof.journalRef),
        parseCasRef(proof.outputRef!),
        parseCasRef(proof.readsRef!),
      ])

      // Author the command WITHOUT ordinary execution claims (`attest: false`) so cold readers MUST prove it.
      const authored = await writer.authorCommand({
        domain: 'os', topic: 'process', command: 'run',
        input: { inputs: st.inputs, context: st.context },
        attest: false,
      })
      expect(authored.provisionalOutcome?.status).toBe('accepted')
      await writer.syncWithHost()
      const expected = await writer.query('os', 'process', null)
      expect(expected).toEqual({ count: 1, out: run.output })

      // Publish on-log SP1 VK attestation + SP1 Mode B proof claim notes signed by owner.
      const proofEntry = written(owner, {
        logId: genesis.logId, domain: 'os', at: writer.nextAuthorTime('os'),
        commands: [],
        notes: [
          wasiSp1VkClaimNote(vkClaim),
          wasiProcessProofClaimNote(drvHash, proof),
        ],
      })
      expect(await host.submitEntries(genesis.logId, { domain: 'os', items: [proofEntry] })).toMatchObject([{ ok: true }])

      // Cold reader with a completely separate, EMPTY MemoryBytesStore + ContentAddressedStore
      // and ZERO manual `trustedJetImages`.
      const coldStore = new MemoryBytesStore()
      const coldCas = new ContentAddressedStore({ store: coldStore })
      const reader = new LogSession({
        logId: genesis.logId, identity: createLogIdentity(), host, domains: genesis.domains,
        modules: {
          cas: coldCas,
          sandbox,
          derive: { policy: { mode: 'claims-only', trustedSigners: new Set([owner.id]), threshold: 1 } },
        },
      })
      await reader.bootFromHost()
      expect(reader.interruptedFolds.size).toBe(0)
      expect(await reader.query('os', 'process', null)).toEqual(expected)
      expect(reader.attestation({ domain: 'os' })).toMatchObject({ proven: 1, executed: 0, claimed: 0 })
      expect(reader.costs().instantiations).toBe(0)

      // Untrusted signer's VK attestation MUST be rejected by a cold reader — both under an explicit
      // trustedSigners allowlist AND under `trustedSigners: '*'` (live LogSession authority gating).
      const untrusted = createLogIdentity()
      const untrustedKey = await importSigningPrivateKey(untrusted.signingSeed)
      const untrustedVkClaim = await signWasiSp1VkAttestation(sp1, untrusted.publicKeyHex, untrustedKey)

      const untrustedGenesis = await createLog(host, {
        creator: owner, creatorAccountId: 'owner',
        domains: [{ domain: 'os', isDefaultDomain: true, topics: ['process'] }],
      })
      const untrustedWriter = new LogSession({
        logId: untrustedGenesis.logId, identity: owner, host, domains: untrustedGenesis.domains,
        modules: { cas: writerCas, sandbox },
      })
      await untrustedWriter.bootFromHost()
      expect((await untrustedWriter.bindTopic({
        domain: 'os', topic: 'process', module: reducerPkg.ref, imports: {},
        config: { derive: { descriptors: [st.fn] } },
      })).ok).toBe(true)
      await untrustedWriter.publishContent([
        parseCasRef(st.fn),
        parseCasRef(reducerPkg.ref),
        parseCasRef(driveRoot),
        parseCasRef(proof.proof.receiptRef),
        parseCasRef(proof.proof.journalRef),
        parseCasRef(proof.outputRef!),
        parseCasRef(proof.readsRef!),
      ])
      await untrustedWriter.authorCommand({
        domain: 'os', topic: 'process', command: 'run',
        input: { inputs: st.inputs, context: st.context },
        attest: false,
      })
      await untrustedWriter.syncWithHost()
      // Even when wrapped in an owner-authored entry, the inner VK claim signed by `untrusted` must be rejected.
      const untrustedProofEntry = written(owner, {
        logId: untrustedGenesis.logId, domain: 'os', at: untrustedWriter.nextAuthorTime('os'),
        commands: [],
        notes: [
          wasiSp1VkClaimNote(untrustedVkClaim),
          wasiProcessProofClaimNote(drvHash, proof),
        ],
      })
      expect(await host.submitEntries(untrustedGenesis.logId, { domain: 'os', items: [untrustedProofEntry] })).toMatchObject([{ ok: true }])

      for (const trustedSigners of [new Set([owner.id]), '*' as const]) {
        const coldRejectReader = new LogSession({
          logId: untrustedGenesis.logId, identity: createLogIdentity(), host, domains: untrustedGenesis.domains,
          modules: {
            cas: new ContentAddressedStore({ store: new MemoryBytesStore() }),
            sandbox,
            derive: { policy: { mode: 'claims-only', trustedSigners, threshold: 1 } },
          },
        })
        await coldRejectReader.bootFromHost()
        expect(coldRejectReader.interruptedFolds.size).toBe(1)
        expect(coldRejectReader.interruptedFolds.get('os')?.message).toContain('DERIVATION_AWAITING_ATTESTATION')
        expect(await coldRejectReader.query('os', 'process', null)).toBeNull()
        expect(coldRejectReader.attestation({ domain: 'os' }).proven).toBe(0)
        await coldRejectReader.close()
      }

      await untrustedWriter.close()
      await reader.close()
      await writer.close()
    } finally {
      sandbox.dispose()
    }
  }, 120_000)

  it('auto-ingests on-log compile-proof/v1 and chain-proof/v1 notes and adopts notes via cold-CAS compile-proof without trustedJetImages', async () => {
    const sandbox = new QuickJsSandbox()
    try {
      const notesCase = CASES.find(x => x.name === 'notes')!
      const writerCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const st = await scenarioStore(notesCase.scenario, writerCas)
      const run = await runWasiProcessForProof({
        cas: writerCas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', queryTopic: st.queryTopic,
      })
      const fx = readSp1Fixture('notes')
      const compileFx = readSp1Fixture('compile-notes')
      const compileStmt = parseWasiSp1CompileJournal(compileFx.journal)
      const compileCert = await putWasiSp1CompileProof(writerCas, {
        receipt: compileFx.receipt, journal: compileFx.journal, compilerVk: WASI_SP1_COMPILER_VK,
      })
      const chainFx = readSp1Fixture('chain-3')
      const chainCert = await putWasiProcessChainProof(writerCas, {
        receipt: chainFx.receipt, chainJournal: chainFx.journal, aggregatorVk: WASI_SP1_AGGREGATOR_VK,
      })
      const sp1: WasiProcessSp1Build = {
        format: 'chronolog-wasi-sp1-build/v1',
        modules: [...new Set([run.statement.module, ...run.invocation.executables.map(e => e.module)])].sort(),
        maxMemoryBytes: run.statement.maxMemoryBytes,
        compiler: COMPILER_ID,
        baseHost: WASI_SP1_BASE_HOST_REF,
        vkHash: fx.vkHex,
        stampedElfSha256: compileStmt.stampedElfSha256,
      }
      const req = { fn: st.fn, inputs: st.inputs, context: st.context }
      const drvHash = new DeriveKeyMemo().keys(req, {
        profile: st.descriptor.profile, maxFuel: st.descriptor.maxFuel, maxMemoryBytes: st.descriptor.maxMemoryBytes,
      }).drvHash
      const proof = await putWasiProcessProof(writerCas, {
        profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: fx.vkHex, sp1,
        receipt: fx.receipt, journal: fx.journal,
        executables: run.invocation.executables, output: run.output, reads: run.observed,
      })

      // 1. Verify DerivationClaimIndex ingests compile-proof/v1 and chain-proof/v1 without polluting claims/proofs.
      const authority = createLogIdentity()
      const authorityKey = await importSigningPrivateKey(authority.signingSeed)
      const chainDrvHash = 'c'.repeat(64)
      const noteEntry = entryBy(authority.signingSeed, 2000, {
        notes: [
          wasiSp1CompileProofClaimNote(compileCert, compileStmt.stampedElfSha256),
          wasiProcessChainProofClaimNote(chainCert, chainDrvHash),
        ],
      })
      const idx = new DerivationClaimIndex()
      idx.ingest(noteEntry, 'public')
      expect(idx.compileProofs('public')).toEqual([compileCert])
      expect(idx.chainProofs(chainDrvHash, 'public')).toEqual([chainCert])
      expect(idx.claims(compileStmt.stampedElfSha256, 'public')).toHaveLength(0)
      expect(idx.claims(chainDrvHash, 'public')).toHaveLength(0)
      expect(idx.proofs(chainDrvHash, 'public')).toHaveLength(0)

      // 2. Verify automatic stampedElfSha256 -> vkHash binding derived from an authority-signed VK attestation + compile proof
      //    (distinct compiler metadata so isTrustedSp1Build cannot short-circuit; must verify WasiSp1CompileProof!).
      const vkBindingBuild: WasiProcessSp1Build = {
        ...sp1,
        compiler: 'vk-binding-only',
      }
      const vkBindingClaim = await signWasiSp1VkAttestation(vkBindingBuild, authority.publicKeyHex, authorityKey)
      const adoptedViaVkBinding = await adoptWasiProcessProof(writerCas, 'public', st.descriptor, st.inputs, proof, {
        compileProofs: [compileCert],
        vkAttestations: [vkBindingClaim],
        trustedVkSigners: new Set([authority.id]),
      })
      expect(adoptedViaVkBinding.output).toEqual(run.output)
      // Untrusted VK binding signer must still be rejected.
      await expect(adoptWasiProcessProof(writerCas, 'public', st.descriptor, st.inputs, proof, {
        compileProofs: [compileCert],
        vkAttestations: [vkBindingClaim],
        trustedVkSigners: new Set(['0'.repeat(64)]),
      })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')

      // 3. End-to-end 2-LogSession + LogService test: cold claims-only reader adopts `notes` purely via
      //    on-log `compile-notes` + `trustedVkBindings` (zero `trustedJetImages`, zero manual `compileProofs`).
      const reducerPkg = await putPackageDag(writerCas, {
        name: 'test/notes-sp1-compile-reducer', version: '1.0.0', runtime: 'esm-quickjs',
        files: { 'index.mjs': NOTES_REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'],
      }, 'public')
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const owner = createLogIdentity()
      const genesis = await createLog(host, {
        creator: owner, creatorAccountId: 'owner',
        domains: [{ domain: 'os', isDefaultDomain: true, topics: ['process'] }],
      })
      const writer = new LogSession({
        logId: genesis.logId, identity: owner, host, domains: genesis.domains,
        modules: { cas: writerCas, sandbox },
      })
      await writer.bootFromHost()
      expect((await writer.bindTopic({
        domain: 'os', topic: 'process', module: reducerPkg.ref, imports: {},
        config: { derive: { descriptors: [st.fn] } },
      })).ok).toBe(true)

      const driveRoot = (st.context.drive as { readonly treeRoot: string }).treeRoot
      await writer.publishContent([
        parseCasRef(st.fn),
        parseCasRef(reducerPkg.ref),
        parseCasRef(driveRoot),
        parseCasRef(proof.proof.receiptRef),
        parseCasRef(proof.proof.journalRef),
        parseCasRef(proof.outputRef!),
        parseCasRef(proof.readsRef!),
        parseCasRef(compileCert.receiptRef),
        parseCasRef(compileCert.journalRef),
      ])
      await writer.authorCommand({
        domain: 'os', topic: 'process', command: 'run',
        input: { inputs: st.inputs, context: st.context },
        attest: false,
      })
      await writer.syncWithHost()
      const expected = await writer.query('os', 'process', null)
      expect(expected).toEqual({ count: 1, out: run.output })

      const proofEntry = written(owner, {
        logId: genesis.logId, domain: 'os', at: writer.nextAuthorTime('os'),
        commands: [],
        notes: [
          wasiSp1CompileProofClaimNote(compileCert, compileStmt.stampedElfSha256),
          wasiProcessProofClaimNote(drvHash, proof),
        ],
      })
      expect(await host.submitEntries(genesis.logId, { domain: 'os', items: [proofEntry] })).toMatchObject([{ ok: true }])

      const reader = new LogSession({
        logId: genesis.logId, identity: createLogIdentity(), host, domains: genesis.domains,
        modules: {
          cas: new ContentAddressedStore({ store: new MemoryBytesStore() }),
          sandbox,
          derive: {
            policy: { mode: 'claims-only', trustedSigners: new Set([owner.id]), threshold: 1 },
            processProofs: {
              trustedVkBindings: new Map([[compileStmt.stampedElfSha256, fx.vkHex]]),
            },
          },
        },
      })
      await reader.bootFromHost()
      expect(reader.interruptedFolds.size).toBe(0)
      expect(await reader.query('os', 'process', null)).toEqual(expected)
      expect(reader.attestation({ domain: 'os' })).toMatchObject({ proven: 1, executed: 0, claimed: 0 })
      expect(reader.costs().instantiations).toBe(0)

      await reader.close()
      await writer.close()
    } finally {
      sandbox.dispose()
    }
  }, 120_000)

  it('computeMerkleRamRoot4KiB matches chain-3 startRamRoot and proveQuantumChainViaClient drives step -> chain -> CAS', async () => {
    const chainFx = readSp1Fixture('chain-3')
    const chainStmt = parseWasiProcessChainJournal(chainFx.journal)

    // `wat/float.wasm` declares 1 Wasm memory page (64 KiB) with `(data (i32.const 32) "0123456789abcdef")`.
    const floatInitRam = new Uint8Array(65_536)
    floatInitRam.set(utf8('0123456789abcdef'), 32)
    expect(computeMerkleRamRoot4KiB(floatInitRam)).toBe(chainStmt.startRamRoot)

    // Empty and 1-page zero RAM hash identically; mutating any byte changes the root.
    expect(computeMerkleRamRoot4KiB(new Uint8Array(0))).toBe(computeMerkleRamRoot4KiB(new Uint8Array(4096)))
    const flipped = floatInitRam.slice()
    flipped[50_000] = 1
    expect(computeMerkleRamRoot4KiB(flipped)).not.toBe(chainStmt.startRamRoot)

    // Drive proveQuantumChainViaClient through 3 steps into a verified WasiProcessChainProof.
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const seenSteps: number[] = []
    const seenPrevRam: (string | undefined)[] = []
    const seenPrevCkpts: (string | undefined)[] = []
    const seenStdin: (string | undefined)[] = []
    // Type-check compatibility with Sp1ProverClient directly.
    const _typeCheck: Parameters<typeof proveQuantumChainViaClient>[0] = createSp1ProverClient('http://127.0.0.1:1')
    expect(_typeCheck).toBeDefined()
    const res = await proveQuantumChainViaClient({
      proveQuantumStep: async stepIn => {
        seenSteps.push(stepIn.stepIndex)
        seenPrevRam.push(stepIn.prevRamBase64)
        seenPrevCkpts.push(stepIn.prevCheckpointBase64)
        seenStdin.push(stepIn.stdinBase64)
        return {
          receipt: new Uint8Array([stepIn.stepIndex, 1, 2, 3]),
          vkFullHex: 'aa'.repeat(4),
          journal: `{"step":${stepIn.stepIndex}}`,
          nextRamBase64: `ram-${stepIn.stepIndex}`,
          nextCheckpointBase64: `ckpt-${stepIn.stepIndex}`,
          halted: stepIn.stepIndex === 2,
        }
      },
      proveChain: async items => {
        expect(items).toHaveLength(3)
        expect(items.map(i => i.receiptHex)).toEqual(['00010203', '01010203', '02010203'])
        return {
          aggregatorVk: WASI_SP1_AGGREGATOR_VK,
          journal: chainFx.journal,
          receipt: chainFx.receipt,
        }
      },
    }, cas, {
      module: new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]),
      maxMemoryBytes: 16 * 1024 * 1024,
      maxStepFuel: 500,
      maxSteps: 10,
      stdinChunks: [utf8('a'), utf8('b')],
    })
    expect(res.steps).toBe(3)
    expect(res.halted).toBe(true)
    expect(seenSteps).toEqual([0, 1, 2])
    expect(seenPrevRam).toEqual([undefined, 'ram-0', 'ram-1'])
    expect(seenPrevCkpts).toEqual([undefined, 'ckpt-0', 'ckpt-1'])
    expect(seenStdin).toEqual(['YQ==', 'Yg==', undefined])
    const verified = await verifyWasiProcessChainProof(cas, res.certificate, {
      trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      expect: { startRamRoot: chainStmt.startRamRoot, endRamRoot: chainStmt.endRamRoot },
    })
    expect(verified).toEqual(chainStmt)
  }, 120_000)

  it('runWasiProcessForProof refuses cas_get/cas_put under posix/v1 and captures admittedCas when allowSp1HostImports is true', async () => {
    // Minimal Wasm module importing `chronolog_proc.cas_get(i32,i32,i32,i32)->i32` and calling it
    // on the 64-byte hex hash placed at memory offset 0 via stdin/data, reading into offset 128.
    // Built with raw Wasm binary encoding (zero external dependencies):
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const leafHash = await cas.put(utf8('hello-admitted-leaf'), [], 'public')
    const rootHash = await cas.put(utf8('hello-admitted-root'), [leafHash], 'public')
    const hashAscii = utf8(rootHash) // 64 bytes
    const encU32 = (n: number): number[] => {
      const out: number[] = []
      let v = n >>> 0
      do { let b = v & 0x7f; v >>>= 7; if (v !== 0) b |= 0x80; out.push(b) } while (v !== 0)
      return out
    }
    const sec = (id: number, body: number[]): number[] => [id, ...encU32(body.length), ...body]
    const str = (s: string): number[] => { const b = [...utf8(s)]; return [...encU32(b.length), ...b] }
    // Type 0: (i32, i32, i32, i32) -> i32; Type 1: () -> ()
    const typeSec = sec(1, [2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0])
    const importSec = sec(2, [1, ...str('chronolog_proc'), ...str('cas_get'), 0x00, 0])
    const funcSec = sec(3, [1, 1])
    const memSec = sec(5, [1, 0x00, 1])
    const exportSec = sec(7, [2, ...str('memory'), 0x02, 0, ...str('_start'), 0x00, 1])
    // _start: drop(cas_get(0, 64, 128, 256))
    const codeBody = [0, 0x41, 0, 0x41, 0x40, 0x41, 0x80, 0x01, 0x41, 0x80, 0x02, 0x10, 0, 0x1a, 0x0b]
    const codeSec = sec(10, [1, ...encU32(codeBody.length), ...codeBody])
    const dataSeg = [0, 0x41, 0, 0x0b, ...encU32(hashAscii.length), ...hashAscii]
    const dataSec = sec(11, [1, ...dataSeg])
    const wasm = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...importSec, ...funcSec, ...memSec, ...exportSec, ...codeSec, ...dataSec])

    const program = casRef((await putBlobDag(cas, wasm, 'public')).hash)
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 1_000_000, maxMemoryBytes: 1024 * 1024 }
    const inputs = { args: ['cas-test', casRef(rootHash)], cwd: '/mnt', timeMs: 0, intentId: '0'.repeat(64) }

    // Default posix/v1 MUST refuse chronolog_proc.cas_get
    await expect(runWasiProcessForProof({ cas, descriptor, inputs, context: {}, partition: 'public' }))
      .rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronolog_proc.cas_get')

    // With allowSp1HostImports: true, succeeds and captures rootHash + transitive leafHash in run.input.admittedCas
    const run = await runWasiProcessForProof({ cas, descriptor, inputs, context: {}, partition: 'public', allowSp1HostImports: true })
    expect(run.output).toMatchObject({ exitCode: 0 })
    expect(run.input.admittedCas).toBeDefined()
    const hashes = new Set(run.input.admittedCas!.map(n => n.hash))
    expect(hashes.has(rootHash)).toBe(true)
    expect(hashes.has(leafHash)).toBe(true)
    const rootNode = run.input.admittedCas!.find(n => n.hash === rootHash)!
    expect(rootNode.links).toEqual([leafHash])
  })

  it('opt-in modules.derive.sp1Prover forwards prover errors cleanly and cancels in-flight requests on close()', async () => {
    const sandbox = new QuickJsSandbox()
    try {
      const notesCase = CASES.find(x => x.name === 'notes')!
      const writerCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const st = await scenarioStore(notesCase.scenario, writerCas)
      const reducerPkg = await putPackageDag(writerCas, {
        name: 'test/notes-sp1-err-reducer', version: '1.0.0', runtime: 'esm-quickjs',
        files: { 'index.mjs': NOTES_REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'],
      }, 'public')

      let proveCalls = 0
      let mode: 'error' | 'hang' = 'error'
      const hang: { release?: () => void } = {}
      const server = createServer((httpReq, httpRes) => {
        const chunks: Buffer[] = []
        httpReq.on('data', chunk => chunks.push(chunk as Buffer))
        httpReq.on('end', () => {
          if (httpReq.method === 'POST' && httpReq.url === '/prove') {
            proveCalls++
            if (mode === 'error') {
              httpRes.statusCode = 503
              httpRes.setHeader('content-type', 'application/json')
              httpRes.end(JSON.stringify({ error: 'prover busy' }))
              return
            }
            // Keep response open until aborted or released
            hang.release = () => { try { httpRes.end() } catch { /* ignore */ } }
            return
          }
          httpRes.statusCode = 404
          httpRes.end()
        })
      })
      await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
      try {
        const addr = server.address() as { port: number }
        const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
        const owner = createLogIdentity()
        const genesis = await createLog(host, {
          creator: owner, creatorAccountId: 'owner',
          domains: [{ domain: 'os', isDefaultDomain: true, topics: ['process'] }],
        })
        let resolveErr!: (e: unknown) => void
        const errPromise = new Promise<unknown>(resolve => { resolveErr = resolve })
        const writer = new LogSession({
          logId: genesis.logId, identity: owner, host, domains: genesis.domains,
          modules: {
            cas: writerCas,
            sandbox,
            derive: {
              policy: { mode: 'execute' },
              sp1Prover: {
                url: `http://127.0.0.1:${addr.port}`,
                onError: e => resolveErr(e),
              },
            },
          },
        })
        await writer.bootFromHost()
        expect((await writer.bindTopic({
          domain: 'os', topic: 'process', module: reducerPkg.ref, imports: {},
          config: { derive: { descriptors: [st.fn] } },
        })).ok).toBe(true)
        const driveRoot = (st.context.drive as { readonly treeRoot: string }).treeRoot
        await writer.publishContent([parseCasRef(st.fn), parseCasRef(reducerPkg.ref), parseCasRef(driveRoot)])

        await writer.authorCommand({
          domain: 'os', topic: 'process', command: 'run',
          input: { inputs: st.inputs, context: st.context },
          attest: false,
        })
        const err = await errPromise
        expect(err).toBeInstanceOf(Error)
        expect((err as Error).message).toContain('SP1_PROVER_HTTP_503')
        expect(proveCalls).toBe(1)
        await writer.close()

        // Now verify close() aborts an in-flight prover HTTP request cleanly without firing onError.
        mode = 'hang'
        const closeErrors: unknown[] = []
        const writer2 = new LogSession({
          logId: genesis.logId, identity: owner, host, domains: genesis.domains,
          modules: {
            cas: writerCas,
            sandbox,
            derive: {
              policy: { mode: 'execute' },
              sp1Prover: {
                url: `http://127.0.0.1:${addr.port}`,
                onError: e => closeErrors.push(e),
              },
            },
          },
        })
        await writer2.bootFromHost()
        await writer2.authorCommand({
          domain: 'os', topic: 'process', command: 'run',
          input: { inputs: st.inputs, context: st.context },
          attest: false,
        })
        // Wait briefly for /prove request to hit the mock server, then close() immediately.
        for (let i = 0; i < 40 && proveCalls < 2; i++) await new Promise(r => setTimeout(r, 25))
        await writer2.close()
        expect(closeErrors).toEqual([])
      } finally {
        hang.release?.()
        await new Promise<void>(resolve => server.close(() => resolve()))
      }
    } finally {
      sandbox.dispose()
    }
  }, 30_000)

  it('opt-in modules.derive.sp1Prover proves executed derivations in the background and lets a cold claims-only reader adopt them', async () => {
    const sandbox = new QuickJsSandbox()
    try {
      const notesCase = CASES.find(x => x.name === 'notes')!
      const writerCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const st = await scenarioStore(notesCase.scenario, writerCas)
      const run = await runWasiProcessForProof({
        cas: writerCas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', queryTopic: st.queryTopic,
      })
      const fx = readSp1Fixture('notes')
      const sp1: WasiProcessSp1Build = {
        format: 'chronolog-wasi-sp1-build/v1',
        modules: [...new Set([run.statement.module, ...run.invocation.executables.map(e => e.module)])].sort(),
        maxMemoryBytes: run.statement.maxMemoryBytes,
        compiler: COMPILER_ID,
        baseHost: WASI_SP1_BASE_HOST_REF,
        vkHash: fx.vkHex,
      }
      const req = { fn: st.fn, inputs: st.inputs, context: st.context }
      const drvHash = new DeriveKeyMemo().keys(req, {
        profile: st.descriptor.profile, maxFuel: st.descriptor.maxFuel, maxMemoryBytes: st.descriptor.maxMemoryBytes,
      }).drvHash

      let proveCalls = 0
      const seenAuth: string[] = []
      const server = createServer((httpReq, httpRes) => {
        const chunks: Buffer[] = []
        httpReq.on('data', chunk => chunks.push(chunk as Buffer))
        httpReq.on('end', () => {
          httpRes.setHeader('content-type', 'application/json')
          if (httpReq.method === 'POST' && httpReq.url === '/prove') {
            seenAuth.push(httpReq.headers.authorization ?? '')
            if (httpReq.headers.authorization !== 'Bearer prover-secret') {
              httpRes.statusCode = 401
              httpRes.end(JSON.stringify({ error: 'unauthorized' }))
              return
            }
            proveCalls++
            httpRes.end(JSON.stringify({
              proof: { profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: fx.vkHex, compressed: true, sp1 },
              vkHex: fx.vkHex,
              journal: fx.journal,
              receiptHex: bytesToHex(fx.receipt),
            }))
            return
          }
          httpRes.statusCode = 404
          httpRes.end(JSON.stringify({ error: 'not found' }))
        })
      })
      await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
      try {
        const addr = server.address() as { port: number }
        const reducerPkg = await putPackageDag(writerCas, {
          name: 'test/notes-sp1-bg-reducer', version: '1.0.0', runtime: 'esm-quickjs',
          files: { 'index.mjs': NOTES_REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'],
        }, 'public')
        const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
        const owner = createLogIdentity()
        const genesis = await createLog(host, {
          creator: owner, creatorAccountId: 'owner',
          domains: [{ domain: 'os', isDefaultDomain: true, topics: ['process'] }],
        })

        const errors: unknown[] = []
        let resolveProved!: (info: { readonly domain: string; readonly drvHash: string; readonly vkHash: string }) => void
        let rejectProved!: (err: unknown) => void
        const provedPromise = new Promise<{ readonly domain: string; readonly drvHash: string; readonly vkHash: string }>((resolve, reject) => {
          resolveProved = resolve
          rejectProved = reject
        })

        const writer = new LogSession({
          logId: genesis.logId, identity: owner, host, domains: genesis.domains,
          modules: {
            cas: writerCas,
            sandbox,
            derive: {
              policy: { mode: 'execute' },
              sp1Prover: {
                url: `http://127.0.0.1:${addr.port}`,
                bearerToken: 'prover-secret',
                onProved: info => resolveProved(info),
                onError: err => { errors.push(err); rejectProved(err) },
              },
            },
          },
        })
        await writer.bootFromHost()
        expect((await writer.bindTopic({
          domain: 'os', topic: 'process', module: reducerPkg.ref, imports: {},
          config: { derive: { descriptors: [st.fn] } },
        })).ok).toBe(true)

        const driveRoot = (st.context.drive as { readonly treeRoot: string }).treeRoot
        await writer.publishContent([
          parseCasRef(st.fn),
          parseCasRef(reducerPkg.ref),
          parseCasRef(driveRoot),
        ])

        const authored = await writer.authorCommand({
          domain: 'os', topic: 'process', command: 'run',
          input: { inputs: st.inputs, context: st.context },
          attest: false,
        })
        expect(authored.provisionalOutcome?.status).toBe('accepted')
        await writer.syncWithHost()
        const expected = await writer.query('os', 'process', null)
        expect(expected).toEqual({ count: 1, out: run.output })

        // Background prover automatically proves and publishes wasiProcessProofClaimNote + wasiSp1VkClaimNote.
        const provedInfo = await provedPromise
        expect(errors).toEqual([])
        expect(provedInfo).toEqual({ domain: 'os', drvHash, vkHash: fx.vkHex })
        expect(proveCalls).toBe(1)
        expect(seenAuth).toEqual(['Bearer prover-secret'])

        // Cold claims-only reader boots from LogService and adopts the background-published SP1 proof!
        const reader = new LogSession({
          logId: genesis.logId, identity: createLogIdentity(), host, domains: genesis.domains,
          modules: {
            cas: new ContentAddressedStore({ store: new MemoryBytesStore() }),
            sandbox,
            derive: { policy: { mode: 'claims-only', trustedSigners: new Set([owner.id]), threshold: 1 } },
          },
        })
        await reader.bootFromHost()
        expect(reader.interruptedFolds.size).toBe(0)
        expect(await reader.query('os', 'process', null)).toEqual(expected)
        expect(reader.attestation({ domain: 'os' })).toMatchObject({ proven: 1, executed: 0, claimed: 0 })
        expect(reader.costs().instantiations).toBe(0)

        await reader.close()
        await writer.close()
      } finally {
        await new Promise<void>(resolve => server.close(() => resolve()))
      }
    } finally {
      sandbox.dispose()
    }
  }, 120_000)
})

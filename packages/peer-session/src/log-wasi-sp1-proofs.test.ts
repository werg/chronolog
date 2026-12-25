import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { importSigningPrivateKey } from '@chronolog/protocol'
import {
  DerivationClaimIndex, DerivationTable, QuickJsSandbox, putWasiProcessBatchProof, putWasiProcessProof,
  runWasiProcessForProof, signWasiSp1VkAttestation, wasiProcessBatchProofClaimNote,
  wasiProcessProofClaimNote, wasiSp1VkClaimNote, WASI_SP1_AGGREGATOR_VK, WASI_SP1_BASE_HOST_REF,
  type WasiProcessSp1Build,
} from '@chronolog/materializer'
import { DeriveKeyMemo } from '../../materializer/src/derive-bridge.js'
import { scenarioStore, type Case } from '../../materializer/src/wasi-process-proof-fixture.js'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, putPackageDag } from '@chronolog/records'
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
})

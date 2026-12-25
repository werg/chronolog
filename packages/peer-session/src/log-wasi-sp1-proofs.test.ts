import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { importSigningPrivateKey } from '@chronolog/protocol'
import {
  DerivationClaimIndex, DerivationTable, putWasiProcessBatchProof, putWasiProcessProof,
  runWasiProcessForProof, signWasiSp1VkAttestation, wasiProcessBatchProofClaimNote,
  wasiProcessProofClaimNote, wasiSp1VkClaimNote, WASI_SP1_AGGREGATOR_VK, WASI_SP1_BASE_HOST_REF,
  type WasiProcessSp1Build,
} from '@chronolog/materializer'
import { DeriveKeyMemo } from '../../materializer/src/derive-bridge.js'
import { scenarioStore, type Case } from '../../materializer/src/wasi-process-proof-fixture.js'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { entryBy } from '../../kernel/src/entry.fixture.js'
import { createLogIdentity } from './log-session-identity.js'

const FIXTURES = new URL('../../../proofs/wasi/fixtures/', import.meta.url)
const CASES = JSON.parse(readFileSync(new URL('cases.json', FIXTURES), 'utf8')) as Case[]
const COMPILER_ID = 'chronolog-wasm-compiler/0.1.0+rv64im-sp1-v6.10.0'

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
})

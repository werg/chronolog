import { beforeAll, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { assertCanonicalCbor, bytesToHex, DEFAULT_DECODE_LIMITS, utf8 } from '@chronolog/canonical'
import {
  canonicalInterpretationBytes, cborToJson, decodeSignedOperation, DEFAULT_RUNTIME_MANIFEST,
  effectiveGenesisHash, encodeLogGenesis, encodeSignedOperation, generateSigningKeyPair, genesisLogId, signBranchOrigin, signOperationCore,
  protocolInterpretationValue, topicRevisionId, verifyDecisionCertificate, verifySignedOperation, type JsonValue, type LogGenesis, type OperationCore,
  type SignedOperation, type TopicRevision,
} from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag, readBlobDag } from '@chronolog/records'
import { createSqliteCasDriver } from '../../sqlite-cas/src/driver.js'
import { TopicKernel } from '@chronolog/materializer'
import { PreparedInterpretation, prepareInterpretationProposal, preparePublishedInterpretationProposal, restorePreparedInterpretation, type PrepareInterpretationResult } from '../../materializer/src/interpretation-host.js'
import { decodeMaterializedCache, encodeMaterializedCache } from '../../materializer/src/materialized-cache.js'
import { branchStateHash } from '../../materializer/src/branch-bootstrap.js'
import { putReplayHistory } from '../../materializer/src/history.js'
import { RevisionFrontierStore } from '../../materializer/src/revision-adoption.js'
import { ProtocolInterpretationHost } from '../../materializer/src/protocol-interpretation-host.js'
import { certificate, configuration, testSigningKeys } from '../../../test/interpretation-fixtures.js'
import { createLogGenesis } from '../../peer-session/src/genesis.js'
import { createAuthorityObservation } from '../../materializer/src/observation-authority-verifier.js'
import { putObservationCertificate } from '../../materializer/src/observations.js'
import { STD_INTERPRETATION_SOURCE } from '../../materializer/src/std/interpretation.js'

let signer: Awaited<ReturnType<typeof generateSigningKeyPair>>
beforeAll(async () => { signer = await generateSigningKeyPair() })
const ref = (number: number) => number.toString(16).padStart(64, '0')
const appSource = `export default {
  reduce(state, tx) { return { ok: true, state: [...(state || []), tx.payload.value] }; },
  query(state, query, ctx) { return { state, views: ctx.views }; }
};`

async function fixture(options: { interpreter?: string; store?: MemoryBytesStore; admission?: boolean; privateGroup?: string; maxOpsPerEpoch?: number; application?: string; initialValue?: JsonValue; sqlite?: boolean } = {}) {
  const store = options.store ?? new MemoryBytesStore(), publicCas = new ContentAddressedStore({ store })
  const app = await publicCas.put(utf8(options.application ?? appSource), [], 'public')
  const program = await publicCas.put(utf8(options.interpreter ?? STD_INTERPRETATION_SOURCE), [], 'public')
  const admission = options.admission ? await publicCas.put(utf8(`export default {
    authorizeLogTarget() { return { ok: true }; }, authorize() { return { ok: true }; }
  }`), [], 'public') : null
  const genesis: LogGenesis = {
    version: 1, privateLog: options.privateGroup !== undefined,
    interpretation: { module: `cas:sha256-${program}`, export: options.interpreter === undefined ? 'chronological' : 'default' },
    initialTopics: { $reducers: { runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue,
      imports: { app: `cas:sha256-${app}`, ...(admission === null ? {} : { admission: `cas:sha256-${admission}` }) },
      topics: { values: { module: 'app', ...(options.privateGroup === undefined || options.privateGroup === 'default' ? {} : { group: options.privateGroup }) }, ...(admission === null ? {} : { $admission: { module: 'admission' } }) },
    }, values: options.initialValue === undefined ? [] : options.initialValue, ...(options.privateGroup === undefined ? {} : { $keys: { groups: { [options.privateGroup]: { policy: { maxOpsPerEpoch: options.maxOpsPerEpoch ?? 100 } } } } }) },
    limits: { maxFuel: 2_000_000, maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 16 },
    salt: new Uint8Array(16).fill(93),
  }
  const logId = bytesToHex(genesisLogId(genesis)), cas = new ContentAddressedStore({ store, scope: logId })
  const kernel = { genesis, cas, ...(options.sqlite ? { sqliteDriver: await createSqliteCasDriver() } : {}) }
  const operation = (index: number, extra: JsonValue = null, target = genesisLogId(genesis)): Promise<SignedOperation> => {
    const core: OperationCore = { version: 1, logId: target, author: signer.publicKeyBytes,
      operationId: `request-${index}`, authorTimestampMs: BigInt(index), nonce: new Uint8Array(16).fill(index),
      visibility: options.privateGroup === undefined ? 'public' : 'encrypted',
      ...(options.privateGroup === undefined ? {} : { encryptionContext: { group: options.privateGroup, epoch: 0 } }), updates: [{ topic: 'values', input: { value: index, extra } }] }
    return signOperationCore(core, signer.privateKey)
  }
  const frontier = new RevisionFrontierStore(store, { logId, topic: 'application' })
  return { store, cas, publicCas, app, program, genesis, logId, kernel, operation, frontier }
}
function prepared(result: PrepareInterpretationResult): PreparedInterpretation {
  expect(result.kind, JSON.stringify(result)).toBe('prepared')
  if (result.kind !== 'prepared') throw new Error(JSON.stringify(result))
  return result.candidate
}
async function install(f: Awaited<ReturnType<typeof fixture>>, facts: readonly SignedOperation[]) {
  const candidate = prepared(await PreparedInterpretation.prepare({ kernel: f.kernel, facts }))
  const adoption = await candidate.adopt({ frontier: f.frontier, expectedFrontier: null })
  expect(adoption.kind, JSON.stringify(adoption)).toBe('advanced')
  const head = (await f.frontier.read())!
  expect(head.continuation).toMatch(/^[a-f0-9]{64}$/u)
  return { candidate, head, root: head.continuation! }
}
interface Manifest {
  format: string
  revision: TopicRevision
  genesis: string
  cache: string
  facts: { id: string; blob: string }[]
  replay: { environment: Record<string, JsonValue>; observationRefs: string[] | null }
}
interface Root { format: string; manifest: string; dependencies: string }
const decode = <T>(bytes: Uint8Array): T => cborToJson(assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)) as T
async function retained(cas: ContentAddressedStore, rootHash: string) {
  const root = decode<Root>((await cas.get(rootHash))!.bytes)
  const manifest = decode<Manifest>((await readBlobDag(cas, root.manifest))!)
  return { root, manifest }
}
async function changedManifest(cas: ContentAddressedStore, rootHash: string,
  change: (manifest: Manifest) => Promise<readonly string[]> | readonly string[], omitDependencies = false) {
  const { root, manifest } = await retained(cas, rootHash), added = await change(manifest)
  const blob = await putBlobDag(cas, canonicalInterpretationBytes(manifest), 'private')
  const dependencies = await cas.put(utf8('adversarial-continuation'), [...(omitDependencies ? [] : [root.dependencies]), ...added], 'private')
  return cas.put(canonicalInterpretationBytes({ ...root, manifest: blob.hash, dependencies }), [blob.hash, dependencies], 'private')
}

class LostAcknowledgmentStore extends MemoryBytesStore {
  armed = false
  override async conditionalBatch(...args: Parameters<MemoryBytesStore['conditionalBatch']>): Promise<boolean> {
    const result = await super.conditionalBatch(...args)
    if (result && this.armed && args[0].key.startsWith('chronolog-revisions:') && args[0].key.endsWith(':head')) {
      this.armed = false
      throw new Error('test:lost-acknowledgment')
    }
    return result
  }
}
class RacingStore extends MemoryBytesStore {
  #arrived = 0
  #release!: () => void
  readonly #barrier = new Promise<void>(resolve => { this.#release = resolve })
  override async conditionalBatch(...args: Parameters<MemoryBytesStore['conditionalBatch']>): Promise<boolean> {
    if (args[0].key.startsWith('chronolog-revisions:') && args[0].key.endsWith(':head') && args[0].expected === null) {
      if (++this.#arrived === 2) this.#release()
      await this.#barrier
    }
    return super.conditionalBatch(...args)
  }
}

describe('authenticated interpretation preparation and continuation', () => {
  it('prepares in isolation, refuses serialized evidence, adopts durably, and replays after GC', async () => {
    const f = await fixture(), facts = await Promise.all([f.operation(2), f.operation(1)])
    const before = await f.store.entries()
    const candidate = prepared(await PreparedInterpretation.prepare({ kernel: f.kernel, facts }))
    try {
      expect(await f.store.entries()).toEqual(before)
      expect(await candidate.query('values')).toEqual({ state: [1, 2], views: {} })
      const verified = await candidate.verify()
      expect(verified.kind).toBe('verified')
      if (verified.kind !== 'verified') return
      expect((await candidate.adopt({ frontier: f.frontier, expectedFrontier: null, accepted: structuredClone(verified.accepted) })).kind).toBe('invalid')
      expect(await f.frontier.read()).toBeNull()
      expect((await candidate.verify({ ...candidate.revision, completeState: ref(91) })).kind).toBe('invalid')
      expect((await candidate.adopt({ frontier: f.frontier, expectedFrontier: null, accepted: verified.accepted })).kind).toBe('advanced')
      const head = (await f.frontier.read())!, expected = candidate.revision
      candidate.dispose()
      await new ContentAddressedStore({ store: f.store }).collectGarbage([])
      const cas = new ContentAddressedStore({ store: f.store, scope: f.logId })
      const restored = prepared(await restorePreparedInterpretation({ kernel: { genesis: f.genesis, cas }, continuation: head.continuation!, expected }))
      try {
        expect(restored.revision).toEqual(expected)
        expect(await restored.query('values')).toEqual({ state: [1, 2], views: {} })
        expect((await restored.adopt({ frontier: f.frontier, expectedFrontier: head.acceptance })).kind).toBe('known')
      } finally { restored.dispose() }
    } finally { candidate.dispose() }
  })

  it('keeps continuation metadata and authenticated plaintext inside the exact private scope', async () => {
    const f = await fixture(), installed = await install(f, [await f.operation(1)])
    try {
      const { root, manifest } = await retained(f.cas, installed.root)
      const foreign = new ContentAddressedStore({ store: f.store, scope: ref(999) })
      for (const hash of [installed.root, root.manifest, manifest.cache, manifest.genesis, manifest.facts[0]!.blob]) {
        expect(await f.cas.getRaw(hash, 'public')).toBeNull()
        expect(await foreign.getRaw(hash)).toBeNull()
        expect(await f.cas.getRaw(hash, 'private')).not.toBeNull()
      }
      expect(await PreparedInterpretation.prepare({ kernel: { ...f.kernel, cas: foreign }, facts: [] }))
        .toEqual({ kind: 'invalid', reason: 'storage-scope' })
    } finally { installed.candidate.dispose() }
  })

  it('snapshots every signed fact and replay input before asynchronous authentication', async () => {
    const f = await fixture(), fact = await f.operation(7), originalLog = f.logId
    const environment = { views: { label: 'captured' } }
    const facts = [fact]
    const preparing = PreparedInterpretation.prepare({ kernel: { ...f.kernel, interpretationEnvironment: environment }, facts })
    fact.coreBytes.fill(0); fact.signature.fill(0); f.genesis.salt.fill(1); environment.views.label = 'changed'; facts.length = 0
    const candidate = prepared(await preparing)
    try {
      expect(candidate.revision.logId).toBe(originalLog)
      expect(await candidate.query('values')).toEqual({ state: [7], views: { label: 'captured' } })
    } finally { candidate.dispose() }
  })

  it('authenticates foreign originals and delegates target authority to the pinned admission program', async () => {
    for (const admission of [false, true]) {
      const f = await fixture({ admission }), foreign = await f.operation(5, null, new Uint8Array(32).fill(44))
      const candidate = prepared(await PreparedInterpretation.prepare({ kernel: f.kernel, facts: [foreign] }))
      const kernel = new TopicKernel(f.kernel)
      try {
        const result = await kernel.materialize([{ ...await verifySignedOperation(foreign), verified: true }])
        expect(result.outcomes[0]?.outcome).toBe(admission ? 'accepted' : 'rejected')
        if (!admission) expect(result.outcomes[0]?.rejectionCode).toBe('log_target_mismatch')
        expect(await candidate.query('values')).toEqual({ state: admission ? [5] : [], views: {} })
        expect(candidate.revision).toEqual(kernel.revision().computation)
        expect((await candidate.adopt({ frontier: f.frontier, expectedFrontier: null })).kind).toBe('advanced')
        const head = (await f.frontier.read())!
        const reopened = prepared(await restorePreparedInterpretation({ kernel: f.kernel, continuation: head.continuation!, expected: candidate.revision }))
        reopened.dispose()
      } finally { kernel.dispose(); candidate.dispose() }
    }
  })

  it('retains the complete original cut and replay environment when only a subset executes', async () => {
    const f = await fixture({ interpreter: `export default { derive(input) {
      return { commands: input.facts.filter(fact => input.views.includeAll || !fact.updates[0].input.extra?.skip).sort((a,b) => Number(a.authorTimestampMs)-Number(b.authorTimestampMs)).map(fact => fact.id), context: { label: input.views.label } };
    } };` })
    const skippedResource = await f.cas.put(utf8('unselected signed dependency'), [], 'private')
    const proposalResource = await f.cas.put(utf8('future proposal dependency'), [], 'private')
    const unusedViewResource = await f.cas.put(utf8('unselected original view'), [], 'private')
    const facts = await Promise.all([f.operation(1), f.operation(2, { skip: true, resource: `cas:sha256-${skippedResource}` })])
    const candidate = prepared(await PreparedInterpretation.prepare({ kernel: { ...f.kernel, interpretationEnvironment: {
      views: { label: 'retained', unused: `cas:sha256-${unusedViewResource}` }, proposalContext: { resource: `cas:sha256-${proposalResource}` },
    } }, facts }))
    try {
      expect(candidate.interpretation.input.facts).toHaveLength(2)
      expect(candidate.interpretation.plan.commands).toHaveLength(1)
      expect((await candidate.adopt({ frontier: f.frontier, expectedFrontier: null })).kind).toBe('advanced')
      const head = (await f.frontier.read())!, expected = candidate.revision
      candidate.dispose()
      await new ContentAddressedStore({ store: f.store }).collectGarbage([])
      const cas = new ContentAddressedStore({ store: f.store, scope: f.logId })
      for (const hash of [skippedResource, proposalResource, unusedViewResource]) expect(await cas.get(hash)).not.toBeNull()
      const reopened = prepared(await restorePreparedInterpretation({ kernel: { genesis: f.genesis, cas }, continuation: head.continuation!, expected }))
      try {
        expect(reopened.interpretation.input.facts).toHaveLength(2)
        expect(await reopened.query('values')).toEqual({ state: [1], views: { label: 'retained' } })
        const next = await f.operation(3), environment = { views: { label: 'next', includeAll: true } }
        const extended = prepared(await reopened.extend({ facts: [next], interpretationEnvironment: environment }))
        const fresh = prepared(await PreparedInterpretation.prepare({ kernel: { genesis: f.genesis, cas, interpretationEnvironment: environment }, facts: [...facts, next] }))
        try {
          expect(extended.revision).toEqual(fresh.revision)
          expect(await extended.query('values')).toEqual({ state: [1, 2, 3], views: { label: 'next' } })
          expect((await extended.adopt({ frontier: f.frontier, expectedFrontier: head.acceptance })).kind).toBe('advanced')
        } finally { extended.dispose(); fresh.dispose() }
      } finally { reopened.dispose() }
    } finally { candidate.dispose() }
  })

  it('replays signed named-group epoch limits after GC and extension', async () => {
    const group = ref(700), f = await fixture({ privateGroup: group, maxOpsPerEpoch: 1 })
    const first = await f.operation(1), { candidate, head, root } = await install(f, [first])
    const expected = candidate.revision
    candidate.dispose()
    await new ContentAddressedStore({ store: f.store }).collectGarbage([])
    const cas = new ContentAddressedStore({ store: f.store, scope: f.logId })
    const restored = prepared(await restorePreparedInterpretation({ kernel: { genesis: f.genesis, cas }, continuation: root, expected }))
    try {
      expect(await restored.query('values')).toEqual({ state: [1], views: {} })
      const second = await f.operation(2)
      const extended = prepared(await restored.extend({ facts: [second] }))
      const fresh = prepared(await PreparedInterpretation.prepare({ kernel: { genesis: f.genesis, cas }, facts: [first, second] }))
      try {
        expect(extended.revision).toEqual(fresh.revision)
        expect(await extended.query('values')).toEqual({ state: [1], views: {} })
        expect(extended.interpretation.input.facts).toHaveLength(2)
        expect((await extended.adopt({ frontier: f.frontier, expectedFrontier: head.acceptance })).kind).toBe('advanced')
      } finally { extended.dispose(); fresh.dispose() }
    } finally { restored.dispose() }
  })

  it('preserves authenticated private branch seeds without asking restart callers to resupply them', async () => {
    const f = await fixture({ privateGroup: 'default' })
    const resource = await f.publicCas.put(utf8('original branch attachment'), [], 'public')
    const bootstrap = await f.publicCas.put(utf8('encrypted origin descriptor'), [], 'public')
    const historyRef = await putReplayHistory(f.publicCas, [], 'public')
    const derivation = await f.publicCas.put(utf8('origin derivation descriptor'), [], 'public')
    const output = await f.publicCas.put(utf8('origin output descriptor'), [], 'public')
    const sourceDerivation = { drvRef: `cas:sha256-${derivation}`, outputRef: `cas:sha256-${output}`, runtime: 'chronolog/replay/v1' }
    const seed = { values: [41, { resource: `cas:sha256-${resource}` }] }
    const base: LogGenesis = { ...f.genesis, salt: new Uint8Array(16).fill(54), initialTopics: { ...f.genesis.initialTopics,
      $branches: { bootstrap: { default: { ref: `cas:sha256-${bootstrap}`, stateHash: branchStateHash(seed), keyCommitment: ref(55) } },
        origin: { mode: 'open', sourceCheckpoint: { derivation: sourceDerivation, historyRef } } },
    } }
    const origin = await signBranchOrigin({ version: 1, parentLogId: genesisLogId(f.genesis), author: signer.publicKeyBytes,
      authorTimestampMs: 1n, nonce: new Uint8Array(16).fill(2), genesisHash: effectiveGenesisHash(base),
      sourceHistoryRef: historyRef, sourceDerivation,
    }, signer.privateKey)
    const genesis: LogGenesis = { ...base, branch: { rootLogId: genesisLogId(f.genesis), origins: [origin] } }
    const logId = bytesToHex(genesisLogId(genesis)), cas = new ContentAddressedStore({ store: f.store, scope: logId })
    const branchInitialState = { topics: seed, executionState: {} }
    const sign = (index: number) => signOperationCore({ version: 1, logId: genesisLogId(genesis), author: signer.publicKeyBytes,
      operationId: `branch-${index}`, authorTimestampMs: BigInt(index), nonce: new Uint8Array(16).fill(index),
      visibility: 'encrypted', encryptionContext: { group: 'default', epoch: 0 }, updates: [{ topic: 'values', input: { value: index } }],
    }, signer.privateKey)
    const first = await sign(1), candidate = prepared(await PreparedInterpretation.prepare({ kernel: { genesis, cas, branchInitialState }, facts: [first] }))
    const frontier = new RevisionFrontierStore(f.store, { logId, topic: 'application' })
    try {
      expect((await candidate.adopt({ frontier, expectedFrontier: null })).kind).toBe('advanced')
      const head = (await frontier.read())!, expected = candidate.revision
      candidate.dispose()
      await new ContentAddressedStore({ store: f.store }).collectGarbage([])
      const coldCas = new ContentAddressedStore({ store: f.store, scope: logId })
      const restored = prepared(await restorePreparedInterpretation({ kernel: { genesis, cas: coldCas }, continuation: head.continuation!, expected }))
      try {
        expect(await restored.query('values')).toEqual({ state: [...seed.values, 1], views: {} })
        const next = await sign(2), continued = prepared(await restored.extend({ facts: [next] }))
        const replay = prepared(await PreparedInterpretation.prepare({ kernel: { genesis, cas: coldCas, branchInitialState }, facts: [first, next] }))
        try { expect(continued.revision).toEqual(replay.revision) }
        finally { continued.dispose(); replay.dispose() }
      } finally { restored.dispose() }
      const forged = await PreparedInterpretation.prepare({ kernel: { genesis, cas: coldCas,
        branchInitialState: { topics: { values: [999] }, executionState: {} } }, facts: [first] })
      expect(forged.kind).toBe('invalid')
    } finally { candidate.dispose() }
  })

  it('retains explicit SQLite page references when the application state is itself a database root', async () => {
    const f = await fixture({ initialValue: null, sqlite: true, application: `import { openDb } from 'chronolog:sqlite';
      export default {
        reduce(state, tx) {
          const db = openDb(state);
          try { db.exec('CREATE TABLE IF NOT EXISTS items (value INTEGER NOT NULL)');
            db.exec('INSERT INTO items (value) VALUES (?)', [tx.payload.value]);
            return { ok: true, state: db.commit() };
          } finally { db.close(); }
        },
        query(state) { const db = openDb(state);
          try { return { root: state, rows: db.query('SELECT value FROM items ORDER BY value').rows }; }
          finally { db.close(); }
        }
      };` })
    const first = await f.operation(1), { candidate, head, root } = await install(f, [first])
    const expected = candidate.revision
    try {
      const value = await candidate.query('values') as { root: string; rows: JsonValue }
      expect(value.root).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
      expect(value.rows).toEqual([[1]])
      candidate.dispose()
      await new ContentAddressedStore({ store: f.store }).collectGarbage([])
      const cas = new ContentAddressedStore({ store: f.store, scope: f.logId })
      const restored = prepared(await restorePreparedInterpretation({ kernel: { ...f.kernel, cas }, continuation: root, expected }))
      try {
        expect(await restored.query('values')).toEqual(value)
        const next = await f.operation(2), continued = prepared(await restored.extend({ facts: [next] }))
        try {
          expect(await continued.query('values')).toMatchObject({ rows: [[1], [2]] })
          expect((await continued.adopt({ frontier: f.frontier, expectedFrontier: head.acceptance })).kind).toBe('advanced')
        } finally { continued.dispose() }
      } finally { restored.dispose() }
    } finally { candidate.dispose() }
  })

  it('exports immutable non-authoritative proposals and reconstructs them through the production verifier', async () => {
    const f = await fixture(), facts = await Promise.all([f.operation(2), f.operation(1)])
    const original = prepared(await PreparedInterpretation.prepare({ kernel: f.kernel, facts }))
    try {
      const proposal = original.exportProposal(), before = await f.store.entries()
      expect(Object.isFrozen(proposal)).toBe(true)
      expect(Object.isFrozen(proposal.replay.environment)).toBe(true)
      const receiver = prepared(await prepareInterpretationProposal({ kernel: f.kernel, proposal: structuredClone(proposal) }))
      try {
        expect(receiver.revision).toEqual(original.revision)
        expect(await receiver.query('values')).toEqual({ state: [1, 2], views: {} })
        expect(await f.frontier.read()).toBeNull()
        expect(await f.store.entries()).toEqual(before)
      } finally { receiver.dispose() }
      const publication = await original.publishProposal()
      expect(publication.kind).toBe('published')
      if (publication.kind !== 'published') throw new Error(publication.kind)
      expect(await f.frontier.read()).toBeNull()
      expect(await f.cas.getRaw(publication.root, 'public')).toBeNull()
      await new ContentAddressedStore({ store: f.store }).collectGarbage([])
      const coldCas = new ContentAddressedStore({ store: f.store, scope: f.logId })
      const published = prepared(await preparePublishedInterpretationProposal({ kernel: { ...f.kernel, cas: coldCas }, root: publication.root }))
      try {
        expect(published.exportProposal()).toEqual(proposal)
        expect(published.revision).toEqual(original.revision)
        expect(await f.frontier.read()).toBeNull()
      } finally { published.dispose() }
      const physical = decode<{ format: string; proposal: string; continuation: string }>((await f.cas.get(publication.root))!.bytes)
      const mismatched = await putBlobDag(f.cas, canonicalInterpretationBytes({ ...proposal,
        replay: { ...proposal.replay, environment: { views: { altered: true } } } }), 'private')
      const mixedRoot = await f.cas.put(canonicalInterpretationBytes({ ...physical, proposal: mismatched.hash }), [mismatched.hash, physical.continuation], 'private')
      expect(await preparePublishedInterpretationProposal({ kernel: f.kernel, root: mixedRoot }))
        .toEqual({ kind: 'invalid', reason: 'proposal-continuation-mismatch' })
      expect(await prepareInterpretationProposal({ kernel: f.kernel,
        proposal: { ...proposal, revision: { ...proposal.revision, completeState: ref(666) } } }))
        .toEqual({ kind: 'invalid', reason: 'proposal-replay-mismatch' })
      expect(await prepareInterpretationProposal({ kernel: f.kernel,
        proposal: { ...proposal, facts: [...proposal.facts, proposal.facts[0]!] } }))
        .toEqual({ kind: 'invalid', reason: 'proposal-fact-order' })
      const fakeReceipt = { ...proposal, verified: true }
      expect(await prepareInterpretationProposal({ kernel: f.kernel, proposal: fakeReceipt }))
        .toEqual({ kind: 'invalid', reason: 'proposal-format' })
      const corrupt = decodeSignedOperation(Uint8Array.from(Buffer.from(proposal.facts[0]!, 'hex')))
      corrupt.signature[0] = corrupt.signature[0]! ^ 1
      expect(await prepareInterpretationProposal({ kernel: f.kernel,
        proposal: { ...proposal, facts: [bytesToHex(encodeSignedOperation(corrupt)), ...proposal.facts.slice(1)] } }))
        .toEqual({ kind: 'invalid', reason: 'invalid-signed-input' })
      expect((await prepareInterpretationProposal({ kernel: f.kernel, proposal, budget: { maxNodes: 10, maxBytes: 512 } })).kind).toBe('unsupported')
    } finally { original.dispose() }
  })

  it('suspends valid observation evidence beyond the receiver replay capacity', async () => {
    const f = await fixture(), facts = [await f.operation(1)]
    const publicKey = bytesToHex(signer.publicKeyBytes)
    const { genesis, casNodes } = await createLogGenesis({ creator: { publicKey }, privateLog: false,
      limits: { maxMemoryBytes: 64 * 1024 * 1024 },
      authority: { format: 'chronolog-authority/v1', controllers: [publicKey], threshold: 1 } })
    await f.cas.putManyVerified(casNodes)
    const certificate = await createAuthorityObservation({ cas: f.cas, genesis, operations: [],
      query: { kind: 'grant', generation: ref(800) }, fuelBudget: 2_000_000 })
    const observation = await putObservationCertificate(f.cas, certificate)
    expect(await PreparedInterpretation.prepare({ kernel: f.kernel, facts, observationRefs: [observation] }))
      .toEqual({ kind: 'unsupported', reason: 'observation-replay-capability' })
    expect(await f.frontier.read()).toBeNull()
  })

  it('accepts only independently verified observation references, including on restart', async () => {
    const f = await fixture(), facts = [await f.operation(1)]
    const forgedKernel = { ...f.kernel, observationContext: { refs: [], digest: ref(800), values: { forged: { status: 'verified', result: true } } } }
    expect(await PreparedInterpretation.prepare({ kernel: forgedKernel, facts }))
      .toEqual({ kind: 'invalid', reason: 'observation-references-required' })
    const publicKey = bytesToHex(signer.publicKeyBytes)
    const { genesis, casNodes } = await createLogGenesis({ creator: { publicKey }, privateLog: false, limits: { maxFuel: 200000, maxMemoryBytes: 32 * 1024 * 1024 },
      authority: { format: 'chronolog-authority/v1', controllers: [publicKey], threshold: 1 } })
    await f.cas.putManyVerified(casNodes)
    const certificate = await createAuthorityObservation({ cas: f.cas, genesis, operations: [],
      query: { kind: 'controllers' }, fuelBudget: 2_000_000 })
    const observation = await putObservationCertificate(f.cas, certificate)
    const beforeEvidenceReplay = await f.store.entries()
    const candidate = prepared(await PreparedInterpretation.prepare({ kernel: f.kernel, facts, observationRefs: [observation] }))
    const afterEvidenceReplay = await f.store.entries()
    const changedEvidenceKeys = afterEvidenceReplay.filter(entry => JSON.stringify(entry) !== JSON.stringify(beforeEvidenceReplay.find(before => before.key === entry.key))).map(entry => entry.key)
    expect(afterEvidenceReplay, JSON.stringify(changedEvidenceKeys)).toEqual(beforeEvidenceReplay)
    try {
      expect((await candidate.adopt({ frontier: f.frontier, expectedFrontier: null })).kind).toBe('advanced')
      const head = (await f.frontier.read())!, expected = candidate.revision
      candidate.dispose()
      await new ContentAddressedStore({ store: f.store }).collectGarbage([])
      const cas = new ContentAddressedStore({ store: f.store, scope: f.logId })
      const restored = prepared(await restorePreparedInterpretation({ kernel: { genesis: f.genesis, cas }, continuation: head.continuation!, expected }))
      restored.dispose()
      const forged = await putObservationCertificate(cas, { ...certificate, result: { present: true, value: true } })
      const failure = await PreparedInterpretation.prepare({ kernel: { genesis: f.genesis, cas }, facts, observationRefs: [forged] })
      expect(failure.kind).toBe('invalid')
      expect(await PreparedInterpretation.prepare({ kernel: { genesis: f.genesis, cas }, facts, observationRefs: [`cas:sha256-${ref(901)}`] }))
        .toEqual({ kind: 'missing', requirements: [`cas/${ref(901)}`] })
    } finally { candidate.dispose() }
  })

  it('reports unsupported private custom interpretation as a capability limit', async () => {
    const f = await fixture({ privateGroup: ref(800), interpreter: 'export default { derive(input) { return { commands: [], context: {} }; } };' })
    expect(await PreparedInterpretation.prepare({ kernel: f.kernel, facts: [await f.operation(1)] }))
      .toEqual({ kind: 'unsupported', reason: 'private-program-requires-scoped-owner' })
  })

  it('rejects invalid signatures before execution and differentiates missing and exhausted inputs', async () => {
    const f = await fixture(), fact = await f.operation(1)
    const invalidFact = { coreBytes: new Uint8Array(fact.coreBytes), signature: new Uint8Array(fact.signature) }
    invalidFact.signature[0] = invalidFact.signature[0]! ^ 1
    expect(await PreparedInterpretation.prepare({ kernel: f.kernel, facts: [invalidFact] })).toEqual({ kind: 'invalid', reason: 'invalid-signed-input' })
    expect((await PreparedInterpretation.prepare({ kernel: f.kernel, facts: [fact], budget: { maxNodes: 10, maxBytes: 128 } })).kind).toBe('unsupported')
    expect(await PreparedInterpretation.prepare({ kernel: f.kernel, facts: [], budget: { maxNodes: -1, maxBytes: 1024 } }))
      .toEqual({ kind: 'invalid', reason: 'storage-budget' })
    const { candidate } = await install(f, [fact])
    try {
      expect(await restorePreparedInterpretation({ kernel: f.kernel, continuation: ref(909), expected: candidate.revision }))
        .toEqual({ kind: 'missing', requirements: [`cas/${ref(909)}`] })
    } finally { candidate.dispose() }
  })

  it('does not publish a candidate whose complete retained DAG exceeds the storage budget', async () => {
    const f = await fixture(), facts = [await f.operation(1)], before = await f.store.entries()
    const candidate = prepared(await PreparedInterpretation.prepare({ kernel: f.kernel, facts, budget: { maxNodes: 2, maxBytes: 1024 * 1024 } }))
    try {
      expect(await candidate.adopt({ frontier: f.frontier, expectedFrontier: null })).toEqual({ kind: 'unsupported', reason: 'storage-budget' })
      expect(await candidate.publishProposal()).toEqual({ kind: 'unsupported', reason: 'storage-budget' })
      expect(await f.frontier.read()).toBeNull()
      expect(await f.store.entries()).toEqual(before)
    } finally { candidate.dispose() }
  })

  it('rejects canonical but misbound genesis, cache, facts, and unlinked retained inputs', async () => {
    const f = await fixture(), { candidate, root } = await install(f, [await f.operation(1)])
    try {
      const restore = (continuation: string) => restorePreparedInterpretation({ kernel: f.kernel, continuation, expected: candidate.revision })
      const wrongId = await changedManifest(f.cas, root, manifest => { manifest.facts[0]!.id = ref(404); return [] })
      expect((await restore(wrongId)).kind).toBe('invalid')
      const duplicate = await changedManifest(f.cas, root, manifest => { manifest.facts.push(manifest.facts[0]!); return [] })
      expect((await restore(duplicate)).kind).toBe('invalid')
      const unlinked = await changedManifest(f.cas, root, () => [], true)
      expect(await restore(unlinked)).toEqual({ kind: 'invalid', reason: 'continuation-unlinked-input' })
      const wrongGenesis = await changedManifest(f.cas, root, async manifest => {
        const bytes = encodeLogGenesis({ ...f.genesis, salt: new Uint8Array(16).fill(11) })
        const blob = await putBlobDag(f.cas, bytes, 'private'); manifest.genesis = blob.hash; return [blob.hash]
      })
      expect(await restore(wrongGenesis)).toEqual({ kind: 'invalid', reason: 'continuation-genesis' })
      const wrongCache = await changedManifest(f.cas, root, async manifest => {
        const cache = decodeMaterializedCache((await readBlobDag(f.cas, manifest.cache))!)!
        const blob = await putBlobDag(f.cas, encodeMaterializedCache({ ...cache, topics: { ...cache.topics, values: ['forged'] } }), 'private')
        manifest.cache = blob.hash; return [blob.hash]
      })
      expect(await restore(wrongCache)).toEqual({ kind: 'invalid', reason: 'continuation-cache' })
      // Even if an untrusted cache erases its resource inventory, independently derived roots
      // must be linked by the continuation, not merely present elsewhere in the host store.
      const original = await retained(f.cas, root)
      const cache = decodeMaterializedCache((await readBlobDag(f.cas, original.manifest.cache))!)!
      const cacheBlob = await putBlobDag(f.cas, encodeMaterializedCache({ ...cache, retainedRoots: [] }), 'private')
      const manifestBlob = await putBlobDag(f.cas, canonicalInterpretationBytes({ ...original.manifest, cache: cacheBlob.hash }), 'private')
      const dependencies = await f.cas.put(utf8('omit-existing-program'), [original.manifest.genesis, cacheBlob.hash,
        ...original.manifest.facts.map(fact => fact.blob), ...candidate.resourceRoots.filter(hash => hash !== f.app)], 'private')
      const withoutProgram = await f.cas.put(canonicalInterpretationBytes({ ...original.root, manifest: manifestBlob.hash, dependencies }),
        [manifestBlob.hash, dependencies], 'private')
      expect(await restore(withoutProgram)).toEqual({ kind: 'invalid', reason: 'continuation-unlinked-input' })
      const wrongSignature = await changedManifest(f.cas, root, async manifest => {
        const fact = manifest.facts[0]!, operation = decodeSignedOperation((await readBlobDag(f.cas, fact.blob))!)
        operation.signature[0] = operation.signature[0]! ^ 1
        const blob = await putBlobDag(f.cas, encodeSignedOperation(operation), 'private'); fact.blob = blob.hash; return [blob.hash]
      })
      expect(await restore(wrongSignature)).toEqual({ kind: 'invalid', reason: 'continuation-fact-binding' })
      const jsonRoot = await f.cas.put(utf8(JSON.stringify({ format: 'chronolog-interpretation-continuation-root/v1' })), [], 'private')
      expect(await restore(jsonRoot)).toEqual({ kind: 'invalid', reason: 'continuation-encoding' })
      const missing = await changedManifest(f.cas, root, () => [ref(787)])
      expect(await restore(missing)).toEqual({ kind: 'missing', requirements: [`cas/${ref(787)}`] })
    } finally { candidate.dispose() }
  })

  it('preserves the winning continuation when identical prepared candidates race', async () => {
    const f = await fixture({ store: new RacingStore() }), facts = [await f.operation(1)]
    const candidates = await Promise.all([0, 1].map(async () => prepared(await PreparedInterpretation.prepare({ kernel: f.kernel, facts }))))
    try {
      const results = await Promise.all(candidates.map(candidate => candidate.adopt({ frontier: f.frontier, expectedFrontier: null })))
      expect(results.map(result => result.kind).sort()).toEqual(['advanced', 'stale'])
      const head = (await f.frontier.read())!
      candidates.forEach(candidate => candidate.dispose())
      await new ContentAddressedStore({ store: f.store }).collectGarbage([])
      const cas = new ContentAddressedStore({ store: f.store, scope: f.logId })
      const reopened = prepared(await restorePreparedInterpretation({ kernel: { genesis: f.genesis, cas }, continuation: head.continuation!, expected: head.revision }))
      reopened.dispose()
    } finally { candidates.forEach(candidate => candidate.dispose()) }
  })

  it('recovers the committed frontier after a lost acknowledgment without releasing its roots', async () => {
    const store = new LostAcknowledgmentStore(), f = await fixture({ store })
    const candidate = prepared(await PreparedInterpretation.prepare({ kernel: f.kernel, facts: [await f.operation(1)] }))
    try {
      store.armed = true
      await expect(candidate.adopt({ frontier: f.frontier, expectedFrontier: null })).rejects.toThrow('test:lost-acknowledgment')
      const head = (await f.frontier.read())!
      expect(head.id).toBe(topicRevisionId(candidate.revision))
      candidate.dispose()
      await new ContentAddressedStore({ store }).collectGarbage([])
      const cas = new ContentAddressedStore({ store, scope: f.logId })
      const reopened = prepared(await restorePreparedInterpretation({ kernel: { genesis: f.genesis, cas }, continuation: head.continuation!, expected: head.revision }))
      reopened.dispose()
    } finally { candidate.dispose() }
  })

  it('converges on one semantic result for duplicate and permuted authenticated input delivery', async () => {
    const f = await fixture(), facts = await Promise.all([f.operation(1), f.operation(2), f.operation(3)])
    const baseline = prepared(await PreparedInterpretation.prepare({ kernel: f.kernel, facts }))
    try {
      await fc.assert(fc.asyncProperty(fc.array(fc.integer({ min: 0, max: 2 }), { maxLength: 10 }), async duplicates => {
        const delivered = [...duplicates.map(index => facts[index]!), ...facts].reverse()
        const candidate = prepared(await PreparedInterpretation.prepare({ kernel: f.kernel, facts: delivered }))
        try {
          expect(candidate.revision).toEqual(baseline.revision)
          expect((await candidate.verify(baseline.revision)).kind).toBe('verified')
        } finally { candidate.dispose() }
      }), { numRuns: 6 })
    } finally { baseline.dispose() }
  })
  it('requires accepted-cut containment for certificates and direct checkpoint adoption, with immutable configuration', async () => {
    const f = await fixture(), keys = await testSigningKeys(), fact = await f.operation(1)
    const initial = prepared(await PreparedInterpretation.prepare({ kernel: f.kernel, facts: [fact] }))
    const empty = prepared(await PreparedInterpretation.prepare({ kernel: f.kernel, facts: [] }))
    try {
      const config = configuration(keys, { logId: f.logId, definition: initial.revision.definition })
      const host = new ProtocolInterpretationHost({ store: f.store, kernel: f.kernel, configuration: config, trustAnchor: f.logId })
      expect(Object.isFrozen(host.configuration)).toBe(true)
      expect(Object.isFrozen(host.configuration.members)).toBe(true)
      expect(Object.isFrozen(host.configuration.claims)).toBe(true)
      const publish = await initial.publishProposal(), publishEmpty = await empty.publishProposal()
      if (publish.kind !== 'published' || publishEmpty.kind !== 'published') throw new Error('test:publication')
      const value = protocolInterpretationValue(publish.root, topicRevisionId(initial.revision), null)
      const firstProof = await certificate(keys.slice(0, 3), host.statement(value, initial.revision, 1, 0))
      expect((await host.acceptCertificate(firstProof, null)).kind).toBe('advanced')
      const head = (await host.frontier.read())!
      const regressed = protocolInterpretationValue(publishEmpty.root, topicRevisionId(empty.revision), value.revision)
      const proof = await certificate(keys.slice(0, 3), host.statement(regressed, empty.revision, 8, 0))
      expect(await host.acceptCertificate(proof, head.acceptance)).toEqual({ kind: 'invalid', reason: 'proposal-cut-regression' })
      expect(await host.verifyCheckpoint({ format: 'chronolog-protocol-checkpoint/v1', value: regressed, certificate: proof }))
        .toEqual({ kind: 'invalid', reason: 'proposal-cut-regression' })
      const verified = verifyDecisionCertificate(proof, empty.revision, { configuration: config, expectedConfiguration: host.configurationId,
        trustAnchor: f.logId, requiredClaims: ['agreement', 'execution', 'interpretation'], inheritedAssumptions: [] })
      if (verified.kind !== 'verified') throw new Error(verified.kind)
      expect(await empty.adoptCheckpoint({ frontier: host.frontier, expectedFrontier: head.acceptance, accepted: verified.accepted, certificate: proof }))
        .toEqual({ kind: 'invalid', reason: 'proposal-cut-regression' })
      expect((await host.frontier.read())!.acceptance).toBe(head.acceptance)
      const complete = prepared(await initial.extend({ facts: [await f.operation(2)] }))
      try {
        const nextPublication = await complete.publishProposal()
        if (nextPublication.kind !== 'published') throw new Error('test:publication')
        const nextValue = protocolInterpretationValue(nextPublication.root, topicRevisionId(complete.revision), value.revision)
        const nextProof = await certificate(keys.slice(0, 3), host.statement(nextValue, complete.revision, 2, 0))
        const get = f.cas.get.bind(f.cas)
        f.cas.get = async (hash, partition, options) => hash === head.continuation ? null : get(hash, partition, options)
        expect((await host.acceptCertificate(nextProof, head.acceptance)).kind).toBe('missing')
        f.cas.get = get
        expect((await host.acceptCertificate(nextProof, head.acceptance)).kind).toBe('advanced')
      } finally { complete.dispose() }
    } finally { initial.dispose(); empty.dispose() }
  })

})

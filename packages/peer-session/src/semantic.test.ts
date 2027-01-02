import { utf8 } from '@chronolog/canonical'
import { createInProcessSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, contentResourceHashes, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, type TestContext } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { LogService } from './log-service-runtime.js'
import { admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogSession } from './log-session.js'
import {
  addExperienceLesson,
  initNatlangStoreSchema,
  initSemanticReceiptsSchema,
  NATLANG_STORE_SCHEMA,
  queryNatlangCalls,
  queryNatlangExamples,
  querySemanticReceipts,
  readSemanticReceiptTrace,
  recordNatlangCall,
  recordNatlangExample,
  recordSemanticReceipt,
  retrieveExperienceLessons,
  SEMANTIC_RECEIPTS_SCHEMA,
  SemanticMergeError,
  semanticMergeBranches,
  semanticMergeSqlBranch,
  updateExperienceLessonStatus,
} from '@chronolog/peer-session/semantic'

const SLACK_MS = 2_500
const quickFinality = (service: { info(): { readonly voterId: string } }) =>
  notaryPolicy(service.info().voterId, { quietMs: SLACK_MS, intervalMs: 0 })

const DOC_REDUCER = `
export default {
  reduce(state, tx) {
    const cur = state ?? { title: '', body: '', tags: [] };
    if (tx.payload?.action === 'setDoc') {
      if (typeof tx.payload.title !== 'string' || tx.payload.title.length === 0) {
        return { ok: false, code: 'doc:empty_title' };
      }
      return {
        ok: true,
        state: {
          title: tx.payload.title,
          body: String(tx.payload.body ?? ''),
          tags: Array.isArray(tx.payload.tags) ? [...tx.payload.tags] : [],
        },
      };
    }
    return { ok: false, code: 'doc:unknown_action' };
  },
  query(state) {
    return state ?? { title: '', body: '', tags: [] };
  },
};
`

async function openSqlLog(
  context: TestContext,
  options: { readonly privateDomain?: boolean; readonly withDocTopic?: boolean } = {},
) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const peer = createLogIdentity()
  const group = 'a'.repeat(64)
  const key = generateEpochKey()

  const genesis = await createLog(host, {
    creator: owner,
    finality: quickFinality(host),
    ...(options.privateDomain
      ? {
          initialGroups: [groupEpoch(group, key)],
          settings: { '/': { readers: { group } } },
        }
      : {}),
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: peer.id, role: 'writer' })

  const setupStore = new MemoryBytesStore()
  const setupCas = new ContentAddressedStore({ store: setupStore })
  const setup = new LogSession({
    logId: genesis.logId,
    identity: owner,
    host,
    genesis,
    modules: { cas: setupCas, sandbox: createInProcessSandbox() },
  })
  if (options.privateDomain) setup.setGroupKey(group, key)
  await setup.bootFromHost()
  const imports = await seedStandardModules(setupCas, ['chronolog/sql'])
  expect((await setup.bindTopic({ topic: 'db', module: imports['chronolog/sql']!, imports })).ok).toBe(true)
  if (options.withDocTopic) {
    const docMod = `cas:sha256-${await setupCas.put(utf8(DOC_REDUCER), [], 'public')}`
    expect((await setup.bindTopic({ topic: 'doc', module: docMod, initialState: null })).ok).toBe(true)
  }
  await setup.close()

  const openSession = async (identity: ReturnType<typeof createLogIdentity>) => {
    const app = await LogApplicationSession.open({
      genesis,
      identity,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      prefetch: false,
      checkpoints: { publishEvery: 0 },
    })
    if (options.privateDomain) app.session.setGroupKey(group, key)
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }

  const a = await openSession(owner)
  const b = await openSession(peer)
  return { host, genesis, owner, peer, a, b }
}

describe('outer-edge semantic integration primitives (@chronolog/peer-session/semantic)', () => {
  it('records, pins CAS traces for, searches (FTS5), and replicates verifiable semantic receipts on a public domain', { timeout: 120_000 }, async (context) => {
    const { a, b } = await openSqlLog(context)
    expect(SEMANTIC_RECEIPTS_SCHEMA.tables).toEqual(['semantic_receipts'])
    expect(SEMANTIC_RECEIPTS_SCHEMA.contentColumns).toEqual({ semantic_receipts: ['trace_cas_ref'] })

    const initOp = await initSemanticReceiptsSchema(a, 'db')
    expect(await initOp.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })

    const tracePayload = {
      promptTokens: 312,
      completionTokens: 48,
      reasoning: 'Extracted invoice total and currency from scanned PDF line items.',
    }
    const r1 = await recordSemanticReceipt(a, 'db', {
      receiptId: 'rcpt-001',
      programHash: '1'.repeat(64),
      skillHash: '2'.repeat(64),
      snapshotRevision: 'rev-100',
      modelId: 'neuralese-small-v1',
      functionName: 'extractInvoice',
      scored: true,
      confidence: 0.94,
      inputs: { document: 'Invoice #42 for Acme Widgets' },
      output: { totalCents: 19900, currency: 'USD' },
      trace: tracePayload,
      humanEdited: false,
      createdAtMs: 1_700_000_001_000,
    })
    expect(await r1.operation.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    expect(r1.receipt.traceCasRef).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)

    // Verify chronolog/sql pins the trace CAS ref in topic state for GC retention
    const dbState = a.topic<{ contentColumns?: Record<string, string[]>; content?: unknown }>('db')
    expect(dbState?.contentColumns).toMatchObject({ semantic_receipts: ['trace_cas_ref'] })
    const pinnedHash = r1.receipt.traceCasRef!.slice('cas:sha256-'.length)
    expect(contentResourceHashes([dbState])).toContain(pinnedHash)

    // Admitted non-owner writer can record a human-edited receipt as well
    await a.sync()
    await b.sync()
    const r2 = await recordSemanticReceipt(b, 'db', {
      receiptId: 'rcpt-002',
      programHash: '1'.repeat(64),
      snapshotRevision: 'rev-101',
      modelId: 'neuralese-small-v1',
      functionName: 'classifyTicket',
      scored: false,
      confidence: 0.62,
      inputs: { subject: 'Billing duplicate charge on card' },
      output: { queue: 'general' },
      humanEdited: true,
      committed: { queue: 'billing-urgent' },
      createdAtMs: 1_700_000_002_000,
    })
    expect(await r2.operation.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })

    await b.sync()
    await a.sync()

    // Query by function, scored, confidence, humanEdited, and FTS5 full-text search
    const all = await querySemanticReceipts(b, 'db')
    expect(all.map(r => r.receiptId)).toEqual(['rcpt-002', 'rcpt-001'])
    expect(all[0]).toMatchObject({
      receiptId: 'rcpt-002',
      humanEdited: true,
      committedJson: JSON.stringify({ queue: 'billing-urgent' }),
      scored: false,
      confidence: 0.62,
    })

    const highConf = await querySemanticReceipts(a, 'db', { minConfidence: 0.9, scored: true })
    expect(highConf.map(r => r.receiptId)).toEqual(['rcpt-001'])

    const edited = await querySemanticReceipts(a, 'db', { humanEdited: true })
    expect(edited.map(r => r.receiptId)).toEqual(['rcpt-002'])

    const ftsInvoice = await querySemanticReceipts(a, 'db', { search: 'Acme' })
    expect(ftsInvoice.map(r => r.receiptId)).toEqual(['rcpt-001'])

    const ftsCommitted = await querySemanticReceipts(a, 'db', { search: 'urgent' })
    expect(ftsCommitted.map(r => r.receiptId)).toEqual(['rcpt-002'])

    // Peer B reads the CAS-pinned trace blob transparently
    const traceBytes = await readSemanticReceiptTrace(b, all[1]!)
    expect(traceBytes).not.toBeNull()
    expect(JSON.parse(new TextDecoder().decode(traceBytes!))).toEqual(tracePayload)
  })

  it('auto-encrypts and pins receipt traces on a private E2EE domain', { timeout: 120_000 }, async (context) => {
    const { a, b } = await openSqlLog(context, { privateDomain: true })
    expect(await (await initSemanticReceiptsSchema(a, 'db')).materialized()).toMatchObject({ outcome: 'accepted' })

    const secretTrace = { note: 'confidential patient chart reasoning', tokens: [11, 22, 33] }
    const recorded = await recordSemanticReceipt(a, 'db', {
      receiptId: 'priv-rcpt-1',
      programHash: '3'.repeat(64),
      snapshotRevision: 'rev-priv-1',
      modelId: 'local-private-v1',
      functionName: 'triageNote',
      inputs: { patientId: 'p-9' },
      output: { priority: 'high' },
      trace: secretTrace,
      createdAtMs: 1_700_000_010_000,
    })
    expect(await recorded.operation.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    expect(recorded.receipt.traceCasRef).toContain('"profile":"authored-content-v1"')

    const parsedRef = JSON.parse(recorded.receipt.traceCasRef!) as { id: string }
    const dbState = a.topic<{ content?: { map?: { hash: string }; recent?: readonly unknown[] } }>('db')
    const stateRefs = contentResourceHashes([dbState])
    const reachable = await a.cas.reachable(stateRefs)
    expect(reachable.has(parsedRef.id) || stateRefs.includes(parsedRef.id)).toBe(true)

    await a.sync()
    await b.sync()
    const [replicated] = await querySemanticReceipts(b, 'db', { receiptId: 'priv-rcpt-1' })
    expect(replicated?.receiptId).toBe('priv-rcpt-1')
    const decrypted = await readSemanticReceiptTrace(b, replicated!)
    expect(decrypted).not.toBeNull()
    expect(JSON.parse(new TextDecoder().decode(decrypted!))).toEqual(secretTrace)
  })

  it('stores NatLang calls, regression examples, and scoped experience lessons with FTS5, vec0 KNN, and rollback status', { timeout: 120_000 }, async (context) => {
    const { a, b } = await openSqlLog(context)
    expect(NATLANG_STORE_SCHEMA.tables).toEqual(['natlang_calls', 'examples', 'experience_kb'])

    // Initialize both schemas on the same SQL topic and verify contentColumns merge cleanly
    expect(await (await initSemanticReceiptsSchema(a, 'db')).materialized()).toMatchObject({ outcome: 'accepted' })
    expect(await (await initNatlangStoreSchema(a, 'db', { fts: true, vectorDimensions: 3 })).materialized()).toMatchObject({ outcome: 'accepted' })
    const schemaState = a.topic<{ contentColumns?: Record<string, string[]> }>('db')
    expect(schemaState?.contentColumns).toEqual({
      natlang_calls: ['trace_cas_ref'],
      semantic_receipts: ['trace_cas_ref'],
    })

    // 1. Call store with CAS trace
    const callRes = await recordNatlangCall(a, 'db', {
      callId: 'call-1',
      siteKey: 'fn:extractInvoice',
      programHash: '4'.repeat(64),
      functionName: 'extractInvoice',
      modelId: 'neuralese-v2',
      inputs: { vendor: 'Northwind Traders' },
      output: { total: 420 },
      trace: { steps: ['parse', 'validate'] },
      latencyMs: 85,
      tokenCount: 190,
      succeeded: true,
      createdAtMs: 1_700_000_100_000,
    })
    expect(await callRes.operation.materialized()).toMatchObject({ outcome: 'accepted' })
    const callsFound = await queryNatlangCalls(a, 'db', { search: 'Northwind' })
    expect(callsFound).toHaveLength(1)
    expect(callsFound[0]).toMatchObject({ callId: 'call-1', latencyMs: 85, tokenCount: 190, succeeded: true })
    const callTraceBytes = await readSemanticReceiptTrace(a, callsFound[0]!)
    expect(JSON.parse(new TextDecoder().decode(callTraceBytes!))).toEqual({ steps: ['parse', 'validate'] })

    // 2. Human-corrected regression examples + FTS5 + vec0
    expect(await (await recordNatlangExample(a, 'db', {
      exampleId: 'ex-1',
      siteKey: 'fn:extractInvoice',
      functionName: 'extractInvoice',
      inputs: { text: 'Credit memo -$50.00' },
      originalOutput: { totalCents: 5000 },
      expectedOutput: { totalCents: -5000 },
      receiptId: 'rcpt-001',
      tags: ['credit-memo', 'sign'],
      notes: 'Preserve negative sign on credit memos',
      embedding: [1.0, 0.0, 0.0],
      createdAtMs: 1_700_000_101_000,
    })).operation.materialized()).toMatchObject({ outcome: 'accepted' })

    expect(await (await recordNatlangExample(a, 'db', {
      exampleId: 'ex-2',
      siteKey: 'fn:extractInvoice',
      functionName: 'extractInvoice',
      inputs: { text: 'VAT exempt EU reverse charge' },
      expectedOutput: { taxCents: 0, reverseCharge: true },
      tags: ['vat', 'eu'],
      notes: 'Reverse charge sets tax to zero',
      embedding: [0.0, 1.0, 0.0],
      createdAtMs: 1_700_000_102_000,
    })).operation.materialized()).toMatchObject({ outcome: 'accepted' })

    const exFts = await queryNatlangExamples(a, 'db', { search: 'reverse' })
    expect(exFts.map(e => e.exampleId)).toEqual(['ex-2'])
    expect(exFts[0]?.tags).toEqual(['vat', 'eu'])

    const exVec = await queryNatlangExamples(a, 'db', { embedding: [0.95, 0.05, 0.0], limit: 2 })
    expect(exVec.map(e => e.exampleId)).toEqual(['ex-1', 'ex-2'])
    expect(exVec[0]!.distance!).toBeLessThan(exVec[1]!.distance!)

    // 3. Scoped experience KB + FTS5 + vec0 + active/rolled_back lifecycle
    expect(await (await addExperienceLesson(a, 'db', {
      lessonId: 'les-global',
      scope: 'natlang:global',
      title: 'Deterministic ISO timestamps',
      lesson: 'Always normalize dates to ISO-8601 UTC strings before committing.',
      tags: ['dates', 'determinism'],
      confidence: 0.98,
      embedding: [0.0, 0.0, 1.0],
      createdAtMs: 1_700_000_103_000,
    })).operation.materialized()).toMatchObject({ outcome: 'accepted' })

    expect(await (await addExperienceLesson(a, 'db', {
      lessonId: 'les-fn',
      scope: 'fn:extractInvoice',
      title: 'Credit memo polarity',
      lesson: 'Credit memos must emit negative totalCents rather than absolute values.',
      tags: ['invoice', 'credit'],
      sourceReceiptId: 'rcpt-001',
      confidence: 0.95,
      embedding: [1.0, 0.0, 0.0],
      createdAtMs: 1_700_000_104_000,
    })).operation.materialized()).toMatchObject({ outcome: 'accepted' })

    expect(await (await addExperienceLesson(a, 'db', {
      lessonId: 'les-repo',
      scope: 'repo:chronolog',
      title: 'Zero AI in reducers',
      lesson: 'Keep reducers pure and run semantic merge at the outer edge with expects guards.',
      tags: ['architecture', 'merge'],
      confidence: 0.99,
      embedding: [0.0, 1.0, 0.0],
      createdAtMs: 1_700_000_105_000,
    })).operation.materialized()).toMatchObject({ outcome: 'accepted' })

    // Multi-scope + prefix + FTS5 + vec0 retrieval
    const scoped = await retrieveExperienceLessons(a, 'db', { scopes: ['natlang:global', 'fn:extractInvoice'] })
    expect(scoped.map(l => l.lessonId)).toEqual(['les-fn', 'les-global'])

    const repoScoped = await retrieveExperienceLessons(a, 'db', { scopePrefix: 'repo:' })
    expect(repoScoped.map(l => l.lessonId)).toEqual(['les-repo'])

    const ftsLessons = await retrieveExperienceLessons(a, 'db', { search: 'polarity OR negative' })
    expect(ftsLessons.map(l => l.lessonId)).toEqual(['les-fn'])

    const vecLessons = await retrieveExperienceLessons(a, 'db', { embedding: [0.05, 0.95, 0.0], limit: 2 })
    expect(vecLessons[0]?.lessonId).toBe('les-repo')
    expect(vecLessons[0]!.distance!).toBeLessThan(vecLessons[1]!.distance!)

    // Roll back a lesson and verify active default excludes it
    expect(await (await updateExperienceLessonStatus(a, 'db', 'les-fn', 'rolled_back')).materialized()).toMatchObject({ outcome: 'accepted' })
    const activeOnly = await retrieveExperienceLessons(a, 'db', { scopes: ['natlang:global', 'fn:extractInvoice'] })
    expect(activeOnly.map(l => l.lessonId)).toEqual(['les-global'])

    const rolledBack = await retrieveExperienceLessons(a, 'db', { status: 'rolled_back' })
    expect(rolledBack.map(l => l.lessonId)).toEqual(['les-fn'])

    // Verify full replication to peer B
    await a.sync()
    await b.sync()
    expect((await retrieveExperienceLessons(b, 'db', { status: 'all' })).map(l => l.lessonId).sort())
      .toEqual(['les-fn', 'les-global', 'les-repo'])
    expect(a.topic<{ dbRoot: string }>('db')?.dbRoot).toBe(b.topic<{ dbRoot: string }>('db')?.dbRoot)
  })

  it('performs client-side branch-level SQL semantic merge with conflict detection, baseQuery, verify, and optimistic guards', { timeout: 120_000 }, async (context) => {
    const { a, b } = await openSqlLog(context)
    const migrateOp = await a.write('db', 'migrate', {
      command: 'migrate',
      arguments: {
        statements: ['CREATE TABLE docs (id TEXT PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL, _last_op_id TEXT)'],
        stampTables: ['docs'],
      },
    })
    expect(await migrateOp.materialized()).toMatchObject({ outcome: 'accepted' })

    const exec = (app: LogApplicationSession, sql: string, params: readonly (string | number | null)[] = []) =>
      app.write('db', 'exec', { command: 'exec', arguments: { statements: [{ sql, params }] } })

    expect(await (await exec(a, "INSERT INTO docs (id, title, body) VALUES ('d1', 'Spec', 'v1'), ('d-gone', 'Old', 'keep')")).materialized()).toMatchObject({ outcome: 'accepted' })
    await a.sync()
    await b.sync()

    // 1. Clean fast-forward: no conflict, merge callback never invoked
    const cleanBranch = await a.forkSql('db')
    await cleanBranch.exec("UPDATE docs SET body = 'v1.1' WHERE id = 'd1'")
    let mergeCalls = 0
    const cleanMerge = await semanticMergeSqlBranch(a, {
      topic: 'db',
      branch: cleanBranch,
      merge: () => {
        mergeCalls++
        return { row: null }
      },
    })
    expect(mergeCalls).toBe(0)
    expect(cleanMerge.conflicts).toEqual([])
    expect(await cleanMerge.operation.materialized()).toMatchObject({ outcome: 'accepted' })
    cleanBranch.close()
    await a.sync()
    await b.sync()

    // 2. Concurrent update-update + insert-insert + update-delete + non-conflicting sibling insert
    const branch = await a.forkSql('db')
    await branch.exec("UPDATE docs SET title = 'Spec (Ours)', body = 'v1.1 + ours' WHERE id = 'd1'")
    await branch.exec("INSERT INTO docs (id, title, body) VALUES ('d-clean', 'Clean', 'only-ours')")
    await branch.exec("INSERT INTO docs (id, title, body) VALUES ('d-dup', 'Dup Ours', 'ours-body')")
    await branch.exec("UPDATE docs SET body = 'resurrected' WHERE id = 'd-gone'")

    // Peer B moves head concurrently on d1, d-dup, and deletes d-gone
    expect(await (await exec(b, "UPDATE docs SET title = 'Spec (Theirs)', body = 'v1.1 + theirs' WHERE id = 'd1'")).materialized()).toMatchObject({ outcome: 'accepted' })
    expect(await (await exec(b, "INSERT INTO docs (id, title, body) VALUES ('d-dup', 'Dup Theirs', 'theirs-body')")).materialized()).toMatchObject({ outcome: 'accepted' })
    expect(await (await exec(b, "DELETE FROM docs WHERE id = 'd-gone'")).materialized()).toMatchObject({ outcome: 'accepted' })
    await b.sync()
    await a.sync()

    const seenKinds: string[] = []
    let sawBaseContext = false
    let verifyCalled = false
    const merged = await semanticMergeSqlBranch(a, {
      topic: 'db',
      branch,
      baseQuery: 'SELECT id, title FROM docs ORDER BY id',
      merge: async (conflict, ctx) => {
        const keyId = typeof conflict.key['id'] === 'string' ? conflict.key['id'] : ''
        seenKinds.push(`${conflict.table}:${conflict.kind}:${keyId}`)
        if (ctx.baseContext !== undefined) sawBaseContext = true
        if (conflict.kind === 'update-update') {
          expect(conflict.base?.['body']).toBe('v1.1')
          expect(conflict.ours?.['body']).toBe('v1.1 + ours')
          expect(conflict.theirs?.['body']).toBe('v1.1 + theirs')
          return {
            row: {
              id: 'd1',
              title: 'Spec (Merged)',
              body: 'v1.1 + ours + theirs',
            },
          }
        }
        if (conflict.kind === 'insert-insert') {
          const oursBody = typeof conflict.ours?.['body'] === 'string' ? conflict.ours['body'] : ''
          const theirsBody = typeof conflict.theirs?.['body'] === 'string' ? conflict.theirs['body'] : ''
          return {
            row: {
              id: 'd-dup',
              title: 'Dup Merged',
              body: `${oursBody} | ${theirsBody}`,
            },
          }
        }
        // update-delete: resurrect with merged note
        const restoredBody = typeof conflict.ours?.['body'] === 'string' ? conflict.ours['body'] : ''
        return {
          row: {
            id: 'd-gone',
            title: 'Old (Restored)',
            body: restoredBody,
          },
        }
      },
      verify: async ({ simulation, conflicts }) => {
        verifyCalled = true
        expect(conflicts).toHaveLength(3)
        expect(simulation.outcomes.every(o => o.outcome === 'accepted')).toBe(true)
        return { ok: true }
      },
    })

    expect(sawBaseContext).toBe(true)
    expect(verifyCalled).toBe(true)
    expect(seenKinds.sort()).toEqual([
      'docs:insert-insert:d-dup',
      'docs:update-delete:d-gone',
      'docs:update-update:d1',
    ])
    // Row preconditions include based_on_row guards
    expect(merged.preconditions.some(p => typeof p === 'object' && p !== null && (p as { kind?: unknown }).kind === 'based_on_row')).toBe(true)
    expect(await merged.operation.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    branch.close()

    await a.sync()
    await b.sync()
    const rows = (await b.query<{ rows: string[][] }>('db', {
      query: 'sql',
      arguments: { sql: 'SELECT id, title, body FROM docs ORDER BY id' },
    })).rows
    expect(rows).toEqual([
      ['d-clean', 'Clean', 'only-ours'],
      ['d-dup', 'Dup Merged', 'ours-body | theirs-body'],
      ['d-gone', 'Old (Restored)', 'resurrected'],
      ['d1', 'Spec (Merged)', 'v1.1 + ours + theirs'],
    ])

    // 3. Verify rejection aborts BEFORE submission
    const verifyRejectBranch = await a.forkSql('db')
    await verifyRejectBranch.exec("UPDATE docs SET title = 'Blocked' WHERE id = 'd1'")
    const beforeOp = a.topicLastOpId('db')
    await expect(semanticMergeSqlBranch(a, {
      topic: 'db',
      branch: verifyRejectBranch,
      merge: () => ({ row: null }),
      verify: () => ({ ok: false, reason: 'human_gate_denied' }),
    })).rejects.toMatchObject({ code: 'SEMANTIC_MERGE_VERIFY_FAILED', reason: 'human_gate_denied' })
    expect(a.topicLastOpId('db')).toBe(beforeOp)
    verifyRejectBranch.close()

    // 4. Optimistic guard rejection when head moves while async `merge()` is running (caught in simulate)
    const staleBranch = await a.forkSql('db')
    await staleBranch.exec("UPDATE docs SET body = 'stale-ours' WHERE id = 'd1'")
    expect(await (await exec(b, "UPDATE docs SET body = 'head-1' WHERE id = 'd1'")).materialized()).toMatchObject({ outcome: 'accepted' })
    await b.sync()
    await a.sync()

    await expect(semanticMergeSqlBranch(a, {
      topic: 'db',
      branch: staleBranch,
      merge: async () => {
        // Head advances again while the semantic merge callback is awaiting an external model
        expect(await (await exec(b, "UPDATE docs SET body = 'head-2-concurrent' WHERE id = 'd1'")).materialized()).toMatchObject({ outcome: 'accepted' })
        await b.sync()
        await a.sync()
        return { row: { id: 'd1', title: 'Spec (Merged)', body: 'should-not-commit' } }
      },
    })).rejects.toThrow(SemanticMergeError)
    staleBranch.close()

    // 5. Optimistic guard rejection when head moves between simulate() and submit() (inside verify)
    const raceBranch = await a.forkSql('db')
    await raceBranch.exec("UPDATE docs SET body = 'race-ours' WHERE id = 'd1'")
    const raceResult = await semanticMergeSqlBranch(a, {
      topic: 'db',
      branch: raceBranch,
      guard: 'topic',
      merge: () => ({ row: null }),
      verify: async () => {
        // Move head after simulation passed, right before submit!
        expect(await (await exec(b, "UPDATE docs SET body = 'head-3-race' WHERE id = 'd1'")).materialized()).toMatchObject({ outcome: 'accepted' })
        await b.sync()
        await a.sync()
        return true
      },
    })
    expect(await raceResult.operation.materialized()).toMatchObject({
      outcome: 'rejected',
      rejectionCode: 'ASSUMPTION_FAILED:db',
    })
    raceBranch.close()

    // 6. Row-level guard (`guard: 'rows'`): concurrent modification of an unrelated row still succeeds,
    // while concurrent modification of the merged row rejects with `sql:row_modified` via `based_on_row`.
    const rowGuardOk = await a.forkSql('db')
    await rowGuardOk.exec("UPDATE docs SET body = 'row-guard-clean' WHERE id = 'd-clean'")
    const okRowMerge = await semanticMergeSqlBranch(a, {
      topic: 'db',
      branch: rowGuardOk,
      guard: 'rows',
      merge: () => ({ row: null }),
      verify: async () => {
        // Unrelated row `d1` changes at head after simulation — row-guarded merge on `d-clean` still commits!
        expect(await (await exec(b, "UPDATE docs SET body = 'head-4-unrelated' WHERE id = 'd1'")).materialized()).toMatchObject({ outcome: 'accepted' })
        await b.sync()
        await a.sync()
        return true
      },
    })
    expect(await okRowMerge.operation.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    rowGuardOk.close()

    const rowGuardConflict = await a.forkSql('db')
    await rowGuardConflict.exec("UPDATE docs SET body = 'row-guard-stale' WHERE id = 'd-clean'")
    const badRowMerge = await semanticMergeSqlBranch(a, {
      topic: 'db',
      branch: rowGuardConflict,
      guard: 'rows',
      merge: () => ({ row: null }),
      verify: async () => {
        // Same row `d-clean` changes at head after simulation — `based_on_row` rejects it!
        expect(await (await exec(b, "UPDATE docs SET body = 'head-5-collides' WHERE id = 'd-clean'")).materialized()).toMatchObject({ outcome: 'accepted' })
        await b.sync()
        await a.sync()
        return true
      },
    })
    expect(await badRowMerge.operation.materialized()).toMatchObject({
      outcome: 'rejected',
      rejectionCode: expect.stringMatching(/^sql:row_modified/u),
    })
    rowGuardConflict.close()
  })

  it('performs generic 3-way semanticMergeBranches with simulation and optimistic expects guard', { timeout: 120_000 }, async (context) => {
    const { a, b } = await openSqlLog(context, { withDocTopic: true })

    interface DocState {
      readonly title: string
      readonly body: string
      readonly tags: readonly string[]
    }

    const base: DocState = { title: 'Plan', body: 'Initial', tags: ['v1'] }
    expect(await (await a.write('doc', 'setDoc', { action: 'setDoc', ...base })).materialized()).toMatchObject({ outcome: 'accepted' })
    await a.sync()
    const theirs: DocState = { title: 'Plan (Theirs)', body: 'Initial + B', tags: ['v1', 'peer-b'] }
    await b.sync()
    expect(await (await b.write('doc', 'setDoc', { action: 'setDoc', ...theirs })).materialized()).toMatchObject({ outcome: 'accepted' })
    await b.sync()
    await a.sync()

    const ours: DocState = { title: 'Plan (Ours)', body: 'Initial + A', tags: ['v1', 'peer-a'] }

    // 1. Reducer rejection caught during simulate() before anything is submitted
    const beforeRejectOp = a.topicLastOpId('doc')
    await expect(semanticMergeBranches<DocState>(a, {
      topic: 'doc',
      base,
      ours,
      theirs,
      merge: async () => ({ title: '', body: 'invalid empty title', tags: [] }),
      buildUpdate: merged => ({ topic: 'doc', command: 'setDoc', input: { action: 'setDoc', ...merged } }),
    })).rejects.toMatchObject({ code: 'SEMANTIC_MERGE_SIMULATION_FAILED', reason: 'doc:empty_title' })
    expect(a.topicLastOpId('doc')).toBe(beforeRejectOp)

    // 2. Successful 3-way semantic merge with verification and replication
    const mergedResult = await semanticMergeBranches<DocState>(a, {
      topic: 'doc',
      base,
      ours,
      theirs,
      merge: async ({ base: bState, ours: oState, theirs: tState }) => {
        expect(bState.title).toBe('Plan')
        return {
          title: 'Plan (Merged)',
          body: `${oState.body} & ${tState.body}`,
          tags: [...new Set([...oState.tags, ...tState.tags])],
        }
      },
      buildUpdate: merged => ({ topic: 'doc', command: 'setDoc', input: { action: 'setDoc', ...merged } }),
      verify: ({ simulation }) => simulation.outcomes.every(o => o.outcome === 'accepted'),
    })
    expect(await mergedResult.operation.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    await a.sync()
    await b.sync()
    expect(await b.query<DocState>('doc', null)).toEqual({
      title: 'Plan (Merged)',
      body: 'Initial + A & Initial + B',
      tags: ['v1', 'peer-a', 'peer-b'],
    })

    // 3. Optimistic expects rejection when head moves between simulate() and submit()
    const race = await semanticMergeBranches<DocState>(a, {
      topic: 'doc',
      base: mergedResult.merged,
      ours: { title: 'Race Ours', body: 'x', tags: [] },
      theirs: mergedResult.merged,
      merge: async ({ ours: o }) => o,
      buildUpdate: merged => ({ topic: 'doc', command: 'setDoc', input: { action: 'setDoc', ...merged } }),
      verify: async () => {
        expect(await (await b.write('doc', 'setDoc', {
          action: 'setDoc',
          title: 'Concurrent Winner',
          body: 'beat the merge',
          tags: ['winner'],
        })).materialized()).toMatchObject({ outcome: 'accepted' })
        await b.sync()
        await a.sync()
        return true
      },
    })
    expect(await race.operation.materialized()).toMatchObject({
      outcome: 'rejected',
      rejectionCode: 'ASSUMPTION_FAILED:doc',
    })
    expect(await a.query<DocState>('doc', null)).toMatchObject({ title: 'Concurrent Winner' })
  })
})

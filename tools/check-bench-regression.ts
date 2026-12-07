/**
 * Deterministic algorithmic & hot-path regression guard (`pnpm bench:check`).
 *
 * Uses exact `perfCounters()` (zero wall-clock flakiness on noisy CI runners) to assert that core
 * Chronolog invariants never silently regress to O(N) or O(N^2):
 *   1. Chronological steady-state append: O(1) reducer calls & bounded SHA-256 work per appended op.
 *   2. `order-key` incremental append: O(1) `vm.orderKey` and `vm.reduce` calls per appended op.
 *   3. `append-only` settled-batch append: 0 rewinds of settled heights, O(1) batch execution.
 *   4. `SortedInputIndex` incremental merge: sub-quadratic scaling at N=200 + 10.
 */
import { performance } from 'node:perf_hooks'
import { bytesToHex, perfCounters, resetPerfCounters, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  WasmAuthorityJet,
  evaluateSqlDbsp,
  getStandardJetAnalyzedProgram,
  standardJetInputToFacts,
  vInt,
  vString,
} from '@chronolog/datalog'
import type { JetGrantInput, WasmJetInput } from '@chronolog/datalog'
import { NegentropyReconciler } from '@chronolog/kernel'
import type { DomainProgram, NegentropyItem } from '@chronolog/kernel'
import {
  LogService,
  LogSession,
  createLogIdentity,
} from '@chronolog/peer-session'
import {
  buildProllyTree,
  diffProllyTreeHashes,
  mutateProllyTree,
  setProllyEntry,
} from '@chronolog/prolly'
import type { ProllyEntry } from '@chronolog/prolly'
import {
  AUTHORITY_INTERPRETATION_REF,
  generateSigningKeyPair,
  genesisLogId,
  operationIdDigest,
  type JsonValue,
  type LogGenesis,
  type OperationCore,
} from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  CAS_BUILTIN_ID,
  CRYPTO_BUILTIN_ID,
  QUICKJS_RUNTIME_ID,
  TopicKernel,
  seedStandardModules,
  type KernelOperationInput,
} from '@chronolog/materializer'

function assert(cond: boolean, message: string): void {
  if (!cond) throw new Error(`BENCH_REGRESSION: ${message}`)
}

function makeOp(
  logId: Uint8Array,
  author: Uint8Array,
  operationId: string,
  authorTimestampMs: bigint,
  payload: JsonValue,
  nonce: number,
): KernelOperationInput {
  const core: OperationCore = {
    version: 1,
    logId,
    author,
    operationId,
    authorTimestampMs,
    nonce: new Uint8Array(16).fill(nonce & 0xff),
    visibility: 'public',
    updates: [{ topic: 'kv', input: payload }],
  }
  return { opId: operationIdDigest(core), core, verified: true }
}

const KV_MOD = `
export default {
  reduce(state, tx) {
    const next = Object.assign({}, state || {});
    next[tx.payload.k] = tx.payload.v;
    return { ok: true, state: next };
  },
};
`

const ORDER_KEY_MOD = `
export default {
  mode: 'order-key',
  primary: 'authorTimestampMs',
  orderKey(fact) {
    const t = Number(fact.authorTimestampMs);
    return [t, fact.author, fact.id];
  },
};
`

async function checkChronologicalO1Append(): Promise<Record<string, number>> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const stdImports = await seedStandardModules(cas)
  const modHash = await cas.put(utf8(KV_MOD), [], 'public')
  const author = await generateSigningKeyPair()
  const authorHex = bytesToHex(author.publicKeyBytes)
  const genesis: LogGenesis = {
    version: 1,
    privateLog: false,
    salt: new Uint8Array(16).fill(1),
    initialTopics: {
      $reducers: {
        runtime: { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID } },
        imports: { ...stdImports, '@app/kv': `cas:sha256-${modHash}` },
        topics: { $admission: { module: 'chronolog/admission', export: 'attestedAdmission' }, kv: { module: '@app/kv' } },
      },
      $admission: { members: { [authorHex]: { publicKey: authorHex, reader: true, writer: true, administrator: true, publisher: true } } },
      kv: {},
    },
    limits: { maxMemoryBytes: 64 * 1024 * 1024, maxTopicStateBytes: 512 * 1024, maxUpdatesPerOp: 16, maxFuel: 2_000_000 },
  }
  const logId = genesisLogId(genesis)
  const kernel = new TopicKernel({ genesis, cas })
  try {
    const ops: KernelOperationInput[] = []
    for (let i = 0; i < 60; i++) {
      ops.push(makeOp(logId, author.publicKeyBytes, `op-${i}`, BigInt(1000 + i), { k: `k${i}`, v: i }, i))
    }
    await kernel.materialize(ops)

    // Append 1 new op at the tip: must execute O(1) reducer calls, never O(N)!
    resetPerfCounters()
    const t0 = performance.now()
    ops.push(makeOp(logId, author.publicKeyBytes, 'op-tip', 2000n, { k: 'tip', v: 999 }, 99))
    await kernel.materialize(ops)
    const ms = Math.round((performance.now() - t0) * 100) / 100
    const c = perfCounters()
    assert((c['vm.reduce'] ?? 0) === 1, `chronological tip append expected vm.reduce=1, got ${c['vm.reduce'] ?? 0}`)
    assert((c['vm.authorize'] ?? 0) <= 1, `chronological tip append expected vm.authorize<=1, got ${c['vm.authorize'] ?? 0}`)
    assert((c['sha256Sync'] ?? 0) <= 64, `chronological tip append expected sha256Sync<=64 (O(change)), got ${c['sha256Sync'] ?? 0}`)
    return { ms, vmReduce: c['vm.reduce'] ?? 0, vmAuthorize: c['vm.authorize'] ?? 0, sha256Sync: c['sha256Sync'] ?? 0 }
  } finally {
    kernel.dispose()
  }
}

async function checkOrderKeyO1Append(): Promise<Record<string, number>> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const stdImports = await seedStandardModules(cas)
  const modHash = await cas.put(utf8(KV_MOD), [], 'public')
  const interpHash = await cas.put(utf8(ORDER_KEY_MOD), [], 'public')
  const author = await generateSigningKeyPair()
  const authorHex = bytesToHex(author.publicKeyBytes)
  const genesis: LogGenesis = {
    version: 1,
    privateLog: false,
    salt: new Uint8Array(16).fill(2),
    interpretation: { module: `cas:sha256-${interpHash}`, export: 'default', config: null, mode: 'order-key', primary: 'authorTimestampMs' },
    initialTopics: {
      $reducers: {
        runtime: { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID } },
        imports: { ...stdImports, '@app/kv': `cas:sha256-${modHash}` },
        topics: { $admission: { module: 'chronolog/admission', export: 'attestedAdmission' }, kv: { module: '@app/kv' } },
      },
      $admission: { members: { [authorHex]: { publicKey: authorHex, reader: true, writer: true, administrator: true, publisher: true } } },
      kv: {},
    },
    limits: { maxMemoryBytes: 64 * 1024 * 1024, maxTopicStateBytes: 512 * 1024, maxUpdatesPerOp: 16, maxFuel: 2_000_000 },
  }
  const logId = genesisLogId(genesis)
  const kernel = new TopicKernel({ genesis, cas })
  try {
    const ops: KernelOperationInput[] = []
    for (let i = 0; i < 60; i++) {
      ops.push(makeOp(logId, author.publicKeyBytes, `ok-${i}`, BigInt(1000 + i), { k: `k${i}`, v: i }, i))
    }
    await kernel.materialize(ops)

    // Append 1 new op: orderKey must be called ONCE (O(1) cached keying), NOT 61 times!
    resetPerfCounters()
    const t0 = performance.now()
    ops.push(makeOp(logId, author.publicKeyBytes, 'ok-tip', 2000n, { k: 'tip', v: 999 }, 99))
    await kernel.materialize(ops)
    const ms = Math.round((performance.now() - t0) * 100) / 100
    const c = perfCounters()
    assert((c['vm.orderKey'] ?? 0) === 1, `order-key tip append expected vm.orderKey=1, got ${c['vm.orderKey'] ?? 0}`)
    assert((c['vm.reduce'] ?? 0) === 1, `order-key tip append expected vm.reduce=1, got ${c['vm.reduce'] ?? 0}`)
    return { ms, vmOrderKey: c['vm.orderKey'] ?? 0, vmReduce: c['vm.reduce'] ?? 0 }
  } finally {
    kernel.dispose()
  }
}

async function checkAppendOnlyZeroSettledRewind(): Promise<Record<string, number>> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const stdImports = await seedStandardModules(cas)
  const modHash = await cas.put(utf8(KV_MOD), [], 'public')
  const author = await generateSigningKeyPair()
  const authorHex = bytesToHex(author.publicKeyBytes)
  const genesis: LogGenesis = {
    version: 1,
    privateLog: false,
    salt: new Uint8Array(16).fill(3),
    interpretation: { module: AUTHORITY_INTERPRETATION_REF, export: 'settlementOrder', config: null, mode: 'append-only' },
    initialTopics: {
      $reducers: {
        runtime: { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID } },
        imports: { ...stdImports, '@app/kv': `cas:sha256-${modHash}` },
        topics: { $admission: { module: 'chronolog/admission', export: 'attestedAdmission' }, kv: { module: '@app/kv' } },
      },
      $admission: { members: { [authorHex]: { publicKey: authorHex, reader: true, writer: true, administrator: true, publisher: true } } },
      kv: {},
    },
    limits: { maxMemoryBytes: 64 * 1024 * 1024, maxTopicStateBytes: 512 * 1024, maxUpdatesPerOp: 16, maxFuel: 2_000_000 },
  }
  const logId = genesisLogId(genesis)
  const kernel = new TopicKernel({ genesis, cas, fold: { high: 16, keep: 4, checkpoint: 4 } })
  try {
    const ops: KernelOperationInput[] = []
    const batches: { partition: string; height: number; opIds: string[] }[] = []
    for (let h = 1; h <= 20; h++) {
      const op = makeOp(logId, author.publicKeyBytes, `ao-${h}`, BigInt(5000 - h), { k: `h${h}`, v: h }, h)
      ops.push(op)
      batches.push({ partition: 'public', height: h, opIds: [bytesToHex(op.opId)] })
    }
    await kernel.materialize(ops, { settlementBatches: batches })

    // Append settled height 21 with an EARLIER authorTimestampMs: zero rewinds of heights 1..20!
    resetPerfCounters()
    const t0 = performance.now()
    const nextOp = makeOp(logId, author.publicKeyBytes, 'ao-21', 100n, { k: 'h21', v: 21 }, 21)
    ops.push(nextOp)
    batches.push({ partition: 'public', height: 21, opIds: [bytesToHex(nextOp.opId)] })
    await kernel.materialize(ops, { settlementBatches: batches })
    const ms = Math.round((performance.now() - t0) * 100) / 100
    const c = perfCounters()
    assert((c['vm.reduce'] ?? 0) === 1, `append-only settled height append expected vm.reduce=1 (0 rewinds), got ${c['vm.reduce'] ?? 0}`)
    return { ms, vmReduce: c['vm.reduce'] ?? 0 }
  } finally {
    kernel.dispose()
  }
}

async function checkProllyOlogNMutationAndDiff(): Promise<Record<string, number>> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const entries: ProllyEntry[] = Array.from({ length: 1000 }, (_, i) => ({
    key: utf8(`k:${String(i).padStart(5, '0')}`),
    value: utf8(`v:${i}`),
  }))
  const rootA = await buildProllyTree(cas, entries, { keyMode: 'hash-keyed', domain: 'reg:prolly' })

  // 1-key mutation on a 1,000-key tree must do O(log N) SHA-256 hashes, never O(N)!
  resetPerfCounters()
  const tMut0 = performance.now()
  const rootMut = await setProllyEntry(cas, rootA, entries[500]!.key, utf8('v:updated'))
  const mutMs = Math.round((performance.now() - tMut0) * 100) / 100
  const mutSha = perfCounters()['sha256Sync'] ?? 0
  assert(rootMut !== rootA, 'single-key prolly mutation must change root')
  assert(mutSha <= 512, `prolly 1-key mutation on 1k tree expected sha256Sync<=512 (O(log N)), got ${mutSha}`)

  // O(diff) on 1,000-key trees with 2 changed keys must touch O(log N) CAS nodes!
  const rootB = await mutateProllyTree(cas, rootA, [
    { type: 'set', key: entries[100]!.key, value: utf8('v:diff1') },
    { type: 'set', key: entries[900]!.key, value: utf8('v:diff2') },
  ])
  let casGets = 0
  const origGet = cas.get.bind(cas)
  cas.get = async (hash, partition) => {
    casGets += 1
    return origGet(hash, partition)
  }
  try {
    const tDiff0 = performance.now()
    const diff = await diffProllyTreeHashes(cas, rootA, rootB)
    const diffMs = Math.round((performance.now() - tDiff0) * 100) / 100
    assert(diff.changed.length === 2 && diff.added.length === 0 && diff.removed.length === 0, 'prolly diff mismatch')
    assert(casGets <= 40, `prolly O(diff) expected <=40 CAS reads on 1k tree (O(diff log N)), got ${casGets}`)
    return { mutMs, mutSha256: mutSha, diffMs, diffCasGets: casGets }
  } finally {
    cas.get = origGet
  }
}

async function checkDatalogO1DeltaAndSemiNaiveJet(): Promise<Record<string, number>> {
  const analyzed = getStandardJetAnalyzedProgram()
  const grants: JetGrantInput[] = Array.from({ length: 500 }, (_, i) => ({
    hash: `g_${i}`,
    issuer: 'root',
    subject: `u_${i}`,
    cap: 'write',
    resource: 'doc1',
    from: 1n,
    until: 1000n,
  }))
  const input: WasmJetInput = {
    evalPos: 50n,
    grants,
    revokes: [],
    implies: [
      { parentCap: 'admin', childCap: 'write' },
      { parentCap: 'write', childCap: 'read' },
    ],
  }
  const sqlEval = evaluateSqlDbsp(analyzed, { facts: standardJetInputToFacts(input) })
  try {
    // Incremental 1-member grant & revoke delta must write O(1) pages (never recompute 500-row `can`!)
    const t0 = performance.now()
    const ins = sqlEval.applyDeltas([
      {
        relation: 'grant',
        tuple: [vString('g_new'), vString('root'), vString('u_new'), vString('write'), vString('doc1'), vInt(1n), vInt(1000n)],
        weight: 1,
      },
    ])
    const rev = sqlEval.applyDeltas([
      { relation: 'revoke', tuple: [vString('g_new'), vInt(20n)], weight: 1 },
    ])
    const deltaMs = Math.round((performance.now() - t0) * 100) / 100
    assert(ins.usage.pageWrites <= 6, `SQL/DBSP 1-member grant expected pageWrites<=6 (O(1)), got ${ins.usage.pageWrites}`)
    assert(rev.usage.pageWrites <= 6, `SQL/DBSP 1-member revoke expected pageWrites<=6 (O(1)), got ${rev.usage.pageWrites}`)

    // Semi-naive indexed Rust WASM jet on 500-node delegation tree must take O(|E| + |can|) steps, never O(N^2)!
    const delGrants: JetGrantInput[] = [
      { hash: 'g_root', issuer: 'root', subject: 'lead', cap: 'admin', resource: 'doc1', from: 1n, until: 1000n },
    ]
    for (let t = 0; t < 10; t++) {
      delGrants.push({ hash: `gt_${t}`, issuer: 'lead', subject: `team_${t}`, cap: 'delegate', resource: 'doc1', from: 1n, until: 1000n })
      for (let w = 0; w < 49; w++) {
        delGrants.push({ hash: `gw_${t}_${w}`, issuer: `team_${t}`, subject: `w_${t}_${w}`, cap: 'delegate', resource: 'doc1', from: 1n, until: 1000n })
      }
    }
    const jet = await WasmAuthorityJet.create()
    const jetRes = jet.evaluate({ ...input, grants: delGrants })
    assert(jetRes.can.length === 501 * 3, `expected 1503 can tuples, got ${jetRes.can.length}`)
    assert(jetRes.steps <= 10_000, `WASM jet semi-naive expected steps<=10000 on 501-node delegation, got ${jetRes.steps}`)
    return {
      deltaMs,
      insPageWrites: ins.usage.pageWrites,
      revPageWrites: rev.usage.pageWrites,
      jetDelegationSteps: jetRes.steps,
    }
  } finally {
    sqlEval.close()
  }
}

function checkNegentropyO1PrefixFingerprints(): Record<string, number> {
  const shared: NegentropyItem[] = Array.from({ length: 1990 }, (_, i) => ({
    timestamp: 1000 + i * 10,
    id: bytesToHex(sha256Sync(utf8(`reg-neg:s:${i}`))),
  }))
  const itemsA = [...shared]
  const itemsB = [...shared]
  for (let i = 0; i < 10; i++) {
    itemsA.push({ timestamp: 1000 + i * 1900 + 3, id: bytesToHex(sha256Sync(utf8(`reg-neg:a:${i}`))) })
    itemsB.push({ timestamp: 1000 + i * 1900 + 4, id: bytesToHex(sha256Sync(utf8(`reg-neg:b:${i}`))) })
  }

  resetPerfCounters()
  const t0 = performance.now()
  const recA = new NegentropyReconciler(itemsA)
  const recB = new NegentropyReconciler(itemsB)
  let msg = recA.initiate()
  let rounds = 0
  let have = 0
  let need = 0
  let turn: 'B' | 'A' = 'B'
  while (msg !== null && rounds < 16) {
    rounds += 1
    const res = turn === 'B' ? recB.reconcile(msg) : recA.reconcile(msg)
    have += turn === 'B' ? res.needIds.length : res.haveIds.length
    need += turn === 'B' ? res.haveIds.length : res.needIds.length
    if (res.nextMessage === null) break
    msg = res.nextMessage
    turn = turn === 'B' ? 'A' : 'B'
  }
  const ms = Math.round((performance.now() - t0) * 100) / 100
  const sha = perfCounters()['sha256Sync'] ?? 0
  assert(have === 10 && need === 10, `negentropy diff mismatch: have=${have} need=${need}`)
  assert(rounds <= 6, `negentropy expected <=6 rounds on 2k/20diff, got ${rounds}`)
  assert(sha <= 256, `negentropy expected sha256Sync<=256 (O(1) prefix-sum ranges), got ${sha}`)
  return { ms, rounds, sha256Sync: sha }
}

async function checkLogSessionBatchedCatchup(): Promise<Record<string, number>> {
  const host = new LogService()
  const alice = createLogIdentity({ accountId: 'acct:alice' })
  const bob = createLogIdentity({ accountId: 'acct:bob' })
  let reduceCalls = 0
  const counterProg: DomainProgram = {
    hash: bytesToHex(sha256Sync(utf8('reg/counter/v1'))),
    reduce(state) {
      reduceCalls += 1
      return { state: (typeof state === 'number' ? state : 0) + 1 }
    },
  }
  const genesis = await host.createLog({
    creator: alice,
    createdAtMs: 1_700_000_000_000,
    domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['counter'], order: 'authored' }],
  })
  await host.admitPrincipal(genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'writer' })

  const aliceS = new LogSession({
    logId: genesis.logId,
    identity: alice,
    host,
    domains: genesis.domains,
    programs: [counterProg],
    initialBindings: [{ domain: 'app', topic: 'counter', programHash: counterProg.hash, initialState: 0 }],
  })
  const N = 30
  for (let i = 0; i < N; i++) {
    aliceS.authorCommand({ domain: 'app', topic: 'counter', command: 'inc', input: {}, authorTimeMs: 1_700_000_001_000 + i })
  }
  await aliceS.syncWithHost({ nowMs: 1_700_000_002_000 })
  const cpRoot = await host.cas.put(utf8('reg-cp-15'), [], 'public')
  await host.publishCheckpoint(genesis.logId, { domain: 'app', height: 15, stateRoot: cpRoot })

  // 1-RTT boot with 15 delta entries must run reduce ONCE per delta entry (15), NEVER O(k^2) = 120!
  const bobBoot = new LogSession({
    logId: genesis.logId,
    identity: bob,
    host,
    domains: genesis.domains,
    programs: [counterProg],
    initialBindings: [{ domain: 'app', topic: 'counter', programHash: counterProg.hash, initialState: 15 }],
  })
  reduceCalls = 0
  await bobBoot.bootFromHost({ authenticated: true, trustedClaimers: new Set([host.identity.publicKeyHex]), nowMs: 1_700_000_003_000 })
  const bootReduceCalls = reduceCalls
  assert(bootReduceCalls === 15, `1-RTT boot with 15 deltas expected reduceCalls=15 (batched O(k)), got ${bootReduceCalls}`)

  // Full sequenced pullAfter of 30 entries must run reduce ONCE per entry (30), NEVER O(N^2) = 465!
  const bobPull = new LogSession({
    logId: genesis.logId,
    identity: bob,
    host,
    domains: genesis.domains,
    programs: [counterProg],
    initialBindings: [{ domain: 'app', topic: 'counter', programHash: counterProg.hash, initialState: 0 }],
  })
  reduceCalls = 0
  await bobPull.syncWithHost({ nowMs: 1_700_000_003_500 })
  const pullReduceCalls = reduceCalls
  assert(pullReduceCalls === N, `sequenced pull of ${N} entries expected reduceCalls=${N} (batched O(N)), got ${pullReduceCalls}`)

  return { bootReduceCalls, pullReduceCalls }
}

const report = {
  ok: true,
  chronologicalO1Append: await checkChronologicalO1Append(),
  orderKeyO1Append: await checkOrderKeyO1Append(),
  appendOnlyZeroSettledRewind: await checkAppendOnlyZeroSettledRewind(),
  prollyOlogNMutationAndDiff: await checkProllyOlogNMutationAndDiff(),
  datalogO1DeltaAndSemiNaiveJet: await checkDatalogO1DeltaAndSemiNaiveJet(),
  negentropyO1PrefixFingerprints: checkNegentropyO1PrefixFingerprints(),
  redesignSessionBatchedCatchup: await checkLogSessionBatchedCatchup(),
}
console.log(JSON.stringify(report, null, 2))
process.exit(0)

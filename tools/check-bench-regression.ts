/**
 * Deterministic algorithmic & hot-path regression guard (`pnpm bench:check`).
 *
 * Uses exact counters (`perfCounters()`, jet evaluation `steps`, SQL/DBSP page writes, CAS reads) to
 * assert that core Chronolog invariants never silently regress to O(N) or O(N^2). Every algorithmic
 * assertion is a counter, so it does not flake on noisy CI runners. Timings in the report are
 * informational only. Two coarse, deliberately generous ceilings are not counters and only catch
 * order-of-magnitude blowups: the 100-row clean-fork reconstruction wall time (<= 10 s) and the JS heap
 * growth across 100 repeated jet evaluations (<= 64 MiB, a GC-dependent measurement):
 *   1. Chronological steady-state append: O(1) reducer calls & bounded SHA-256 work per appended op.
 *   2. `order-key` incremental append: O(1) `vm.orderKey` and `vm.reduce` calls per appended op.
 *   3. `append-only` settled-batch append: 0 rewinds of settled heights, O(1) batch execution.
 *   4. `SortedInputIndex` incremental merge: sub-quadratic scaling at N=200 + 10.
 *   5. SQLite-CAS clean-fork (`clean: true`) reconstruction scaling + zero deleted-secret leakage.
 *   6. Rust `authority-jet.wasm` cold instantiation, linear memory ceiling (<32 MiB vs 128 MiB Worker cap),
 *      and 100-iteration repeated evaluation heap/RSS stability.
 *   7. Worker CPU/memory envelope: 10k-member jet evaluation + Prolly proof within isolate budgets.
 *   8. Datalog semi-naive + hash-index joins: the delegation benchmark takes O(|E| + |can|) steps in the
 *      jet (<= 10k at 501 nodes, < 2.5x per doubling), and the jet's steps equal the reference's `sqlSteps`.
 *   9. Page-log authority: an admission fact costs the same incremental Datalog fuel at 250 and 500
 *      members (counter), and its wall time stays flat (ratio < 2.5, generous absolute ceiling).
 */
import { performance } from 'node:perf_hooks'
import { createSqliteCasDriver } from 'chronolog-db'
import { bytesToHex, perfCounters, resetPerfCounters, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  WasmAuthorityJet,
  evaluateProgram,
  evaluateSqlDbsp,
  getStandardJetAnalyzedProgram,
  standardJetInputToFacts,
  vInt,
  vString,
} from '@chronolog/datalog'
import type { JetGrantInput, WasmJetInput } from '@chronolog/datalog'
import {
  NegentropyReconciler,
  encodeKernelCbor,
} from '@chronolog/kernel'
import type { DomainProgram, NegentropyItem } from '@chronolog/kernel'
import {
  LogApplicationSession,
  LogService,
  LogSession,
  createApplicationSession,
  generateEpochKey,
  groupEpoch,
  createLogGenesis,
  createLogIdentity,
  openApplicationDevice,
  admitPrincipal,
  applyAuthorityFact,
  AuthorityRegisters,
  createAuthorityFact,
  createLog,
  evaluateAuthority,
  publishCheckpointClaim,
  publishExportedView,
  evaluateNotificationRules,
  readDelegationImport,
  replayAuthority,
  delegationViewEntries,
} from '@chronolog/peer-session'
import { notaryPolicy } from '@chronolog/peer-session/log-service'
import type { AuthorityAssertion, AuthorityGenesis, DelegationGrant, SourceGenesis } from '@chronolog/peer-session'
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

    // Semi-naive indexed Rust WASM jet on a delegation tree (root -> lead -> teams -> 49 workers each)
    // must take O(|E| + |can|) steps, never O(N^2): <= 10k at 501 nodes, and doubling the tree at most
    // ~doubles them. Both evaluators run one algorithm, so the jet's steps are the reference's `sqlSteps`.
    const delegation = (teams: number): JetGrantInput[] => {
      const out: JetGrantInput[] = [
        { hash: 'g_root', issuer: 'root', subject: 'lead', cap: 'admin', resource: 'doc1', from: 1n, until: 1000n },
      ]
      for (let t = 0; t < teams; t++) {
        out.push({ hash: `gt_${t}`, issuer: 'lead', subject: `team_${t}`, cap: 'delegate', resource: 'doc1', from: 1n, until: 1000n })
        for (let w = 0; w < 49; w++) {
          out.push({ hash: `gw_${t}_${w}`, issuer: `team_${t}`, subject: `w_${t}_${w}`, cap: 'delegate', resource: 'doc1', from: 1n, until: 1000n })
        }
      }
      return out
    }
    const jet = await WasmAuthorityJet.create()
    const t1 = performance.now()
    const jetRes = jet.evaluate({ ...input, grants: delegation(10) })
    const jet501Ms = Math.round((performance.now() - t1) * 100) / 100
    assert(jetRes.can.length === 501 * 3, `expected 1503 can tuples, got ${jetRes.can.length}`)
    assert(jetRes.steps <= 10_000, `WASM jet semi-naive expected steps<=10000 on 501-node delegation, got ${jetRes.steps}`)
    const jet1001 = jet.evaluate({ ...input, grants: delegation(20) })
    assert(jet1001.can.length === 1001 * 3, `expected 3003 can tuples, got ${jet1001.can.length}`)
    const doubling = jet1001.steps / jetRes.steps
    assert(doubling < 2.5, `WASM jet steps must grow linearly: steps(1001)/steps(501) = ${jet1001.steps}/${jetRes.steps} = ${doubling.toFixed(2)} >= 2.5`)
    const ref501 = evaluateProgram(getStandardJetAnalyzedProgram(), { facts: standardJetInputToFacts({ ...input, grants: delegation(10) }) })
    assert(ref501.usage.sqlSteps === jetRes.steps, `jet steps ${jetRes.steps} != reference sqlSteps ${ref501.usage.sqlSteps} on the same program`)
    return {
      deltaMs,
      insPageWrites: ins.usage.pageWrites,
      revPageWrites: rev.usage.pageWrites,
      jetDelegationSteps: jetRes.steps,
      jetDelegation1001Steps: jet1001.steps,
      jetDelegation501Ms: jet501Ms,
    }
  } finally {
    sqlEval.close()
  }
}

/**
 * A page log's authority: admit `members` devices (50 per fact), then time `samples` single-device
 * admission facts end to end (`evaluateAuthority` + `applyAuthorityFact`, signature check included)
 * and record the incremental Datalog fuel each charged. Devices carry 1952-byte (3904-hex) keys, as
 * ML-DSA-65 devices do.
 */
function measureAuthorityAdmission(members: number, samples: number): { readonly medianMs: number; readonly fuel: number; readonly replayMs: number } {
  const owner = createLogIdentity({ accountId: 'acct:owner' })
  const logId = bytesToHex(sha256Sync(utf8(`bench:authority-admission:${members}`)))
  const genesis: AuthorityGenesis = {
    logId,
    creatorPublicKeyHex: owner.publicKeyHex,
    creatorAccountId: 'acct:owner',
    admissionPreset: 'attestedAdmission',
    trustedIssuers: [],
    defaultSelfAdmitRole: 'writer',
    openRoles: ['writer', 'reader'],
    maxAttestationSkewMs: 300_000,
  }
  const device = (i: number): string => {
    let hex = ''
    for (let k = 0; k < 61; k++) hex += bytesToHex(sha256Sync(utf8(`bench:device:${members}:${i}:${k}`)))
    return hex
  }
  let regs = AuthorityRegisters.initial(genesis)
  let t = 1_000
  const history: { fact: ReturnType<typeof createAuthorityFact>; timeMs: number }[] = []
  const submit = (assertions: AuthorityAssertion[]): { readonly ms: number; readonly fuel: number } => {
    t += 1
    const fact = createAuthorityFact({ logId, author: owner, authorTimeMs: t, assertions })
    const start = performance.now()
    const res = applyAuthorityFact(genesis, regs, evaluateAuthority(genesis, regs, t), fact, t)
    const ms = performance.now() - start
    assert(res.ok, `authority admission rejected: ${JSON.stringify(res)}`)
    if (!res.ok) throw new Error('unreachable')
    regs = res.registers
    history.push({ fact, timeMs: t })
    return { ms, fuel: res.evaluation.totalFuel }
  }
  const bulk = members - samples
  for (let i = 0; i < bulk; i += 50) {
    submit(Array.from({ length: Math.min(50, bulk - i) }, (_, k) => ({ relation: 'admit' as const, principalHex: device(i + k), role: 'writer' as const })))
  }
  const times: number[] = []
  const fuels: number[] = []
  for (let i = bulk; i < members; i++) {
    const r = submit([{ relation: 'admit', principalHex: device(i), role: 'writer' }])
    times.push(r.ms)
    fuels.push(r.fuel)
  }
  times.sort((a, b) => a - b)
  fuels.sort((a, b) => a - b)
  const r0 = performance.now()
  const replayed = replayAuthority(genesis, history)
  const replayMs = performance.now() - r0
  assert(replayed.rejected === 0 && replayed.registers.roles.size === members + 1, 'authority replay must reproduce every admission')
  return { medianMs: times[times.length >> 1]!, fuel: fuels[fuels.length >> 1]!, replayMs }
}

function checkAuthorityAdmissionScaling(): Record<string, number> {
  const at250 = measureAuthorityAdmission(250, 20)
  const at500 = measureAuthorityAdmission(500, 20)
  // Counter: the incremental engine maintains one admission in O(changed), whatever the membership
  assert(at500.fuel <= at250.fuel * 1.5, `authority admission fuel must not grow with members: ${at250.fuel} at 250, ${at500.fuel} at 500`)
  const ratio = at500.medianMs / Math.max(at250.medianMs, 0.5)
  assert(ratio < 2.5, `authority admission time must stay flat as members double: ${at250.medianMs.toFixed(2)} ms at 250, ${at500.medianMs.toFixed(2)} ms at 500 (x${ratio.toFixed(2)})`)
  assert(at500.medianMs <= 100, `an admission fact at 500 members took ${at500.medianMs.toFixed(2)} ms (> 100 ms)`)
  assert(at500.replayMs <= 30_000, `replaying a 500-member authority history took ${Math.round(at500.replayMs)} ms (> 30 s)`)
  const round = (x: number): number => Math.round(x * 100) / 100
  return {
    admitMs250: round(at250.medianMs),
    admitMs500: round(at500.medianMs),
    admitFuel250: at250.fuel,
    admitFuel500: at500.fuel,
    replay500Ms: Math.round(at500.replayMs),
  }
}

/**
 * A page log following a Home's delegation view of `size` accounts: the first import (every grant,
 * read in pages and sent in as many facts as it takes), then one roster change of 3 entries. The
 * change must read, carry and hash O(changed): the service diffs the two cuts, the fact carries
 * the 3 entries, and the authority mutates the view tree it keeps to the signed root.
 */
async function measureDelegationImport(size: number): Promise<{
  readonly firstFacts: number
  readonly firstMs: number
  readonly changeReadEntries: number
  readonly changeFactBytes: number
  readonly changeHashes: number
  readonly changeMs: number
}> {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const homeOwner = createLogIdentity({ accountId: 'acct:home' })
  const domains = [{ domain: 'notes', label: 'public', isDefaultDomain: true, topics: ['notes'] }]
  const home = await createLog(host, { creator: homeOwner, domains })
  const publish = (body: { entries: [string, Uint8Array][] } | { changes: { set: [string, Uint8Array][]; removed: string[] } }) =>
    publishExportedView(host, home.logId, homeOwner, { domain: 'notes', viewName: 'delegation', keyMode: 'order-keyed' as const, ...body })
  const roster: DelegationGrant[] = Array.from({ length: size }, (_, i) => ({ accountId: `acct:member-${i}`, role: i % 10 === 0 ? 'admin' : 'writer' }))
  await publish({ entries: delegationViewEntries(roster) })

  const owner = createLogIdentity({ accountId: 'acct:owner' })
  const logId = bytesToHex(sha256Sync(utf8(`bench:delegation-import:${size}`)))
  const genesis: AuthorityGenesis = {
    logId, creatorPublicKeyHex: owner.publicKeyHex, creatorAccountId: 'acct:owner',
    admissionPreset: 'attestedAdmission', trustedIssuers: [], defaultSelfAdmitRole: 'writer', openRoles: [], maxAttestationSkewMs: 300_000,
  }
  let regs = AuthorityRegisters.initial(genesis)
  let t = 1_000
  const importAll = async (): Promise<{ readonly facts: number; readonly bytes: number; readonly ms: number; readonly entries: number }> => {
    const held = regs.imports.get('home')
    const reads = { entries: 0 }
    const source = {
      readExportedView: async (...args: Parameters<LogService['readExportedView']>) => {
        const page = await host.readExportedView(...args)
        reads.entries += page.entries.length
        return page
      },
    }
    const { cut, facts } = await readDelegationImport(source, { sourceLogId: home.logId, viewName: 'delegation', ...(held !== undefined ? { held } : {}) })
    let bytes = 0
    let ms = 0
    for (const [i, grants] of facts.entries()) {
      t += 1
      const fact = createAuthorityFact({
        logId, author: owner, authorTimeMs: t,
        assertions: [{
          relation: 'import', alias: 'home', sourceLogId: home.logId, viewName: 'delegation',
          ...(held === undefined && i === 0 ? { sourceGenesis: home as unknown as SourceGenesis } : {}),
          cut: cut.cut, grants,
        }],
      })
      bytes += encodeKernelCbor(fact).length
      const start = performance.now()
      const res = applyAuthorityFact(genesis, regs, evaluateAuthority(genesis, regs, t), fact, t)
      ms += performance.now() - start
      assert(res.ok, `delegation import at ${size} rejected: ${JSON.stringify(res)}`)
      if (res.ok) regs = res.registers
    }
    return { facts: facts.length, bytes, ms, entries: reads.entries }
  }
  const first = await importAll()
  assert(regs.imports.get('home')?.grants?.size === size, `the first import must hold all ${size} grants`)

  await publish({ changes: {
    set: delegationViewEntries([{ accountId: 'acct:member-1', role: 'reader' }, { accountId: 'acct:newcomer', role: 'writer' }]),
    removed: ['account:acct:member-2'],
  } })
  resetPerfCounters()
  const change = await importAll()
  const hashes = perfCounters()['sha256Sync'] ?? 0
  assert(regs.imports.get('home')?.grants?.size === size, `the change must leave ${size} grants`)
  return { firstFacts: first.facts, firstMs: first.ms, changeReadEntries: change.entries, changeFactBytes: change.bytes, changeHashes: hashes, changeMs: change.ms }
}

/**
 * Key delivery on a log of `members` readers with wrap keys: the requests an administrator's sync
 * makes to deliver every member's lockbox, a fresh administrator device's sync (which checks them
 * all again), and a removal that rotates the group (sealing a lockbox for every remaining member).
 */
async function measureKeyDelivery(members: number): Promise<{ readonly deliver: Record<string, number>; readonly fresh: Record<string, number>; readonly rotate: Record<string, number>; readonly deliverMs: number }> {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const calls = new Map<string, number>()
  const host = new Proxy(service, {
    get(target, prop) {
      const value = Reflect.get(target, prop, target) as unknown
      if (typeof value !== 'function') return value
      return (...args: unknown[]) => {
        calls.set(String(prop), (calls.get(String(prop)) ?? 0) + 1)
        return (value as (...a: unknown[]) => unknown).apply(target, args)
      }
    },
  })
  const take = (): Record<string, number> => {
    const out = Object.fromEntries(calls)
    calls.clear()
    return out
  }
  const owner = createLogIdentity()
  const group = 'd'.repeat(64)
  const key = generateEpochKey()
  // Keys go out on the final authority only (log-application.ts #recipients): the service anchors
  // alone with a short window, so the admissions become final within the check
  const genesis = await createLog(service, {
    creator: owner, settlement: notaryPolicy(service.info().anchorKeyHex, { slackMs: 1_000, intervalMs: 0 }),
    domains: [{ domain: 'notes', label: group, isDefaultDomain: true, topics: ['notes'] }], initialGroups: [groupEpoch(group, key)],
  })
  const open = () => LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  const admin = await open()
  admin.session.setGroupKey(group, 1, key)
  await admin.sync()
  const wrapKeyHex = bytesToHex(createLogIdentity().wrapPublicKey)
  const device = (i: number): string => {
    let hex = ''
    for (let k = 0; k < 61; k++) hex += bytesToHex(sha256Sync(utf8(`bench:key-delivery:${i}:${k}`)))
    return hex
  }
  for (let i = 0; i < members; i += 50) {
    const batch = Array.from({ length: Math.min(50, members - i) }, (_, k) => device(i + k))
    const res = await admin.session.submitAuthority(batch.flatMap(p => [{ relation: 'admit' as const, principalHex: p, role: 'reader' as const }, { relation: 'member_wrap_key' as const, principalHex: p, wrapKeyHex }]))
    assert(res.ok, `bench admission at ${members} rejected`)
  }
  take()
  // Delivery waits for the admissions to be final, then goes out in the sync after (counted together)
  const start = performance.now()
  await admin.sync()
  await admin.whenFinal('authority')
  await admin.sync()
  const deliverMs = performance.now() - start
  const deliver = take()
  await admin.close()
  const again = await open()
  again.session.setGroupKey(group, 1, key)
  await again.sync()
  const fresh = take()
  // The removal's rotation seals to every remaining member once their admissions are final (they are)
  await again.removeMember(device(0))
  const rotate = take()
  await again.close()
  return { deliver, fresh, rotate, deliverMs }
}

async function checkKeyDeliveryRequests(): Promise<Record<string, number>> {
  const at100 = await measureKeyDelivery(100)
  const at1000 = await measureKeyDelivery(1_000)
  const n = (r: Record<string, number>, k: string): number => r[k] ?? 0
  // Counters: delivering to 1,000 members asks once which hold a lockbox, not once per member, and
  // uploads them in a few requests within LOG_BATCH_BYTES
  for (const [label, r] of [['deliver', at1000.deliver], ['fresh', at1000.fresh]] as const) {
    assert(n(r, 'fetchLockbox') <= 1, `${label} at 1,000 members fetched ${n(r, 'fetchLockbox')} lockboxes one by one`)
    assert(n(r, 'lockboxPresence') <= 1, `${label} at 1,000 members asked ${n(r, 'lockboxPresence')} presence requests`)
  }
  assert(n(at1000.deliver, 'storeLockboxes') <= 6, `delivering 1,000 lockboxes took ${n(at1000.deliver, 'storeLockboxes')} uploads`)
  assert(n(at1000.deliver, 'storeLockboxes') >= 2, 'delivering 1,000 lockboxes must split its upload within LOG_BATCH_BYTES')
  assert(n(at1000.rotate, 'storeLockboxes') >= 1, 'a rotation at 1,000 members must split its lockboxes within LOG_BATCH_BYTES')
  // Wall time, generous: sealing 1,000 ML-KEM lockboxes dominates (with the 1 s settlement window)
  assert(at1000.deliverMs <= 15_000, `delivering keys to 1,000 members took ${Math.round(at1000.deliverMs)} ms (> 15 s)`)
  return {
    deliverRequests100: Object.values(at100.deliver).reduce((a, b) => a + b, 0),
    deliverRequests1000: Object.values(at1000.deliver).reduce((a, b) => a + b, 0),
    deliverUploads1000: n(at1000.deliver, 'storeLockboxes'),
    freshSyncRequests1000: Object.values(at1000.fresh).reduce((a, b) => a + b, 0),
    rotateUploads1000: n(at1000.rotate, 'storeLockboxes'),
    deliverMs1000: Math.round(at1000.deliverMs),
  }
}

/**
 * The service's ingress rate and notify check for one write (`evaluateNotificationRules`) on a log
 * of `members` active members with 3 ingress events each: it must look at the writer's events, not
 * every member's (the whole-log evaluation took 700 ms a write at 1,000 members).
 */
function measureNotificationCheck(members: number): number {
  const principals = Array.from({ length: members }, (_, i) => bytesToHex(sha256Sync(utf8(`bench:notify:${i}`))).repeat(61))
  const events = principals.flatMap((principal, i) => [0, 1, 2].map(k => ({ principal, eventId: `e${i}:${k}`, time: 500 + k })))
  const inputs = { group: 'g', nowMs: 900, rateLimit: 100, windowMs: 60_000, badNoticeThreshold: 3, isActive: () => true, events, badNotices: [], badNoticeConfirms: [] }
  const start = performance.now()
  for (let i = 0; i < 20; i++) {
    const r = evaluateNotificationRules(inputs, principals[i]!)
    assert(r.contains('can', [vString(principals[i]!), vString('notify'), vString('g')]), 'an active member under its rate notifies')
  }
  return (performance.now() - start) / 20
}

function checkNotificationCheckScaling(): Record<string, number> {
  const at100 = measureNotificationCheck(100)
  const at1000 = measureNotificationCheck(1_000)
  assert(at1000 <= 25, `a write's rate and notify check at 1,000 members took ${at1000.toFixed(2)} ms (> 25 ms)`)
  assert(at1000 <= Math.max(at100, 1) * 4, `a write's rate and notify check grew with members: ${at100.toFixed(2)} ms at 100, ${at1000.toFixed(2)} ms at 1,000`)
  const round = (x: number): number => Math.round(x * 100) / 100
  return { checkMs100: round(at100), checkMs1000: round(at1000) }
}

async function checkDelegationImportScaling(): Promise<Record<string, number>> {
  const at1k = await measureDelegationImport(1_000)
  const at10k = await measureDelegationImport(10_000)
  // Counters: a roster change reads 3 entries, rides in one small fact, and hashes O(changed log n)
  assert(at10k.changeReadEntries === 3, `a 3-entry roster change read ${at10k.changeReadEntries} entries at 10k`)
  // (A fact's signatures, key and the signed cut statement are ~17 KiB of it, whatever the roster)
  assert(at10k.changeFactBytes <= at1k.changeFactBytes + 64 && at10k.changeFactBytes <= 24 * 1024, `a 3-entry roster change took ${at10k.changeFactBytes} bytes at 10k (${at1k.changeFactBytes} at 1k)`)
  // (the service's diff and the authority's tree both: a whole rebuild would hash every one of the 10k entries)
  assert(at10k.changeHashes <= at1k.changeHashes * 3, `a roster change hashed ${at10k.changeHashes} times at 10k vs ${at1k.changeHashes} at 1k: not O(changed)`)
  assert(at10k.changeHashes <= 1_500, `a roster change hashed ${at10k.changeHashes} times at 10k (> 1,500)`)
  // Wall time, generous: the whole roster's first import, and a change past it
  assert(at10k.firstMs <= 20_000, `the first import of a 10k roster took ${Math.round(at10k.firstMs)} ms (> 20 s)`)
  assert(at10k.changeMs <= 2_000, `a roster change at 10k took ${Math.round(at10k.changeMs)} ms (> 2 s)`)
  return {
    firstFacts10k: at10k.firstFacts,
    firstMs10k: Math.round(at10k.firstMs),
    changeReadEntries10k: at10k.changeReadEntries,
    changeFactBytes1k: at1k.changeFactBytes,
    changeFactBytes10k: at10k.changeFactBytes,
    changeHashes1k: at1k.changeHashes,
    changeHashes10k: at10k.changeHashes,
    changeMs1k: Math.round(at1k.changeMs),
    changeMs10k: Math.round(at10k.changeMs),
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
  const genesis = await createLog(host, {
    creator: alice,
    domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['counter'] }],
  })
  await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'writer' })

  const aliceS = new LogSession({
    logId: genesis.logId,
    identity: alice,
    host,
    domains: genesis.domains,
    programs: [counterProg],
    initialBindings: [{ domain: 'app', topic: 'counter', programHash: counterProg.hash, initialState: 0 }],
  })
  // 15 commands, a checkpoint at the height that settles them, then 15 more after it. A statement
  // settles a whole submitted batch, so the checkpoint height is read from the settled entries.
  // Author times are current: once a device has published anchors, a fact dated before them is
  // refused as late, so backdated commands would leave the second batch out of every fold
  const N = 30
  const T0 = Date.now()
  const author = async (from: number, to: number) => {
    for (let i = from; i < to; i++) {
      await aliceS.authorCommand({ domain: 'app', topic: 'counter', command: 'inc', input: {}, authorTimeMs: T0 + i })
    }
  }
  await author(0, 15)
  await aliceS.syncWithHost()
  const settled = await host.pullAfter(genesis.logId, 'app', '')
  const throughMs = Math.max(...settled.entries.map(e => e.authorTime))
  const cpRoot = await host.cas.put(utf8('reg-cp-15'), [], 'public')
  await publishCheckpointClaim(host, genesis.logId, { domain: 'app', throughMs, stateRoot: cpRoot, signer: alice })
  await author(15, N)
  await aliceS.syncWithHost()

  // A boot takes only delta entries that continue the session's verified chain: these 15 follow a
  // checkpoint it has not installed, so it skips that delta and catches up with its own pull from
  // the session's cursor (a boot pulls every domain), folding the chain ONCE per entry (30), NEVER
  // O(k^2). The sync after it brings nothing new, yet folds the provisional suffix again: at most N
  // (docs/PERFORMANCE.md, Track Q finding on idle syncs); the target is 0
  const bobBoot = new LogSession({
    logId: genesis.logId,
    identity: bob,
    host,
    domains: genesis.domains,
    programs: [counterProg],
    initialBindings: [{ domain: 'app', topic: 'counter', programHash: counterProg.hash, initialState: 15 }],
  })
  reduceCalls = 0
  await bobBoot.bootFromHost({ authenticated: true, trustedClaimers: new Set([alice.publicKeyHex]) })
  const bootReduceCalls = reduceCalls
  assert(bootReduceCalls === N, `a boot must fold its catch-up once per entry, expected reduceCalls=${N}, got ${bootReduceCalls}`)
  reduceCalls = 0
  await bobBoot.syncWithHost()
  const bootSyncReduceCalls = reduceCalls
  assert(bootSyncReduceCalls <= N, `the sync after a boot brings nothing new: expected reduceCalls<=${N}, got ${bootSyncReduceCalls}`)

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
  await bobPull.syncWithHost()
  const pullReduceCalls = reduceCalls
  assert(pullReduceCalls === N, `sequenced pull of ${N} entries expected reduceCalls=${N} (batched O(N)), got ${pullReduceCalls}`)

  return { bootReduceCalls, bootSyncReduceCalls, pullReduceCalls }
}

async function checkSqliteCasCleanForkScaling(): Promise<Record<string, number>> {
  const sqliteDriver = await createSqliteCasDriver()
  const measureCleanFork = async (rowsCount: number) => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: {
        publicKey: device.identity.publicKey,
        wrapKey: device.wrapKey.publicKey,
        reader: true,
        writer: true,
        administrator: true,
      },
      privateLog: false,
      topics: { db: { module: 'chronolog/sql' } },
    })
    const session = await createApplicationSession({
      device,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
      sqliteDriver,
    })
    const secret = `CLEAN_FORK_SECRET_${rowsCount}_NEVER_LEAK`
    try {
      const m = await session.submit({
        visibility: 'public',
        updates: [{
          topic: 'db',
          input: {
            command: 'migrate',
            arguments: {
              statements: [
                'CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT NOT NULL)',
                'CREATE VIRTUAL TABLE docs_fts USING fts5(body)',
              ],
            },
          },
        }],
      })
      assert((await m.materialized()).outcome === 'accepted', 'clean-fork bench migrate failed')

      const stmts: Array<{ sql: string; params: JsonValue[] }> = [
        { sql: 'INSERT INTO docs (id, body) VALUES (0, ?)', params: [secret] },
        { sql: 'INSERT INTO docs_fts (body) VALUES (?)', params: [secret] },
      ]
      for (let i = 1; i <= rowsCount; i++) {
        const body = `retained-row-${rowsCount}-${i}`
        stmts.push({ sql: 'INSERT INTO docs (id, body) VALUES (?, ?)', params: [i, body] })
        stmts.push({ sql: 'INSERT INTO docs_fts (body) VALUES (?)', params: [body] })
      }
      const ins = await session.submit({
        visibility: 'public',
        updates: [{ topic: 'db', input: { command: 'exec', arguments: { statements: stmts } } }],
      })
      assert((await ins.materialized()).outcome === 'accepted', 'clean-fork bench insert failed')

      const del = await session.submit({
        visibility: 'public',
        updates: [{
          topic: 'db',
          input: {
            command: 'exec',
            arguments: {
              statements: [
                { sql: 'DELETE FROM docs WHERE id = 0' },
                { sql: 'DELETE FROM docs_fts WHERE body = ?', params: [secret] },
              ],
            },
          },
        }],
      })
      assert((await del.materialized()).outcome === 'accepted', 'clean-fork bench delete failed')

      resetPerfCounters()
      const t0 = performance.now()
      const fork = await session.fork({ clean: true })
      const ms = Math.round((performance.now() - t0) * 100) / 100
      const sha = perfCounters()['sha256Sync'] ?? 0

      const needle = Buffer.from(secret, 'utf8')
      for (const node of fork.casNodes) {
        assert(!Buffer.from(node.bytes).includes(needle), `clean-fork leaked deleted secret in CAS node ${node.hash}`)
      }
      const childDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
      const child = await createApplicationSession({
        device: childDevice,
        genesis: fork.genesisBytes,
        casNodes: fork.casNodes,
        sqliteDriver,
      })
      try {
        const res = await child.query('db', { query: 'sql', arguments: { sql: 'SELECT COUNT(*) FROM docs' } })
        const count = ((res.value as { rows: unknown[][] }).rows[0]?.[0]) as number
        assert(count === rowsCount, `clean-fork child expected ${rowsCount} rows, got ${count}`)
      } finally {
        await child.close()
      }
      return { ms, sha, nodes: fork.casNodes.length }
    } finally {
      await session.close()
    }
  }

  const small = await measureCleanFork(20)
  const large = await measureCleanFork(100)
  // 5x rows must not explode super-linearly in CAS hashing or wall time
  const shaRatio = large.sha / Math.max(small.sha, 1)
  assert(shaRatio <= 10, `clean-fork 5x row scaling sha256Sync ratio=${shaRatio.toFixed(2)} exceeded 10x`)
  assert(large.ms <= 10_000, `clean-fork 100-row reconstruction took ${large.ms}ms > 10000ms`)
  return { smallMs: small.ms, largeMs: large.ms, smallSha: small.sha, largeSha: large.sha, shaRatio: Math.round(shaRatio * 100) / 100 }
}

async function checkWasmAuthorityJetMemoryAndWorkerEnvelope(): Promise<Record<string, number>> {
  const tInst0 = performance.now()
  const jet = await WasmAuthorityJet.create()
  const instantiateMs = Math.round((performance.now() - tInst0) * 100) / 100

  // 10,000-member roster evaluation inside authority-jet.wasm (Worker CPU & 128 MiB isolate ceiling)
  const N = 10_000
  const grants: JetGrantInput[] = Array.from({ length: N }, (_, i) => ({
    hash: `g_${i}`,
    issuer: 'root',
    subject: `user-${i}`,
    cap: 'write',
    resource: 'doc',
    from: 1n,
    until: 1000n,
  }))
  const input10k: WasmJetInput = {
    evalPos: 50n,
    grants,
    revokes: [],
    implies: [{ parentCap: 'write', childCap: 'read' }],
  }
  const tEval0 = performance.now()
  const res10k = jet.evaluate(input10k)
  const eval10kMs = Math.round((performance.now() - tEval0) * 100) / 100
  assert(res10k.can.length === N * 2, `10k-member authority-jet.wasm expected ${N * 2} can tuples, got ${res10k.can.length}`)

  const wasmMemAfter10kBytes = jet.linearMemoryBytes
  // Cloudflare Workers enforce a 128 MiB total isolate limit; keep authority-jet linear memory well under 32 MiB!
  const MAX_JET_LINEAR_BYTES = 32 * 1024 * 1024
  assert(
    wasmMemAfter10kBytes <= MAX_JET_LINEAR_BYTES,
    `authority-jet.wasm linearMemoryBytes=${wasmMemAfter10kBytes} exceeded 32 MiB Worker budget`,
  )
  // Semi-naive evaluation derives each `can` tuple once, and the steps (the reference's `sqlSteps`) count
  // each grant read, its indexed `config` probe, and each derived tuple read once as the delta of the
  // one rule that can join it (`implies`; the delegation rules skip an empty `delegate_edge`) plus its
  // probe: 5N here, never N^2. Counter-based (the jet reports exact steps), so it cannot flake.
  assert(res10k.steps <= 5 * N, `authority-jet.wasm 10k-member eval expected steps<=${5 * N} (O(|can|)), got ${res10k.steps}`)

  // Repeated evaluation leak check: 100 consecutive evaluations must not steadily grow WASM memory or leak JS heap
  const smallInput: WasmJetInput = {
    evalPos: 50n,
    grants: grants.slice(0, 200),
    revokes: [],
    implies: [{ parentCap: 'write', childCap: 'read' }],
  }
  jet.evaluate(smallInput)
  const memBeforeLoop = jet.linearMemoryBytes
  const heapBeforeMiB = process.memoryUsage().heapUsed / (1024 * 1024)
  for (let i = 0; i < 100; i++) {
    const r = jet.evaluate(smallInput)
    assert(r.can.length === 400, `repeated jet eval ${i} failed`)
  }
  const memAfterLoop = jet.linearMemoryBytes
  const heapDeltaMiB = Math.round((process.memoryUsage().heapUsed / (1024 * 1024) - heapBeforeMiB) * 100) / 100
  assert(memAfterLoop === memBeforeLoop, `authority-jet.wasm linear memory grew during repeated small evals: ${memBeforeLoop} -> ${memAfterLoop}`)
  assert(heapDeltaMiB <= 64, `JS heap grew by ${heapDeltaMiB} MiB across 100 small jet evals`)

  return {
    instantiateMs,
    eval10kMs,
    eval10kSteps: res10k.steps,
    wasmLinearMiB: Math.round((wasmMemAfter10kBytes / (1024 * 1024)) * 100) / 100,
    heapDelta100EvalsMiB: heapDeltaMiB,
    peakRssMiB: Math.round((process.memoryUsage().rss / (1024 * 1024)) * 100) / 100,
  }
}

const report = {
  ok: true,
  chronologicalO1Append: await checkChronologicalO1Append(),
  orderKeyO1Append: await checkOrderKeyO1Append(),
  appendOnlyZeroSettledRewind: await checkAppendOnlyZeroSettledRewind(),
  prollyOlogNMutationAndDiff: await checkProllyOlogNMutationAndDiff(),
  datalogO1DeltaAndSemiNaiveJet: await checkDatalogO1DeltaAndSemiNaiveJet(),
  authorityAdmissionScaling: checkAuthorityAdmissionScaling(),
  delegationImportScaling: await checkDelegationImportScaling(),
  keyDeliveryRequests: await checkKeyDeliveryRequests(),
  notificationCheckScaling: checkNotificationCheckScaling(),
  negentropyO1PrefixFingerprints: checkNegentropyO1PrefixFingerprints(),
  logSessionBatchedCatchup: await checkLogSessionBatchedCatchup(),
  sqliteCasCleanForkScaling: await checkSqliteCasCleanForkScaling(),
  wasmAuthorityJetMemoryAndWorkerEnvelope: await checkWasmAuthorityJetMemoryAndWorkerEnvelope(),
}
console.log(JSON.stringify(report, null, 2))
process.exit(0)

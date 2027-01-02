/**
 * Deterministic algorithmic & hot-path regression guard (`pnpm bench:check`).
 *
 * Uses exact counters (`perfCounters()`, the rows that rules looked at, CAS reads) to
 * assert that core Chronolog invariants never silently regress to O(N) or O(N^2). Every algorithmic
 * assertion is a counter, so it does not flake on noisy CI runners. Timings in the report are
 * informational only, except the notification check's (it once took 700 ms a write):
 *   1. Appending a signed fact invokes QuickJS once with bounded hashing work.
 *   2. A retry of the original request runs no reducer.
 *   3. Duplicate peer delivery leaves the fold untouched.
 *   4. A single Prolly mutation rewrites only the affected paths.
 *   5. SQLite-CAS clean-fork reconstruction scaling + zero deleted-secret leakage.
 *   6. Page-log authority: an admission costs the rules the same work at 250 and 500 members (counter).
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import { RIGHTS_REF, rightsWork } from '@chronolog/authority/rights'
import './lib/contain-tmp.ts'
import { readFile } from 'node:fs/promises'
import { performance } from 'node:perf_hooks'
import { createSqliteCasDriver } from 'chronolog-db'
import { bytesToHex, perfCounters, principalOf, resetPerfCounters, sha256Sync, utf8 } from '@chronolog/canonical'
import { NegentropyReconciler } from '@chronolog/kernel/negentropy'
import type { NegentropyItem } from '@chronolog/kernel/negentropy'
import { genesisSigners, ACCOUNTS, ANYONE, SIGN_INS, STANDARD_WORDS_REF, LogApplicationSession, LogService, type LogSession, generateEpochKey, groupEpoch, createLogIdentity, notaryPolicy, applyAuthorityEntry, AuthorityRegisters, createAuthorityEntry, createLog, replayAuthority, QUICKJS_INTERPRETER_REF } from '@chronolog/peer-session'
import type { AuthorityAssertion, AuthorityGenesis } from '@chronolog/peer-session'
import { encodeLogWire } from '../packages/peer-session/src/log-wire.js'
import { LOG_BATCH_BYTES } from '../packages/peer-session/src/log-session-wire-limits.js'
import {
  buildProllyTree,
  diffProllyTreeHashes,
  mutateProllyTree,
  setProllyEntry,
} from '@chronolog/prolly'
import type { ProllyEntry } from '@chronolog/prolly'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { seedStandardModules } from '@chronolog/materializer'
import { reconstructCleanForkDb } from '@chronolog/derivations/clean-fork'

/** A key is let in, and given a role on the page. */
const admitAs = (key: string, role: string): AuthorityAssertion[] =>
  [{ relation: 'admit', key: principalOf(key), at: '/' }, { relation: 'power', who: `pid:${principalOf(key)}`, may: [`role:${role}`], at: '/' }]

function assert(cond: boolean, message: string): void {
  if (!cond) throw new Error(`BENCH_REGRESSION: ${message}`)
}

const kvProgram = await readFile(new URL('./lib/log-bench-kv.mjs', import.meta.url))

async function openBenchLog() {
  const identity = createLogIdentity()
  const host = new LogService()
  const genesis = await createLog(host, { creator: identity })
  const app = await LogApplicationSession.open({ identity, host, genesis, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  await app.sync()
  return app
}

async function checkLogAppend(): Promise<Record<string, number>> {
  const app = await openBenchLog()
  try {
    const hash = await app.cas.put(kvProgram, [], 'public')
    await app.bindTopic({ topic: 'kv', module: `cas:sha256-${hash}`, initialState: {} })
    app.setOnline(false)
    for (let i = 0; i < 60; i++) {
      const op = await app.write('kv', 'set', { k: `k${i}`, v: i })
      assert((await op.materialized()).outcome === 'accepted', 'kv prefix write failed')
    }
    const append = () => app.write('kv', 'set', { k: 'tip', v: 999 }, { operationId: 'op-tip' })
    resetPerfCounters()
    const t0 = performance.now()
    const tip = await append()
    const ms = Math.round((performance.now() - t0) * 100) / 100
    const counters = perfCounters()
    assert(app.topic<Record<string, number>>('kv')?.tip === 999, 'tip missing from fold')
    assert(counters['vm.reduce'] === 1, 'tip append must run exactly one reducer')
    assert((counters.sha256Sync ?? 0) <= 64, 'tip append exceeded 64 hashes')
    const { entries } = await app.session.peerEntries('/', [tip.id])
    resetPerfCounters()
    assert((await append()).id === tip.id, 'retry changed the signed fact')
    const duplicate = await app.session.ingestPeerEntries('/', entries.map(({ entry }) => entry))
    assert(duplicate.accepted[0] === tip.id && duplicate.added.length === 0, 'duplicate delivery changed the log')
    assert((perfCounters()['vm.reduce'] ?? 0) === 0, 'retry or duplicate delivery ran a reducer')
    return { ms, vmReduce: counters['vm.reduce'] ?? 0, sha256Sync: counters.sha256Sync ?? 0 }
  } finally {
    await app.close()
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

/**
 * A page log's authority: admit `members` devices (50 per fact), then time `samples` single-device
 * admission facts end to end (`applyAuthorityEntry`, signature check included)
 * and record how many rows the rules looked at and changed for each. Devices carry 1952-byte (3904-hex) keys, as
 * ML-DSA-65 devices do.
 */
function measureAuthorityAdmission(members: number, samples: number): { readonly medianMs: number; readonly reads: number; readonly replayMs: number } {
  const owner = createLogIdentity()
  const logId = bytesToHex(sha256Sync(utf8(`bench:authority-admission:${members}`)))
  const genesis: AuthorityGenesis = {
    logId,
    creator: owner.id, signers: genesisSigners(owner.publicKeyHex),
    creatorAccountId: 'acct:owner',
    rights: RIGHTS_REF,
    words: STANDARD_WORDS_REF, interpreter: QUICKJS_INTERPRETER_REF,
    groups: SIGN_INS,
    powers: [{ who: 'acct:acct:owner', may: ['*'], at: '/' }, { who: ACCOUNTS, may: ['role:writer'], at: '/' }, { who: ANYONE, may: ['role:reader'], at: '/' }],
    maxAttestationSkewMs: 300_000,
  }
  const device = (i: number): string => {
    let hex = ''
    for (let k = 0; k < 61; k++) hex += bytesToHex(sha256Sync(utf8(`bench:device:${members}:${i}:${k}`)))
    return hex
  }
  let regs = AuthorityRegisters.initial(genesis)
  let t = 1_000
  const history: { entry: ReturnType<typeof createAuthorityEntry>['said']; timeMs: number }[] = []
  const submit = (assertions: AuthorityAssertion[]): { readonly ms: number; readonly reads: number } => {
    t += 1
    const { said: entry } = createAuthorityEntry({ logId, author: owner, authorTimeMs: t, assertions })
    const before = rightsWork.reads, start = performance.now()
    const res = applyAuthorityEntry(genesis, regs, entry, t)
    const ms = performance.now() - start
    assert(res.ok, `authority admission rejected: ${JSON.stringify(res)}`)
    if (!res.ok) throw new Error('unreachable')
    regs = res.registers
    history.push({ entry, timeMs: t })
    return { ms, reads: rightsWork.reads - before }
  }
  const bulk = members - samples
  for (let i = 0; i < bulk; i += 50) {
    submit(Array.from({ length: Math.min(50, bulk - i) }, (_, k) => admitAs(device(i + k), 'writer')).flat())
  }
  const times: number[] = []
  const reads: number[] = []
  for (let i = bulk; i < members; i++) {
    const r = submit(admitAs(device(i), 'writer'))
    times.push(r.ms)
    reads.push(r.reads)
  }
  times.sort((a, b) => a - b)
  reads.sort((a, b) => a - b)
  const r0 = performance.now()
  const replayed = replayAuthority(genesis, history)
  const replayMs = performance.now() - r0
  assert(replayed.rejected === 0 && replayed.registers.devices.size === members + 1, 'authority replay must reproduce every admission')
  return { medianMs: times[times.length >> 1]!, reads: reads[reads.length >> 1]!, replayMs }
}

function checkAuthorityAdmissionScaling(): Record<string, number> {
  const at250 = measureAuthorityAdmission(250, 20)
  const at500 = measureAuthorityAdmission(500, 20)
  // One admission reads the same rows, whatever the membership
  assert(at500.reads === at250.reads, `an admission must not read more with more members: ${at250.reads} at 250, ${at500.reads} at 500`)
  const round = (x: number): number => Math.round(x * 100) / 100
  return {
    admitMs250: round(at250.medianMs),
    admitMs500: round(at500.medianMs),
    admitReads250: at250.reads,
    admitReads500: at500.reads,
    replay500Ms: Math.round(at500.replayMs),
  }
}

/** The requests of one step, and the bytes of those that carry lockboxes. */
interface KeyDelivery { readonly calls: Record<string, number>; readonly sentBytes: number; readonly largestBytes: number }

/**
 * Key delivery on a log of `members` readers with wrap keys: the requests an administrator's sync
 * makes to deliver every member's lockbox, a fresh administrator device's sync (which checks them
 * all again), and a removal that rotates the group (sealing a lockbox for every remaining member).
 */
async function measureKeyDelivery(members: number): Promise<{ readonly deliver: KeyDelivery; readonly fresh: KeyDelivery; readonly rotate: KeyDelivery; readonly deliverMs: number }> {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const calls = new Map<string, number>(), sent = { all: 0, largest: 0 }
  const host = new Proxy(service, {
    get(target, prop) {
      const value = Reflect.get(target, prop, target) as unknown
      if (typeof value !== 'function') return value
      return (...args: unknown[]) => {
        calls.set(String(prop), (calls.get(String(prop)) ?? 0) + 1)
        // Lockboxes of a new epoch go along with the entry that starts it
        if (prop === 'storeLockboxes' || prop === 'submitEntries' && (args[1] as { readonly domain: string }).domain === 'authority') {
          const bytes = encodeLogWire(args.slice(1)).length
          sent.all += bytes
          sent.largest = Math.max(sent.largest, bytes)
        }
        return (value as (...a: unknown[]) => unknown).apply(target, args)
      }
    },
  })
  const take = (): KeyDelivery => {
    const out = { calls: Object.fromEntries(calls), sentBytes: sent.all, largestBytes: sent.largest }
    calls.clear()
    sent.all = sent.largest = 0
    return out
  }
  const owner = createLogIdentity()
  const group = 'd'.repeat(64)
  const key = generateEpochKey()
  // Keys go out on the authority as the admin folds it, provisional admissions included
  // (`LogGroupKeys.recipients`, log-application-group-keys.ts): delivery never waits for finality. The log uses the
  // service's debounced notary with its default window, as a hosted page does
  const genesis = await createLog(service, {
    creator: owner, finality: notaryPolicy(service.info().voterId),
    settings: { '/': { readers: { group } } }, initialGroups: [groupEpoch(group, key)],
  })
  const open = () => LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  const admin = await open()
  admin.session.setGroupKey(group, key)
  await admin.sync()
  const wrapKeyHex = bytesToHex(createLogIdentity().wrapPublicKey)
  const device = (i: number): string => {
    let hex = ''
    for (let k = 0; k < 61; k++) hex += bytesToHex(sha256Sync(utf8(`bench:key-delivery:${i}:${k}`)))
    return hex
  }
  for (let i = 0; i < members; i += 50) {
    const batch = Array.from({ length: Math.min(50, members - i) }, (_, k) => device(i + k))
    const res = await admin.session.submitAuthority(batch.flatMap(p => [...admitAs(p, 'reader'), { relation: 'member_wrap_key' as const, principalHex: p, wrapKeyHex }]))
    assert(res.ok, `bench admission at ${members} rejected`)
  }
  take()
  // Delivery goes out in the next sync, on the provisional admissions
  const start = performance.now()
  await admin.sync()
  const deliverMs = performance.now() - start
  const deliver = take()
  await admin.close()
  const again = await open()
  again.session.setGroupKey(group, key)
  await again.sync()
  const fresh = take()
  // The removal's rotation seals to every remaining member
  await again.removeDevice(device(0))
  const rotate = take()
  await again.close()
  return { deliver, fresh, rotate, deliverMs }
}

async function checkKeyDeliveryRequests(): Promise<Record<string, number>> {
  const at100 = await measureKeyDelivery(100)
  const at1000 = await measureKeyDelivery(1_000)
  const n = ({ calls }: KeyDelivery, k: string): number => calls[k] ?? 0
  const requests = ({ calls }: KeyDelivery): number => Object.values(calls).reduce((a, b) => a + b, 0)
  // Counters: delivering to 1,000 members asks once which hold a lockbox, not once per member, and
  // uploads them in a few requests within LOG_BATCH_BYTES
  for (const [label, r] of [['deliver', at1000.deliver], ['fresh', at1000.fresh]] as const) {
    assert(n(r, 'fetchLockbox') <= 1, `${label} at 1,000 members fetched ${n(r, 'fetchLockbox')} lockboxes one by one`)
    assert(n(r, 'lockboxPresence') <= 1, `${label} at 1,000 members asked ${n(r, 'lockboxPresence')} presence requests`)
  }
  for (const [label, r] of [['delivering 1,000 lockboxes', at1000.deliver], ['a rotation at 1,000 members', at1000.rotate]] as const) {
    assert(r.sentBytes > 999 * 1_088, `${label} sent ${r.sentBytes} bytes: not one for every member`)
    assert(n(r, 'storeLockboxes') <= 6, `${label} took ${n(r, 'storeLockboxes')} uploads`)
    // (and a few KB for the request around them)
    assert(r.largestBytes <= LOG_BATCH_BYTES + 16 * 1024, `${label} sent ${r.largestBytes} bytes at once`)
  }
  // Wall time, generous: sealing 1,000 ML-KEM lockboxes dominates
  return {
    deliverRequests100: requests(at100.deliver),
    deliverRequests1000: requests(at1000.deliver),
    deliverUploads1000: n(at1000.deliver, 'storeLockboxes'),
    deliverLargestBytes1000: at1000.deliver.largestBytes,
    freshSyncRequests1000: requests(at1000.fresh),
    rotateLargestBytes1000: at1000.rotate.largestBytes,
    deliverMs1000: Math.round(at1000.deliverMs),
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
  let clock = 1_700_000_000_000
  const now = () => clock
  const host = new LogService({ now, autoVote: false })
  const identity = createLogIdentity()
  const genesis = await createLog(host, {
    creator: identity,
    finality: notaryPolicy(host.info().voterId, { quietMs: 1_000, intervalMs: 0 }),
  })
  const options = { host, genesis, now, syncIntervalMs: 0 }
  const writer = await LogApplicationSession.open({ ...options, identity, store: new MemoryBytesStore() })
  const batchSize = 15
  const appendBatch = async (start: number) => {
    for (let i = start; i < start + batchSize; i++) {
      clock++
      await writer.write('kv', 'set', { k: 'value', v: i + 1 })
    }
    await writer.sync()
    await host.vote()
    // Past the slack, and past the last write's date: a device's dates always rise, so they may be ahead of a clock that hardly moves
    clock += 1_100
    await host.vote()
    await writer.sync()
    await writer.sync()
  }
  try {
    await writer.sync()
    const hash = await writer.cas.put(kvProgram, [], 'public')
    await writer.bindTopic({ topic: 'kv', module: `cas:sha256-${hash}`, initialState: {} })
    await appendBatch(0)
    assert((await writer.publishCheckpoint('/')).length === 1, 'checkpoint was not published')
    await appendBatch(batchSize)
  } finally {
    await writer.close()
  }

  // Compare a cold checkpoint read with a reader explicitly requesting full replay.
  const read = async (trust: 'admins' | 'none') => {
    resetPerfCounters()
    const reader = await LogApplicationSession.open({
      ...options, identity: createLogIdentity(), store: new MemoryBytesStore(), checkpoints: { trust },
    })
    try {
      await reader.caughtUp()
      const session: LogSession = reader.session
      assert((session.checkpointBaseOf('/') !== undefined) === (trust === 'admins'), 'unexpected checkpoint selection')
      assert(reader.topic<{ value: number }>('kv')?.value === 2 * batchSize, 'catch-up lost the tip')
      const reductions = () => perfCounters()['vm.reduce'] ?? 0
      const count = reductions()
      await reader.sync()
      assert(reductions() === count, 'a repeated sync refolded the batch')
      return { count, root: session.computeStateRoot() }
    } finally {
      await reader.close()
    }
  }
  const boot = await read('admins')
  const replay = await read('none')
  assert(boot.root === replay.root, 'checkpoint catch-up diverged from genesis replay')
  assert(boot.count === batchSize, `checkpoint tail ran ${boot.count} reducers`)
  assert(replay.count === 2 * batchSize, `full replay ran ${replay.count} reducers`)
  return { bootReduceCalls: boot.count, bootSyncReduceCalls: boot.count, pullReduceCalls: replay.count }
}

async function checkSqliteCasCleanForkScaling(): Promise<Record<string, number>> {
  const sqliteDriver = await createSqliteCasDriver()
  const measureCleanFork = async (rowsCount: number) => {
    const session = await openBenchLog()
    const secret = `CLEAN_FORK_SECRET_${rowsCount}_NEVER_LEAK`
    try {
      const imports = await seedStandardModules(session.cas)
      await session.bindTopic({ topic: 'db', module: imports['chronolog/sql']!, imports })
      session.setOnline(false)
      const m = await session.submit({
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
        updates: [{ topic: 'db', input: { command: 'exec', arguments: { statements: stmts } } }],
      })
      assert((await ins.materialized()).outcome === 'accepted', 'clean-fork bench insert failed')

      const del = await session.submit({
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
      const source = session.topic<{ dbRoot: string }>('db')
      if (!source) throw new Error('Missing source database')
      const targetCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const { cleanDbRoot } = reconstructCleanForkDb({
        driver: sqliteDriver, cas: session.cas, sourceDbRoot: parseCasRef(source.dbRoot), targetCas,
      })
      const ms = Math.round((performance.now() - t0) * 100) / 100
      const sha = perfCounters()['sha256Sync'] ?? 0
      const needle = Buffer.from(secret, 'utf8')
      const nodes = await targetCas.collectSubgraph([cleanDbRoot], { allowedPartition: 'public' })
      assert(nodes.length > 0, 'clean fork has no reachable database pages')
      for (const node of nodes) {
        assert(!Buffer.from(node.bytes).includes(needle), `clean-fork leaked deleted secret in CAS node ${node.hash}`)
      }
      const child = sqliteDriver.openDb({
        dbRoot: cleanDbRoot, cas: targetCas, partition: 'public', readOnly: true,
        actor: 'bench', opId: 'read', opTimeMs: 0n,
        onMissingCas(hash) { throw new Error(`Missing child page ${hash}`) },
      })
      try {
        const count = child.query('SELECT COUNT(*) FROM docs').rows[0]?.[0]
        assert(count === rowsCount, `clean-fork child expected ${rowsCount} rows, got ${typeof count === 'bigint' || typeof count === 'number' ? count.toString() : JSON.stringify(count)}`)
      } finally {
        child.close()
      }
      return { ms, sha, nodes: nodes.length }
    } finally {
      await session.close()
    }
  }

  const small = await measureCleanFork(20)
  const large = await measureCleanFork(100)
  // 5x rows must not explode super-linearly in CAS hashing
  const shaRatio = large.sha / Math.max(small.sha, 1)
  assert(shaRatio <= 10, `clean-fork 5x row scaling sha256Sync ratio=${shaRatio.toFixed(2)} exceeded 10x`)
  return { smallMs: small.ms, largeMs: large.ms, smallSha: small.sha, largeSha: large.sha, shaRatio: Math.round(shaRatio * 100) / 100 }
}

const report = {
  ok: true,
  logAppend: await checkLogAppend(),
  prollyOlogNMutationAndDiff: await checkProllyOlogNMutationAndDiff(),
  authorityAdmissionScaling: checkAuthorityAdmissionScaling(),
  keyDeliveryRequests: await checkKeyDeliveryRequests(),
  negentropyO1PrefixFingerprints: checkNegentropyO1PrefixFingerprints(),
  logSessionBatchedCatchup: await checkLogSessionBatchedCatchup(),
  sqliteCasCleanForkScaling: await checkSqliteCasCleanForkScaling(),
}
console.log(JSON.stringify(report, null, 2))
process.exit(0)

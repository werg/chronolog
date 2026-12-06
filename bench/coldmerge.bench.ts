/**
 * Cold first visit: a never-opened device opens an empty store and merges a page's facts at once.
 *
 *   pnpm tsx bench/coldmerge.bench.ts
 *   pnpm tsx bench/coldmerge.bench.ts --sizes 80,200 --stores memory,native --reps 7 --json bench/results/coldmerge.json
 *
 * The page is a private log with an SQLite notes topic; its only member (the agent) carries a
 * pure PQ ML-KEM-768 wrap key and authored N notes. A fresh device of that member opens an empty
 * store (open), then merges every exported fact (genesis ops, envelopes, CAS nodes) in one call
 * (merge) and reads the notes (first read). A cold device must pay no warm-open cost.
 */
import { performance } from 'node:perf_hooks'
import { mkdtemp, writeFile } from 'node:fs/promises'
import { tmpdir, loadavg } from 'node:os'
import { join } from 'node:path'
import { Session as InspectorSession } from 'node:inspector/promises'
import type { BytesStore } from '@chronolog/records'
import { MemoryBytesStore } from '@chronolog/records'
import { NativeBytesStore } from '@chronolog/records/native'
import { createSigningIdentity } from '@chronolog/authority'
import { bytesToHex, decodeSignedOperation, operationIdDigest } from '@chronolog/protocol'
import { readSnapshotBundleHeader } from '../packages/peer-session/src/snapshot-codec.js'
import { generateMlKemKeyPair } from '../packages/crypto/src/mlkem.js'
import { createLogGenesis } from '../packages/peer-session/src/genesis.js'
import { openApplicationDevice } from '../packages/peer-session/src/device.js'
import { createApplicationSession } from '../packages/peer-session/src/runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from '../packages/peer-session/src/wrap-keys.js'
import { perfCounters, resetPerfCounters } from '../packages/canonical/src/perf.js'
import * as sandboxModule from '../packages/materializer/src/quickjs-sandbox.js'

/** A never-opened device has verified nothing (the memo predates this bench's reference runs). */
const clearVerifyMemo = (sandboxModule as { clearVerifyMemo?: () => void }).clearVerifyMemo

const NOTES = `
import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state);
    db.exec('CREATE TABLE IF NOT EXISTS notes (id TEXT PRIMARY KEY, subject TEXT NOT NULL, body TEXT NOT NULL)', [], { mode: 'admin' });
    const p = (tx.payload && tx.payload.arguments) || tx.payload || {};
    db.exec('INSERT INTO notes (id, subject, body) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET body = excluded.body', [p.id, p.subject, p.body], { mode: 'admin' });
    return { ok: true, state: db.commit() };
  },
  query(state) {
    const db = openDb(state);
    if (db.query("SELECT name FROM sqlite_master WHERE type='table' AND name='notes'").rows.length === 0) return 0;
    return db.query('SELECT count(*) FROM notes').rows[0][0];
  },
  describe() {
    return {
      commands: [{ name: 'set', description: 'set', input: { type: 'object', properties: { id: { type: 'string' }, subject: { type: 'string' }, body: { type: 'string' } }, required: ['id', 'subject', 'body'] } }],
      queries: [{ name: 'count', description: 'count', input: { type: 'object', properties: {} } }],
    };
  },
};
`

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1]! : fallback
}
const sizes = arg('sizes', '80,200').split(',').map(Number)
const storeKinds = arg('stores', 'memory,native').split(',')
const reps = Number(arg('reps', '5'))
// `--fuel trusted`: std control code unmetered (native jets) and the page's own code allowlisted.
if (process.argv.includes('--fuel')) process.env.CHRONOLOG_GENESIS_FUEL = arg('fuel', 'trusted')
const jsonOut = process.argv.includes('--json') ? arg('json', 'coldmerge-results.json') : undefined
const profileDir = process.argv.includes('--profile') ? arg('profile', '.') : undefined
/** `--public`: a public page (its notes are public ops and public SQLite pages). */
const publicLog = process.argv.includes('--public')
/**
 * `--genesis`: the Tendriller page-worker shape: the fresh session is created with the page's CAS
 * nodes (\`casNodes\`), then merges its public ops with the same nodes again.
 */
const genesisShape = process.argv.includes('--genesis')
/**
 * `--control`: a never-opened, not yet admitted device of a private page merges only the public
 * control log (genesis plus N-1 admissions of pure PQ ML-KEM-768 members, so `$admission` and
 * `$keys` grow with N), once by replaying it (replay) and once from the administrator's control
 * bundle (`importControlSnapshot`, independently checked against original signed facts) plus
 * the 3 control ops newer than it (bundle). `--sizes` are control op counts (default 30,77,200).
 */
const controlCase = process.argv.includes('--control')
const membersCount = Number(arg('members', '0'))
const asMember = process.argv.includes('--as-member')
const rotateEach = process.argv.includes('--rotate')

async function profiled<T>(label: string, fn: () => Promise<T>): Promise<T> {
  if (profileDir === undefined) return fn()
  const inspector = new InspectorSession()
  inspector.connect()
  await inspector.post('Profiler.enable')
  await inspector.post('Profiler.start')
  try { return await fn() } finally {
    const { profile } = await inspector.post('Profiler.stop')
    await writeFile(join(profileDir, `${label}.cpuprofile`), JSON.stringify(profile))
    inspector.disconnect()
  }
}
const median = (values: number[]): number => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)]!

const dir = await mkdtemp(join(tmpdir(), 'chronolog-coldmerge-'))
const results: unknown[] = []
console.log(`load average ${loadavg().map(x => x.toFixed(1)).join(' ')}`)
if (controlCase) {
  for (const n of process.argv.includes('--sizes') ? sizes : [30, 77, 200]) results.push(await controlRow(n))
  if (jsonOut !== undefined) await writeFile(jsonOut, JSON.stringify(results, null, 2))
  process.exit(0)
}
for (const n of sizes) {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  const wrap = { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) }
  const mlkem = generateMlKemKeyPair()
  const created = await createLogGenesis({
    creator: { publicKey: identity.publicKey, wrapKey: wrap.publicKey, reader: true, writer: true, administrator: true },
    privateLog: !publicLog,
    imports: { 'app/notes': NOTES },
    topics: { notes: { module: 'app/notes', initialState: null } },
  })
  const epochKeys = created.epoch0Key === undefined ? undefined : new Map([[0, created.epoch0Key]])
  const open = async (store: BytesStore, casNodes = created.casNodes) => createApplicationSession({
    device: await openApplicationDevice({ store, create: true, managedSigner: identity, managedWrapKey: wrap, }),
    genesis: created.genesisBytes, casNodes, ...(epochKeys === undefined ? {} : { epochKeys }),
  })
  const author = await open(new MemoryBytesStore())
  // `--members M`: the page also admitted M PQ devices (each admission seals its lockboxes); with
  // `--as-member` the cold visit is the last of them (no epoch key: it unseals its lockbox).
  let visitor: Awaited<ReturnType<typeof pqDevice>> | null = null
  for (let i = 0; i < membersCount; i++) {
    const m = await pqDevice()
    visitor = m
    await author.admitMember({ publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey, reader: true, writer: true, authorTimestampMs: BigInt(500 + 2 * i) })
    // `--rotate`: a key rotation after every admission (every epoch boxes every member).
    if (rotateEach) await author.rotateEpoch({ authorTimestampMs: BigInt(501 + 2 * i) })
  }
  for (let i = 0; i < n; i++) {
    const op = await author.command('set', { id: `m${i}`, subject: `Subject ${i}`, body: `Body of message ${i} `.repeat(8) }, { authorTimestampMs: BigInt(1_000 + i) })
    if ((await op.materialized()).outcome !== 'accepted') throw new Error('bench op rejected')
  }
  const facts = await author.exportFacts({ includePrivateCas: true })
  const digest = author.revision().digest
  await author.close()

  const row: Record<string, unknown> = { n, facts: facts.publicOps.length + facts.encryptedEnvelopes.length, casNodes: facts.casNodes.length, loadavg: loadavg()[0] }
  for (const kind of storeKinds) {
    const openTimes: number[] = [], mergeTimes: number[] = [], readTimes: number[] = []
    let counters: Record<string, number> = {}
    for (let r = 0; r < reps; r++) {
      const native = kind === 'native' ? await NativeBytesStore.open(join(dir, `${n}-${r}-${Math.random().toString(36).slice(2)}.sqlite`)) : null
      const store = native ?? new MemoryBytesStore()
      resetPerfCounters()
      clearVerifyMemo?.()
      const t0 = performance.now()
      const session = asMember && visitor !== null
        ? await createApplicationSession({
            device: await openApplicationDevice({ store, create: true, managedSigner: visitor.identity, managedWrapKey: visitor.wrap, }),
            genesis: created.genesisBytes, casNodes: created.casNodes,
          })
        : await open(store, genesisShape ? [...created.casNodes, ...facts.casNodes] : created.casNodes)
      const t1 = performance.now()
      await profiled(`coldmerge-${kind}-${n}-${r}`, () => session.mergeFacts(genesisShape
        ? { publicOps: facts.publicOps, encryptedEnvelopes: facts.encryptedEnvelopes, casNodes: facts.casNodes, retentions: [], evidence: [] }
        : facts))
      const t2 = performance.now()
      const count = (await session.query('notes')).value
      const t3 = performance.now()
      counters = perfCounters()
      if (session.revision().digest !== digest || count !== n) throw new Error('cold merge mismatch')
      openTimes.push(t1 - t0); mergeTimes.push(t2 - t1); readTimes.push(t3 - t2)
      await session.close()
      await native?.close()
    }
    row[kind] = { openMs: median(openTimes), mergeMs: median(mergeTimes), firstReadMs: median(readTimes), counters }
    console.log(`N=${n}${membersCount > 0 ? ` members=${membersCount}` : ''} ${kind}: open ${median(openTimes).toFixed(0)} ms, merge ${median(mergeTimes).toFixed(0)} ms, first read ${median(readTimes).toFixed(0)} ms`)
    if (membersCount > 0 || process.argv.includes('--counters')) {
      const pick = ['vm.reduce', 'vm.query', 'vm.authorize', 'vm.verify', 'vm.bridge.view', 'vm.bridge.member', 'vm.bridge.host', 'vm.image.restore', 'vm.newContext', 'vm.native.call', 'session.rematerialize', 'session.rematerialize.ms', 'sha256Sync', 'sha256Sync.bytes', 'cbor.encode']
      console.log('  ' + pick.map(k => `${k}=${Math.round(counters[k] ?? 0)}`).join(' '))
    }
  }
  results.push(row)
}
if (jsonOut !== undefined) await writeFile(jsonOut, JSON.stringify(results, null, 2))

async function pqDevice(): Promise<{ readonly identity: Awaited<ReturnType<typeof createSigningIdentity>>; readonly wrap: { readonly publicKey: string; readonly privateKey: Uint8Array }; readonly pq: { readonly publicKey: string; readonly secretKey: Uint8Array } }> {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  const mlkem = generateMlKemKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) }, pq: { publicKey: bytesToHex(mlkem.publicKey), secretKey: mlkem.secretKey } }
}

async function controlRow(n: number): Promise<Record<string, unknown>> {
  const admin = await pqDevice()
  const created = await createLogGenesis({
    creator: { publicKey: admin.identity.publicKey, wrapKey: admin.wrap.publicKey, reader: true, writer: true, administrator: true },
    privateLog: true,
    imports: { 'app/notes': NOTES },
    topics: { notes: { module: 'app/notes', initialState: null } },
  })
  const open = async (d: Awaited<ReturnType<typeof pqDevice>>, withKey: boolean) => createApplicationSession({
    device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: d.identity, managedWrapKey: d.wrap, }),
    genesis: created.genesisBytes, casNodes: created.casNodes, ...(withKey ? { epochKeys: new Map([[0, created.epoch0Key!]]) } : {}),
  })
  const author = await open(admin, true)
  const admit = async (i: number) => {
    const m = await pqDevice()
    await author.admitMember({ publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey, reader: true, writer: true, authorTimestampMs: BigInt(1_000 + i) })
  }
  const newer = Math.min(3, n - 1)
  for (let i = 1; i < n - newer; i++) await admit(i)
  const bundle = (await author.exportControlSnapshot({ includeReachableCas: false }))!
  for (let i = n - newer; i < n; i++) await admit(i)
  const control = await author.exportPublicControlFacts()
  const want = author.partitionRoots().public
  await author.close()
  const header = (await readSnapshotBundleHeader(bundle, created.logId))!
  const covered = new Set(header.ops.ids)
  const newerOps = control.publicOps.filter(raw => !covered.has(bytesToHex(operationIdDigest(decodeSignedOperation(raw).coreBytes))))
  const row: Record<string, unknown> = { n, controlOps: control.publicOps.length, newerOps: newerOps.length, bundleBytes: bundle.byteLength, loadavg: loadavg()[0] }
  for (const mode of ['replay', 'bundle'] as const) {
    const times: number[] = []
    let counters: Record<string, number> = {}
    for (let r = 0; r < reps; r++) {
      const session = await open(await pqDevice(), false)
      resetPerfCounters()
      clearVerifyMemo?.()
      const t0 = performance.now()
      if (mode === 'bundle' && !await session.importControlSnapshot(bundle)) throw new Error('control bundle not adopted')
      await session.mergeFacts({ publicOps: mode === 'bundle' ? newerOps : control.publicOps, encryptedEnvelopes: [], casNodes: control.casNodes, retentions: [], evidence: [] })
      times.push(performance.now() - t0)
      counters = perfCounters()
      if (JSON.stringify(session.partitionRoots().public) !== JSON.stringify(want)) throw new Error('control state mismatch')
      await session.close()
    }
    row[mode] = { mergeMs: median(times), counters }
    console.log(`control N=${n} ${mode}: merge ${median(times).toFixed(0)} ms${mode === 'bundle' ? ` (bundle ${(bundle.byteLength / 1024).toFixed(0)} KiB, ${newerOps.length} newer ops)` : ''}`)
  }
  return row
}

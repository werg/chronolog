/** A log whose programs run WASM modules that write files into its repository and its drive. */
import { bytesToBase64, bytesToHex, utf8 } from '@chronolog/canonical'
import { compileWasmContinuation, putWasiProcV3Descriptor, putWasmContinuationProgram, seedStandardModules, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { casRef, contentListNodes, encodeGitCommitPayload, MemoryBytesStore, putBlobDag, sha1Hex } from '@chronolog/records'
import { expect, onTestFinished } from 'vitest'
import { wat } from '../../materializer/src/wasi-proc-v3-test-fixture.js'
import { LogApplicationSession, type OpenLogApplicationOptions } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'
import { admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { EDITOR } from './source-editor.fixture.js'

/** Numbers from 0 to 1 that follow from `seed`. */
export function randomOf(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

export const GROUP = 'c7'.repeat(32), KEYS = Array.from({ length: 6 }, generateEpochKey)

/** Writes `text` to the file `path`. */
export const writes = (path: string, text: string) => wat(`(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") ${1 + ((256 + text.length) >> 16)} 64) (data (i32.const 64) "${path}") (data (i32.const 256) "${text}")
  (func $must (param i32) (if (local.get 0) (then (call $exit (local.get 0)))))
  (func (export "_start")
    (call $must (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const ${path.length}) (i32.const 1) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8)))
    (i32.store (i32.const 0) (i32.const 256)) (i32.store (i32.const 4) (i32.const ${text.length}))
    (call $must (call $write (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12)))
    (call $must (call $close (i32.load (i32.const 8))))))`)

/** Writes `count` files `path`0, `path`1, …, up to 256, each with `bytes` bytes that are the same nowhere else. `work`: steps of nothing before that. */
export const fills = (path: string, count: number, bytes: number, work = 0) => wat(`(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 16 64) (data (i32.const 64) "${path}")
  (global $x (mut i32) (i32.const 1)) (global $n (mut i32) (i32.const 0))
  (func $must (param i32) (if (local.get 0) (then (call $exit (local.get 0)))))
  (func (export "_start") (local $i i32)
    (loop $idle (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $idle (i32.lt_u (local.get $i) (i32.const ${work}))))
    (loop $files
      (i32.store8 (i32.const ${64 + path.length}) (i32.add (i32.const 48) (i32.and (global.get $n) (i32.const 15))))
      (i32.store8 (i32.const ${65 + path.length}) (i32.add (i32.const 48) (i32.shr_u (global.get $n) (i32.const 4))))
      (local.set $i (i32.const 0))
      (loop $fill
        (global.set $x (i32.add (i32.mul (global.get $x) (i32.const 1103515245)) (i32.const 12345)))
        (i32.store8 (i32.add (i32.const 1024) (local.get $i)) (i32.shr_u (global.get $x) (i32.const 16)))
        (br_if $fill (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${bytes}))))
      (call $must (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const ${path.length + 2}) (i32.const 9) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8)))
      (i32.store (i32.const 0) (i32.const 1024)) (i32.store (i32.const 4) (i32.const ${bytes}))
      (call $must (call $write (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12)))
      (call $must (call $close (i32.load (i32.const 8))))
      (global.set $n (i32.add (global.get $n) (i32.const 1)))
      (br_if $files (i32.lt_u (global.get $n) (i32.const ${count}))))))`)

/** Copies up to 64 bytes of the file `from` to `to`. */
export const copies = (from: string, to: string) => wat(`(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (memory (export "memory") 1 64) (data (i32.const 64) "${from}") (data (i32.const 128) "${to}")
  (func (export "_start")
    ;; Where there is nothing to copy it does nothing
    (if (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const ${from.length}) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 8)) (then (return)))
    (i32.store (i32.const 0) (i32.const 256)) (i32.store (i32.const 4) (i32.const 64))
    (drop (call $read (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 4)))
    (drop (call $close (i32.load (i32.const 8))))
    (drop (call $open (i32.const 3) (i32.const 0) (i32.const 128) (i32.const ${to.length}) (i32.const 9) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8)))
    (drop (call $write (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12)))
    (drop (call $close (i32.load (i32.const 8))))))`)

/** Runs one of its programs each time, and commits what it wrote to the repository and the drive where it is asked to. */
const REDUCER = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const drive = ctx.config.drive ? { drive: ctx.topic('vfs') } : {};
    const out = derive({ fn: ctx.config.derive.descriptors[tx.payload.program ?? 0], inputs: { args: ['t'], intentId: '${'4'.repeat(64)}', writes: ['source'] }, context: drive });
    if (out.rejected || out.exitCode) return { ok: false, code: 'run:' + (out.rejected ?? out.exitCode) };
    const all = tx.payload.commit === false ? [] : [['source', out.writes?.source], ['vfs', out.commands]];
    return { ok: true, state: { runs: (state?.runs ?? 0) + 1 }, applies: all.flatMap(([topic, commands]) => commands?.length ? [{ topic, commands }] : []) };
  },
  query(state) { return state; },
};`

/**
 * A private domain with a repository and programs that write files into it. `drive`: also with a drive, and a process that stays (`EDITOR`). `more`: other
 * topics of its own, for the test to bind. `open`: the domain is public. `maxFuel`: the most instructions a run may take. `beside`: public topics beside it, each a domain of its own. `quietMs`: how long nothing comes before the service votes.
 */
export async function page(derive: OpenLogApplicationOptions['derive'], programs: readonly Uint8Array[] = [writes('/src/new', 'a new file')], drive = false, { more = [], beside = [], open: isPublic = false, maxFuel = 50_000_000, quietMs = 50 }: { readonly quietMs?: number; readonly more?: readonly string[]; readonly beside?: readonly string[]; readonly open?: boolean; readonly maxFuel?: number } = {}) {
  const clock = { t: Date.now() }, host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.t }), owner = createLogIdentity(), member = createLogIdentity()
  const genesis = await createLog(host, {
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: notaryPolicy(host.info().voterId, { quietMs, intervalMs: 0 }),
    settings: { ...isPublic ? {} : { '/': { readers: { group: GROUP } } }, ...Object.fromEntries(beside.map(name => [name, { readers: 'public' as const }])) }, initialGroups: [groupEpoch(GROUP, KEYS[0]!)],
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: member.id, role: 'writer', accountId: 'member' })
  const open = async (identity: LogPrincipalIdentity, epochs = 1, own = derive, checkpoints: OpenLogApplicationOptions['checkpoints'] = {}, from: OpenLogApplicationOptions['host'] = host) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: from, store: new MemoryBytesStore(), syncIntervalMs: 0, now: () => clock.t, checkpoints, ...(own === undefined ? {} : { derive: own }) })
    onTestFinished(() => app.close())
    KEYS.slice(0, epochs).forEach(key => { app.session.setGroupKey(GROUP, key) })
    await app.sync()
    return app
  }
  const a = await open(owner), std = await seedStandardModules(a.cas), limits = { maxMemoryBytes: 4 << 20, stackMemoryBytes: 64 * 1024 }
  const describe = (program: string) => putWasiProcV3Descriptor(a.cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel, maxMemoryBytes: limits.maxMemoryBytes, queriesLog: true })
  const descriptors: string[] = []
  for (const bytes of programs) descriptors.push(await describe(casRef((await putBlobDag(a.cas, bytes, 'public')).hash)))
  const module = casRef(await a.cas.put(utf8(REDUCER), [], 'public'))
  const bind = async (topic: string, of: string, more: object) => { expect(await a.session.bindTopic({ topic, module: std[`chronolog/${of}`]!, imports: std, ...more })).toMatchObject({ ok: true }) }
  await bind('source', 'source', { exportName: 'sourceRepo', config: { takesFrom: ['tool', ...drive ? ['proc'] : [], ...more] } })
  if (drive) {
    await bind('vfs', 'vfs', { config: { takesFrom: ['tool'] } })
    await bind('db', 'sql', { config: { takesFrom: ['proc'] } })
    await bind('proc', 'proc-tree', { config: { derive: { descriptors: [await describe(await putWasmContinuationProgram(a.cas, await compileWasmContinuation(EDITOR, { ...limits, allowWasi: true }), 'public'))] } } })
  }
  expect(await a.session.bindTopic({ topic: 'tool', module, config: { drive, derive: { descriptors } } })).toMatchObject({ ok: true })
  await a.sync()
  /** `app` runs one of the programs, and claims what it came to at once. */
  const run = async (app: LogApplicationSession, input: { readonly commit?: boolean; readonly program?: number } = {}) => {
    clock.t += 1_000
    const op = await app.submit({ updates: [{ topic: 'tool', command: 'run', input }] })
    expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
    await app.session.publishAttestations()
    await app.sync()
  }
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    // The first vote may be about what came before the last writes
    for (let round = 0; round < 2; round++) {
      for (const app of apps) await app.sync()
      clock.t += 1_000
      await host.vote()
    }
    // What comes too late for that vote is written again with a later time, and is there for the others after that
    for (let round = 0; round < 2; round++) for (const app of apps) { await app.sync(); await caught(app) }
  }
  /** The key of the group's `epoch`th epoch, which begins now and which every device in `apps` gets. */
  const rotate = async (epoch: number, ...apps: readonly LogApplicationSession[]) => {
    const key = KEYS[epoch - 1]!
    expect(await a.session.submitAuthority([{ relation: 'group_epoch', ...groupEpoch(GROUP, key) }], { epochKeys: [{ group: GROUP, key }] })).toMatchObject({ ok: true })
    for (const app of apps) { app.session.setGroupKey(GROUP, key); await app.sync() }
  }
  return { a, bind, clock, genesis, host, member, open, owner, run, settle, rotate }
}
/** Somebody writes a file by hand, which is sealed before anybody names it: a commit after `parent`. */
export async function push(app: LogApplicationSession, name: string, text: string, parent: string | null, isPublic = false): Promise<{ readonly id: string; readonly outcome: string; readonly root: string }> {
  const put = (bytes: Uint8Array) => app.content.put(bytes, { ...(isPublic ? { visibility: 'public' } : { visibility: 'private', group: GROUP }), deduplicate: true, mediaType: 'application/octet-stream' })
  const entries = [[name, '100644', sha1Hex(utf8(`blob ${text.length}\0${text}`)), await put(utf8(text))]]
  const { root, nodes } = contentListNodes(await put(utf8(JSON.stringify({ format: 'chronolog-source-tree/v2', entries }))), entries)
  for (const node of nodes) await app.cas.put(node.bytes, node.links, 'public')
  const who = { name: 'Dev', email: 'dev@example.com', timestampSec: 1_700_000_000, tzOffset: '+0000' }
  const raw = encodeGitCommitPayload({ treeSha: sha1Hex(utf8(JSON.stringify(entries))), parents: parent === null ? [] : [parent], author: who, committer: who, message: name })
  const newSha = sha1Hex(new Uint8Array([...utf8(`commit ${raw.byteLength}\0`), ...raw]))
  await app.session.publishContent([root])
  const op = await app.submit({ updates: [{ topic: 'source', input: { action: 'push', ref: 'refs/heads/main', expectedOldSha: parent, newSha, commits: [{ sha: newSha, raw: bytesToBase64(raw), treeRef: casRef(root), files: 1, bytes: text.length }] } }], content: [root] })
  return { id: op.id, outcome: (await op.materialized()).outcome, root }
}

export const caught = async (app: LogApplicationSession) => {
  let timer: ReturnType<typeof setTimeout> | undefined
  await Promise.race([app.caughtUp(), new Promise((_, fail) => { timer = setTimeout(() => { fail(new Error('not caught up: ' + JSON.stringify([...app.session.interruptedFolds.values()]).slice(0, 1500))) }, 5_000) })]).finally(() => { clearTimeout(timer) })
}

/** `host`, and all that somebody tells it. */
export function watched(host: LogService) {
  const said: string[] = []
  const words = (value: unknown): void => {
    if (value instanceof Uint8Array) said.push(Buffer.from(value).toString('latin1'), bytesToHex(value))
    else if (typeof value === 'string') said.push(value)
    else if (value !== null && typeof value === 'object') { for (const [key, item] of Object.entries(value)) { said.push(key); words(item) } }
  }
  const own = new Proxy(host, { get: (of, name) => {
    const call = Reflect.get(of, name, of) as unknown
    return typeof call !== 'function' ? call : (...args: unknown[]) => { words(args); return (call as (...args: unknown[]) => unknown).apply(of, args) }
  } })
  return { host: own, said }
}

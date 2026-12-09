import { readFile } from 'node:fs/promises'
import { afterEach, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { bytesToHex, decodeSignedOperation, verifySignedOperation } from '@chronolog/protocol'
import { UnsupportedReducerRuntimeError } from '@chronolog/materializer'
import { createApplicationSession, createBuiltinRuntime, createLogGenesis, openApplicationDevice, sqliteProvider, type ApplicationSession } from '@chronolog/peer-session'
import { createReplaySqliteDriver } from '@chronolog/peer-session/kernel'
import { openSnapshotBundle } from '@chronolog/peer-session/testing'
import { ReplicaKernels } from '../../peer-session/src/replica-kernels.js'

const sessions: ApplicationSession[] = []
afterEach(async () => { for (const session of sessions.splice(0).reverse()) await session.close() })
let compiled: Promise<WebAssembly.Module> | undefined
function wasmModule(): Promise<WebAssembly.Module> {
  return compiled ??= readFile(new URL('../../sqlite-cas/wasm/sqlite-cas.wasm', import.meta.url)).then(bytes => WebAssembly.compile(bytes))
}
const PRIVATE_SQL = `
import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state);
    try {
      db.exec('CREATE TABLE IF NOT EXISTS items (value TEXT NOT NULL)');
      db.exec('INSERT INTO items (value) VALUES (?)', [tx.payload.arguments.value]);
      return { ok: true, state: db.commit() };
    } finally { db.close(); }
  },
  query(state, request, ctx) {
    if (request?.query !== 'values') return ctx.reject('UNKNOWN_QUERY');
    if (!state) return [];
    const db = openDb(state);
    try { return db.query('SELECT value FROM items ORDER BY rowid').rows; }
    finally { db.close(); }
  },
};
`
const CONTROL_SQL = `
import { attestedAdmission } from 'chronolog/admission';
import { openDb } from 'chronolog:sqlite';
export default {
  ...attestedAdmission,
  query(state, input, ctx) {
    if (input?.kind !== 'sql-check') return attestedAdmission.query(state, input, ctx);
    const db = openDb(null);
    try { return db.query('SELECT 17').rows[0][0]; }
    finally { db.close(); }
  },
};
`
const signedBytes = (facts: Awaited<ReturnType<ApplicationSession['exportFacts']>>) => ({
  public: facts.publicOps.map(bytes => Buffer.from(bytes).toString('hex')).sort(),
  encrypted: facts.encryptedEnvelopes.map(bytes => Buffer.from(bytes).toString('hex')).sort(),
})

async function privateFixture() {
  const store = new MemoryBytesStore()
  const device = await openApplicationDevice({ store, create: true })
  const created = await createLogGenesis({
    creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true },
    privateLog: true,
  })
  const source = await createApplicationSession({
    device, genesis: created.genesisBytes, casNodes: created.casNodes,
    epochKeys: new Map([[0, created.epoch0Key!]]), sqliteDriver: await createReplaySqliteDriver(await wasmModule()),
  })
  sessions.push(source)
  const binding = await source.updatePrivateReducers({ imports: { 'app/private-sql': PRIVATE_SQL }, topics: { vault: { module: 'app/private-sql' } } })
  expect((await binding.materialized()).outcome).toBe('accepted')
  const write = await source.submit({ operationId: 'retained-private-sql-write', updates: [{ topic: 'vault', input: { command: 'append', arguments: { value: 'original' } } }] })
  expect((await write.materialized()).outcome).toBe('accepted')
  const query = { query: 'values', arguments: null }
  expect((await source.query('vault', query)).value).toEqual([['original']])
  const facts = signedBytes(await source.exportFacts())
  expect(facts.encrypted).toHaveLength(2)
  const roots = source.partitionRoots()
  await source.close()
  return { store, created, query, facts, roots, writeId: write.id }
}
type Fixture = Awaited<ReturnType<typeof privateFixture>>
async function reopen(f: Fixture, options: Pick<Parameters<typeof createApplicationSession>[0], 'backgroundReplay' | 'sqliteDriver' | 'builtins'>) {
  const session = await createApplicationSession({ device: await openApplicationDevice({ store: f.store }), genesis: f.created.genesisBytes, ...options })
  sessions.push(session)
  return session
}
async function expectOriginals(f: Fixture, session: ApplicationSession) {
  const result = await session.query('vault', f.query, { provisional: false })
  expect(result.value).toEqual([['original']])
  expect(result.revision.basis.state).toBe('replayed')
  expect(session.materializedCacheHits).toBe(1)
  expect(session.partitionRoots()).toEqual(f.roots)
  expect(signedBytes(await session.exportFacts())).toEqual(f.facts)
  expect((await session.operations.get(f.writeId))?.id).toBe(f.writeId)
}

it.each([false, true])('reopens a private SQLite cache with one supplied runtime and unchanged signed originals (background=%s)', async backgroundReplay => {
  const f = await privateFixture()
  let loads = 0
  const session = await reopen(f, { backgroundReplay, builtins: createBuiltinRuntime({ providers: [sqliteProvider({ load: async () => { loads++; return wasmModule() } })] })})
  await expectOriginals(f, session)
  expect(loads).toBe(1)
})

it('preserves a caller runtime-loading failure and the saved originals for a later successful reopen', async () => {
  const f = await privateFixture()
  const unavailable = new Error('caller SQLite module is unavailable')
  let attempts = 0
  await expect(reopen(f, { builtins: createBuiltinRuntime({ providers: [sqliteProvider({ load: async () => { attempts++; throw unavailable } })] })})).rejects.toBe(unavailable)
  expect(attempts).toBe(1)
  let loads = 0
  const recovered = await reopen(f, { builtins: createBuiltinRuntime({ providers: [sqliteProvider({ load: async () => { loads++; return wasmModule() } })] })})
  await expectOriginals(f, recovered)
  expect(loads).toBe(1)
})

it('does not replace an explicitly supplied incompatible runtime when restoring a private cache', async () => {
  const f = await privateFixture()
  const provided = await createReplaySqliteDriver(await wasmModule())
  let loads = 0
  await expect(reopen(f, {
    sqliteDriver: { ...provided, builtinId: 'sqlite-cas@different' },
    builtins: createBuiltinRuntime({ providers: [sqliteProvider({ load: async () => { loads++; return wasmModule() } })] }),
  })).rejects.toBeInstanceOf(UnsupportedReducerRuntimeError)
  expect(loads).toBe(0)
  const recovered = await reopen(f, { builtins: createBuiltinRuntime({ providers: [sqliteProvider({ load: async () => { loads++; return wasmModule() } })] })})
  await expectOriginals(f, recovered)
  expect(loads).toBe(1)
})

it('restores an actual own control cache and a stale main owner through the same once-loaded runtime', async () => {
  const store = new MemoryBytesStore()
  const device = await openApplicationDevice({ store, create: true })
  const member = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({
    creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true },
    privateLog: true,
  })
  const source = await createApplicationSession({
    device, genesis: created.genesisBytes, casNodes: created.casNodes,
    epochKeys: new Map([[0, created.epoch0Key!]]), sqliteDriver: await createReplaySqliteDriver(await wasmModule()),
  })
  sessions.push(source)
  const binding = await source.updateReducers({ imports: { 'app/sql-admission': CONTROL_SQL }, topics: { $admission: { module: 'app/sql-admission' } } })
  expect((await binding.materialized()).outcome).toBe('accepted')
  const admitted = await source.admitMember({ publicKey: member.identity.publicKey, wrapKey: member.wrapKey.publicKey, reader: true, writer: false })
  expect((await admitted.materialized()).outcome).toBe('accepted')
  const bundle = await source.exportControlSnapshot()
  expect(bundle).not.toBeNull()
  const opened = await openSnapshotBundle(bundle!, source.logId, true, () => undefined)
  expect(opened).not.toBeNull()
  const mainBundle = await source.exportMaterializedSnapshot()
  expect(mainBundle).not.toBeNull()
  const mainOpened = await openSnapshotBundle(mainBundle!, source.logId, true, epoch => source.epochKey(epoch) ?? undefined)
  expect(mainOpened).not.toBeNull()
  const facts = await source.exportFacts()
  const originals = await Promise.all(facts.publicOps.map(async bytes => ({ ...await verifySignedOperation(decodeSignedOperation(bytes)), verified: true as const })))
  const ids = originals.map(input => bytesToHex(input.opId)).sort()
  expect(ids).toEqual([...opened!.cache.frontierOpIds, ...opened!.cache.orderOpIds].sort())
  let loads = 0
  const kernels = new ReplicaKernels({
    genesisBytes: created.genesisBytes, privateLog: true, blindHostMode: false, cas: source.cas, sandboxOptions: {},
    onReplace: () => {}, builtins: createBuiltinRuntime({ providers: [sqliteProvider({ load: async () => { loads++; return wasmModule() } })] }),
  })
  try {
    const oldControl = kernels.control, oldMain = kernels.main
    expect(await kernels.restoreCache('control', opened!.cache, originals)).toBe(true)
    expect(kernels.control).not.toBe(oldControl)
    expect(kernels.control!.cacheRestores).toBe(1)
    expect(kernels.control!.revision().stateRoot).toBe(opened!.cache.stateRoot)
    expect(kernels.control!.revision().historyDigest).toBe(opened!.cache.historyDigest)
    expect(await kernels.control!.query('$admission', { kind: 'sql-check' })).toBe(17)
    // Loading for control leaves the pre-existing main owner without a driver. It must be
    // replaced by the same supported runtime, not certified as a rejected SQL command.
    expect(await kernels.restoreCache('main', mainOpened!.cache, originals)).toBe(true)
    expect(kernels.main).not.toBe(oldMain)
    expect(kernels.main.cacheRestores).toBe(1)
    expect(await kernels.main.query('$admission', { kind: 'sql-check' })).toBe(17)
    expect(loads).toBe(1)
    expect(signedBytes(await source.exportFacts())).toEqual(signedBytes(facts))
  } finally { kernels.dispose(); await kernels.retentionSettled; await member.close() }
})

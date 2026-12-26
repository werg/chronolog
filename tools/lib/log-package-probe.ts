// Copied into each isolated consumer. All imports must resolve from the installed archive.
import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import console from 'node:console'
import { mkdir, rm } from 'node:fs/promises'
import { join } from 'node:path'
import {
  bindApplicationSession,
  createLiveView,
  createLog,
  createLogIdentity,
  createSessionEffects,
  defineApplication,
  LogApplicationSession,
  LogService,
  notaryPolicy,
  rootNamed,
  type BoundApplicationSession,
} from '@chronolog/peer-session'
import {
  bindLogEffects,
  createEffectDeliverySupervisor,
  createTransactionalEffectSink,
  effectPayloadDigest,
} from '@chronolog/peer-session/effects'
import { NativeBytesStore } from '@chronolog/peer-session/native'

// In the consumer its runner made, not a temp dir of the probe's own that a killed run would leak
const directory = join(import.meta.dirname, 'probe-store')
await rm(directory, { recursive: true, force: true })
await mkdir(directory)
let clock = 1_700_000_000_000
const now = (): number => clock
const host = new LogService({ now, autoVote: false })
const identity = createLogIdentity()
const genesis = await createLog(host, {
  creator: identity,
  finality: notaryPolicy(host.info().voterId, { quietMs: 1000, intervalMs: 0 }),
  domains: [{ domain: 'app', isDefaultDomain: true, topics: ['items', 'effects'] }],
})
const source = `import { openDb } from 'chronolog:sqlite'
export default {
  reduce(state, tx, ctx) {
    const db = openDb(state?.root ?? null)
    db.exec('CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY)', [], { mode: 'admin' })
    const payload = tx.payload.arguments
    db.exec('INSERT INTO items VALUES (?)', [payload.id], { mode: 'user' })
    return { ok: true, state: { root: db.commit(), item: { id: ctx.effectId('added'), topic: 'items', payload } } }
  },
  query(state, input) {
    if (input?.query === 'intention') return state?.item?.id === input.arguments.effectId ? state.item : null
    return openDb(state.root).query('SELECT id FROM items ORDER BY id').rows
  },
}`
const definition = defineApplication({
  id: 'items',
  version: '1',
  commands: {
    add: {
      topic: 'items',
      command: 'add',
      description: 'Add an item',
      input: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] },
    },
  },
  queries: {
    list: { topic: 'items', query: 'list', description: 'List items', input: { type: 'null' } },
  },
})

type BoundApp = BoundApplicationSession<LogApplicationSession, typeof definition>

async function withStore<T>(run: (session: LogApplicationSession, app: BoundApp, store: NativeBytesStore) => Promise<T>): Promise<T> {
  const store = await NativeBytesStore.open(join(directory, 'offline.sqlite'))
  try {
    const session = await LogApplicationSession.open({ host, genesis, identity, store, now, syncIntervalMs: 0 })
    try { return await run(session, bindApplicationSession(session, definition), store) }
    finally { await session.close() }
  } finally { await store.close() }
}

try {
  const id = await withStore(async (session, app, store) => {
    await session.sync()
    const hash = await session.cas.put(new globalThis.TextEncoder().encode(source), [], 'public')
    await session.bindTopic({ topic: 'items', module: 'cas:sha256-' + hash })
    clock += 10
    await bindLogEffects(session, {
      format: 'chronolog-effect-program/v1',
      source: { topic: 'items', query: 'intention' },
      capability: 'administrator',
      destinations: ['audit'],
    })
    await session.sync()
    clock += 10
    const live = createLiveView(
      session,
      view => view.topic<{ readonly item: { readonly id: string; readonly payload: unknown } }>('items')?.item,
      { signal: session.signal },
    )
    try {
      await live.ready()
      const op = await app.command('add', { id: 'a' }, { operationId: 'add-a' })
      assert.equal((await op.materialized()).outcome, 'accepted')
      const { value: item } = await live.refresh()
      assert(item)
      assert.deepEqual(item.payload, { id: 'a' })
      const effects = createSessionEffects(session)
      assert.equal((await effects.release(item.id)).kind, 'pending')
      const request = await effects.request({ effectId: item.id, payloadDigest: effectPayloadDigest(item.payload), destination: 'audit' })
      await session.sync()
      await host.vote()
      clock += 2_000
      await host.vote()
      await session.sync()
      await session.sync()
      assert.equal((await request.finalized({ signal: globalThis.AbortSignal.timeout(15000) })).outcome, 'accepted')
      const result = await effects.release(item.id)
      assert.equal(result.kind, 'released')
      const sink = createTransactionalEffectSink({
        session,
        store,
        destination: 'audit',
        initialState: [],
        transition: (state, payload) => {
          const itemPayload = payload as { readonly id: string }
          const items = Array.isArray(state) ? (state as readonly { readonly id: string }[]) : []
          return { state: [...items, itemPayload], result: itemPayload.id }
        },
      })
      const supervisor = createEffectDeliverySupervisor({ store, owner: effects.owner, sink, now })
      await assert.rejects(supervisor.execute({ release: globalThis.structuredClone(result.release) }), /EFFECT_RELEASE_NOT_VERIFIED/u)
      assert.deepEqual(await sink.readState(), [])
      assert.equal((await supervisor.execute({ release: result.release })).status, 'completed')
      assert.deepEqual(await sink.readState(), [{ id: 'a' }])
      const listed = session.session.votesOn('app').some(vote =>
        vote.parts.some(([name, copy]) => name.startsWith('list/') && Buffer.from(copy as Uint8Array).toString('hex') === request.id))
      assert.equal(listed, true)
      const [checkpoint] = await session.publishCheckpoint('app')
      assert(checkpoint)
      assert.ok((rootNamed(checkpoint.votes)?.cut.throughMs ?? -1) >= checkpoint.throughMs)
      return op.id
    } finally { live.close() }
  })
  const rows = await withStore(async (session, app) => {
    session.setOnline(false)
    assert.equal((await app.command('add', { id: 'a' }, { operationId: 'add-a' })).id, id)
    return (await app.query('list', null)).value
  })
  assert.deepEqual(rows, [['a']])
  // The same identity can open another log in this store without seeing the first log's state.
  const second = await createLog(host, { creator: identity })
  const store = await NativeBytesStore.open(join(directory, 'offline.sqlite'))
  try {
    const other = await LogApplicationSession.open({ host, genesis: second, identity, store, now, syncIntervalMs: 0 })
    try {
      assert.notEqual(other.logId, genesis.logId)
      assert.equal(other.topic('items'), undefined)
      assert.equal(await other.operations.get('add-a'), null)
    } finally { await other.close() }
  } finally { await store.close() }
  console.log(JSON.stringify({ passed: true, rows, effects: true, checkpoints: true, isolatedLogs: true }))
} finally {
  await rm(directory, { recursive: true, force: true })
}

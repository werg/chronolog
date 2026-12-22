// Copied into each isolated consumer. All imports must resolve from the installed archive.
import assert from 'node:assert/strict'
import console from 'node:console'
import { mkdir, rm } from 'node:fs/promises'
import { join } from 'node:path'
import {
  bindApplicationSession, createLiveView, createLog, createLogIdentity, createSessionEffects,
  createEffectDeliverySupervisor, createTransactionalEffectSink, defineApplication, LogApplicationSession, LogService, notaryPolicy, verifyAnchorStatement, verifyCheckpointClaim,
} from '@chronolog/peer-session'
import { bindLogEffects, effectPayloadDigest } from '@chronolog/peer-session/effects'
import { NativeBytesStore } from '@chronolog/peer-session/native'

// In the consumer its runner made, not a temp dir of the probe's own that a killed run would leak
const directory = join(import.meta.dirname, 'probe-store')
await rm(directory, { recursive: true, force: true })
await mkdir(directory)
let clock = 1_700_000_000_000
const now = () => clock
const host = new LogService({ now, autoAnchor: false })
const identity = createLogIdentity()
const genesis = await createLog(host, {
  creator: identity, finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: 1000, intervalMs: 0 }),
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
  id: 'items', version: '1',
  commands: { add: { topic: 'items', command: 'add', description: 'Add an item',
    input: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] } } },
  queries: { list: { topic: 'items', query: 'list', description: 'List items', input: { type: 'null' } } },
})

async function withStore(run) {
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
      format: 'chronolog-effect-program/v1', source: { topic: 'items', query: 'intention' },
      capability: 'administrator', destinations: ['audit'],
    })
    await session.sync()
    clock += 10
    const live = createLiveView(session, view => /** @type {{ item: { id: string, payload: unknown } }} */ (view.topic('items'))?.item, { signal: session.signal })
    try {
      await live.ready()
      const op = await app.command('add', { id: 'a' }, { operationId: 'add-a' })
      assert.equal((await op.materialized()).outcome, 'accepted')
      const { value: item } = await live.refresh()
      assert.deepEqual(item.payload, { id: 'a' })
      const effects = createSessionEffects(session)
      assert.equal((await effects.release(item.id)).kind, 'pending')
      const request = await effects.request({ effectId: item.id, payloadDigest: effectPayloadDigest(item.payload), destination: 'audit' })
      await session.sync()
      await host.anchor()
      clock += 2_000
      await host.anchor()
      await session.sync()
      await session.sync()
      assert.equal((await request.finalized({ signal: globalThis.AbortSignal.timeout(15000) })).outcome, 'accepted')
      const result = await effects.release(item.id)
      assert.equal(result.kind, 'released')
      const sink = createTransactionalEffectSink({
        session, store, destination: 'audit', initialState: [],
        transition: (state, payload) => ({ state: [.../** @type {{ id: string }[]} */ (state), /** @type {{ id: string }} */ (payload)], result: /** @type {{ id: string }} */ (payload).id }),
      })
      const supervisor = createEffectDeliverySupervisor({ store, owner: effects.owner, sink, now })
      await assert.rejects(supervisor.execute({ release: globalThis.structuredClone(result.release) }), /EFFECT_RELEASE_NOT_VERIFIED/u)
      assert.deepEqual(await sink.readState(), [])
      assert.equal((await supervisor.execute({ release: result.release })).status, 'completed')
      assert.deepEqual(await sink.readState(), [{ id: 'a' }])
      const statements = session.session.anchorStatements('app')
      const decision = statements.find(s => s.covers.some(([id]) => id === request.id))
      assert.ok(decision)
      assert.equal(decision.signer, host.info().anchorKeyHex)
      assert.equal(verifyAnchorStatement(decision), true)
      assert.equal(verifyAnchorStatement({ ...decision, domain: 'other' }), false)
      const [checkpoint] = await session.publishCheckpoint('app')
      assert.equal(verifyCheckpointClaim(checkpoint.claim), true)
      assert.equal(verifyCheckpointClaim({ ...checkpoint.claim, throughMs: checkpoint.throughMs + 1 }), false)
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

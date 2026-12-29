import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession, type LogOperationInspection } from './log-application.js'
import type { LogRefusal } from './log-own-writes.js'
import { LogSession, admitPrincipal, createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { notaryPolicy } from './log-anchors.js'
import { createInProcessSandbox } from '@chronolog/materializer'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

const NOTES = 'export default { reduce(state, tx) { return tx.payload === "refuse" ? { ok: false, code: "refused" } : { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'

/**
 * A log whose `notes` topic appends each write; an owner (`a`, on a store the test keeps, so it can
 * reopen) and a writer (`b`) who move the topic under the owner's feet. With `clock`, its time is
 * everyone's, and the service signs when asked.
 */
async function notesLog(clock?: { t: number }) {
  const time = clock !== undefined ? { now: () => clock.t } : {}
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), ...time, ...(clock !== undefined ? { autoVote: false } : {}) })
  const owner = createLogIdentity()
  const peer = createLogIdentity()
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().voterId, { quietMs: SLACK_MS, intervalMs: 0 }),
    creator: owner,
    ...(clock !== undefined ? { createdAtMs: clock.t } : {}),
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: peer.id, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, ...time })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(NOTES), [], 'public')}`
  expect((await setup.bindTopic({ topic: 'notes', module, initialState: [] })).ok).toBe(true)
  const store = new MemoryBytesStore()
  const open = (s = store) => LogApplicationSession.open({ genesis, identity: owner, host, store: s, syncIntervalMs: 0, ...time })
  const a = await open()
  const b = await LogApplicationSession.open({ genesis, identity: peer, host, store: new MemoryBytesStore(), syncIntervalMs: 0, ...time })
  await a.caughtUp()
  await b.caughtUp()
  return { a, b, open, store, host, logId: genesis.logId }
}

/**
 * The owner writes `input` offline on the topic as it last saw it, while the writer moves the topic
 * first (authored earlier): accepted in the owner's fold, refused once the owner sees the writer's
 * write (`ASSUMPTION_FAILED:notes`).
 */
async function staleWrite(a: LogApplicationSession, b: LogApplicationSession, input: string, options: { readonly operationId?: string; readonly onLateRefusal?: 'report' | 'rebase' } = {}) {
  await b.sync()
  await a.sync()
  const lastOpId = a.topicLastOpId('notes')
  a.setOnline(false)
  const fresh = await b.submit({ updates: [{ topic: 'notes', input: `${input}-b` }], expects: [{ topic: 'notes', entry: lastOpId }] })
  expect(await fresh.finalized()).toMatchObject({ outcome: 'accepted' })
  const stale = await a.submit({ updates: [{ topic: 'notes', input }], expects: [{ topic: 'notes', entry: lastOpId }], ...options })
  // Locally it holds: the owner did not see the writer's write yet
  expect(await stale.materialized()).toMatchObject({ outcome: 'accepted' })
  // Followed as accepted: what refuses it later is the change that brings the writer's write
  await a.recheckOwnWrites()
  return stale
}

async function lateRefused(a: LogApplicationSession, b: LogApplicationSession, input: string, options: { readonly operationId?: string; readonly onLateRefusal?: 'report' | 'rebase' } = {}) {
  const stale = await staleWrite(a, b, input, options)
  a.setOnline(true)
  await a.sync()
  return stale
}

/** Wait (bounded) for `ready`: what the session does on its own after a change of its fold. */
async function until(ready: () => boolean | Promise<boolean>): Promise<void> {
  for (let i = 0; i < 400; i++) {
    if (await ready()) return
    await new Promise(resolve => setTimeout(resolve, 25))
  }
  expect(await ready()).toBe(true)
}

/** The keys of writes the device still follows. */
const followed = async (store: MemoryBytesStore) => (await store.keys('la/')).filter(k => k.includes('/own/'))

describe('a write accepted here and refused later is never lost unseen', () => {
  it('records a late refusal on the device, lists it after a reopen until acknowledged, and announces it once', async () => {
    const { a, b, open } = await notesLog()
    const seen: LogRefusal[] = []
    a.onRefusal(r => seen.push(r))
    const stale = await lateRefused(a, b, 'three', { operationId: 'note.three' })
    // Announced by the change that refused it: no one asks
    await until(() => seen.length > 0)
    expect(await stale.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'ASSUMPTION_FAILED:notes' })
    const listed = await a.refusals()
    expect(listed).toHaveLength(1)
    expect(listed[0]).toMatchObject({
      operationId: 'note.three', opId: stale.id, domain: '/', code: 'ASSUMPTION_FAILED:notes', late: true, rebased: [],
      updates: [{ topic: 'notes', command: 'update', input: 'three' }],
    })
    expect(seen.map(r => [r.operationId, r.late])).toEqual([['note.three', true]])
    // Final: the record says so, and nothing is announced again
    expect(await stale.finalized()).toMatchObject({ outcome: 'rejected' })
    await a.recheckOwnWrites()
    expect((await a.refusals())[0]).toMatchObject({ operationId: 'note.three', final: true })
    expect(seen).toHaveLength(1)
    // A write refused at once in the fold is reported too, not as late
    const now = await a.submit({ updates: [{ topic: 'notes', input: 'refuse' }], operationId: 'note.refuse' })
    expect(await now.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'refused' })
    await a.recheckOwnWrites()
    expect((await a.refusals()).map(r => [r.operationId, r.code, r.late])).toEqual([['note.three', 'ASSUMPTION_FAILED:notes', true], ['note.refuse', 'refused', false]])
    await a.close()

    // Reopened: still listed, and a refusal that came while the page was closed is listed too
    const again = await open()
    expect((await again.refusals()).map(r => r.operationId)).toEqual(['note.three', 'note.refuse'])
    const over: unknown[] = []
    again.onRefusal(({ operationId, withdrawn }) => over.push([operationId, withdrawn]))
    await again.acknowledgeRefusal('note.three')
    await again.acknowledgeRefusal('note.refuse')
    // Whoever shows it hears that it is over, and an unknown one says nothing
    await again.acknowledgeRefusal('note.none')
    expect(over).toEqual([['note.three', true], ['note.refuse', true]])
    expect(await again.refusals()).toEqual([])
    // Written offline and closed before the writer's earlier write reached it: the next open learns the refusal
    const closedRefusal = await staleWrite(again, b, 'four', { operationId: 'note.four' })
    await again.close()
    const third = await open()
    await third.sync()
    await third.recheckOwnWrites()
    expect((await third.refusals()).map(r => [r.operationId, r.opId, r.late])).toEqual([['note.four', closedRefusal.id, true]])
    await third.close()
    await b.close()
  }, 120_000)

  it('names an early offline write that a later one of the same list keeps out, with what it said, once it is back', async () => {
    const clock = { t: 1_000_000 }
    const { a, b, open, host, logId } = await notesLog(clock)
    const seen: LogRefusal[] = []
    a.onRefusal(r => seen.push(r))
    /** Two windows pass; the service signs what they close. */
    const settle = async (...apps: LogApplicationSession[]) => {
      for (let i = 0; i < 2; i++) { clock.t += SLACK_MS + 500; await host.vote(logId); for (const app of apps) await app.sync() }
    }
    clock.t += 10
    await a.write('notes', 'add', 'first')
    await a.sync()
    await settle(a, b)
    a.setOnline(false)
    clock.t += 10
    const early = await a.write('notes', 'add', 'early')
    // Whoever only waits hears it too: from the operation itself, and by listening to it
    const told: LogOperationInspection[] = [], listening = (async () => { for await (const value of a.operations.subscribe({ operationId: early.operationId })) told.push(value) })(), ended = early.finalized()
    clock.t += 10
    await b.write('notes', 'add', 'theirs')
    await b.sync()
    await settle(b)
    clock.t += 10
    const later = await a.submit({ updates: [{ topic: 'notes', command: 'add', input: 'later' }], authorTimeMs: clock.t })
    const back = a
    back.setOnline(true)
    await back.caughtUp()
    await until(async () => (await back.refusals()).length > 0)
    await settle(back, b)
    await back.recheckOwnWrites()
    // The later one is in; the early one would now come after it
    expect(await b.query('notes', null)).toEqual(['first', 'theirs', 'later'])
    expect(back.session.factStatus('/', later.id)).toBe('final')
    const named = [{ opId: early.id, domain: '/', code: 'late', final: true, updates: [{ topic: 'notes', command: 'add', input: 'early' }] }]
    expect(await back.refusals()).toMatchObject(named)
    expect(seen.map(r => [r.opId, r.code])).toEqual([[early.id, 'late']])
    expect(await ended).toMatchObject({ outcome: 'rejected', rejectionCode: 'late' })
    await listening
    expect([told[0]!.finalized, told.at(-1)]).toMatchObject([false, { finalized: true, materialized: { outcome: 'rejected', rejectionCode: 'late' } }])
    await back.close()
    const again = await open()
    await again.caughtUp()
    await again.recheckOwnWrites()
    expect(await again.refusals()).toMatchObject(named)
    // One click brings it back, after what is there now, and once however often it is clicked
    const { operationId } = (await again.refusals())[0]!, tried = await Promise.all([again.operations.retry(operationId), again.operations.retry(operationId)])
    expect(tried.map(op => op!.operationId)).toEqual([operationId, operationId])
    expect(await again.refusals()).toEqual([])
    await again.sync()
    await settle(again, b)
    await again.operations.retry(operationId)
    await settle(again, b)
    expect(await b.query('notes', null)).toEqual(['first', 'theirs', 'later', 'early'])
    expect(await (await again.operations.get(operationId))!.finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await again.refusals()).toEqual([])
    await again.close()
    await b.close()
  }, 120_000)

  it('signs a rebaseable write again on the current state as the same request: it lands exactly once', async () => {
    const { a, b, open, store } = await notesLog()
    const seen: LogRefusal[] = []
    a.onRefusal(r => seen.push(r))
    const stale = await staleWrite(a, b, 'three', { operationId: 'input.three', onLateRefusal: 'rebase' })
    // A second tab of the same device opens on the same store and follows the same write: only one
    // of them signs it again
    const tab = await open(store)
    a.setOnline(true)
    await Promise.all([a.sync(), tab.sync()])
    // Rebased by the change that refused it: no one asks
    const op = (await a.operations.get('input.three'))!
    // (whichever tab signed it: the other learns the new attempt from the store or the service)
    await until(async () => { await a.sync(); return (await op.inspect()).revisions.length > 0 })
    await Promise.all([a.recheckOwnWrites(), tab.recheckOwnWrites()])
    await Promise.all([a.sync(), tab.sync()])
    await Promise.all([a.recheckOwnWrites(), tab.recheckOwnWrites()])
    const inspected = await op.inspect()
    expect(inspected.revisions).toEqual([{ factId: stale.id, code: 'ASSUMPTION_FAILED:notes' }])
    expect(inspected.opId).not.toBe(stale.id)
    // The same request: signed under the same command id, so programs see one operation
    const requests = [stale.id, inspected.opId].map(id => a.session.knownFact('/', id)?.request)
    expect(requests[1]).toEqual({ id: 'input.three', ends: expect.any(Number) as number })
    expect(requests[0]).toEqual(requests[1])
    expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
    await a.sync()
    await tab.sync()
    await b.sync()
    await a.recheckOwnWrites()
    await tab.recheckOwnWrites()
    for (const app of [a, b, tab]) expect(await app.query('notes', null)).toEqual(['three-b', 'three'])
    expect(await a.refusals()).toEqual([])
    expect(seen).toEqual([])
    expect(await followed(store)).toEqual([])
    // The same operation id names the landed write after a reopen, and submitting it again makes nothing new
    await tab.close()
    await a.close()
    const again = await open()
    expect((await (await again.operations.get('input.three'))!.inspect()).opId).toBe(inspected.opId)
    expect((await again.submit({ updates: [{ topic: 'notes', input: 'three' }], operationId: 'input.three', onLateRefusal: 'rebase' })).id).toBe(stale.id)
    await again.sync()
    expect(await again.query('notes', null)).toEqual(['three-b', 'three'])
    expect(await again.refusals()).toEqual([])
    // Refused at once in the fold, a rebaseable write is not signed again (the app saw the refusal): it is reported
    const now = await again.submit({ updates: [{ topic: 'notes', input: 'five' }], expects: [{ topic: 'notes', entry: stale.id }], operationId: 'input.five', onLateRefusal: 'rebase' })
    expect(await now.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'ASSUMPTION_FAILED:notes' })
    await again.recheckOwnWrites()
    expect((await again.refusals()).map(r => [r.operationId, r.late, r.rebased])).toEqual([['input.five', false, []]])
    expect((await (await again.operations.get('input.five'))!.inspect()).revisions).toEqual([])
    expect(await again.query('notes', null)).toEqual(['three-b', 'three'])
    await again.close()
    await b.close()
  }, 120_000)
})

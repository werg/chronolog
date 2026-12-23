import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { OwnWrites, type LogRefusal, type OwnWriteRecord, type OwnWriteState } from './log-own-writes.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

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
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), ...time, ...(clock !== undefined ? { autoAnchor: false } : {}) })
  const owner = createLogIdentity()
  const peer = createLogIdentity()
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
    creator: owner,
    ...(clock !== undefined ? { createdAtMs: clock.t } : {}),
    domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: peer.publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, ...time })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(NOTES), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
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
  const fresh = await b.submit({ updates: [{ topic: 'notes', input: `${input}-b` }], assumes: [{ topic: 'notes', lastOpId }] })
  expect(await fresh.finalized()).toMatchObject({ outcome: 'accepted' })
  const stale = await a.submit({ updates: [{ topic: 'notes', input }], assumes: [{ topic: 'notes', lastOpId }], ...options })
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
      operationId: 'note.three', opId: stale.id, domain: 'notes', code: 'ASSUMPTION_FAILED:notes', late: true, rebased: [],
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
    await again.acknowledgeRefusal('note.three')
    await again.acknowledgeRefusal('note.refuse')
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

  it.each([['once it is back', false], ['when the page opens again', true]] as const)('names an early offline write that a later one of the same list keeps out, dated by the person and so not to be moved, with what it said: %s', async (_, closes) => {
    const clock = { t: 1_000_000 }
    const { a, b, open, host, logId } = await notesLog(clock)
    const seen: LogRefusal[] = []
    a.onRefusal(r => seen.push(r))
    /** Two windows pass; the service signs what they close. */
    const settle = async (...apps: LogApplicationSession[]) => {
      for (let i = 0; i < 2; i++) { clock.t += SLACK_MS + 500; await host.anchor(logId); for (const app of apps) await app.sync() }
    }
    clock.t += 10
    await a.write('notes', 'add', 'first')
    await a.sync()
    await settle(a, b)
    a.setOnline(false)
    clock.t += 10
    const early = await a.write('notes', 'add', 'early')
    clock.t += 10
    await b.write('notes', 'add', 'theirs')
    await b.sync()
    await settle(b)
    clock.t += 10
    const later = await a.submit({ updates: [{ topic: 'notes', command: 'add', input: 'later' }], authorTimeMs: clock.t })
    if (closes) await a.close()
    const back = closes ? await open() : a
    back.setOnline(true)
    await back.caughtUp()
    await until(async () => (await back.refusals()).length > 0)
    await settle(back, b)
    await back.recheckOwnWrites()
    // The later one is in; the early one would now come after it
    expect(await b.query('notes', null)).toEqual(['first', 'theirs', 'later'])
    expect(back.session.factStatus('notes', later.id)).toBe('final')
    const named = [{ opId: early.id, domain: 'notes', code: 'late', final: true, updates: [{ topic: 'notes', command: 'add', input: 'early' }] }]
    expect(await back.refusals()).toMatchObject(named)
    if (!closes) expect(seen.map(r => [r.opId, r.code])).toEqual([[early.id, 'late']])
    await back.close()
    const again = await open()
    await again.caughtUp()
    await again.recheckOwnWrites()
    expect(await again.refusals()).toMatchObject(named)
    await again.acknowledgeRefusal((await again.refusals())[0]!.operationId)
    expect(await again.refusals()).toEqual([])
    await again.close()
    await b.close()
  }, 120_000)

  it('signs a rebaseable write again on the current state under its operation id: it lands exactly once', async () => {
    const { a, b, open, store } = await notesLog()
    const seen: LogRefusal[] = []
    a.onRefusal(r => seen.push(r))
    await expect(a.submit({ updates: [{ topic: 'notes', input: 'x' }], onLateRefusal: 'rebase' })).rejects.toThrow(/REBASE_NEEDS_OPERATION_ID/u)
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
    expect(a.session.knownFact('notes', inspected.opId)?.commandId).toBe('input.three')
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
    const now = await again.submit({ updates: [{ topic: 'notes', input: 'five' }], assumes: [{ topic: 'notes', lastOpId: stale.id }], operationId: 'input.five', onLateRefusal: 'rebase' })
    expect(await now.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'ASSUMPTION_FAILED:notes' })
    await again.recheckOwnWrites()
    expect((await again.refusals()).map(r => [r.operationId, r.late, r.rebased])).toEqual([['input.five', false, []]])
    expect((await (await again.operations.get('input.five'))!.inspect()).revisions).toEqual([])
    expect(await again.query('notes', null)).toEqual(['three-b', 'three'])
    await again.close()
    await b.close()
  }, 120_000)

  it('never reports a write that is accepted, and stops following it once final', async () => {
    const { a, b, open, store } = await notesLog()
    const seen: LogRefusal[] = []
    a.onRefusal(r => seen.push(r))
    const ok = await a.submit({ updates: [{ topic: 'notes', input: 'one' }], assumes: [{ topic: 'notes', lastOpId: null }], operationId: 'note.one' })
    const plain = await a.submit({ updates: [{ topic: 'notes', input: 'two' }] })
    expect(await ok.finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await plain.finalized()).toMatchObject({ outcome: 'accepted' })
    await a.recheckOwnWrites()
    expect(await a.refusals()).toEqual([])
    expect(seen).toEqual([])
    // Final and accepted: no longer followed
    expect(await followed(store)).toEqual([])
    await a.close()
    const again = await open()
    await again.recheckOwnWrites()
    expect(await again.refusals()).toEqual([])
    await again.close()
    await b.close()
  }, 120_000)

  it('lets one tab of two that follow a write sign it again: the one whose claim in the store holds', async () => {
    const store = new MemoryBytesStore()
    const signed: string[] = []
    const tab = (name: string) => {
      const attempts = new Map<string, OwnWriteState>()
      const own = new OwnWrites({
        store,
        logId: 'log',
        closed: () => false,
        // The first attempt is refused late in both tabs' folds; a rebased one is accepted
        state: record => ({ state: record.attempts.length > 1 ? { kind: 'accepted', final: true } : (attempts.get('first') ?? { kind: 'rejected', factId: 'f1', code: 'ASSUMPTION_FAILED:notes', final: false }), attempts: record.attempts }),
        rebase: async () => {
          signed.push(name)
          await new Promise(resolve => setTimeout(resolve, 20))
          return `f${signed.length + 1}`
        },
      })
      return own
    }
    const record: OwnWriteRecord = {
      operationId: 'input.one', domain: 'notes', parts: 1, updates: '[]', assumes: ['notes'], onLateRefusal: 'rebase',
      rebaseOn: ['ASSUMPTION_FAILED'], first: 'accepted', attempts: ['f1'], authorTimeMs: 1,
    }
    const one = tab('one')
    await one.track(record)
    // Both see the refusal at once (the second tab's open rechecks what it loads)
    const two = tab('two')
    await two.load()
    one.schedule()
    await Promise.all([one.settled(), two.settled()])
    await Promise.all([one.settled(), two.settled()])
    expect(signed).toHaveLength(1)
    expect(await one.refusals()).toEqual([])
  })
})

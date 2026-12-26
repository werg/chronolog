/** One log goes by rows of another (docs/SHOWN.md): from the root that the one's signers signed to what the other's program does. */
import { hexToBytes, KEY_SCHEME, perfCounters, utf8 } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor, shownPart, type BatchDomainProgram, type Given, type ShownRow, type ShownRows, type WholeKey } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { checkShown, sourceValue, type SourceRule } from '@chronolog/state-tree/shown'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { checkedRows } from './approval-shown.js'
import { testApprovalWindow } from './approved-by.js'
import { admitAs } from './datalog-authority.js'
import { give, handIn, said, sealed, written } from './entries.fixture.js'
import { committeePolicy, notaryPolicy } from './log-anchors.js'
import { isQuorumRequired, LogApplicationSession, type QuorumRequiredError } from './log-application.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService, LogSession, type LogPrincipalIdentity } from './log-session.js'
import type { ShownWithKeys } from './log-session-types.js'
import type { ShowRow } from './show-rows.js'

const TEAM = 'ab'.repeat(32)
/** Keeps what it is told, and what its write showed. */
const PROGRAM = `export default {
  reduce(state, tx) { return tx.payload.value === 'no' ? { ok: false, code: 'no_payment' } : { ok: true, result: { amount: tx.payload.value ?? null }, state: { ...state, [tx.payload.key]: tx.shown === undefined || tx.shown.length === 0 ? tx.payload.value : tx.shown } } },
  query(state) { return state },
}`
const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })

/** A page with one owner. Its service says what is final, or with `both` the service and the owner, neither without the other. */
async function page(topic: string, sealed: boolean, both = false, { owner = createLogIdentity(), passkey }: { readonly owner?: LogPrincipalIdentity; readonly passkey?: string } = {}) {
  const service = createLogIdentity(), host = new LogService({ identity: service, store: new MemoryBytesStore() }), key = generateEpochKey()
  const genesis = await createLog(host, {
    finality: both ? committeePolicy([owner.publicKeyHex, service.publicKeyHex], 2, { quietMs: 300, intervalMs: 0 }) : notaryPolicy(host.info().voterId, { quietMs: 300, intervalMs: 0 }), creator: owner, ...(passkey === undefined ? {} : { signers: { proofs: { [passkey]: 'passkey' as const } } }), trustedIssuers: [service.publicKeyHex],
    domains: [{ domain: 'app', ...(sealed ? { privacy: { content: { group: TEAM } } } : {}), isDefaultDomain: true, topics: [topic] }], ...(sealed ? { initialGroups: [groupEpoch(TEAM, key)] } : {}),
  })
  const device = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0 })
    open.push(app)
    if (sealed) app.session.setGroupKey(TEAM, key)
    await app.sync()
    return app
  }
  const app = await device(owner), module = 'cas:sha256-' + await app.cas.put(utf8(PROGRAM), [], 'public')
  const bound = await app.session.bindTopic({ domain: 'app', topic, module, initialState: {} })
  if (!bound.ok) throw new Error(bound.code)
  await app.sync()
  const final = async (count: number) => { await expect.poll(async () => { await app.sync(); return app.session.finality('app').finalCount }, { timeout: 30_000, interval: 100 }).toBe(count) }
  return { log: genesis.logId, host, key, app, owner, final, device }
}
type Page = Awaited<ReturnType<typeof page>>

/** Rows of `page` as somebody else gets them. */
async function shows({ app }: Page, rows: readonly ShownRow[], as?: string, neighbours = false): Promise<ShownWithKeys> {
  return (await app.show('app', rows, { ...(as === undefined ? {} : { as }), neighbours }))!
}
/** The log's authority says that `domain` goes by `log` under the name `shop`. */
async function ruled(session: LogSession, domain: string, log: string): Promise<void> {
  const { name, ...said } = sourceValue('shop', rule(log))
  expect(await session.submitAuthority([{ relation: 'source', name: name as string, domain, rule: said }])).toMatchObject({ ok: true })
}
const rule = (log: string, more: Partial<SourceRule> = {}): SourceRule =>
  ({ of: [log, 'app'], at: [['topic', 'prices']], need: null, who: null, sample: null, old: 60_000, age: null, stronger: 'follow', from: null, ...more })
const PRICE: ShownRow = { path: ['topic', 'prices', 'tea'], taker: null }

describe.each([[false, false], [true, false], [false, true]])('a page goes by another one (that one sealed: %s, this one: %s)', (from, to) => {
  it('its program gets what stands there, whose word that is, and the same on every device', async () => {
    const shop = await page('prices', from), here = await page('payments', to)
    await shop.app.write('prices', 'set', { key: 'tea', value: 5 })
    await shop.final(1)

    // Without a word said before: the log's id is enough
    const shown = await shows(shop, [PRICE]), write = (key: string, value: ShownWithKeys) => here.app.submit({ updates: [{ topic: 'payments', command: 'pay', input: { key } }], shown: value })
    const outcome = async (key: string, value: ShownWithKeys) => { const { outcome, rejectionCode } = await (await write(key, value)).materialized(); return rejectionCode ?? outcome }
    expect(await outcome('a', shown)).toBe('accepted')
    const said = (await here.app.query<Record<string, unknown[]>>('payments', null))['a']![0]
    expect(said).toMatchObject({ of: [shop.log, 'app'], by: { weight: 1, step: { number: 0 } }, rows: [{ path: ['topic', 'prices', 'tea'], found: 'value', value: 5, taken: null }] })

    // As a source, by its name
    const home = await shows(shop, [PRICE], 'shop')
    expect(await outcome('early', home)).toBe('shown:source')
    await here.app.setSource('shop', { logId: shop.log, domain: 'app', topics: ['prices'], old: 60_000 }, { for: 'app' })
    expect(await outcome('b', home)).toBe('accepted')
    // The domain holds the root now
    expect(await outcome('c', { rows: home.rows.map(r => ({ ...r, word: null })), keys: [] })).toBe('accepted')
    // That nothing stands there tells where something else stands, so a private page says it only when asked to
    const none: ShownRow[] = [{ path: ['topic', 'other'], taker: null }]
    if (from) await expect(shows(shop, none, 'shop')).rejects.toThrow('STATE_TREE_NEIGHBOUR')
    const other = await shows(shop, none, 'shop', true)
    expect(await outcome('d', other)).toBe('shown:path')

    const state = await here.app.query('payments', null)
    expect(Object.keys(state as object).sort()).toEqual(['a', 'b', 'c'])
    await here.app.sync()
    // Nobody tells a new device any key: they stand beside the entries or in them
    const second = await here.device(here.owner)
    expect(await second.query('payments', null)).toEqual(state)
  }, 60_000)
})

it.each([['the service, which can\'t read', false], ['the service and the owner, who can', true]])('an entry whose sealed keys are not exactly those it needs is none, for everybody alike, and nobody waits for it (votes: %s)', async (_, both) => {
  const shop = await page('prices', false), here = await page('payments', true, both), other = createLogIdentity()
  await shop.app.write('prices', 'set', { key: 'tea', value: 5 })
  await shop.final(1)
  // They read and have no vote: a key that votes from two devices stops voting
  const reader = createLogIdentity()
  await here.app.admitMember({ principalHex: reader.publicKeyHex, role: 'reader' })
  const shown = await shows(shop, [PRICE]), second = await here.device(reader)
  const write = async (key: string, change: (keys: readonly unknown[]) => unknown) => {
    const entry = written(here.owner, { logId: here.log, domain: 'app', at: Date.now(), commands: [{ topic: 'payments', command: 'pay', input: { key } }], shown: shown.rows })
    const [sent] = await here.host.submitEntries(here.log, { domain: 'app', items: [await sealed({ ...entry, keys: [...entry.keys, ...shown.keys] }, here.owner, { group: TEAM, key: here.key, inside: change(shown.keys) as readonly WholeKey[] })] })
    // The service sees nothing wrong with any of them
    expect(sent).toMatchObject({ ok: true })
  }
  await write('good', keys => keys)
  const bent: Record<string, (keys: readonly unknown[]) => unknown> = {
    missing: () => [], none: () => null, twice: keys => [...keys, ...keys], more: keys => [...keys, [KEY_SCHEME, other.publicKey]], another: () => [[KEY_SCHEME, other.publicKey]], scheme: () => [['another', shown.keys[0]![1]]],
  }
  for (const [key, change] of Object.entries(bent)) await write(key, change)
  const after = await here.app.submit({ updates: [{ topic: 'payments', command: 'pay', input: { key: 'after', value: 1 } }], shown: { rows: [], keys: [] } })
  expect(await after.materialized()).toMatchObject({ outcome: 'accepted' })
  await second.sync()
  // Also a device that comes later, whom nobody told which ones the others left out
  const third = await here.device(reader)
  for (const app of [here.app, second, third]) {
    await expect.poll(async () => { await app.sync(); return Object.keys(await app.query<object>('payments', null)).sort() }, { timeout: 20_000 }).toEqual(['after', 'good'])
    expect(app.session.invalidEntries().map(e => e.reason.split(':')[0])).toEqual(Object.keys(bent).map(() => 'ENTRY_BROKEN'))
  }
  // The service lists them in good faith and the owner leaves them out. The domain closes over them, for whoever opened them and whoever begins with a state in which they are over, at the same root
  const apps = [here.app, second, third], cut = (app: LogApplicationSession): number => app.session.finality('app').finalThroughMs ?? 0, last = Number((await after.inspect()).authorTimestampMs)
  await expect.poll(async () => { for (const app of apps) await app.sync(); return Math.min(...apps.map(cut)) }, { timeout: 30_000, interval: 100 }).toBeGreaterThanOrEqual(last)
  const roots = await Promise.all(apps.map(async app => (await app.session.exportCheckpoint('app', { throughMs: last }))!.base.stateRoot))
  expect(new Set(roots).size).toBe(1)
}, 90_000)

it('a page shows its poll to another one by one call, whoever is there: who signs its states, or who only reads what they published', async () => {
  const poll = await page('votes', false), here = await page('board', false), reader = createLogIdentity(), TALLY: ShownRow[] = ['no', 'yes'].map(vote => ({ path: ['topic', 'votes', 'tally', vote], taker: null }))
  await poll.app.admitMember({ principalHex: reader.publicKeyHex, role: 'reader' })
  await poll.app.write('votes', 'set', { key: 'tally', value: { yes: 3, no: 1 } })
  await poll.final(1)
  // Nothing is signed yet, and a reader's own word counts for nobody
  const guest = await poll.device(reader)
  expect(await guest.show('app', TALLY)).toBeNull()

  const votes = vi.spyOn(poll.app.session, 'signCheckpoint'), mine = (await poll.app.show('app', TALLY))!
  expect((await poll.app.show('app', TALLY))!.rows).toEqual(mine.rows)
  expect(votes).toHaveBeenCalledTimes(1)
  await poll.app.publishCheckpoint('app')
  const theirs = (await guest.show('app', TALLY))!, roles = (await poll.app.show('authority', [{ path: ['audience'], taker: null }]))!
  for (const [key, shown] of Object.entries({ mine, theirs, roles })) {
    expect(await (await here.app.submit({ updates: [{ topic: 'board', command: 'pin', input: { key } }], shown })).materialized()).toMatchObject({ outcome: 'accepted' })
  }
  const board = await here.app.query<Record<string, unknown[]>>('board', null)
  for (const key of ['mine', 'theirs']) expect(board[key]![0]).toMatchObject({ of: [poll.log, 'app'], rows: [{ found: 'value', value: 1 }, { found: 'value', value: 3 }] })
  expect(board['roles']![0]).toMatchObject({ of: [poll.log, 'authority'], rows: [{ path: ['audience'], found: 'map' }] })
}, 60_000)

it.each([false, true])('what came of an entry is shown like any row (its page sealed: %s), and can be taken once', async sealed => {
  const bank = await page('payments', sealed), here = await page('board', false), store = new MemoryBytesStore(), reader = createLogIdentity()
  await bank.app.admitMember({ principalHex: reader.publicKeyHex, role: 'reader' })
  const pay = async (key: string, value: unknown) => (await bank.app.write('payments', 'pay', { key, value })).id
  const paid = await pay('tea', 5), refused = await pay('milk', 'no')
  await bank.final(2)
  const rows: ShowRow[] = [{ entry: paid, path: [], taker: ['topic', 'board'] }, { entry: paid, path: ['id'], taker: null }, { entry: paid, path: ['parts', 0, 'answer', 'amount'], taker: null },
    { entry: refused, path: ['parts', 0, 'refused'], taker: null }, { entry: refused, path: ['parts', 0, 'answer'], taker: null }]
  const answers = (amount: number) => [{ found: 'value' }, { found: 'value', value: hexToBytes(paid) }, { found: 'value', value: amount }, { found: 'value', value: 'no_payment' }, { found: false }]
  // Whoever has the bytes and nothing of the log comes to it
  const said = ({ rows: [part], keys }: ShownWithKeys) => checkShown(encodeKernelCbor([shownPart(0, part!), keys]), null).given.rows, first = (await bank.app.show('app', rows))!
  expect(said(first)).toMatchObject(answers(5))
  const takes = async (shown: ShownWithKeys) => { const { outcome, rejectionCode } = await (await here.app.submit({ updates: [{ topic: 'board', command: 'pin', input: { key: 'paid' } }], shown })).materialized(); return rejectionCode ?? outcome }
  expect(await takes(first)).toBe('accepted')
  // A published state after entry 2: a device that starts from it sees `from !== null` for later entries, and null for earlier ones until checkBases
  await bank.app.publishCheckpoint('app')
  const mid = await bank.device(reader)
  expect(await mid.show('app', rows)).toBeNull()
  // No other state changes what came of it, and its place stays: the same payment isn't taken a second time
  const later = await pay('honey', 7)
  expect(await bank.app.show('app', [{ entry: later, path: ['id'], taker: null }])).toBeNull()
  await bank.final(3)
  const again = (await bank.app.show('app', [...rows, { entry: later, path: ['parts', 0, 'answer', 'amount'], taker: null }]))!
  expect(said(again)).toMatchObject([...answers(5), { value: 7 }])
  expect(again.rows[0]!.root).not.toEqual(first.rows[0]!.root)
  expect(await takes(again)).toBe('shown:taken')
  // A second `show` with a new final entry goes on from the kept outcomes fold rather than refolding from the start
  const fourth = await pay('mint', 9)
  await bank.final(4)
  const beforeReused = perfCounters()['session.time-travel.reused'] ?? 0, beforeFolded = perfCounters()['session.time-travel.folded'] ?? 0
  const next = (await bank.app.show('app', [{ entry: fourth, path: ['parts', 0, 'answer', 'amount'], taker: null }]))!
  expect(perfCounters()['session.time-travel.reused']! - beforeReused).toBe(3)
  expect(perfCounters()['session.time-travel.folded']! - beforeFolded).toBe(1)
  expect(said(next)).toMatchObject([{ value: 9 }])
  // Publish entry 4's checkpoint: `mid` (which started from entry 2's base) proves entry 3 from its non-null `from` base, and still returns null for entry 1
  await bank.app.publishCheckpoint('app')
  await mid.sync()
  expect(said((await mid.show('app', [{ entry: later, path: ['parts', 0, 'answer', 'amount'], taker: null }]))!)).toMatchObject([{ value: 7 }])
  expect(await mid.show('app', rows)).toBeNull()
  // A device that starts from a published state in the middle, checks its own reading, and reopens from its own base
  let device = await bank.device(reader, store)
  expect(await device.show('app', rows)).toBeNull()
  await device.session.checkBases()
  await device.close()
  device = await bank.device(reader, store)
  expect(said((await device.show('app', rows))!)).toMatchObject(answers(5))
  // Another's outcome under this root is no proof of it
  const [part] = again.rows, proofs = decodeKernelCbor(part!.proof as Uint8Array) as Uint8Array[]
  const bent = { ...part!, proof: encodeKernelCbor([...proofs.slice(0, 2), proofs[3]!, proofs[2]!, ...proofs.slice(4)]) }
  expect(() => said({ ...again, rows: [bent] })).toThrow('shown:proof')
  // An entry withdrawn after a state was signed: what is folded here now no longer matches that state's history root
  const snap = (await bank.app.session.exportCheckpoint('app'))!, signed = (await bank.app.session.signCheckpoint(snap.base))!
  await bank.app.withdraw([later], { domain: 'app' })
  await bank.app.sync()
  await expect(bank.app.session.showRows(signed, snap.base, [{ entry: paid, path: ['id'], taker: null }])).rejects.toThrow('SHOW_ROW_MISSING')
}, 60_000)

it('a source that a domain keeps for its programs counts until it is taken back, and again once it is said anew', async () => {
  const shop = await page('prices', false), here = await page('payments', false)
  await shop.app.write('prices', 'set', { key: 'tea', value: 5 })
  await shop.final(1)
  const shown = await shows(shop, [PRICE], 'shop'), is = { logId: shop.log, domain: 'app' }
  const pays = async (key: string) => { const { outcome, rejectionCode } = await (await here.app.submit({ updates: [{ topic: 'payments', command: 'pay', input: { key } }], shown })).materialized(); return rejectionCode ?? outcome }
  await here.app.setSource('shop', is, { for: 'app' })
  expect(await pays('a')).toBe('accepted')
  await here.app.setSource('shop', { ...is, topics: ['stock'] }, { for: 'app' })
  expect(await pays('b')).toBe('shown:path')
  await here.app.setSource('shop', null, { for: 'app' })
  expect(await pays('c')).toBe('shown:source')
  await here.app.setSource('shop', is, { for: 'app' })
  expect(await pays('d')).toBe('accepted')
  // Every device comes to it, and the state with a source taken back is signed and shown like any other
  await here.app.setSource('shop', null, { for: 'app' })
  await here.final(4)
  const root = await here.app.show('app', [{ path: ['topic', 'source/shop'], taker: null }])
  expect(root).not.toBeNull()
  const other = await here.device(createLogIdentity())
  await expect.poll(async () => { await other.sync(); return Object.keys((await other.query<Record<string, unknown>>('payments', null)) ?? {}).sort().join() }, { timeout: 20_000 }).toBe('a,d')
  await expect(other.setSource('shop', is, { for: 'app' })).rejects.toThrow(/UNAUTHORIZED/u)
}, 60_000)

it('where several decide about the programs, they decide whom these go by, and nobody alone, not even the owner', async () => {
  const shop = await page('prices', false), other = await page('prices', false), here = await page('payments', false), second = createLogIdentity(), is = { logId: shop.log, domain: 'app' }
  await shop.app.write('prices', 'set', { key: 'tea', value: 5 })
  await shop.final(1)
  await here.app.admitMember({ principalHex: second.id, role: 'admin', accountId: 'ben' })
  await here.app.setSource('shop', is, { for: 'app' })
  expect(await here.app.setQuorum({ gated: ['bind', 'govern'], need: 2, approvers: 'holders:bind' })).toBe(null)
  const ben = await here.device(second), shown = await shows(shop, [PRICE], 'shop')
  const pays = async (key: string) => { const { outcome, rejectionCode } = await (await here.app.submit({ updates: [{ topic: 'payments', command: 'pay', input: { key } }], shown })).materialized(); return rejectionCode ?? outcome }
  expect(await pays('a')).toBe('accepted')
  // Another log under that name, or none, takes both
  const asked: unknown[] = []
  for (const app of [here.app, ben]) for (const to of [{ ...is, logId: other.log }, null]) await app.setSource('shop', to, { for: 'app' }).catch((e: unknown) => asked.push(e))
  expect(asked.map(isQuorumRequired)).toEqual([true, true, true, true])
  // Nor is there a way around it, by an entry of the domain that says so
  const said = sourceValue('shop', rule(other.log)), entry = written(here.owner, { logId: here.log, domain: 'app', at: Date.now(), commands: [], says: [{ relation: 'source', value: said }] })
  expect(await handIn(here.host, here.log, { domain: 'app', ...entry })).toMatchObject({ ok: false, code: 'UNAUTHORIZED', reason: expect.stringContaining('ENTRY_SAYS') })
  await here.app.sync()
  expect(await pays('b')).toBe('accepted')
  const { proposalId } = await here.app.propose((asked[0] as QuorumRequiredError).assertions)
  await ben.sync()
  expect(await pays('c')).toBe('accepted')
  expect(await ben.endorse(proposalId)).toEqual({ proposalId, applied: true })
  await here.app.sync()
  expect(await pays('d')).toBe('shown:word')
  // So does a device that never heard of a source before: what a voice carries out it judges like all others
  const third = createLogIdentity()
  await here.app.admitMember({ principalHex: third.id, role: 'writer', accountId: 'cat' })
  const fresh = await here.device(third), goesBy = (app: LogApplicationSession) => app.session.authority!.latest().registers.domainSources.get('shop/app')
  expect(goesBy(fresh)).toEqual(goesBy(ben))
  expect(goesBy(here.app)).toEqual(goesBy(ben))
}, 60_000)

it('whoever guards a program guards the names it goes by, too: another log behind one takes an approval, given in a window that shows it', async () => {
  const origin = 'https://home.example', window = testApprovalWindow({ origin }), owner = createLogIdentity(), shop = await page('prices', false)
  const here = await page('payments', true, false, { owner, passkey: (await window.key(owner.id)).id }), is = { logId: shop.log, domain: 'app' }, sources = () => here.app.session.authority!.latest().registers.domainSources.has('shop/app')
  // Where nothing of the domain is guarded, whoever may bind there says it
  const helper = createLogIdentity()
  expect((await here.app.session.submitAuthority(admitAs(helper.id, 'admin', 'helper'))).ok).toBe(true)
  const other = await here.device(helper)
  await here.app.setApproval({ origin, on: ['branch:main'] })
  await other.sync()
  await other.setSource('stock', is, { for: 'app' })
  await here.app.setApproval({ origin, on: ['branch:main', 'topic:payments'] }, { approved: window.approver })
  await other.sync()
  // Only the program is named, and nobody changes what it goes by alone, neither its owner nor one who may bind
  for (const app of [here.app, other]) for (const name of ['shop', 'stock']) await expect(app.setSource(name, { ...is, old: 1 }, { for: 'app' })).rejects.toMatchObject({ code: 'APPROVAL_REQUIRED' })
  expect(sources()).toBe(false)
  await here.app.setSource('shop', is, { for: 'app', approved: window.approver })
  expect(sources()).toBe(true)
  expect(window.shown.at(-1)!.writes[0]).toMatchObject({ title: 'Change which log shop is?', facts: expect.arrayContaining([['For the programs of', 'app'], ['Log', shop.log]]) })
  await expect(here.app.setSource('shop', null, { for: 'app' })).rejects.toMatchObject({ code: 'APPROVAL_REQUIRED' })
}, 60_000)

it('the rule of a source is said in the authority, and its record stands in the state of the domain', async () => {
  const shop = await page('prices', false), here = await page('payments', false)
  await shop.app.write('prices', 'set', { key: 'tea', value: 1 })
  await shop.final(1)
  await ruled(here.app.session, 'app', shop.log)
  await here.app.session.authorSource('app', { shown: await shows(shop, [], 'shop') })
  const { base } = await (async () => { await here.final(1); return (await here.app.session.exportCheckpoint('app'))! })(), checkpoint = (await here.app.session.signCheckpoint(base))!
  const row = await here.app.session.showRows(checkpoint, base, [{ path: ['topic', 'source/shop', 'roots', 0, 'throughMs'], taker: null }, { path: ['topic', 'source/shop', 'rule', 'of', 0], taker: null }])
  expect(row.rows[0]!.proof.length).toBeGreaterThan(0)
  expect(row.rows[0]!.of).toEqual([hexToBytes(here.log), 'app'])
}, 60_000)

it.each([false, true])('a row that is taken shows until when it can be, and nothing of its neighbours (sealed: %s)', async sealed => {
  const shop = await page('prices', sealed)
  await shop.app.write('prices', 'set', { key: 'one', value: { ends: 5, to: 'ann' } })
  await shop.app.write('prices', 'set', { key: 'two', value: { to: 'ben' } })
  await shop.final(2)
  const take = (key: string): ShownRow => ({ path: ['topic', 'prices', key], taker: ['topic', 'payments'] })
  const { rows, keys } = await shows(shop, [take('one'), take('two')])
  // One that isn't there yet can't be taken, so there is nothing to show. That it isn't there can be shown to look at
  const absent = shop.app.show('app', [take('three')], { neighbours: true })
  expect(await absent).toBeNull()
  expect(await shop.app.show('app', [{ ...take('three'), taker: null }], { neighbours: true })).not.toBeNull()
  const { given, takes } = checkShown(encodeKernelCbor([shownPart(0, rows[0]!), keys]), null)
  expect([given.rows.map(r => r.found === false), takes.map(t => t.ends)]).toEqual([[false, false], [5, null]])
  if (sealed) await expect(shows(shop, [take('one'), take('three')])).rejects.toThrow('STATE_TREE_NEIGHBOUR')
}, 60_000)

it.each([[false, false], [true, true]])('a row is taken once, whoever takes it and under whichever root, also for a device that starts with the state (that one sealed: %s, this one: %s)', async (from, to) => {
  const shop = await page('prices', from), here = await page('payments', to), taker = ['topic', 'payments']
  const take = (key: string): ShownRow => ({ path: ['topic', 'prices', key], taker })
  await shop.app.write('prices', 'set', { key: 'one', value: { to: 'ann' } })
  await shop.app.write('prices', 'set', { key: 'two', value: { to: 'ben' } })
  await shop.final(2)
  const pays = async (app: LogApplicationSession, key: string, rows: readonly ShownRow[]) => {
    const { outcome, rejectionCode } = await (await app.submit({ updates: [{ topic: 'payments', command: 'pay', input: { key } }], shown: await shows(shop, rows) })).materialized()
    return rejectionCode ?? outcome
  }
  // Only to look at it takes nothing
  expect([await pays(here.app, 'looked', [{ ...take('one'), taker: null }]), await pays(here.app, 'first', [take('one')]), await pays(here.app, 'again', [take('one')])]).toEqual(['accepted', 'accepted', 'shown:taken'])
  // The other log has gone on, so the row stands under another root
  await shop.app.write('prices', 'set', { key: 'three', value: 3 })
  await shop.final(3)
  await here.final(3)
  await here.app.publishCheckpoint('app')
  const late = await here.device(here.owner)
  expect([await pays(late, 'later', [take('one')]), await pays(late, 'both', [take('one'), take('two')]), await pays(late, 'other', [take('two')])]).toEqual(['shown:taken', 'shown:taken', 'accepted'])
  await expect.poll(async () => { await here.app.sync(); return Object.keys(await here.app.query<object>('payments', null)).sort() }).toEqual(['first', 'looked', 'other'])
}, 60_000)

it('the approval window believes what the signers of that very log say of it, and no page', async () => {
  const shop = await page('prices', false), other = await page('prices', false)
  await shop.app.write('prices', 'set', { key: 'one', value: 5 })
  await shop.final(1)
  const row: ShownRow = { path: ['topic', 'prices', 'one'], taker: null }, shown = (await shows(shop, [row])), [part] = shown.rows as [ShownRows]
  expect(checkedRows(shown, shop.log, 'app').rows).toMatchObject([{ path: row.path, found: 'value', value: 5 }])
  const wrong = { 'another log': [shown, other.log, 'app'], 'another domain': [shown, shop.log, 'more'], 
    'nobody\'s word': [{ ...shown, rows: [{ ...part, word: null }] }, shop.log, 'app'], 'no signer\'s key': [{ ...shown, keys: [] }, shop.log, 'app'], 'something else': [null, shop.log, 'app'] } as const
  // Asked of another row, the same proof says what stands there, which is nothing
  expect(checkedRows({ ...shown, rows: [{ ...part, rows: [{ ...row, path: ['topic', 'prices', 'two'] }] }] }, shop.log, 'app').rows).toMatchObject([{ found: false, value: null }])
  for (const [name, [given, log, domain]] of Object.entries(wrong)) expect(() => checkedRows(given, log, domain), name).toThrow('its signers don\'t vouch for')
}, 60_000)

it('a batch program receives checked shown rows, takes a row once, and leaves the mark free when it refuses', async () => {
  const shop = await page('prices', false)
  await shop.app.write('prices', 'set', { key: 'tea', value: 5 })
  await shop.final(1)

  const seen: (readonly Given[] | undefined)[] = []
  let calls = 0
  const batchProgram: BatchDomainProgram = {
    hash: '55'.repeat(32),
    bound: inputs => inputs.map(() => ({ fuel: 1, uses: [{ name: 'vault', how: 'write' as const }], signers: [] })),
    async run(commands, _states, _sinceMs, done) {
      for (const cmd of commands) {
        calls++
        seen.push(cmd.shown)
        const reject = cmd.input[0] === 0
        done({ code: reject ? 'too_low' : 'accepted', stage: 'program', fuel: 1, answer: new Uint8Array(), states: [], adds: [], waiting: [] })
      }
    },
    merge: (_topic, state) => ({ state, waiting: [] }),
  }
  const owner = createLogIdentity(), host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().voterId, { quietMs: 300, intervalMs: 0 }), creator: owner,
    domains: [{ domain: 'bank', isDefaultDomain: true, topics: [] }],
  })
  const session = await LogSession.open({
    logId: genesis.logId, genesis, identity: owner, host, domains: genesis.domains, store: new MemoryBytesStore(),
  })
  const engine = session.getEngine('bank')
  engine.registerProgram(batchProgram)
  engine.bindBatch(['vault'], batchProgram.hash)
  try {
    await session.syncWithHost()
    const take: ShownRow = { path: ['topic', 'prices', 'tea'], taker: ['topic', 'vault'] }
    const submit = async (flag: number, shown: ShownWithKeys) => {
      const { factId } = await session.authorCommand({ domain: 'bank', topic: 'vault', command: 'entry', input: Uint8Array.of(flag), shown })
      const rec = session.getEngine('bank').getOutcome(factId, 0)!
      return rec.reason ?? rec.status
    }

    // Unknown source is refused before the batch program runs
    const badSource = await shows(shop, [take], 'other')
    expect(await submit(1, badSource)).toBe('shown:source')
    expect(calls).toBe(0)

    // Register source `'shop'` for domain `'bank'`
    await ruled(session, 'bank', shop.log)
    const good = await shows(shop, [take], 'shop')

    // When the batch program refuses, the `shown:taken` mark is not consumed
    expect(await submit(0, good)).toBe('too_low')
    expect(calls).toBe(1)
    expect(seen[0]).toMatchObject([{ of: 'shop', by: { weight: 1, step: { number: 0 } }, rows: [{ path: take.path, found: 'value', value: 5, taken: take.taker }] }])

    // Nor does it run for an entry that says beside its command whom the domain goes by
    const says = written(owner, { logId: genesis.logId, domain: 'bank', at: session.nextAuthorTime('bank'), commands: [{ topic: 'vault', command: 'entry', input: Uint8Array.of(1) }], says: [{ relation: 'source', value: sourceValue('shop', rule(shop.log)) }] })
    await give(session, 'bank', [says])
    expect(session.getEngine('bank').getOutcome(said(says.entry).id, 0)).toMatchObject({ status: 'rejected', reason: 'ENTRY_SAYS' })
    expect(calls).toBe(1)

    // Now accept: consumes the mark and records the root in `source/shop`
    expect(await submit(1, good)).toBe('accepted')
    expect(calls).toBe(2)

    // Re-submitting the same taken row is refused before the batch program runs
    expect(await submit(1, good)).toBe('shown:taken')
    expect(calls).toBe(2)

    // Using the cached root in `source/shop` (`word: null`) without taking a row succeeds
    const cached = await shows(shop, [{ path: take.path, taker: null }], 'shop')
    expect(await submit(1, { rows: cached.rows.map(r => ({ ...r, word: null })), keys: [] })).toBe('accepted')
    expect(calls).toBe(3)
  } finally {
    await session.close()
  }
}, 60_000)

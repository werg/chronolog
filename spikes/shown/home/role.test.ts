// A role from Home shown to a page and to a Space, by name and without, with a removal; and a value of another log within a transaction.
// Real HTTP, real signatures, a real Postgres 18, real proofs (WebAssembly). Home, page and Space are stand-ins, no Chronolog session. SHOWN_WASM, SHOWN_PG, SHOWN_POSTGRES.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { after, before, test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { Tree } from '@chronolog/state-tree'
import { load, type ShownRuntime } from '../web/shown.ts'
import { AHEAD, Checker, lastMinute, unnamedEnd, type CheckerOptions, type HiddenProof } from './checker.ts'
import { CLOSE_MS, Home, newKey, raw, signed, type AgainAnswer, type HomeEvent } from './home.ts'
import { Member } from './member.ts'
import { NO_END } from './seat.ts'
import { Space, type PostgresClient, type PostgresConnection, type PostgresFactory, type ShownValueEvidence } from './space.ts'
import { hex } from './tree.ts'
import { scopeOf, useOf, type UseFields } from './use.ts'

const EDITORS = 1, OTHERS = 2, LEADS = 3
const MEMBERS = Number(process.env.SHOWN_MEMBERS ?? 3000)
const postgresModule = process.env.SHOWN_POSTGRES
const pgUrl = process.env.SHOWN_PG
const wasmFile = process.env.SHOWN_WASM
if (!postgresModule || !pgUrl || !wasmFile) throw new Error('Set SHOWN_POSTGRES, SHOWN_PG, and SHOWN_WASM')
const postgres = ((await import(postgresModule)) as { default: PostgresFactory }).default
const report: [string, string][] = []
const note = (what: string, value: string): void => { report.push([what, value]); console.log(`  ${what}: ${value}`) }
const ms = (n: number): string => `${n.toFixed(1)} ms`

let home: Home
let url: string
let shown: ShownRuntime
let space: Space
let admin: PostgresClient
let database: string
const open: Checker[] = []

const page = async (options?: Partial<CheckerOptions>): Promise<Checker> => {
  const p = new Checker({ url, log: home.log, signer: home.signer, audience: 'editors', asker: 'page-1', shown, ...options })
  await p.follow()
  open.push(p)
  return p
}
const join = async (n: number): Promise<Member[]> => {
  const people = Array.from({ length: n }, () => new Member(home, shown))
  for (const m of people) m.seat = home.join({ slot: m.slot, cohorts: [[0, NO_END], [EDITORS, NO_END]], device: m.device, since: 1 })
  await sleep(CLOSE_MS + 300)
  return people
}
/** Minutes from the epoch, five from now: what a vote's proof names. */
const inFive = (): number => lastMinute(Date.now()) + 5
const inAnHour = (): number => Date.now() + 3_590_000
const DAY = 86_400_000
/** By name for an hour; without one until the set time. */
const ask = (asker: string, account: string | null, channel: string, until = account === null ? unnamedEnd(DAY) : inAnHour()) =>
  ({ asker, question: 'editors', account, channel, until })
const useFor = ({ asker, question, account, channel, until }: { asker: string; question: string; account: string | null; channel: string; until: number }, action: string | null = null): Uint8Array =>
  useOf({ asker, question, action, account, channel, until })
const hidden = async (checker: Checker, member: Member, a: { asker: string; question: string; account: string | null; channel: string; until: number }, use = useFor(a)): Promise<HiddenProof> =>
  member.hidden(checker.terms(lastMinute(a.until)), use)
const until = async (yes: () => boolean | Promise<boolean>): Promise<void> => { while (!(await yes())) await sleep(1) }

before(async () => {
  shown = await load(readFileSync(wasmFile))
  home = new Home()
  home.fill(MEMBERS)
  home.audience('editors', { [EDITORS]: NO_END }, { [EDITORS]: EDITORS })
  url = await home.listen()
  admin = postgres(pgUrl, { max: 1, onnotice: () => {} })
  database = `shown_${process.pid}`
  await admin.unsafe(`create database ${database}`)
  const at = new URL(pgUrl)
  at.pathname = `/${database}`
  space = new Space(postgres, at.href, { url, log: home.log, signer: home.signer, shown })
  await space.setUp()
})
after(async () => {
  for (const p of open) p.stop()
  await space?.close()
  await admin?.unsafe(`drop database if exists ${database} with (force)`)
  await admin?.unsafe('drop role if exists shown_app')
  await admin?.end()
  home?.close()
  console.log('\n' + report.map(([a, b]) => `${a}: ${b}`).join('\n'))
})

void test('a page: by name, and out after a removal', async () => {
  const [ada, bob] = await join(2)
  assert(ada && bob)
  const p = await page()
  const a = ask('page-1', 'ada', 'c1')
  const said = ada.byName(a)
  p.named(said)
  p.named(bob.byName(ask('page-1', 'bob', 'c2')))
  assert.throws(() => p.named({ ...said, account: 'eve' }), /NOT_THIS_DEVICE/, 'for another account')
  assert.throws(() => p.named({ ...said, channel: 'c9' }), /NOT_THIS_DEVICE/, 'on another connection')
  const bobs = bob.byName(a)
  assert.throws(() => p.named({ ...said, evidence: bobs.evidence }), /NO_RIGHT/, 'with the slots of another')
  assert.throws(() => p.named({ ...said, evidence: { ...said.evidence!, slots: { ...said.evidence!.slots, device: bobs.evidence!.slots.device } } }), /NO_RIGHT/, 'one slot of each')
  const eve = new Member(home, shown)
  eve.seat = ada.seat
  assert.throws(() => p.named({ ...eve.byName(a), evidence: said.evidence }), /NO_RIGHT/, 'a stranger with what ada showed')
  const t = performance.now()
  home.remove(ada.seat)
  await until(() => p.passes.size === 1)
  note('page, by name: out after', ms(performance.now() - t))
  assert.throws(() => p.named(said), /POINT_NOT_KNOWN/, 'the evidence from before')
  assert.equal([...p.passes.values()][0]?.account, 'bob')
  await sleep(CLOSE_MS + 300)
  assert.equal(p.passes.size, 1, 'the others stay')
  assert.throws(() => p.named(ada.byName(a)), /NO_RIGHT/)
})

void test('a page: unnamed, to the set time, whoever is removed', async () => {
  const [ada, bob] = await join(2)
  assert(ada && bob)
  const p = await page(), slow = await page({ unnamedPassMs: 90_060_000 })
  const a = ask('page-1', null, 'c1')
  const proof = await hidden(p, ada, a)
  note(`unnamed, ${home.seats.length} members (depth ${home.state.point.seats.depth}): proof`, `${proof.proof.length} bytes, made in ${ms(ada.proveMs)} (Node)`)
  p.unnamed(proof, a)
  note('unnamed: checked in', `${ms(p.checkMs)} (WebAssembly in Node)`)
  // made in one minute, checked in a later one
  const { now } = Date
  Date.now = () => now() + 70_000
  try { p.unnamed(proof, a) } finally { Date.now = now }
  const b = ask('page-1', null, 'c2')
  const other = await hidden(p, bob, b)
  p.unnamed(other, b)
  assert.throws(() => p.unnamed(proof, b), /PROOF_REFUSED/, 'on another connection')
  // 1,501 minutes: its set times and those of a day meet once in four years
  const longer = 90_060_000
  assert.throws(() => slow.unnamed(proof, { ...a, until: unnamedEnd(longer) }), /PROOF_REFUSED/, 'for another time')
  slow.unnamed(await hidden(slow, ada, { ...a, until: unnamedEnd(longer) }), { ...a, until: unnamedEnd(longer) })
  assert.throws(() => p.unnamed(proof, { ...a, account: 'eve' }), /PROOF_REFUSED/, 'for an account')
  const elsewhere = await page({ asker: 'page-2' })
  assert.throws(() => elsewhere.unnamed(proof, a), /PROOF_REFUSED/, 'another page passes the proof on')
  const bad = proof.proof.slice()
  bad[bad.length >> 1] = (bad[bad.length >> 1] ?? 0) ^ 1
  assert.throws(() => p.unnamed({ ...proof, proof: bad }, a), /PROOF_REFUSED/, 'one bit')
  // somebody without the role, with their own seat and secret
  const guest = new Member(home, shown)
  guest.seat = home.join({ slot: guest.slot, cohorts: [[0, NO_END]], device: guest.device, since: 1 })
  await sleep(CLOSE_MS + 300)
  const lie = await hidden(p, guest, a)
  assert.throws(() => p.unnamed(lie, a), /PROOF_REFUSED/, 'without the role')

  const askedCount = p.asked
  home.remove(ada.seat)
  const place = home.place
  await until(() => p.row?.lost === place)
  assert.deepEqual([...p.passes.values()].map(pass => pass.until), [a.until, b.until], 'nobody can say whose a pass is, so all last')
  assert.equal(p.asked, askedCount, 'and nobody is asked again')
  assert.throws(() => p.unnamed(proof, a), /POINT_NOT_KNOWN/, 'the proof from before the removal makes no new pass')
  // new ones wait for the closed point
  const t = performance.now(), c = ask('page-1', null, 'c3')
  await until(async () => {
    try {
      p.unnamed(await hidden(p, bob, c), c)
      return true
    } catch (e) {
      assert.match((e as { code?: string }).code ?? '', /NOT_CLOSED_YET/)
      await sleep(50)
      return false
    }
  })
  note('page, unnamed: after a removal a new pass is taken again after', ms(performance.now() - t))
  await assert.rejects(async () => p.unnamed(await hidden(p, ada, a), a), /PROOF_REFUSED/, 'the removed person with the new root')
  await p.tick(a.until - 1)
  // `tick` looks at the newest point by the same clock, and that one is hours old then
  assert.equal(p.passes.size, 0, 'no newer point')

  // where the app takes early points, nobody waits for closing
  const early = await page({ early: true })
  early.unnamed(await hidden(early, bob, b), b)
  // the one refused above for want of the role: with the role, and nothing else changed, they are let in
  home.cohort(guest.seat, EDITORS, NO_END)
  await until(() => early.points.has(home.place))
  early.unnamed(await hidden(early, guest, a), a)
  // to the millisecond, with a Home that is heard of until then
  early.seen = a.until
  await early.tick(a.until - 1)
  assert.equal(early.passes.size, 2)
  await early.tick(a.until)
  assert.equal(early.passes.size, 0)
})

void test('the same name for another right ends the passes of the old one', async () => {
  const [ada, bob] = await join(2)
  assert(ada && bob)
  home.audience('poets', { [EDITORS]: NO_END }, { [EDITORS]: EDITORS })
  await sleep(CLOSE_MS + 300)
  const p = await page({ audience: 'poets' })
  const about = (account: string | null, channel: string) => ({ ...ask('page-1', account, channel), question: 'poets' })
  p.named(ada.byName(about('ada', 'c1')))
  p.unnamed(await hidden(p, bob, about(null, 'c2')), about(null, 'c2'))
  assert.equal(p.passes.size, 2)
  home.audience('poets', { [EDITORS]: NO_END }, { [EDITORS]: EDITORS }, { target: 'domain:secret' })
  await until(() => p.passes.size === 0)
})

void test('unnamed passes end on set times, and none outlasts the right', async () => {
  const at = (text: string): number => Date.parse(`2026-12-23T${text}Z`)
  const ends = (text: string, length = DAY): string => new Date(unnamedEnd(length, at(text))).toISOString().slice(5, 16)
  assert.deepEqual([ends('00:00:00'), ends('12:34:56'), ends('22:00:00'), ends('22:00:01')], ['12-24T00:00', '12-24T00:00', '12-24T00:00', '12-25T00:00'])
  assert.deepEqual([ends('12:55:00', 3_600_000), ends('12:55:01', 3_600_000)], ['12-23T13:00', '12-23T14:00'])
  const [ada, bob] = await join(2)
  assert(ada && bob)
  const a = ask('page-1', null, 'c1'), last = lastMinute(a.until)
  home.cohort(bob.seat, EDITORS, last - 1)
  home.cohort(ada.seat, EDITORS, last)
  const p = await page({ early: true })
  assert.deepEqual(p.unnamed(await hidden(p, ada, a), a), { until: a.until }, 'the right ends with the pass')
  await assert.rejects(async () => p.unnamed(await hidden(p, bob, a), a), /PROOF_REFUSED/, 'a minute sooner')
  for (const u of [a.until - 60_000, a.until + 60_000, a.until + DAY]) {
    const own = ask('page-1', null, 'c1', u)
    // what would show whose it is is refused before anything else is looked at
    assert.throws(() => p.unnamed({ place: 0, mark: '', at: 0, proof: new Uint8Array() }, own), /NOT_A_SET_TIME/)
  }
})

void test('a lost device: its secret counts no more, the person gives a new one', async () => {
  const [ada, bob] = await join(2)
  assert(ada && bob)
  const p = await page({ early: true })
  const a = ask('page-1', null, 'c1')
  p.unnamed(await hidden(p, ada, a), a)
  home.removeDevice(ada.seat, ada.device)
  await until(() => p.points.has(home.place))
  assert.equal(p.passes.size, 1, 'the old pass lasts to its set time')
  await assert.rejects(async () => p.unnamed(await hidden(p, ada, a), a), /PROOF_REFUSED/, 'with the old secret')
  const fresh = new Member(home, shown)
  fresh.seat = ada.seat
  home.secret(ada.seat, fresh.slot)
  await until(() => p.points.has(home.place))
  p.unnamed(await hidden(p, fresh, a), a)
  // but not in a vote that began before the new secret
  const vote = { id: 'v0', sinceMs: Date.now() }
  const question = 'editors/v0'
  const scope = scopeOf({ log: home.log, asker: 'page-1', question })
  const terms = p.terms(inFive(), { scope, before: Math.floor(vote.sinceMs / 60000) })
  await sleep(5)
  home.secret(0, new Uint8Array(32).fill(7)) // some change, so that there is a point after the vote began
  await until(() => p.points.has(home.place))
  const ballot = (who: Member) => who.hidden(terms, useOf({ asker: 'page-1', question, action: 'yes', account: null, channel: null, until: null }))
  assert.throws(() => p.vote(ballot(fresh), { ...vote, choice: 'yes' }), /PROOF_REFUSED/)
  p.vote(ballot(bob), { ...vote, choice: 'yes' }) // whose secret is from before
})

void test('the same bill is recognised after a device was removed, and not after all secrets were lost', async () => {
  const [ada, bob] = await join(2)
  assert(ada && bob)
  const p = await page({ early: true })
  const bill = { name: 'fee-2026-12', ends: Date.now() + 86_400_000 }
  const pay = (who: Member, b = bill, stays = true): HiddenProof => {
    const question = p.onceQuestion(b)
    return who.hidden(p.terms(inFive(), { scope: scopeOf({ log: home.log, asker: 'page-1', question }), stays }), useOf({ asker: 'page-1', question, action: null, account: null, channel: null, until: b.ends }))
  }
  const first = pay(ada)
  p.once(first, bill)
  assert.throws(() => p.once(first, bill), /DONE_ALREADY/, 'the same proof again')
  p.once(pay(bob), bill) // somebody else pays the same bill
  assert.throws(() => p.once(first, { ...bill, name: 'fee-2027-01' }), /PROOF_REFUSED/, 'the proof for another bill')
  const ordinary = pay(ada, { ...bill, name: 'fee-2027-01' }, false)
  assert.throws(() => p.once(ordinary, { ...bill, name: 'fee-2027-01' }), /PROOF_REFUSED/, 'with a mark that changes')
  // one of ada's devices is lost. The others make a new secret and keep the one that stays
  home.removeDevice(ada.seat, ada.device)
  await until(() => p.points.has(home.place))
  const next = { ...bill, name: 'fee-2027-02' }
  const thiefs = pay(ada, next)
  assert.throws(() => p.once(thiefs, next), /PROOF_REFUSED/, 'the lost device knows the secret that stays and can use up nothing with it')
  const phone = new Member(home, shown)
  Object.assign(phone, { seat: ada.seat, stays: ada.stays })
  home.addDevice(ada.seat, phone.device)
  home.secret(ada.seat, phone.slot)
  await until(() => p.points.has(home.place))
  const again = pay(phone)
  assert.equal(again.mark, first.mark)
  assert.throws(() => p.once(again, bill), /DONE_ALREADY/, 'the same bill under the new secret')
  p.once(pay(phone, next), next)
  // all devices lost and nothing to get the secret back from: the old bill is not recognised. So the page has to warn beforehand
  const lone = new Member(home, shown)
  lone.seat = ada.seat
  home.addDevice(ada.seat, lone.device)
  home.secret(ada.seat, lone.slot)
  await until(() => p.points.has(home.place))
  p.once(pay(lone), bill)
})

void test('one vote each, without a name', async () => {
  const [ada] = await join(1)
  assert(ada)
  const p = await page({ early: true })
  const vote = { id: 'v1', sinceMs: Date.now() }
  const question = 'editors/v1'
  await sleep(5)
  home.secret(0, new Uint8Array(32).fill(8))
  await until(() => p.points.has(home.place))
  const terms = p.terms(inFive(), { scope: scopeOf({ log: home.log, asker: 'page-1', question }), before: Math.floor(vote.sinceMs / 60000) })
  const ballot = (choice: string, asker = 'page-1'): HiddenProof => ada.hidden(terms, useOf({ asker, question, action: choice, account: null, channel: null, until: null }))
  const yes = ballot('yes')
  assert.throws(() => p.vote(yes, { ...vote, choice: 'no' }), /PROOF_REFUSED/, 'a changed choice')
  assert.throws(() => p.vote(yes, { ...vote, id: 'v2', choice: 'yes' }), /PROOF_REFUSED/, 'in another vote')
  assert.throws(() => p.vote(ballot('yes', 'page-2'), { ...vote, choice: 'yes' }), /PROOF_REFUSED/, 'made for another asker')
  const otherPage = await page({ asker: 'page-2', early: true })
  assert.throws(() => otherPage.vote(yes, { ...vote, choice: 'yes' }), /PROOF_REFUSED/, 'at another asker')
  p.vote(yes, { ...vote, choice: 'yes' })
  assert.throws(() => p.vote(yes, { ...vote, choice: 'yes' }), /VOTED_ALREADY/, 'the same once more')
  for (const at of [undefined, inFive() - 10, inFive() + AHEAD]) {
    assert.throws(() => p.vote({ ...yes, at: at as number }, { ...vote, choice: 'yes' }), /NOT_NOW/)
  }
  assert.throws(() => p.vote({ ...yes, at: yes.at + 1 }, { ...vote, choice: 'yes' }), /PROOF_REFUSED/, 'another minute than the proof has')
  assert.throws(() => p.vote(ballot('no'), { ...vote, choice: 'no' }), /VOTED_ALREADY/, 'a new proof for a second vote')
  assert.throws(() => useOf({ asker: 'x', question: 'y' } as unknown as UseFields), /USE_FIELDS/, 'a field left out')
})

void test('a Space: by name and unnamed, then a removal, seen by the app\'s own SQL', async () => {
  const [ada, bob, cem] = await join(3)
  assert(ada && bob && cem)
  const edit = (who: { account: string | null; channel: string }, text: string): Promise<number> =>
    space.run(who, [], async sql => (await sql`update articles set body = ${text} where id = 1`).count)
  const A = { account: 'ada', channel: 'c1' }, B = { account: null, channel: 'c2' }, C = { account: 'cem', channel: 'c3' }
  assert.equal(await edit(A, 'x'), 0, 'nobody showed anything yet')
  space.checker.named(ada.byName(ask('space-1', 'ada', 'c1')))
  const b = ask('space-1', null, 'c2')
  space.checker.unnamed(await hidden(space.checker, bob, b), b)
  space.checker.named(cem.byName(ask('space-1', 'cem', 'c3')))
  await space.writes
  assert.equal(await edit(A, 'by ada'), 1)
  assert.equal(await edit(B, 'unnamed'), 1)
  assert.equal(await edit({ account: 'eve', channel: 'c1' }, 'x'), 0, 'another account on the same channel')
  assert.equal(await edit({ account: null, channel: 'c1' }, 'x'), 0)

  const kept = await space.sql`select * from shown.passes order by channel`
  const text = JSON.stringify([...kept, ...await space.sql`select * from shown.sources`])
  note('what the Space keeps of an unnamed editor', JSON.stringify(kept[1]))
  note('what the Space keeps of a named editor', JSON.stringify(kept[0]))
  for (const secret of [bob.slot, bob.secret, bob.device].map(x => (typeof x === 'string' ? x : hex(x)))) assert.ok(!text.includes(secret))

  // out, as the app's own SQL sees it: asked over and over
  const out = async (who: { account: string | null; channel: string }): Promise<number> => {
    const t = performance.now()
    await until(async () => (await edit(who, 'late')) === 0)
    return performance.now() - t
  }
  const watch = out(A)
  home.remove(ada.seat)
  note('Space, by name: the app\'s SQL refuses after', ms(await watch))
  assert.equal(await edit(C, 'still in'), 1, 'cem stays')
  assert.equal(await edit(B, 'x'), 1, 'the unnamed one stays')
  // removed or not: an unnamed pass lasts to its set time, and then the app's SQL refuses
  home.remove(bob.seat)
  await until(() => space.checker.row?.lost === home.place)
  await space.writes
  assert.equal(await edit(B, 'x'), 1)
  const untilRows = await space.sql<{ until: Date }>`select until from shown.passes where channel = 'c2'`
  assert.deepEqual(untilRows.map(r => r.until.getTime()), [b.until])
  await space.sql`update shown.passes set until = now() where channel = 'c2'`
  assert.equal(await edit(B, 'x'), 0, 'its time is over')
})

void test('the app cannot make itself a pass or a value', async () => {
  const who = { account: 'ada', channel: 'c7' }
  const refused = (run: (sql: PostgresConnection) => Promise<unknown>, why: RegExp) => assert.rejects(space.run(who, [], run), why)
  await refused(sql => sql`insert into shown.passes values ('editors', 'ada', 'c7', now() + interval '1 hour', 1, null)`, /permission denied/)
  await refused(async sql => { await sql`select set_config('shown.who', '{"account":"cem","channel":"c3"}', true)`; return sql`select shown.log_can('editors')` }, /SHOWN_WHO/)
  await refused(async sql => { await sql`select set_config('shown.values', '[{"question":"paid","arg":"b1","value":100,"until":9999999999999,"sig":"k1.00"}]', true)`; return sql`select shown.log_value('paid', 'b1')` }, /LOG_VALUE_NOT_SIGNED/)
  await refused(sql => sql`select secret from shown.keys`, /permission denied/)
})

void test('a value of another log within the transaction', async () => {
  const keys = newKey()
  const tree = Tree.of({ export: { payments: { b1: 120, b2: 80 }, hidden: { b9: 1 } }, other: 5 })
  const point = signed({ log: 'shop', recovery: 0, atMs: Date.now(), early: false, authority: { place: 1, root: hex(tree.root) } }, keys.privateKey)
  space.logs.set('shop', { signer: raw(keys.publicKey), path: arg => ['export', 'payments', arg] })
  const evidence = (arg: string, path: readonly string[] = ['export', 'payments', arg]): ShownValueEvidence =>
    ({ question: 'paid', arg, log: 'shop', point, path, proof: hex(tree.prove([...path])) })
  const who = { account: 'ada', channel: 'c1' }
  const book = (id: string, shownNow: readonly ShownValueEvidence[], as = who, arg = id) =>
    space.run(as, shownNow, sql => sql<{ paid: string }>`insert into bookings values (${id}, (shown.log_value('paid', ${arg}, true))::numeric) returning paid`)
  const times: number[] = []
  for (let i = 0; i < 30; i++) { const t = performance.now(); await space.run(who, [evidence('b2')], sql => sql`select shown.log_value('paid', 'b2')`); times.push(performance.now() - t) }
  const bare: number[] = []
  for (let i = 0; i < 30; i++) { const t = performance.now(); await space.run(who, [], sql => sql`select 1`); bare.push(performance.now() - t) }
  const mid = (l: number[]): number => l.slice().sort((a, b) => a - b)[l.length >> 1] ?? 0
  note('value in a transaction: whole transaction, median of 30', `${ms(mid(times))}, the same without a value ${ms(mid(bare))}; evidence ${JSON.stringify(evidence('b2')).length} bytes as JSON`)
  assert.equal(Number((await book('b1', [evidence('b1')]))[0]?.paid), 120)
  await assert.rejects(book('b1x', [evidence('b1')], who, 'b1'), /uses_pkey/, 'used twice')
  await assert.rejects(book('b2', []), /LOG_VALUE_NOT_SHOWN/)
  await assert.rejects(book('b9', [evidence('b9', ['export', 'hidden', 'b9'])]), /NOT_THE_PATH/)
  await assert.rejects(book('b2', [{ ...evidence('b2'), point: { ...point, atMs: 1 } }]), /POINT_NOT_SIGNED/)
  await assert.rejects(book('b2', [{ ...evidence('b2'), proof: evidence('b1').proof }]), /./, 'another one\'s path')
  // signed for ada; the same connection then speaks for eve
  await assert.rejects(space.run(who, [evidence('b2')], async sql => {
    const [row] = await sql<{ v: string }>`select current_setting('shown.values') as v`
    await sql`select set_config('shown.values', ${row!.v.replace('80', '8000')}, true)`
    return sql`select shown.log_value('paid', 'b2')`
  }), /LOG_VALUE_NOT_SIGNED/, 'a changed value')
  const taken = await space.run(who, [evidence('b2')], async sql => (await sql<{ v: string }>`select current_setting('shown.values') as v`)[0]!.v)
  await assert.rejects(space.run({ account: 'eve', channel: 'c1' }, [], async sql => { await sql`select set_config('shown.values', ${taken}, true)`; return sql`select shown.log_value('paid', 'b2')` }), /LOG_VALUE_NOT_SIGNED/, 'for another account')
  // a transaction that fails uses nothing up
  await assert.rejects(space.run(who, [evidence('b2')], async sql => { await sql`select shown.log_value('paid', 'b2', true)`; throw new Error('the app gives up') }), /gives up/)
  assert.equal(Number((await book('b2', [evidence('b2')]))[0]?.paid), 80)
})

/** A page that hears Home only through the test: what it sends can be held back, repeated and put in another order. */
const wired = async (from: Home, options?: Partial<CheckerOptions>) => {
  const p = new Checker({ url: from.url ?? url, log: from.log, signer: from.signer, audience: 'editors', asker: 'page-1', shown, ...options })
  const mail: HomeEvent[] = []
  from.followers.add(e => { mail.push(JSON.parse(JSON.stringify(e)) as HomeEvent) })
  await p.take(from.event(from.state))
  return { p, mail, deliver: async () => { for (const e of mail.splice(0)) await p.take(e) } }
}
const show = (p: Checker, member: Member, channel: string) => p.named(member.byName(ask('page-1', 'x', channel)))
const channels = (p: Checker): string => [...p.passes.values()].map(x => x.channel).sort().join()

void test('after a change by name: whoever still has the right stays, nobody else does', async () => {
  const [ada, bob, cem, dan] = await join(4)
  assert(ada && bob && cem && dan)
  const { p, deliver } = await wired(home, { early: true })
  for (const [m, c] of [[ada, 'ada'], [bob, 'bob'], [cem, 'cem'], [dan, 'dan']] as const) show(p, m, c)
  assert.equal(channels(p), 'ada,bob,cem,dan')
  // taken out of another cohort that the question does not ask about: nobody is even asked
  home.cohort(bob.seat, OTHERS, NO_END)
  home.cohort(bob.seat, OTHERS, null)
  const askedCount = p.asked
  await deliver()
  assert.equal(channels(p), 'ada,bob,cem,dan')
  assert.equal(p.asked, askedCount, 'no question to Home')
  // the question takes a second cohort; cem is in both and leaves one of them
  home.regroup('editors', { [EDITORS]: NO_END, [LEADS]: NO_END }, { [EDITORS]: EDITORS, [LEADS]: LEADS })
  home.cohort(cem.seat, LEADS, NO_END)
  await deliver()
  home.cohort(cem.seat, EDITORS, null)
  await deliver()
  assert.equal(channels(p), 'ada,bob,cem,dan', 'cem has the right in another way')
  home.cohort(cem.seat, LEADS, null)
  await deliver()
  assert.equal(channels(p), 'ada,bob,dan', 'out of the last one')
  // a second device of dan; the first one is lost, dan is not
  const phone = new Member(home, shown)
  phone.seat = dan.seat
  home.addDevice(dan.seat, phone.device)
  await deliver()
  show(p, phone, 'dan-phone')
  home.removeDevice(dan.seat, dan.device)
  await deliver()
  assert.equal(channels(p), 'ada,bob,dan-phone', 'the lost device goes, the person stays')
  // a whole person
  home.remove(ada.seat)
  await deliver()
  assert.equal(channels(p), 'bob,dan-phone')
  // the question no longer takes the cohort at all
  home.regroup('editors', { [LEADS]: NO_END }, { [LEADS]: LEADS })
  await deliver()
  assert.equal(channels(p), '')
  home.regroup('editors', { [EDITORS]: NO_END }, { [EDITORS]: EDITORS })
})

void test('a job: another person answers for it with another key, and its seat stays', async () => {
  // the kernel's part is played here: it puts the job's own cohort into the question's row while the job and its person both have the right
  const JOB = 40
  const job = new Member(home, shown)
  job.seat = home.join({ slot: job.slot, cohorts: [[JOB, NO_END]], device: job.device })
  const row = (may: boolean): void => { home.regroup('editors', { [EDITORS]: NO_END, ...(may ? { [JOB]: NO_END } : {}) }, { [EDITORS]: EDITORS }) }
  row(true)
  const { p, deliver } = await wired(home, { early: true })
  show(p, job, 'job')
  row(false) // its person is removed
  await deliver()
  assert.equal(channels(p), '', 'the job rests')
  assert.throws(() => show(p, job, 'job'), /NO_RIGHT/)
  // somebody else has accepted, with a key of their own: the old one goes from the seat in the same go
  const next = Object.assign(new Member(home, shown), { seat: job.seat })
  home.removeDevice(job.seat, job.device)
  home.addDevice(job.seat, next.device)
  row(true)
  await deliver()
  show(p, next, 'next')
  assert.throws(() => show(p, job, 'job'), /NO_RIGHT/, 'the key that the first person still has')
  row(false)
})

void test('an end that passes needs no message', async () => {
  const [ada] = await join(1)
  assert(ada)
  const { p, deliver } = await wired(home, { early: true })
  const now = Math.floor(Date.now() / 60_000)
  home.cohort(ada.seat, EDITORS, now + 1)
  await deliver()
  show(p, ada, 'ada')
  assert.equal([...p.passes.values()][0]?.until, (now + 1) * 60_000, 'the pass ends with the cohort, though an hour was asked for')
  await p.tick((now + 1) * 60_000 - 1)
  assert.equal(p.passes.size, 1)
  await p.tick((now + 1) * 60_000)
  assert.equal(p.passes.size, 0)
  home.cohort(ada.seat, EDITORS, now - 1)
  await deliver()
  assert.throws(() => show(p, ada, 'ada'), /NO_RIGHT/)
})

void test("Home's message comes late, twice, in another order, or never", async () => {
  const [ada, bob, cem] = await join(3)
  assert(ada && bob && cem)
  const { p, mail, deliver } = await wired(home, { early: true, doubtMs: 300, maxAgeMs: 1000 })
  for (const [m, c] of [[ada, 'ada'], [bob, 'bob'], [cem, 'cem']] as const) show(p, m, c)
  home.remove(ada.seat)
  home.cohort(bob.seat, OTHERS, NO_END)
  const [removal, later] = mail.splice(0)
  assert(removal && later)
  await p.take(later)
  assert.equal(channels(p), 'bob,cem', 'the later message says it too, before the removal itself came')
  await p.take(removal)
  await p.take(removal)
  await p.take(later)
  assert.equal(channels(p), 'bob,cem', 'late and twice changes nothing')
  // Home says that somebody lost the right, and then does not answer who
  home.silent = true
  home.remove(bob.seat)
  await deliver()
  assert.equal(channels(p), 'bob,cem', 'nobody is put out for one lost answer')
  await sleep(310)
  await p.tick()
  assert.equal(channels(p), '', 'but without an answer both end')
  home.silent = false
  show(p, cem, 'cem')
  // the answer comes at the second try
  home.silent = true
  const dan = new Member(home, shown)
  dan.seat = home.join({ slot: dan.slot, cohorts: [[EDITORS, NO_END]], device: dan.device })
  home.remove(dan.seat)
  await deliver()
  home.silent = false
  await p.tick()
  assert.equal([...p.passes.values()][0]?.owed, undefined)
  assert.equal(channels(p), 'cem')
  // nothing at all comes any more
  home.remove(cem.seat)
  mail.length = 0
  await sleep(1010)
  await p.tick()
  assert.equal(channels(p), '', 'silence ends it by itself')
})

void test('a question\'s row is taken whole or not at all', async () => {
  home.audience('either', { [EDITORS]: NO_END, [LEADS]: NO_END }, { [EDITORS]: EDITORS })
  const p = await page({ audience: 'either' })
  assert.equal(p.terms(inFive()).cohorts, 1n << BigInt(EDITORS)) // nobody has asked for LEADS without a name yet
  const badKeys: readonly (readonly ['cohorts' | 'bits', readonly (string | number)[]])[] = [
    ['cohorts', [`${EDITORS}`]],
    ['cohorts', [`${EDITORS}`, `${EDITORS}`]],
    ['cohorts', [`${EDITORS}`, '9']],
    ['cohorts', [`${EDITORS}`, `${LEADS}`, '9']],
    ['cohorts', [EDITORS, LEADS]],
    ['bits', []],
  ]
  for (const [part, keys] of badKeys) {
    const event = home.event(home.state), said = event.audiences.either!
    await assert.rejects(
      p.take({ ...event, audiences: { either: { ...said, keys: { ...said.keys, [part]: keys as readonly string[] } } } }),
      /AUDIENCE_CLOSED/,
      JSON.stringify(keys),
    )
  }
  await p.take(home.event(home.state))
})

void test('Home answers nobody who was not shown the right', async () => {
  const [ada, bob] = await join(2)
  assert(ada && bob)
  const query = async (q: unknown): Promise<AgainAnswer> =>
    ((await (await fetch(`${url}/again`, { method: 'POST', body: JSON.stringify([q]) })).json()) as AgainAnswer[])[0]!
  const said = ada.byName(ask('page-1', 'x', 'c'))
  assert(said.evidence)
  const q = { device: ada.device, audience: 'editors', evidence: said.evidence }, { slots } = said.evidence
  assert.ok((await query(q)).evidence)
  home.audience('readers', { 5: NO_END }, { 5: 5 })
  const bobs = home.evidence(bob.seat, bob.device, 'editors')!
  const others: Record<string, unknown>[] = [
    { evidence: undefined },
    { evidence: {} },
    { evidence: { ...said.evidence, seat: bob.seat } },
    { device: bob.device },
    { audience: 'readers' },
    { audience: 'nothing' },
    { evidence: { ...said.evidence, slots: { ...slots, cohort: bobs.slots.cohort } } },
    { evidence: { ...said.evidence, slots: { ...slots, device: { ...slots.device, salt: bobs.slots.device.salt } } } },
    { evidence: { ...said.evidence, point: { ...said.evidence.point, atMs: 1 } } },
  ]
  for (const other of others) assert.deepEqual(await query({ ...q, ...other }), { refused: 'NOT_SHOWN_TO_YOU' })
  // what was shown before a removal still asks, and hears that it is gone
  home.remove(ada.seat)
  assert.deepEqual(await query(q), { gone: true })
})

void test('a paranoid Home: the host cannot read who has rights', async () => {
  const own = new Home({ log: 'home-p', paranoid: true, closeMs: 50 })
  own.fill(20)
  own.audience('editors', { [EDITORS]: NO_END }, { [EDITORS]: EDITORS })
  own.url = await own.listen()
  try {
    const people = Array.from({ length: 4 }, () => new Member(own, shown))
    for (const m of people) m.seat = own.join({ slot: m.slot, cohorts: [[EDITORS, NO_END]], device: m.device })
    await sleep(100)
    const { p, deliver } = await wired(own, { early: true, doubtMs: 200 })
    const [ada, bob, cem, dan] = people
    assert(ada && bob && cem && dan)
    for (const [m, c] of [[ada, 'ada'], [bob, 'bob'], [cem, 'cem'], [dan, 'dan']] as const) show(p, m, c)
    // an owner removes ada; their device signs in the same go. The host has nothing to say about anybody
    const beforeEv = own.evidence(ada.seat, ada.device, 'editors')
    own.remove(ada.seat)
    await deliver()
    assert.equal(p.owed().length, 4, 'all wait')
    // bob has the page open and shows it again, and brings cem's two slots too; dan is nowhere
    const id = (channel: string): string => p.owed().find(([, x]) => x.channel === channel)![0]
    const adas = id('ada'), dans = id('dan'), cems = id('cem')
    assert.ok(p.again(id('bob'), own.evidence(bob.seat, bob.device, 'editors')))
    assert.ok(p.again(cems, own.evidence(cem.seat, cem.device, 'editors')))
    assert.equal(p.again(adas, beforeEv), false, 'slots from before the removal')
    assert.throws(() => p.again(adas, own.evidence(bob.seat, bob.device, 'editors')), /NO_RIGHT/, 'the slots of somebody else')
    assert.equal(p.again('nobody/x', own.evidence(bob.seat, bob.device, 'editors')), false, 'makes no pass')
    await sleep(210)
    await p.tick()
    assert.equal(channels(p), 'bob,cem', 'ada is out, and so is dan, whom nobody spoke for')
    assert.equal(p.passes.has(dans), false)
    show(p, dan, 'dan') // the next visit, without the person noticing
    // no owner's device is there: a change is not known outside, whichever way it goes, until one comes or the point is too old
    own.ownerThere = false
    own.cohort(bob.seat, EDITORS, null)
    await deliver()
    assert.equal(channels(p), 'bob,cem,dan')
    own.ownerBack()
    await deliver()
    assert.ok(p.again(id('cem'), own.evidence(cem.seat, cem.device, 'editors')))
    assert.ok(p.again(id('dan'), own.evidence(dan.seat, dan.device, 'editors')))
    await sleep(210)
    await p.tick()
    assert.equal(channels(p), 'cem,dan')
  } finally { own.close() }
})

void test('points: contradictions, silence, strangers', async () => {
  const [ada, bob] = await join(2)
  assert(ada && bob)
  const p = await page({ maxAgeMs: 400 })
  show(p, ada, 'c1')
  p.stop()
  await sleep(500)
  await p.tick()
  assert.equal(p.passes.size, 0, 'Home fell silent: passes end')
  assert.throws(() => show(p, ada, 'c1'), /POINT_TOO_OLD/)

  const { p: q } = await wired(home, {})
  show(q, ada, 'ada')
  show(q, bob, 'bob')
  const stranger = home.event({
    ...home.state,
    point: signed(
      { log: home.log, recovery: 0, atMs: 1, early: false, authority: { place: home.place + 5, root: hex(home.tree.root) }, seats: home.state.point.seats },
      newKey().privateKey,
    ),
  })
  await assert.rejects(q.take(stranger), /POINT_NOT_SIGNED/)
  await assert.rejects(q.take({ ...stranger, point: { ...home.state.point, seats: { ...home.state.point.seats, depth: 3 } } }), /POINT_NOT_SIGNED/, 'another depth')
  // Home's own signer shows a second history
  const second = home.tree.with([{ path: ['seats', bob.seat], record: new Uint8Array(64) }])
  if (!(second instanceof Tree)) throw new Error('STATE_TREE_MISSING')
  await q.take(home.event({ ...home.state, tree: second, point: home.point(false, { tree: second, place: home.state.place }) }))
  assert.ok(q.contradiction, 'two closed points for one place')
  assert.throws(() => show(q, ada, 'ada'), /HOME_CONTRADICTS_ITSELF/)
  home.remove(bob.seat)
  await q.take(home.event(home.state))
  assert.equal(channels(q), 'ada', 'a removal counts all the same')
})

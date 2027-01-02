/** What `app.why` and `app.whoCan` say (docs/AUTHORITY_MODEL.md §2.6): each thing that can be missing, and that every call offered does what it says. */
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it } from 'vitest'
import { agentKeyOf } from './authority-credentials.js'
import { notaryPolicy } from './log-anchors.js'
import type { Fix } from './log-application-why.js'
import { LogApplicationSession } from './log-application.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { LogService } from './log-service-runtime.js'
import { agree, onlyHere } from './log-session-rules.js'
import { createLog, createLogIdentity } from './log-session.js'

const HELPER = 'agent:helper'
const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })

/** Ann, who owns the log, and Ben and Cem, who read it. */
async function world() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), key = createLogIdentity()
  const genesis = await createLog(host, { creator: key, creatorAccountId: 'ann', finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: 200, intervalMs: 0 }), trustedIssuers: [host.identity.publicKeyHex], powers: [] })
  const device = async (identity = createLogIdentity()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(app)
    await app.sync()
    return app
  }
  const ann = await device(key), reader = async (account: string) => {
    const identity = createLogIdentity()
    await ann.admit({ key: identity.id, gives: [{ may: ['role:reader'] }], as: { account } })
    return device(identity)
  }
  const ben = await reader('ben'), cem = await reader('cem')
  const sync = async () => { for (let i = 0; i < 2; i++) for (const app of open) await app.sync() }
  await sync()
  return { host, genesis, ann, ben, cem, device, sync }
}
/** Make the call that is offered, as it stands. */
const make = (app: LogApplicationSession, fix: Fix | undefined): Promise<unknown> =>
  Reflect.apply(Reflect.get(app, fix!.do) as (...args: unknown[]) => Promise<unknown>, app, [fix!.with, ...fix!.more ?? []])
const errorOf = (work: Promise<unknown>): Promise<unknown> => work.then(() => { throw new Error('it was not refused') }, (error: unknown) => error)

describe('why somebody can', () => {
  it('has the powers on the line, whose they are and when they end', async () => {
    const { ann, ben, sync } = await world(), until = Date.now() + 3_600_000
    expect(await ann.why('bind', { at: 'crm' })).toMatchObject({ can: true, word: 'bind', at: 'crm', until: null, fixes: [], by: [{ until: null, tied: false }] })
    const { id } = await ann.give({ who: 'acct:ben', may: ['write'], at: 'crm', until })
    await sync()
    const why = await ben.why('write', { at: 'crm/eu' })
    expect(why).toMatchObject({ can: true, until, by: [{ until, endsBy: id, links: [{ id, who: 'acct:ben', at: 'crm', until }] }] })
    expect(why.missing).toBeUndefined()
    expect(why.text).toContain(new Date(until).toISOString())
  }, 60_000)
})

describe('why somebody can\'t', () => {
  it('no power: whoever can gives it', async () => {
    const { ann, ben, sync } = await world(), why = await ben.why('bind', { at: 'crm' })
    expect(why).toMatchObject({ can: false, missing: { kind: 'word' }, by: [], fixes: [{ do: 'give', with: { who: 'acct:ben', may: ['bind'], at: 'crm' }, by: ['acct:ann'], asks: [] }] })
    await make(ann, why.fixes[0])
    await sync()
    expect([ben.can('bind', { at: 'crm' }), (await ben.why('bind', { at: 'crm' })).can, ben.can('bind')]).toEqual([true, true, false])
  }, 60_000)

  it('an agent: its person lends it, and only what they have', async () => {
    const { genesis, ben, ann, sync } = await world(), key = createLogIdentity(), who = `acct:${HELPER}`
    await ben.agent({ id: HELPER, key: agentKeyOf(key, genesis.logId, HELPER, 'ben'), lends: [] })
    // A word that signed-in strangers don't have
    await ann.give({ who: 'acct:ben', may: ['moderate'], at: '/' })
    await sync()
    const why = await ben.why('moderate', { who })
    expect(why).toMatchObject({ can: false, missing: { kind: 'word' }, fixes: [{ do: 'lend', with: { to: who, may: ['moderate'], at: '/' } }] })
    expect(why.fixes[0]!.by[0]).toBe('acct:ben')
    await make(ben, why.fixes[0])
    await sync()
    const now = await ann.why('moderate', { who })
    expect(now).toMatchObject({ can: true, by: [{ links: [{ who: 'acct:ben' }, { who, lender: 'acct:ben' }] }] })
    // Ben can't bind, so nobody is told that Ben could lend that
    expect((await ann.why('bind', { at: 'crm', who })).fixes.flatMap(({ by }) => by)).not.toContain('acct:ben')
    await ben.rekey(HELPER, null)
    await sync()
    expect(await ann.why('moderate', { who })).toMatchObject({ can: false, missing: { kind: 'rests', why: 'key' }, fixes: [{ do: 'rekey', with: HELPER, by: ['acct:ben'] }] })
  }, 60_000)

  it('a rule that leaves out whoever has it from above: it is given there', async () => {
    const { ann, cem, sync } = await world()
    await ann.give({ who: 'acct:cem', may: ['write'], at: '/' })
    await ann.rule(onlyHere('shop'))
    await sync()
    const why = await cem.why('write', { at: 'shop' })
    expect(why).toMatchObject({ can: false, missing: { kind: 'rule', rules: [{ at: 'shop' }] }, fixes: [{ do: 'give', by: ['acct:ann'] }, { do: 'endRule', by: ['acct:ann'] }] })
    await make(ann, why.fixes[0])
    await sync()
    expect(cem.can('write', { at: 'shop' })).toBe(true)
  }, 60_000)

  it('a rule that asks others: it is proposed to them', async () => {
    const { ann, ben, cem, sync } = await world()
    await ann.begin('games/7', { readers: 'public' })
    for (const who of ['acct:ben', 'acct:cem']) await ann.give({ who, may: ['*'], at: 'games/7' })
    for (const who of ['acct:ben', 'acct:cem']) await ann.addGroupMember('grp:judges', who, { at: 'games/7' })
    const { id } = await ann.rule({ at: 'games/7', may: ['govern'], ways: [agree({ of: 'grp:judges', need: 2 })] })
    await sync()
    expect(await ben.why('govern', { at: 'games/7' })).toMatchObject({ can: false, missing: { kind: 'rule', rules: [{ id, ways: [{ people: ['acct:ben', 'acct:cem'], need: 2 }] }] } })
    const refused = await ben.session.submitAuthority([{ relation: 'settings', topic: 'games/7', limits: { fuel: 5 } }]), why = await ben.why(refused)
    expect(why).toMatchObject({ can: false, missing: { kind: 'rule', rules: [{ id }] }, fixes: [{ do: 'propose', asks: [id] }] })
    await make(ben, why.fixes[0])
    await sync()
    const [open] = cem.proposals({ at: 'games/7' })
    expect(await cem.voice(open!.proposalId, 'yes')).toMatchObject({ applied: true })
    // Both can, and only together
    expect((await ann.whoCan('govern', { at: 'games/7' })).filter(({ who }) => who === 'acct:ben' || who === 'acct:cem').every(({ asks }) => asks.includes(id))).toBe(true)
  }, 60_000)

  it('sealed: whoever governs above ends that', async () => {
    const { ann, sync } = await world()
    const { id } = await ann.rule({ at: 'vault', may: ['bind'], ways: [] }), why = await ann.why('bind', { at: 'vault' })
    expect(why).toMatchObject({ can: false, missing: { kind: 'sealed', id, at: 'vault' }, fixes: [{ do: 'endRule', with: id, by: ['acct:ann'] }] })
    await make(ann, why.fixes[0])
    await sync()
    expect(ann.can('bind', { at: 'vault' })).toBe(true)
    // At `/` it is for good, and nobody is offered what the log would refuse
    await ann.rule({ at: '/', may: ['moderate'], ways: [] })
    expect(await ann.why('moderate')).toMatchObject({ missing: { kind: 'sealed', at: '/' }, fixes: [] })
  }, 60_000)

  it('conditions that nobody read: also those that count uses', async () => {
    const { ann, ben, sync } = await world()
    await ann.give({ who: 'acct:ben', may: ['write'], at: 'docs', only: [{ of: 'path', any: ['a'] }] })
    await ann.lend({ to: 'acct:ben', may: ['write'], at: 'chat', only: [{ n: 3 }] })
    await sync()
    expect(await ben.why('write', { at: 'docs' })).toMatchObject({ can: false, missing: { kind: 'narrowed', only: [[{ of: 'path', any: ['a'] }]] } })
    expect(await ben.why('write', { at: 'docs', reads: ['path'] })).toMatchObject({ can: true, by: [{ only: [{ of: 'path', any: ['a'] }] }] })
    expect(await ben.why('write', { at: 'chat' })).toMatchObject({ can: false, missing: { kind: 'narrowed', only: [[{ n: 3 }]] } })
  }, 60_000)

  it('a word that its program never lends', async () => {
    const { genesis, ann, ben, sync } = await world(), who = `acct:${HELPER}`
    const source = `export default { reduce(state) { return { ok: true, state } }, query(state) { return state }, describe() { return { commands: [], words: { 'crm.pay': { lend: 'never' } } } } }`
    await ann.bindTopic({ topic: 'crm', module: `cas:sha256-${await ann.cas.put(utf8(source), [], 'public')}`, initialState: null })
    await ben.agent({ id: HELPER, key: agentKeyOf(createLogIdentity(), genesis.logId, HELPER, 'ben'), lends: [{ may: ['*'] }] })
    await sync()
    expect(await ann.why('crm.pay', { at: 'crm', who })).toMatchObject({ can: false, missing: { kind: 'notLent', lend: 'never' }, fixes: [] })
  }, 60_000)

  it('one that has ended, by the clock alone too', async () => {
    const { ann, ben, sync } = await world(), until = Date.now() + 1_500
    const { id } = await ann.give({ who: 'acct:ben', may: ['write'], at: 'crm', until })
    await sync()
    await new Promise(done => setTimeout(done, until - Date.now() + 50))
    expect(await ben.why('write', { at: 'crm' })).toMatchObject({ can: false, until: null, missing: { kind: 'over', id, until }, fixes: [{ do: 'give', by: ['acct:ann'] }] })
  }, 60_000)

  it('out: a ban is lifted, and a key that never came is let in by what it is given', async () => {
    const { ann, sync } = await world()
    await ann.ban('acct:ben')
    await sync()
    const why = await ann.why('read', { who: 'acct:ben' })
    expect(why).toMatchObject({ can: false, missing: { kind: 'out', how: 'banned' }, fixes: [{ do: 'ban', with: 'acct:ben', more: [false], by: ['acct:ann'] }] })
    await make(ann, why.fixes[0])
    await sync()
    expect(await ann.why('read', { who: 'acct:ben' })).toMatchObject({ can: true })
    expect(await ann.why('read', { who: createLogIdentity().id })).toMatchObject({ can: false, missing: { kind: 'out', how: 'never' } })
  }, 60_000)

  it('a device that only signed in: another one of the person confirms it', async () => {
    const { host, genesis, ann, device, sync } = await world(), identity = createLogIdentity(), phone = await device(identity)
    await phone.join({ accountId: 'ann', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId: 'ann', issuedAtMs: Date.now() }) })
    await sync()
    const why = await phone.why('bind')
    expect(why).toMatchObject({ can: false, missing: { kind: 'unconfirmed' }, fixes: [{ do: 'confirmDevice', with: identity.id, asks: [] }] })
    expect(why.fixes[0]!.by).toContain(`pid:${ann.identity.id}`)
    await make(ann, why.fixes[0])
    await sync()
    expect(phone.can('bind')).toBe(true)
  }, 60_000)
})

describe('asked with what was refused', () => {
  it('goes by the word that was missing, here and through a port', async () => {
    const { ann, ben } = await world(), error = await errorOf(ben.give({ who: 'acct:cem', may: ['write'], at: 'crm' }))
    expect(error).toMatchObject({ code: 'AUTHORITY_UNAUTHORIZED', lacks: { at: 'topic:crm' } })
    const why = await ben.why(error), { word } = (error as { lacks: { word: string } }).lacks
    expect(why).toMatchObject({ can: false, word, at: 'crm', missing: { kind: 'word' }, fixes: [{ do: 'give', with: { who: 'acct:ben', may: [word], at: 'crm' }, by: ['acct:ann'] }] })
    const channel = new MessageChannel(), stop = serveLogApplication(ben, channel.port1, { access: 'read' }), client = await connectLogApplication(channel.port2)
    try {
      expect(await client.why(error)).toEqual(why)
      expect(await client.whoCan('bind')).toEqual(await ann.whoCan('bind'))
    } finally { client.close(); stop(); channel.port1.close(); channel.port2.close() }
    // And an outcome of a write, where only the code says it
    expect(await ben.why({ outcome: 'rejected', rejectionCode: 'AUTHORITY_ASK:bind@topic:crm' })).toMatchObject({ word: 'bind', at: 'crm', missing: { kind: 'word' } })
  }, 60_000)

  it('says what to do where it is about no word, and refuses what is no refusal', async () => {
    const { ann } = await world(), why = await ann.why(await errorOf(ann.end('f'.repeat(64))))
    expect(why).toMatchObject({ can: false, word: null, at: null, missing: { kind: 'refused', code: 'AUTHORITY_ROW_UNKNOWN' }, fixes: [] })
    expect(why.text).toContain('app.powers()')
    await expect(ann.why(7)).rejects.toMatchObject({ code: 'why:about' })
  }, 60_000)

  it('a word that the log doesn\'t know is a slip, and the nearest is named', async () => {
    const { ann } = await world()
    await expect(ann.why('writ')).rejects.toMatchObject({ code: 'capability:unknown', message: expect.stringContaining('`write`') as unknown })
    await expect(ann.whoCan('nothing.here')).rejects.toMatchObject({ code: 'capability:unknown' })
  }, 60_000)
})

it('whoCan lists people and sets with their powers', async () => {
  const { ann } = await world()
  expect((await ann.whoCan('bind')).map(({ who, until, asks }) => ({ who, until, asks }))).toEqual([{ who: 'acct:ann', until: null, asks: [] }])
  const { id } = await ann.give({ who: '@anyone', may: ['write'], at: 'hall' })
  const all = await ann.whoCan('write', { at: 'hall' })
  expect(all.find(({ who }) => who === '@anyone')).toMatchObject({ until: null, line: [id], asks: [] })
  for (const { who } of all) expect((await ann.why('write', { at: 'hall', who })).can, who).toBe(true)
}, 60_000)

describe('a rule about a word of a program', () => {
  it('asks the others when somebody is given it, by `*` too, and says that nobody is asked when it is used', async () => {
    const { ann, ben, cem, sync } = await world(), two = 'grp:two', at = 'os/dev'
    await ann.addGroupMember(two, 'acct:ann')
    await ann.addGroupMember(two, 'acct:ben')
    await ann.give({ who: 'acct:ben', may: ['os.sudo'], at })
    expect(ann.can('os.sudo', { at })).toBe(true)
    const { warnings } = await ann.rule({ at, may: ['os.sudo'], ways: [agree({ of: two, need: 2 })] })
    expect(warnings).toEqual([expect.stringContaining('os.sudo')])
    for (const may of [['os.sudo'], ['*']]) await expect(ann.give({ who: 'acct:cem', may, at })).rejects.toMatchObject({ code: 'AUTHORITY_RULE_ASKS' })
    // From further up it would come down to there
    await expect(ann.give({ who: 'acct:cem', may: ['os.sudo'], at: 'os' })).rejects.toMatchObject({ code: 'AUTHORITY_RULE_ASKS' })
    await sync()
    // The rule is about giving it: whoever has it, from there or from further up, goes on using it
    expect([ben, cem, ann].map(app => [app.can('os.sudo', { at }), app.can('os.sudo', { at: 'os' })])).toEqual([[true, false], [false, false], [true, true]])
    for (const [who, can] of [['acct:ann', true], ['acct:ben', true], ['acct:cem', false]] as const) {
      expect([(await ann.why('os.sudo', { at, who })).can, ann.can('os.sudo', { at, who }), ann.rights({ at, who }).includes('os.sudo')], who).toEqual([can, can, can])
    }
  }, 60_000)

  it('at `/` holds giving it back everywhere', async () => {
    const { ann } = await world()
    await ann.addGroupMember('grp:two', 'acct:ann')
    await ann.addGroupMember('grp:two', 'acct:ben')
    await ann.rule({ at: '/', may: ['os.sudo'], ways: [agree({ of: 'grp:two', need: 2 })] })
    for (const at of ['/', 'os/dev']) await expect(ann.give({ who: 'acct:cem', may: ['os.sudo'], at })).rejects.toMatchObject({ code: 'AUTHORITY_RULE_ASKS' })
  }, 60_000)
})

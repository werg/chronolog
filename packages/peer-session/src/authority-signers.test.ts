import { ACCOUNTS, USUAL_WAIT_MS, type SignerChange, type SignersWord } from '@chronolog/authority'
import { bytesToHex } from '@chronolog/canonical'
import { encodeKernelCbor, type LogEntry } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { wholeCheck, given, powerId } from './authority-page.fixture.js'
import type { GenesisSigners, SignersAssertion } from './authority-signers.js'
import { AuthorityTree } from './authority-tree.js'
import { AuthorityRegisters, type FinalitySegment } from './authority-registers.js'
import { createAuthorityEntry, replayAuthority, type AuthoredEntry } from './authority-fold.js'
import { deviceSubjectOf } from './authority-values.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { committeePolicy, DEFAULT_SETTLEMENT, notaryPolicy, sharedPolicy } from './log-anchors.js'
import { authorityGenesisOf, genesisRegistersOf } from './log-session-genesis.js'
import type { CreateDomainLogOptions } from './log-session-types.js'
import { createLog, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { sequencerPolicy } from './settled-sequence.js'
import { finalityBinding, whoOrders } from './domain-records.js'
import { handIn } from './entries.fixture.js'

const DAY = 24 * 60 * 60 * 1000
/** By which step a segment came; -1: a place decided it. */
const stepOf = ({ by }: FinalitySegment): number => ('step' in by ? by.step.number : -1)
/** The log's signers decide, as many as it takes to make a step. */
const bySigners = (may: readonly ('admit' | 'govern')[]): AuthorityAssertion => ({ relation: 'rule', at: '/', may, ways: [{ agree: { of: 'grp:signers', need: 'signers' } }] })

/** A log on a service whose clock the test turns, with facts straight from whoever signs them. */
async function log(owner: LogPrincipalIdentity, options: Partial<CreateDomainLogOptions> = {}) {
  let now = 1_800_000_000_000
  const store = new MemoryBytesStore(), identity = createLogIdentity()
  const open = () => new LogService({ identity, store, now: () => now })
  let host = open()
  const genesis = await createLog(host, { creator: owner, creatorAccountId: 'owner', ...options })
  const history: { entry: LogEntry; timeMs: number }[] = []
  const submit = async (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
    now += 1000
    const fact = createAuthorityEntry({ logId: genesis.logId, author, authorTimeMs: now, assertions })
    const res = await handIn(host, genesis.logId, { domain: 'authority', ...fact })
    if (res.ok) history.push({ entry: fact.said, timeMs: now })
    return res.ok ? 'ok' : res.code
  }
  const hand = async (fact: AuthoredEntry) => { const res = await handIn(host, genesis.logId, { domain: 'authority', ...fact }); return res.ok ? 'ok' : res.code }
  const regs = async () => host.authorityRegisters(genesis.logId)
  const step = async () => { const { step: { number, hash } } = (await regs()).signers; return { number, hash } }
  const ask = async (author: LogPrincipalIdentity, ...changes: SignerChange[]) => submit(author, [{ relation: 'signers_ask', changes, step: await step() }])
  const say = async (author: LogPrincipalIdentity, id: string, word: SignersWord = { yes: true }) => submit(author, [{ relation: 'signers_say', ask: id, word, step: await step() }])
  const waiting = async () => [...(await regs()).signersAsks.keys()]
  return { genesis, identity, vote: () => host.vote(genesis.logId), hand, nextAt: () => host.nextVoteAt(genesis.logId), now: () => now, submit, ask, say, waiting, regs, history, pass: (ms: number) => { now += ms }, reopen: () => { host = open() } }
}
const passkeys = (passkey: LogPrincipalIdentity, code: LogPrincipalIdentity): Partial<GenesisSigners> => ({ proofs: { [passkey.id]: 'passkey', [code.id]: 'code' } })

describe('who signs for a log', () => {
  it('begins with whom its finality names for closing times, and the creator alone for roots, also where a service closes', async () => {
    const [owner, a, b] = [createLogIdentity(), createLogIdentity(), createLogIdentity()], [o, x, y] = [owner.id, a.id, b.id]
    const lists = async (options: Partial<CreateDomainLogOptions>) => {
      const p = await log(owner, options), regs = genesisRegistersOf(p.genesis)
      expect(Object.keys(regs.signers.devices)).toEqual([o])
      expect(regs.signers.by).toEqual([p.identity.id])
      return Object.fromEntries([...regs.signerLists].map(([purpose, { need, signers }]) => [purpose, [need, Object.fromEntries(Object.entries(signers).map(([k, s]) => [k, s.weight]))]]))
    }
    expect(await lists({})).toEqual({ roots: [1, { [o]: 1 }], closings: [1, { [o]: 1 }], list: [1, { [o]: 1 }] })
    expect(await lists({ finality: sharedPolicy(a.publicKeyHex) })).toEqual({ roots: [1, { [o]: 1 }], closings: [2, { [o]: 2, [x]: 1 }], list: [1, { [o]: 1 }] })
    const committee = committeePolicy([a.publicKeyHex, { key: b.publicKeyHex, weight: 3 }], 'majority')
    expect(await lists({ finality: notaryPolicy(a.publicKeyHex), settings: { polls: { order: committee }, draft: { order: 'none' } } }))
      .toEqual({ roots: [1, { [o]: 1 }], closings: [1, { [x]: 1 }], list: [1, { [o]: 1 }], 'closings:polls': [3, { [x]: 1, [y]: 3 }] })
    // Also where nobody closes anything
    expect(await lists({ finality: 'none' })).toEqual({ roots: [1, { [o]: 1 }], list: [1, { [o]: 1 }] })
    const list = genesisRegistersOf((await log(owner, { signers: { list: { keys: [o, x], quorum: 'any' } } })).genesis).signerLists.get('list')!
    expect([list.need, Object.keys(list.signers)]).toEqual([1, [o, x]])
    // With no keys the log exports nothing
    expect(genesisRegistersOf((await log(owner, { signers: { list: { keys: [], quorum: 'any' } } })).genesis).signerLists.has('list')).toBe(false)
  })

  it('begins with the signers of roots that its genesis names, and as many of them as it says, in a domain with an order too', async () => {
    const [owner, a, b, c, orders] = Array.from({ length: 5 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const ordered = { settings: { '/': { order: sequencerPolicy(orders.publicKeyHex) } } }
    const roots = async (options: Partial<CreateDomainLogOptions>) => {
      const { need, signers } = genesisRegistersOf((await log(owner, options)).genesis).signerLists.get('roots')!
      return [need, Object.keys(signers).sort()]
    }
    expect(await roots(ordered)).toEqual([1, [owner.id]])
    // The creator is on it only where it is named
    expect(await roots({ ...ordered, signers: { roots: { keys: [a.id, b.id, c.id], quorum: 'majority' } } })).toEqual([2, [a.id, b.id, c.id].sort()])
    expect(await roots({ signers: { roots: { keys: [owner.id, a.id], quorum: 'majority' } } })).toEqual([2, [owner.id, a.id].sort()])
    expect(await roots({ signers: { roots: { keys: [a.id, b.id, c.id], quorum: 'any' } } })).toEqual([1, [a.id, b.id, c.id].sort()])
    expect(await roots({ signers: { roots: { keys: [a.id, b.id, c.id], quorum: 3 } } })).toEqual([3, [a.id, b.id, c.id].sort()])
    for (const quorum of [0, 2, 'most' as 'any']) await expect(roots({ signers: { roots: { keys: [a.id], quorum } } })).rejects.toThrow('GENESIS_SIGNERS_INVALID')
    await expect(roots({ signers: { roots: { keys: [], quorum: 'majority' } } })).rejects.toThrow('GENESIS_SIGNERS_INVALID')
    await expect(roots({ signers: { roots: { keys: [a.id, a.id], quorum: 'majority' } } })).rejects.toThrow('GENESIS_SIGNERS_INVALID')
    await expect(roots({ signers: { roots: { keys: [a.id], quorum: 'majority' }, proofs: { [a.id]: 'passkey' } } })).rejects.toThrow('GENESIS_SIGNERS_INVALID')
    // A key that orders signs nothing else, wherever the genesis names it
    for (const signers of [{ roots: { keys: [a.id, orders.id], quorum: 'majority' as const } }, { devices: [owner.id, orders.id] }, { by: [orders.id] }, { list: { keys: [orders.id], quorum: 'any' as const } }, { proofs: { [orders.id]: 'code' as const } }]) await expect(roots({ ...ordered, signers })).rejects.toThrow('ORDERING_KEY_IN_USE')
  })

  it('changes by facts of the owner\'s keys, also of proofs that are no member, and by nobody else', async () => {
    const [owner, phone, admin, passkey, code] = Array.from({ length: 5 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(owner, { signers: passkeys(passkey, code) }), id = phone.id
    expect(await p.submit(owner, [{ relation: 'admit', key: phone.id, at: '/', as: { account: 'owner' } }, { relation: 'admit', key: admin.id, at: '/' }, { relation: 'power', who: deviceSubjectOf(admin.id), may: ['role:admin'], at: '/' }])).toBe('ok')
    const admit: SignerChange = { admit: id, lists: { roots: 1, closings: 1, list: 1 } }
    // Being let in makes no signer. A device that governs may ask to be one, and that is no key's yes
    expect(await p.ask(admin, { ...admit, admit: admin.id })).toBe('AUTHORITY_UNAUTHORIZED')
    for (const change of [{ remove: [owner.id] }, { ...admit, admit: admin.id }]) expect(await p.ask(phone, change)).toBe('SIGNERS_UNAUTHORIZED')
    expect(await p.ask(phone, admit)).toBe('ok')
    const [waits, ...more] = await p.waiting()
    expect(more).toEqual([])
    expect(await p.say(phone, waits!)).toBe('SIGNERS_UNAUTHORIZED')
    expect(await p.say(owner, waits!)).toBe('ok')
    expect((await p.regs()).signers.step.number).toBe(0)
    expect(await p.say(passkey, waits!)).toBe('ok')
    const regs = await p.regs()
    expect([regs.signers.step.number, Object.keys(regs.signerLists.get('roots')!.signers).length, await p.waiting()]).toEqual([1, 2, []])
    // A signer that loses its place on the page stays one until a step takes it off
    expect(await p.submit(owner, [{ relation: 'revoke_device', principalHex: phone.id }])).toBe('ok')
    expect(id in (await p.regs()).signerLists.get('roots')!.signers).toBe(true)
    expect(await p.ask(code, { remove: [id] })).toBe('ok')
    expect(await p.say(passkey, (await p.waiting())[0]!)).toBe('ok')
    expect((await p.regs()).signersAsks.size).toBe(0)
    // Two steps, and the removed one is no device that could come back by itself
    expect(await p.ask(owner, admit)).toBe('SIGNERS_INVALID')
  })

  it('a stolen device takes neither passkey nor code away, and with both the owner removes it', async () => {
    const [phone, passkey, code, admin] = Array.from({ length: 4 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(phone, { signers: passkeys(passkey, code) })
    for (const [key, keyringScope] of [[passkey, 'passkey'], [code, 'recovery']] as const) expect(await p.submit(phone, [{ relation: 'admit', key: key.id, at: '/', as: { keyring: keyringScope, hostHeld: false } }])).toBe('ok')
    expect(await p.submit(phone, [{ relation: 'admit', key: admin.id, at: '/' }, { relation: 'power', who: deviceSubjectOf(admin.id), may: ['role:owner'], at: '/' }])).toBe('ok')
    for (const thief of [phone, admin]) for (const { publicKeyHex: principalHex } of [passkey, code]) for (const take of [
      { relation: 'revoke_keyring', principalHex, keeps: [] }, { relation: 'revoke_device', principalHex }, { relation: 'ban', subject: principalHex, banned: true },
    ] as const) expect([take.relation, await p.submit(thief, [take])]).toEqual([take.relation, expect.stringMatching(/^(?:SIGNERS_BY_STEP|AUTHORITY_\w+)$/u)])
    expect(await p.submit(phone, [{ relation: 'revoke_keyring', principalHex: code.id, keeps: [] }])).toBe('SIGNERS_BY_STEP')
    expect(await p.submit(admin, [{ relation: 'remove_person', at: '/', who: { account: 'owner' } }])).not.toBe('ok')
    const next = createLogIdentity()
    expect(await p.submit(phone, [{ relation: 'admit', key: next.id, at: '/', as: { account: 'owner' } }])).toBe('ok')
    expect(await p.ask(passkey, { remove: [phone.id] }, { admit: next.id, lists: { roots: 1, closings: 1, list: 1 } })).toBe('ok')
    expect(await p.say(code, (await p.waiting())[0]!)).toBe('ok')
    // Once a step has taken a proof off, it goes like any keyring
    expect(await p.ask(passkey, { proofs: { [passkey.id]: 'passkey' }, helpers: null })).toBe('ok')
    expect(await p.say(next, (await p.waiting())[0]!)).toBe('ok')
    expect(await p.submit(phone, [{ relation: 'revoke_keyring', principalHex: code.id, keeps: [] }])).toBe('ok')
  })

  it('one key alone waits for the word of the service, by the service\'s own days', async () => {
    const [owner, tablet, passkey, code] = Array.from({ length: 4 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(owner, { signers: passkeys(passkey, code) })
    expect(await p.submit(owner, [{ relation: 'admit', key: tablet.id, at: '/', as: { account: 'owner' } }])).toBe('ok')
    expect(await p.ask(passkey, { admit: tablet.id, lists: {} }, { remove: [owner.id] })).toBe('SIGNERS_INVALID')
    expect(await p.ask(passkey, { admit: tablet.id, lists: { roots: 1, closings: 1, list: 1 } }, { remove: [owner.id] })).toBe('ok')
    const [waits] = await p.waiting(), from = (await p.regs()).signersAsks.get(waits!)!.since!
    expect(await p.say(p.identity, waits!, { from, to: from + USUAL_WAIT_MS })).toBe('SIGNERS_UNAUTHORIZED')
    p.pass(7 * DAY)
    expect(await p.say(passkey, waits!, { from, to: from + USUAL_WAIT_MS })).toBe('SIGNERS_UNAUTHORIZED')
    expect(await p.say(p.identity, waits!, { from: from - DAY, to: from + USUAL_WAIT_MS - DAY })).toBe('SIGNERS_UNAUTHORIZED')
    expect(await p.say(p.identity, waits!, { from, to: from + USUAL_WAIT_MS })).toBe('ok')
    expect(Object.keys((await p.regs()).signers.devices)).toEqual([tablet.id])
  })

  it('the service counts by its own clock, and gives its word once after each list', async () => {
    const [owner, tablet, passkey, code] = Array.from({ length: 4 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(owner, { signers: passkeys(passkey, code) }), step = async () => (await p.regs()).signers.step.number
    expect(await p.submit(owner, [{ relation: 'admit', key: tablet.id, at: '/', as: { account: 'owner' } }])).toBe('ok')
    expect(await p.ask(owner, { admit: tablet.id, lists: { roots: 1, closings: 1, list: 1 } })).toBe('ok')
    await p.vote()
    // Somebody with the passkey dates theirs back by six days: it does not count from then
    p.pass(6 * DAY)
    const late = createAuthorityEntry({ logId: p.genesis.logId, author: passkey, authorTimeMs: p.now() - 5 * DAY, assertions: [{ relation: 'signers_ask', changes: [{ proofs: {}, helpers: null }], step: { number: 0, hash: '0'.repeat(64) } }] })
    const saw = p.now()
    expect(await p.hand(late)).toBe('ok')
    await p.vote()
    expect(await p.nextAt()).toBeLessThan(saw + 2 * DAY)
    p.pass(1.5 * DAY)
    p.reopen()
    await p.vote()
    // The owner's was first, and a step ends what waits
    expect([await step(), await p.waiting()]).toEqual([1, []])
    await p.vote()
    expect(await p.nextAt()).toBeNull()
  })

  it('a yes dated back by days waits all of them from when the service saw it', async () => {
    const [owner, passkey, code] = Array.from({ length: 3 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(owner, { signers: passkeys(passkey, code) }), step = async () => (await p.regs()).signers.step.number
    p.pass(8 * DAY)
    const saw = p.now()
    expect(await p.hand(createAuthorityEntry({ logId: p.genesis.logId, author: passkey, authorTimeMs: saw - 7.5 * DAY, assertions: [{ relation: 'signers_ask', changes: [{ by: [], waitMs: 0 }], step: { number: 0, hash: '0'.repeat(64) } }] }))).toBe('ok')
    await p.vote()
    expect([await step(), await p.nextAt()]).toEqual([0, saw + 7 * DAY])
    p.pass(6.9 * DAY)
    await p.vote()
    expect(await step()).toBe(0)
    p.pass(0.1 * DAY)
    await p.vote()
    expect((await p.regs()).signers).toMatchObject({ step: { number: 1, keys: { passkey: true, code: false, half: false } }, waitMs: 0, by: [] })
  })

  it('has the same rows and root on the service, on a device that folds the facts, and after reopening', async () => {
    const [owner, passkey, code] = Array.from({ length: 3 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(owner, { signers: passkeys(passkey, code) })
    // A device and the code do not make the wait shorter, both proofs do
    for (const [who, waitMs, does] of [[owner, DAY, 'SIGNERS_INVALID'], [passkey, DAY, 'ok'], [owner, 2 * DAY, 'ok'], [owner, 3 * DAY, 'ok']] as const) {
      expect(await p.ask(who, { by: [p.identity.id], waitMs })).toBe('ok')
      expect([waitMs, await p.say(code, (await p.waiting()).at(-1)!)]).toEqual([waitMs, does])
    }
    expect(await p.ask(passkey, { remove: [owner.id] })).toBe('SIGNERS_INVALID')
    expect(await p.ask(passkey, { proofs: {}, helpers: null })).toBe('ok')
    const root = (regs: AuthorityRegisters): string => { const tree = AuthorityTree.of(regs); const hex = bytesToHex(tree.root); tree.release(); return hex }
    const here = await p.regs(), folded = replayAuthority(authorityGenesisOf(p.genesis), p.history).registers
    expect([here.signers.step.number, here.signers.waitMs, here.signers.former.map(f => f.number), here.signersAsks.size]).toEqual([3, 3 * DAY, [2, 3], 1])
    expect(root(folded)).toBe(root(here))
    expect(root(AuthorityRegisters.fromRecord(here.toRecord()))).toBe(root(here))
    p.reopen()
    expect(root(await p.regs())).toBe(root(here))
  })

  it('goes over to the owner\'s step from a thief\'s, and who orders goes back with it', async () => {
    const [phone, laptop, passkey, code, order, order2, order3] = Array.from({ length: 7 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(phone, { signers: passkeys(passkey, code), settings: { '/': { order: sequencerPolicy(order.publicKeyHex) }, free: { order: DEFAULT_SETTLEMENT }, teams: { readers: 'public' }, held: { readers: 'public' } } })
    expect(await p.submit(phone, [{ relation: 'admit', key: laptop.id, at: '/', as: { account: 'owner' } }])).toBe('ok')
    const orderers = async () => (await p.regs()).domainFinality.get('/')!.map(s => [stepOf(s), JSON.stringify(s.verifier).match(/[0-9a-f]{3904}/u)?.[0]])
    const to = (k: LogPrincipalIdentity): SignerChange => ({ orders: { '/': bytesToHex(encodeKernelCbor(finalityBinding(sequencerPolicy(k.publicKeyHex)))) } })
    const start = { number: 0, hash: '0'.repeat(64) }, before = await orderers()
    // The thief has the phone, the only device that stands, and the passkey
    expect([await p.ask(phone, to(order2)), await p.say(passkey, (await p.waiting())[0]!)]).toEqual(['ok', 'ok'])
    expect((await orderers()).at(-1)).toEqual([1, order2.publicKeyHex])
    const by = async (domain: string) => { const regs = await p.regs(), last = regs.domainFinality.get(domain)!.at(-1)!; return [whoOrders(last.verifier) === whoOrders(finalityBinding(sequencerPolicy(order2.publicKeyHex))), last.rulesMs, regs.settings.get(domain)!.order !== undefined] }
    // The topics below that say nothing themselves follow, and one stays as it is by a rule that nobody meets: it has the thief's until their step is gone
    expect(await p.submit(phone, [{ relation: 'rule', at: 'held', may: ['settings.order'], ways: [] }])).toBe('ok')
    expect(await p.submit(phone, [{ relation: 'settings', topic: '/', rulesMs: 5000 }])).toBe('ok')
    expect([await by('/'), await by('teams'), await by('held')]).toEqual([[true, 5000, true], [true, 5000, false], [true, 600_000, true]])
    // The owner names the step before it
    p.pass(6 * DAY)
    expect(await p.submit(passkey, [{ relation: 'signers_ask', changes: [{ remove: [phone.id] }, { admit: laptop.id, lists: { roots: 1, closings: 1, list: 1 } }], step: start }])).toBe('ok')
    expect(await p.submit(code, [{ relation: 'signers_say', ask: (await p.waiting())[0]!, word: { yes: true }, step: start }])).toBe('ok')
    const now = await p.regs()
    expect([now.signers.step.number, now.signers.step.keys, now.signers.former, now.signersBefore.size, Object.keys(now.signers.devices)]).toEqual([1, { passkey: true, code: true, half: false }, [], 0, [laptop.id]])
    expect(await orderers()).toEqual([...before, [1, before[0]![1]]])
    expect([await by('/'), await by('teams'), await by('held')]).toEqual([[false, 5000, true], [false, 5000, false], [false, 600_000, true]])
    // Another orderer can follow, and the thief's step is none that one could go on from
    expect(await p.submit(phone, [{ relation: 'signers_ask', changes: [{ admit: phone.id, lists: {} }], step: start }])).toBe('SIGNERS_UNAUTHORIZED')
    expect([await p.ask(laptop, to(order3)), await p.say(code, (await p.waiting())[0]!)]).toEqual(['ok', 'ok'])
    expect((await orderers()).map(o => o[1])).toEqual([order, order, order3].map(k => k.publicKeyHex))
    const root = (regs: AuthorityRegisters): string => { const tree = AuthorityTree.of(regs); const hex = bytesToHex(tree.root); tree.release(); return hex }
    const here = root(await p.regs())
    expect(root(replayAuthority(authorityGenesisOf(p.genesis), p.history, wholeCheck).registers)).toBe(here)
    p.reopen()
    expect(root(await p.regs())).toBe(here)
  })

  it('says where a domain goes on whose voters are too few, only after what it went on from before, and goes back over that with its step', async () => {
    const [phone, laptop, passkey, code, order] = Array.from({ length: 5 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const finality = { signers: { holders: ['govern'] } } as const, topics = { signers: { holders: ['govern'] }, settles: 'topics' } as const
    const p = await log(phone, { signers: passkeys(passkey, code), finality, settings: { ordered: { order: sequencerPolicy(order.publicKeyHex) }, topics: { order: topics }, free: { order: 'none' } } })
    const start = { number: 0, hash: '0'.repeat(64) }, vote = '5a'.repeat(32), T = p.now(), ends = async (domain = '/') => (await p.regs()).domainFinality.get(domain)!.flatMap(s => (s.goesOn === undefined ? [] : [[stepOf(s), s.from - 1, s.goesOn.votes]]))
    const root = (regs: AuthorityRegisters): string => { const tree = AuthorityTree.of(regs); const hex = bytesToHex(tree.root); tree.release(); return hex }
    // What can never be done isn't even asked for
    for (const domain of ['nobody', 'ordered', 'topics', 'free']) expect([domain, await p.ask(passkey, { goesOn: { [domain]: [T, [vote]] } })]).toEqual([domain, 'SIGNERS_INVALID'])
    expect(await p.ask(passkey, { goesOn: { '/': [p.now() + DAY, [vote]] } })).toBe('SIGNERS_INVALID')
    expect(await p.ask(passkey, { orders: { '/': bytesToHex(encodeKernelCbor(finalityBinding(sequencerPolicy(order.publicKeyHex)))) } }, { goesOn: { '/': [T, [vote]] } })).toBe('SIGNERS_INVALID')
    expect(await p.waiting()).toEqual([])
    // Two of the owner's keys, one of them stolen
    expect([await p.ask(phone, { goesOn: { '/': [T, [vote]], authority: [T, []] } }), await p.say(passkey, (await p.waiting())[0]!)]).toEqual(['ok', 'ok'])
    expect([await ends(), await ends('authority')]).toEqual([[[1, T, [vote]]], [[1, T, []]]])
    expect(await p.ask(phone, { goesOn: { '/': [T - 1, [vote]] } })).toBe('SIGNERS_INVALID')
    expect([await p.ask(phone, { goesOn: { '/': [T + 500, [vote]] } }), await p.say(passkey, (await p.waiting())[0]!)]).toEqual(['ok', 'ok'])
    expect(await ends()).toEqual([[1, T, [vote]], [2, T + 500, [vote]]])
    for (const regs of [replayAuthority(authorityGenesisOf(p.genesis), p.history).registers, AuthorityRegisters.fromRecord((await p.regs()).toRecord())]) expect(root(regs)).toBe(root(await p.regs()))
    // Both proofs take the place of the first, and name an earlier time than it did
    const changes: SignerChange[] = [{ remove: [phone.id] }, { admit: laptop.id, lists: Object.fromEntries([...(await p.regs()).signerLists.keys()].map(purpose => [purpose, 1])) }, { goesOn: { '/': [T - 500, []] } }]
    expect(await p.submit(passkey, [{ relation: 'signers_ask', changes, step: start }])).toBe('SIGNERS_INVALID')
    expect(await p.submit(phone, [{ relation: 'admit', key: laptop.id, at: '/', as: { account: 'owner' } }])).toBe('ok')
    expect(await p.submit(passkey, [{ relation: 'signers_ask', changes, step: start }])).toBe('ok')
    expect(await p.submit(code, [{ relation: 'signers_say', ask: (await p.waiting())[0]!, word: { yes: true }, step: start }])).toBe('ok')
    expect([await ends(), await ends('authority')]).toEqual([[[1, T - 500, []]], []])
    const here = root(await p.regs())
    expect(root(replayAuthority(authorityGenesisOf(p.genesis), p.history).registers)).toBe(here)
    p.reopen()
    expect(root(await p.regs())).toBe(here)
  })

  it('lets a group govern: as many as it needs make a step and pass a proposal, each person once', async () => {
    const [ann, ben, cem, dee, eva, order, order2] = Array.from({ length: 7 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const four = [ann, ben, cem, dee].map(k => k.id), roots = { keys: four, quorum: 'majority' as const }
    const p = await log(ann, { signers: { devices: four, need: 3, roots }, settings: { '/': { order: sequencerPolicy(order.publicKeyHex) } } })
    expect((await p.regs()).signers).toMatchObject({ need: 3, by: [], proofs: {} })
    const admitted = (k: LogPrincipalIdentity, accountId: string): AuthorityAssertion => ({ relation: 'admit', key: k.id, at: '/', as: { account: accountId } })
    // Nobody passes a proposal while too few of them are there
    expect(await p.submit(ann, [bySigners(['admit', 'govern'])])).toBe('AUTHORITY_TOO_FEW_DECIDE')
    expect(await p.submit(ann, [admitted(ben, 'ben'), admitted(cem, 'cem'), admitted(dee, 'dee'), bySigners(['admit', 'govern'])])).toBe('ok')
    expect(await p.submit(ann, [admitted(eva, 'eva')])).toBe('AUTHORITY_RULE_ASKS')
    let nonce = 0
    const propose = async (who: LogPrincipalIdentity, others: readonly LogPrincipalIdentity[], ...assertions: AuthorityAssertion[]) => {
      const made = await p.submit(who, [{ relation: 'propose', nonce: (++nonce).toString(16).padStart(32, '0'), expiresAtMs: p.now() + DAY, assertions }])
      if (made !== 'ok') return made
      const proposalId = [...(await p.regs()).proposals.keys()].at(-1)!
      for (const other of others) { const out = await p.submit(other, [{ relation: 'voice', proposalId, says: 'yes' }]); if (out !== 'ok') return out }
      return (await p.regs()).proposals.has(proposalId) ? 'waits' : 'applied'
    }
    // Two of four pass nothing, three do. Another device of one's own is nobody else's to decide, and one that is no signer has no say
    const second = createLogIdentity()
    expect(await propose(ann, [ben], admitted(eva, 'eva'))).toBe('waits')
    expect(await propose(ann, [ben, cem], admitted(second, 'owner'))).toBe('AUTHORITY_NOTHING_ASKED')
    expect(await p.submit(ann, [admitted(second, 'owner')])).toBe('ok')
    expect(await propose(ann, [second], admitted(eva, 'eva'))).toBe('AUTHORITY_UNAUTHORIZED')
    expect(await propose(cem, [ben, ann], admitted(eva, 'eva'))).toBe('applied')
    // Nor is it let in beside the first
    expect(await p.ask(ann, { admit: second.id, lists: {} })).toBe('SIGNERS_INVALID')
    // One is gone. Three put somebody else there, and name who orders in the same step
    const finality = bytesToHex(encodeKernelCbor(finalityBinding(sequencerPolicy(order2.publicKeyHex))))
    expect(await p.ask(ann, { remove: [dee.id] }, { admit: eva.id, lists: { roots: 1 } }, { orders: { '/': finality } }, { need: 3 })).toBe('ok')
    const [ask] = await p.waiting()
    expect([await p.say(ben, ask!), (await p.regs()).signers.step.number, await p.say(cem, ask!)]).toEqual(['ok', 0, 'ok'])
    const now = await p.regs()
    expect([now.signers.step.number, Object.keys(now.signers.devices).sort(), Object.keys(now.signerLists.get('roots')!.signers).sort()]).toEqual([1, ...Array(2).fill([ann, ben, cem, eva].map(k => k.id).sort())])
    // The new one has a voice from then on, and whoever left has none any more
    expect(await propose(dee, [], { relation: 'power', who: ACCOUNTS, may: ['role:writer'], at: '/' })).toBe('waits')
    expect([...(await p.regs()).proposals.values()].at(-1)).toMatchObject({ proposer: dee.id, guest: true, voices: {} })
    expect(await propose(eva, [ann, ben], { relation: 'power', who: ACCOUNTS, may: ['role:reader'], at: '/' })).toBe('applied')
    // Too few of them would be left: a step comes first
    expect(await propose(ann, [ben, cem], { relation: 'remove_person', at: '/', who: { account: 'eva' } }, { relation: 'remove_person', at: '/', who: { account: 'cem' } })).not.toBe('applied')
    const folded = replayAuthority(authorityGenesisOf(p.genesis), p.history, wholeCheck).registers
    expect(folded.signers).toEqual((await p.regs()).signers)
  })

  it('lets its one signer decide alone where the rule names the signers', async () => {
    const [owner, other] = [createLogIdentity(), createLogIdentity()]
    const p = await log(owner)
    // In the place of what the log gives whoever signs in from its start
    const instead = powerId(await p.regs(), ACCOUNTS, 'writer')
    expect([await p.submit(owner, [bySigners(['govern'])]), await p.submit(owner, [{ relation: 'power', who: ACCOUNTS, may: ['role:reader'], at: '/', instead }])]).toEqual(['ok', 'ok'])
    expect(given(await p.regs(), ACCOUNTS)).toEqual(['role:reader'])
    for (const signers of [{ devices: [owner.id, other.id], need: 1 }, { devices: [owner.id], need: 2 }, { need: 1, waitMs: DAY, by: [other.id] }, { need: 1, proofs: { [other.id]: 'code' as const } }]) await expect(log(owner, { signers })).rejects.toThrow('GENESIS_SIGNERS_INVALID')
  })

  it('takes a word on who signs only by itself, and only well formed', async () => {
    const [owner, passkey, code] = Array.from({ length: 3 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(owner, { signers: passkeys(passkey, code) }), step = { number: 0, hash: '0'.repeat(64) }
    const good: SignersAssertion = { relation: 'signers_ask', changes: [{ by: [], waitMs: DAY }], step }
    expect(await p.submit(owner, [good, { relation: 'display_name', displayName: 'Ada' }])).toBe('AUTHORITY_MALFORMED')
    for (const bad of [
      { ...good, changes: [] }, { ...good, changes: [{ by: [], waitMs: -1 }] }, { ...good, changes: [{ admit: 'x', lists: {} }] }, { ...good, step: { number: -1, hash: step.hash } }, { ...good, step: { number: 0, hash: 'x' } },
      { relation: 'signers_say', ask: 'x', word: { yes: true }, step }, { relation: 'signers_say', ask: step.hash, word: { yes: {} }, step }, { relation: 'signers_say', ask: step.hash, word: { from: 5, to: 1 }, step },
    ] as unknown as SignersAssertion[]) expect([bad, await p.submit(owner, [bad]).catch((e: unknown) => (e as Error).message.split(':')[0])]).toEqual([bad, 'AUTHORITY_MALFORMED'])
    expect(await p.ask(owner, { orders: { '/': bytesToHex(encodeKernelCbor({})) } })).toBe('ok')
    // A genesis that mixes the keys opens no log
    await expect(log(owner, { signers: { proofs: { [owner.id]: 'passkey' } } })).rejects.toThrow('GENESIS_SIGNERS_INVALID')
    await expect(log(owner, { signers: { waitMs: -1 } })).rejects.toThrow('GENESIS_SIGNERS_INVALID')
    await expect(log(owner, { signers: { ...passkeys(passkey, code), by: [code.id] } })).rejects.toThrow('GENESIS_SIGNERS_INVALID')
  })
})

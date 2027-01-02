import { describe, expect, it } from 'vitest'
import { principalIdSync, utf8 } from '@chronolog/canonical'
import { verifyMLDSA65Sync } from '@chronolog/crypto'
import { sealChecks } from '@chronolog/kernel'
import { agreesOf, SIGNERS, type Place, UNNAMED } from '@chronolog/authority'
import { applyAuthorityEntry, createAuthorityEntry } from './authority-fold.js'
import { AuthorityRegisters } from './authority-registers.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { approvedBy } from './approved-by.js'
import { alsoApproved, signsAlso, type Approver } from './log-approver.js'
import { receiveApprover, sendApprover } from './approver-port.js'
import { approvalChanges, createApprovedAuthorityEntry, type AskedFirst } from './session-approvals.js'
import { agree, ruleStatement } from './log-session-rules.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { buildLogGenesis, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { programRef } from './program-bodies.js'
import { outerEntry } from './entry-log.js'
import { sourceValue } from '@chronolog/state-tree/shown'
import { metByEntry } from './authority-decides.js'
import { admitAs, admitKeyringAs, grant, page, wholeCheck } from './authority-page.fixture.js'
import { genesisSigners } from './authority-signers.js'

const T0 = 1_000_000, HOME = 'https://home.example'
const id = (n: number): string => n.toString(16).padStart(64, '0')
const program = (text: string) => ({ module: programRef(utf8(text)), exportName: 'default', imports: {}, builtins: {}, initialState: null })
const release = (n: number, branch = 'main'): AuthorityAssertion =>
  ({ relation: 'release', branch, treeRoot: `cas:sha256-${id(n)}`, entry: 'index.html', files: { 'index.html': { hash: id(n), size: 1, type: 'text/html' } } })
const keys = (n: number): LogPrincipalIdentity[] => Array.from({ length: n }, () => createLogIdentity())
type Signers = Parameters<typeof buildLogGenesis>[0]['signers']

class Log {
  readonly genesis
  readonly rules
  regs
  time = T0

  constructor(readonly owner: LogPrincipalIdentity, signers: Signers) {
    this.genesis = buildLogGenesis({
      creator: owner, creatorAccountId: 'ann', createdAtMs: T0, ...(signers === undefined ? {} : { signers }),
      settings: { list: { readers: 'public' } },
    }).genesis
    this.rules = authorityGenesisOf(this.genesis)
    this.regs = AuthorityRegisters.initial(this.rules)
  }

  /** What becomes of these statements, as one entry by `who`, or approved by them: 'ok' or why not. */
  async say(who: LogPrincipalIdentity | Approver, ...assertions: AuthorityAssertion[]): Promise<string> {
    this.time++
    const logId = this.genesis.logId
    const entry = 'ask' in who ? await createApprovedAuthorityEntry({ logId, creator: this.owner.id, approver: who, now: () => this.time, assertions })
      : createAuthorityEntry({ logId, author: who, authorTimeMs: this.time, assertions })
    const result = applyAuthorityEntry(this.rules, this.regs, entry.said, this.time, wholeCheck)
    if (!result.ok) return result.code
    this.regs = result.registers
    return 'ok'
  }

  /** What an app says to have these places ask first, or no longer (`LogApplicationSession.askFirst`). */
  asks(on: readonly Place[], ask: AskedFirst | null): readonly AuthorityAssertion[] { return approvalChanges(this.regs, on, ask).changes }
  /** The places with a rule that an approval window meets. */
  asking(): readonly Place[] { return [...this.regs.ruleAt].filter(([, ids]) => ids.some(id => agreesOf(this.regs.rules.get(id)!).some(({ from }) => from !== undefined))).map(([at]) => at).sort() }
}

describe('what a log lets change only with an approval', () => {
  /** An owner with a passkey, and an administrator. */
  const owned = async (on: readonly Place[]) => {
    const [owner, admin, passkey] = keys(3) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const log = new Log(owner, { proofs: { [passkey.id]: 'passkey' } }), yes = approvedBy(passkey, HOME)
    expect(await log.say(owner, { relation: 'bind', topics: ['source'], ...program('one') })).toBe('ok')
    expect(await log.say(owner, { relation: 'bind', topics: ['list'], ...program('one') })).toBe('ok')
    expect(await log.say(owner, release(1))).toBe('ok')
    expect(await log.say(owner, ...admitKeyringAs(passkey.id, 'owner', 'approval', false))).toBe('ok')
    expect(await log.say(owner, ...admitAs(admin.publicKeyHex, 'owner'))).toBe('ok')
    const rule = () => log.asks(on, { origin: HOME })
    return { log, owner, admin, passkey, yes, rule }
  }
  /** Refused to each device, also beside something harmless, and to the passkey for another page; then done with an approval. */
  const onlyApproved = async ({ log, owner, admin, passkey, yes }: Awaited<ReturnType<typeof owned>>, change: AuthorityAssertion) => {
    for (const who of [owner, admin, passkey, approvedBy(owner, HOME), approvedBy(passkey, 'https://other.example')]) {
      expect(await log.say(who, change)).toBe('AUTHORITY_RULE_ASKS')
      expect(await log.say(who, { relation: 'power', who: UNNAMED, may: ['role:reader'], at: '/' }, change)).toBe('AUTHORITY_RULE_ASKS')
    }
    expect(await log.say(yes, change)).toBe('ok')
  }

  it('is written by whoever governs, and then ended or changed only by an approval that the page it names asked for', async () => {
    const p = await owned(['source'])
    expect(() => new Log(p.owner, {}).asks(['source'], { origin: HOME })).toThrow('APPROVAL_NOBODY')
    expect(await p.log.say(p.owner, ...p.rule())).toBe('ok')
    expect(p.log.asking()).toEqual(['/', 'source'])
    const moved = p.log.asks(['source'], { origin: 'https://new.example' })
    for (const change of moved) for (const who of [p.owner, p.admin, approvedBy(p.passkey, 'https://new.example')]) expect(await p.log.say(who, change)).toBe('AUTHORITY_RULE_ASKS')
    expect(await p.log.say(p.yes, ...moved)).toBe('ok')
    // From then on the old page asks in vain, for whatever
    const end = p.log.asks(['source'], null)
    expect(await p.log.say(p.yes, ...end)).toBe('AUTHORITY_RULE_ASKS')
    expect(await p.log.say(approvedBy(p.passkey, 'https://new.example'), ...end)).toBe('ok')
    expect(p.log.asking()).toEqual([])
  })

  it('tells which rules ask, and that one entry with the right keys meets them', async () => {
    const p = await owned(['source'])
    expect(await p.log.say(p.owner, ...p.rule())).toBe('ok')
    const entry = createAuthorityEntry({ logId: p.log.genesis.logId, author: p.owner, authorTimeMs: ++p.log.time, assertions: [{ relation: 'rebind', topics: ['source'], ...program('two'), from: { programHash: p.log.regs.bindingOf('source')!.programHash, revision: 0 } }] })
    expect(applyAuthorityEntry(p.log.rules, p.log.regs, entry.said, p.log.time, wholeCheck)).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS', rules: p.log.regs.ruleAt.get('source'), together: true })
  })

  it('is a topic\'s program and what was entered under it, and nothing of other topics', async () => {
    const p = await owned(['source'])
    expect(await p.log.say(p.owner, ...p.rule())).toBe('ok')
    const rebind = (topic: string): AuthorityAssertion => ({ relation: 'rebind', topics: [topic], ...program('two'), from: { programHash: p.log.regs.bindingOf(topic)!.programHash, revision: 0 } })
    await onlyApproved(p, { relation: 'withdraw', domain: '/', factIds: [id(5)] })
    await onlyApproved(p, rebind('source'))
    // Another owner comes in without an approval, and is asked for one like everybody
    const late = createLogIdentity()
    expect(await p.log.say(p.owner, ...admitAs(late.publicKeyHex, 'owner'))).toBe('ok')
    expect(await p.log.say(late, { relation: 'withdraw', domain: '/', factIds: [id(6)] })).toBe('AUTHORITY_RULE_ASKS')
    expect(await p.log.say(p.admin, rebind('list'))).toBe('ok')
    expect(await p.log.say(p.admin, release(2))).toBe('ok')
  })

  it('is also the program of the template that a guarded topic is made from', async () => {
    const p = await owned(['account/7'])
    expect(await p.log.say(p.owner, { relation: 'bind', topics: ['account/*'], ...program('one') })).toBe('ok')
    expect(await p.log.say(p.owner, ...p.rule())).toBe('ok')
    // The rule at the topic is enough: a change for all of them asks those at each
    expect(p.log.asking()).toEqual(['/', 'account/7'])
    await onlyApproved(p, { relation: 'rebind', topics: ['account/*'], ...program('two'), from: { programHash: p.log.regs.bindingOf('account/*')!.programHash, revision: 0 } })
    await onlyApproved(p, { relation: 'withdraw', domain: '/', factIds: [id(5)] })
  })

  it('is a branch\'s release and who gets which branch, and no other branch', async () => {
    const p = await owned(['branch main'])
    expect(await p.log.say(p.owner, ...p.rule())).toBe('ok')
    await onlyApproved(p, release(2))
    expect(await p.log.say(p.admin, release(3, 'draft'))).toBe('ok')
    await onlyApproved(p, { relation: 'route', key: 'default', branch: 'draft' })
  })

  /** The name `desk` stands for the log with this number. */
  const goesBy = (log: number, name = 'desk'): AuthorityAssertion => {
    const { name: _, ...rule } = sourceValue(name, { of: [id(log), 'release'], at: [['topic', 'releases']], need: null, who: null, sample: null, old: null, age: null, stronger: 'follow', from: null })
    return { relation: 'source', at: '/', name, rule }
  }
  /** The guarded program runs what comes out there. */
  const follow = (p: { readonly log: Log }, source: string): AuthorityAssertion => ({
    relation: 'rebind', topics: ['source'], ...program('one'), follows: { source, path: ['topic', 'releases', 'source'], seq: 0, stateSchemaVersion: null },
    from: { programHash: p.log.regs.bindingOf('source')!.programHash, revision: p.log.regs.bindingOf('source')!.revision },
  })

  it('is which line its releases come from, and which log stands behind that name', async () => {
    const p = await owned(['source'])
    for (const [log, name] of [[7, 'desk'], [8, 'other']] as const) expect(await p.log.say(p.owner, goesBy(log, name))).toBe('ok')
    expect(await p.log.say(p.owner, ...p.rule())).toBe('ok')
    await onlyApproved(p, follow(p, 'desk'))
    await onlyApproved(p, goesBy(6))
    await onlyApproved(p, follow(p, 'other'))
    await onlyApproved(p, { relation: 'source', at: '/', name: 'other', rule: null })
  })

  it('takes two of the owner\'s keys where they want it so, the passkey and one that no window has', async () => {
    const p = await owned(['branch main']), { log, owner, admin, passkey, yes } = p
    const second = createLogIdentity(), stranger = createLogIdentity()
    const twice = (of: Log) => of.asks(['branch main'], { origin: HOME, need: 2 })
    expect(await log.say(owner, ...twice(log))).toBe('ok')
    const none = log.asks(['branch main'], null)
    // One of them, the same one twice, somebody else's device whatever it may do here, and the two the other way round
    for (const one of [yes, alsoApproved(yes, signsAlso(passkey)), alsoApproved(yes, signsAlso(admin)), alsoApproved(yes, signsAlso(stranger)), alsoApproved(approvedBy(owner, HOME), signsAlso(passkey))]) {
      for (const change of [[release(2)], none]) expect(await log.say(one, ...change)).toBe('AUTHORITY_RULE_ASKS')
    }
    expect(await log.say(alsoApproved(yes, signsAlso(owner)), release(2))).toBe('ok')

    // A second passkey instead: as good as the first once a step named it, and not because somebody enrolled it
    expect(await log.say(owner, ...admitKeyringAs(second.id, 'owner', 'approval', false))).toBe('ok')
    expect(await log.say(alsoApproved(yes, signsAlso(second)), release(3))).toBe('AUTHORITY_RULE_ASKS')
    const both = new Log(owner, { proofs: { [passkey.id]: 'passkey', [second.id]: 'passkey' } })
    for (const key of [passkey, second]) expect(await both.say(owner, ...admitKeyringAs(key.id, 'owner', 'approval', false))).toBe('ok')
    expect(await both.say(owner, ...twice(both))).toBe('ok')
    expect(await both.say(yes, release(3))).toBe('AUTHORITY_RULE_ASKS')
    expect(await both.say(alsoApproved(approvedBy(second, HOME), signsAlso(passkey)), release(3))).toBe('ok')
    // Back to one takes both once more
    const once = both.asks(['branch main'], { origin: HOME })
    expect(await both.say(yes, ...once)).toBe('AUTHORITY_RULE_ASKS')
    expect(await both.say(alsoApproved(yes, signsAlso(second)), ...once)).toBe('ok')
    expect(await both.say(yes, release(4))).toBe('ok')
  })

  /** A group of three that has the log, each with every right in it, and the passkey of one of them. */
  const shared = async () => {
    const [ann, ben, cem, passkey, other] = keys(5) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const log = new Log(ann, { devices: [ann.id, ben.id, cem.id], need: 3 })
    for (const [who, account] of [[ben, 'ben'], [cem, 'cem']] as const) expect(await log.say(ann, ...admitAs(who.publicKeyHex, null, account), { relation: 'power', who: `acct:${account}`, may: ['role:owner'], at: '/' })).toBe('ok')
    for (const key of [passkey, other]) expect(await log.say(ann, ...admitKeyringAs(key.id, 'owner', 'approval', false))).toBe('ok')
    expect(await log.say(ann, { relation: 'bind', topics: ['source'], ...program('one') })).toBe('ok')
    let nonce = 0
    const propose = (...assertions: AuthorityAssertion[]): AuthorityAssertion => ({ relation: 'propose', nonce: (++nonce).toString(16).padStart(32, '0'), expiresAtMs: log.time + 100_000, assertions })
    const yesTo = (): AuthorityAssertion => ({ relation: 'voice', proposalId: [...log.regs.proposals.keys()].at(-1)!, says: 'yes' })
    /** All three agree. */
    const together = async (...assertions: AuthorityAssertion[]): Promise<string[]> => [await log.say(ann, propose(...assertions)), await log.say(ben, yesTo()), await log.say(cem, yesTo())]
    const rule = (by: LogPrincipalIdentity) => log.asks(['source'], { origin: HOME, by: [by.id] })
    const rebind = (text: string): AuthorityAssertion => ({ relation: 'rebind', topics: ['source'], ...program(text), from: { programHash: log.regs.bindingOf('source')!.programHash, revision: log.regs.bindingOf('source')!.revision ?? 0 } })
    return { log, ann, ben, cem, passkey, other, propose, yesTo, together, rule, rebind }
  }
  const bySigners = ruleStatement({ at: '/', may: ['govern'], ways: [agree({ of: [SIGNERS], need: 'signers' })] })
  /** Whose approval counts at `source`. */
  const approvers = (log: Log): readonly string[] => (log.regs.ruleAt.get('source') ?? []).flatMap(id => agreesOf(log.regs.rules.get(id)!).flatMap(a => (a.from === undefined ? [] : a.of)))
  const ALL = ['ok', 'ok', 'ok']

  it('a group says whose approval counts, and whoever agrees last adds nothing of their own', async () => {
    const { log, ann, ben, cem, passkey, propose, yesTo, together, rule, rebind } = await shared(), yes = approvedBy(passkey, HOME)
    expect(await log.say(ann, bySigners)).toBe('ok')
    expect(await log.say(ann, propose(...rule(passkey)))).toBe('ok')
    expect(await log.say(ben, yesTo())).toBe('ok')
    expect(approvers(log)).toEqual([])
    expect(await log.say(cem, yesTo())).toBe('ok')
    expect(approvers(log)).toEqual([`pid:${passkey.id}`])

    expect(await log.say(ann, rebind('two'))).toBe('AUTHORITY_RULE_ASKS')
    expect(await log.say(yes, rebind('two'))).toBe('ok')
    expect(await log.say(ann, propose({ relation: 'words', at: '/', name: 'guest', may: ['read'] }))).toBe('ok')
    expect(await log.say(ben, yesTo())).toBe('ok')
    expect(await log.say(cem, yesTo(), rebind('three'))).toBe('AUTHORITY_MALFORMED')
    expect(await log.say(cem, yesTo())).toBe('ok')
    expect(await together(rebind('three'))).toEqual(ALL)
    expect(log.regs.bindingOf('source')?.module).toBe(program('three').module)
  })

  it('a group puts another approver in the place of one who is gone, by its own proposal', async () => {
    const { log, ann, passkey, other, together, rule, rebind } = await shared()
    expect(await log.say(ann, bySigners)).toBe('ok')
    expect(await together(...rule(passkey))).toEqual(ALL)
    expect(await log.say(ann, { relation: 'revoke_device', principalHex: passkey.id })).toBe('ok')
    expect(await log.say(approvedBy(passkey, HOME), rebind('two'))).not.toBe('ok')
    expect(await log.say(ann, ...rule(other))).toBe('AUTHORITY_RULE_ASKS')
    expect(await together(...rule(other))).toEqual(ALL)
    expect(await log.say(approvedBy(other, HOME), rebind('two'))).toBe('ok')
    expect(await together(...log.asks(['source'], null))).toEqual(ALL)
    expect(approvers(log)).toEqual([])
  })

  it('one of a group can\'t name themselves, nor write another rule beside it that lets them', async () => {
    const { log, ann, passkey, propose, together, rule, rebind } = await shared()
    expect(await log.say(ann, bySigners)).toBe('ok')
    expect(await together(...rule(passkey))).toEqual(ALL)
    const alone = ruleStatement({ at: 'source', may: ['bind'], ways: ['here', agree({ of: ['acct:ann'], need: 1 })] })
    for (const change of [rule(ann), log.asks(['source'], null), [alone], [rebind('two')]]) {
      expect(await log.say(ann, ...change)).toBe('AUTHORITY_RULE_ASKS')
      // Proposed, it has one voice of the three that it takes
      expect(await log.say(ann, propose(...change))).toBe('ok')
    }
    expect(approvers(log)).toEqual([`pid:${passkey.id}`])
    expect(log.regs.bindingOf('source')?.module).toBe(program('one').module)
  })

  it('nobody approves whom only a sign-in service let in', () => {
    const [owner, phone, laptop] = keys(3) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = page({ creator: owner.id, signers: genesisSigners(owner.publicKeyHex) })
    p.ok(owner, [grant('acct:dora', 'owner')])
    for (const d of [phone, laptop]) expect(p.join(d, 'dora').ok).toBe(true)
    p.ok(owner, [ruleStatement({ at: 'source', may: ['bind'], ways: [agree({ of: [phone, laptop].map(k => `pid:${k.id}` as const), need: 1, together: true, from: HOME })] })])
    const asks = p.regs().ruleAt.get('source')!
    const counts = (by: LogPrincipalIdentity, askedFrom = HOME) => metByEntry(p.state(), asks, { by: by.id, says: [], along: [], approved: true, askedFrom }).length
    expect([phone, laptop].map(d => counts(d))).toEqual([0, 0])
    // The owner confirms one of the two devices
    p.ok(owner, admitAs(phone.publicKeyHex, null, 'dora'))
    expect([phone, laptop].map(d => counts(d))).toEqual([1, 0])
    // And only for the page that the rule names
    expect(counts(phone, 'https://other.example')).toBe(0)
  })

  it('a proposal of one person stands for no approval, whatever else asks nobody', async () => {
    const p = await owned(['source']), { log, owner } = p
    for (const change of [[goesBy(7)], [goesBy(9, 'other')], p.rule()]) expect(await log.say(owner, ...change)).toBe('ok')
    expect(await log.say(p.yes, follow(p, 'desk'))).toBe('ok')
    const before = log.regs.sources.get('desk')
    let nonce = 0
    for (const change of [[goesBy(8)], [{ relation: 'source', at: '/', name: 'desk', rule: null } as const], [follow(p, 'other')], log.asks(['source'], null)]) {
      await log.say(owner, { relation: 'propose', nonce: (++nonce).toString(16).padStart(32, '0'), expiresAtMs: log.time + 100_000, assertions: change })
    }
    expect([log.regs.sources.get('desk'), log.regs.bindingOf('source')?.follows?.source, log.asking()]).toEqual([before, 'desk', ['/', 'source']])
  })
})

it('an approver in another realm signs the same, and says no with its reason', async () => {
  const [owner, passkey] = keys(2) as [LogPrincipalIdentity, LogPrincipalIdentity]
  const over = async (approver: Approver): Promise<Approver> => {
    const { args, ports } = sendApprover([{ approved: approver, topic: 'source' }, null, 3])
    const { port1, port2 } = new MessageChannel()
    const got = new Promise<readonly unknown[]>(resolve => { port2.onmessage = ({ data }: MessageEvent<readonly unknown[]>) => { resolve(data) } })
    port1.postMessage(args, ports)
    const [first, ...rest] = receiveApprover(await got) as [{ approved: Approver; topic: string }, ...unknown[]]
    port1.close()
    expect([first.topic, ...rest]).toEqual(['source', null, 3])
    return first.approved
  }
  const params = { logId: id(1), creator: owner.id, now: () => T0, assertions: [{ relation: 'power', who: UNNAMED, may: ['role:reader'], at: '/' }] as const }
  const { said } = await createApprovedAuthorityEntry({ ...params, approver: await over(approvedBy(passkey, HOME)) })
  expect(said).toMatchObject({ by: passkey.id, approved: true, askedFrom: HOME })
  const two = await createApprovedAuthorityEntry({ ...params, approver: await over(alsoApproved(approvedBy(passkey, HOME), signsAlso(owner))) })
  expect(two.said.along).toEqual([principalIdSync(owner.publicKey)])
  const { entry, id: entryId, copy } = outerEntry(two.entry)
  expect(entry.seal!.signatures).toHaveLength(2)
  expect(sealChecks(entry.seal!, { id: entryId, copy }, passkey.publicKey, [owner.publicKey])!.every(c => verifyMLDSA65Sync(c.publicKey, c.message, c.signature))).toBe(true)
  const no = await over({ ask: () => Promise.reject(Object.assign(new Error('Nobody approved it.'), { code: 'declined' })) })
  await expect(createApprovedAuthorityEntry({ ...params, approver: no })).rejects.toMatchObject({ code: 'declined', message: 'Nobody approved it.' })
})

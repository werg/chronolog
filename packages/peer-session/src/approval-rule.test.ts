import { describe, expect, it } from 'vitest'
import { principalIdSync, utf8 } from '@chronolog/canonical'
import { verifyMLDSA65Sync } from '@chronolog/crypto'
import { sealChecks } from '@chronolog/kernel'
import { PAGE } from '@chronolog/authority'
import { admitAs, admitKeyringAs, applyAuthorityEntry, approvedHere, AuthorityRegisters, createAuthorityEntry, type AuthorityAssertion } from './datalog-authority.js'
import { approvedBy } from './approved-by.js'
import { alsoApproved, signsAlso, type Approver } from './log-approver.js'
import { receiveApprover, sendApprover } from './approver-port.js'
import { createApprovedAuthorityEntry } from './session-approvals.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { buildLogGenesis, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { programRef } from './program-bodies.js'
import { outerEntry } from './entry-log.js'
import { shownCheck } from './shown-check.js'
import { sourceValue } from '@chronolog/state-tree/shown'
import { grant, page } from './authority-page.fixture.js'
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
    const result = applyAuthorityEntry(this.rules, this.regs, entry.said, this.time, shownCheck(() => null))
    if (!result.ok) return result.code
    this.regs = result.registers
    return 'ok'
  }
}

describe('what a log lets change only with an approval', () => {
  /** An owner with a passkey, and an administrator. */
  const owned = async (on: readonly string[]) => {
    const [owner, admin, passkey] = keys(3) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const log = new Log(owner, { proofs: { [passkey.id]: 'passkey' } }), yes = approvedBy(passkey, HOME)
    expect(await log.say(owner, { relation: 'bind', topics: ['source'], ...program('one') })).toBe('ok')
    expect(await log.say(owner, { relation: 'bind', topics: ['list'], ...program('one') })).toBe('ok')
    expect(await log.say(owner, release(1))).toBe('ok')
    expect(await log.say(owner, ...admitKeyringAs(passkey.id, 'owner', 'approval', false))).toBe('ok')
    expect(await log.say(owner, ...admitAs(admin.publicKeyHex, 'owner'))).toBe('ok')
    const rule: AuthorityAssertion = { relation: 'approval', approval: { origin: HOME, on } }
    return { log, owner, admin, passkey, yes, rule }
  }
  /** Refused to each device, also beside something harmless, and to the passkey for another page; then done with an approval. */
  const onlyApproved = async ({ log, owner, admin, passkey, yes }: Awaited<ReturnType<typeof owned>>, change: AuthorityAssertion) => {
    for (const who of [owner, admin, passkey, approvedBy(owner, HOME), approvedBy(passkey, 'https://other.example')]) {
      expect(await log.say(who, change)).toBe('APPROVAL_REQUIRED')
      expect(await log.say(who, { relation: 'default_role', role: 'reader' }, change)).toBe('APPROVAL_REQUIRED')
    }
    expect(await log.say(yes, change)).toBe('ok')
  }

  it('is set first by the owner alone, and by nobody whom the owner gave every right; ended or changed only by an approval', async () => {
    const p = await owned(['topic:source'])
    expect(await p.log.say(p.admin, p.rule)).toBe('AUTHORITY_UNAUTHORIZED')
    expect(await p.log.say(p.owner, { relation: 'approval', approval: { origin: HOME, on: ['topic:source'], by: [p.owner.id] } })).toBe('AUTHORITY_MALFORMED')
    expect(await new Log(p.owner, {}).say(p.owner, p.rule)).toBe('APPROVAL_NOBODY')
    expect(await p.log.say(p.owner, p.rule)).toBe('ok')
    await onlyApproved(p, { relation: 'approval', approval: { origin: 'https://new.example', on: ['topic:source'] } })
    // From then on the old page asks in vain, for whatever
    expect(await p.log.say(p.yes, { relation: 'approval', approval: null })).toBe('APPROVAL_REQUIRED')
    expect(await p.log.say(approvedBy(p.passkey, 'https://new.example'), { relation: 'approval', approval: null })).toBe('ok')
    expect(p.log.regs.approval).toBeNull()
  })

  it('is a topic\'s program and what was entered under it, and nothing of other topics', async () => {
    const p = await owned(['topic:source'])
    expect(await p.log.say(p.owner, p.rule)).toBe('ok')
    const rebind = (topic: string): AuthorityAssertion => ({ relation: 'rebind', topics: [topic], ...program('two'), from: { programHash: p.log.regs.bindingOf(topic)!.programHash, revision: 0 } })
    await onlyApproved(p, { relation: 'withdraw', domain: '/', factIds: [id(5)] })
    expect(await p.log.say(p.admin, { relation: 'withdraw', domain: 'list', factIds: [id(5)] })).toBe('ok')
    await onlyApproved(p, rebind('source'))
    expect(await p.log.say(p.admin, rebind('list'))).toBe('ok')
    expect(await p.log.say(p.admin, release(2))).toBe('ok')
  })

  it('is also the program of the template that a guarded topic is made from', async () => {
    const p = await owned(['topic:account/7'])
    expect(await p.log.say(p.owner, { relation: 'bind', topics: ['account/*'], ...program('one') })).toBe('ok')
    expect(await p.log.say(p.owner, p.rule)).toBe('ok')
    await onlyApproved(p, { relation: 'rebind', topics: ['account/*'], ...program('two'), from: { programHash: p.log.regs.bindingOf('account/*')!.programHash, revision: 0 } })
    await onlyApproved(p, { relation: 'withdraw', domain: '/', factIds: [id(5)] })
  })

  it('is a branch\'s release and who gets which branch, and no other branch', async () => {
    const p = await owned(['branch:main'])
    expect(await p.log.say(p.owner, p.rule)).toBe('ok')
    await onlyApproved(p, release(2))
    expect(await p.log.say(p.admin, release(3, 'draft'))).toBe('ok')
    await onlyApproved(p, { relation: 'route', key: 'default', branch: 'draft' })
  })

  /** The name `desk` stands for the log with this number. */
  const goesBy = (log: number, name = 'desk'): AuthorityAssertion => {
    const { name: _, ...rule } = sourceValue(name, { of: [id(log), 'release'], at: [['topic', 'releases']], need: null, who: null, sample: null, old: null, age: null, stronger: 'follow', from: null })
    return { relation: 'source', name, rule }
  }
  /** The guarded program runs what comes out there. */
  const follow = (p: { readonly log: Log }, source: string): AuthorityAssertion => ({
    relation: 'rebind', topics: ['source'], ...program('one'), follows: { source, path: ['topic', 'releases', 'source'], seq: 0, stateSchemaVersion: null },
    from: { programHash: p.log.regs.bindingOf('source')!.programHash, revision: p.log.regs.bindingOf('source')!.revision },
  })

  it('is which line its releases come from, and which log stands behind that name', async () => {
    const p = await owned(['topic:source'])
    for (const [log, name] of [[7, 'desk'], [8, 'other']] as const) expect(await p.log.say(p.owner, goesBy(log, name))).toBe('ok')
    expect(await p.log.say(p.owner, p.rule)).toBe('ok')
    // Nothing guarded follows either yet
    expect(await p.log.say(p.admin, goesBy(9))).toBe('ok')
    await onlyApproved(p, follow(p, 'desk'))
    await onlyApproved(p, goesBy(6))
    expect(await p.log.say(p.admin, goesBy(5, 'other'))).toBe('ok')
    await onlyApproved(p, follow(p, 'other'))
    expect(await p.log.say(p.admin, goesBy(4))).toBe('ok')
    await onlyApproved(p, { relation: 'source', name: 'other', rule: null })
  })

  it('takes two of the owner\'s keys where they want it so, the passkey and one that no window has', async () => {
    const p = await owned(['branch:main']), { log, owner, admin, passkey, yes } = p
    const second = createLogIdentity(), stranger = createLogIdentity()
    const twice: AuthorityAssertion = { relation: 'approval', approval: { origin: HOME, on: ['branch:main'], need: 2 } }
    expect(await log.say(owner, twice)).toBe('ok')
    const none: AuthorityAssertion = { relation: 'approval', approval: null }
    // One of them, the same one twice, somebody else's device whatever it may do here, and the two the other way round
    for (const one of [yes, alsoApproved(yes, signsAlso(passkey)), alsoApproved(yes, signsAlso(admin)), alsoApproved(yes, signsAlso(stranger)), alsoApproved(approvedBy(owner, HOME), signsAlso(passkey))]) {
      for (const change of [release(2), none]) expect(await log.say(one, change)).toBe('APPROVAL_REQUIRED')
    }
    expect(await log.say(alsoApproved(yes, signsAlso(owner)), release(2))).toBe('ok')

    // A second passkey instead: as good as the first once a step named it, and not because somebody enrolled it
    expect(await log.say(owner, ...admitKeyringAs(second.id, 'owner', 'approval', false))).toBe('ok')
    expect(await log.say(alsoApproved(yes, signsAlso(second)), release(3))).toBe('APPROVAL_REQUIRED')
    const both = new Log(owner, { proofs: { [passkey.id]: 'passkey', [second.id]: 'passkey' } })
    for (const key of [passkey, second]) expect(await both.say(owner, ...admitKeyringAs(key.id, 'owner', 'approval', false))).toBe('ok')
    expect(await both.say(owner, twice)).toBe('ok')
    expect(await both.say(yes, release(3))).toBe('APPROVAL_REQUIRED')
    expect(await both.say(alsoApproved(approvedBy(second, HOME), signsAlso(passkey)), release(3))).toBe('ok')
    // Back to one takes both once more
    expect(await both.say(yes, p.rule)).toBe('APPROVAL_REQUIRED')
    expect(await both.say(alsoApproved(yes, signsAlso(second)), p.rule)).toBe('ok')
    expect(await both.say(yes, release(4))).toBe('ok')
  })

  /** A group of three that has the log, each with every right in it, and the passkey of one of them. */
  const shared = async () => {
    const [ann, ben, cem, passkey, other] = keys(5) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const log = new Log(ann, { devices: [ann.id, ben.id, cem.id], need: 3 })
    for (const [who, account] of [[ben, 'ben'], [cem, 'cem']] as const) expect(await log.say(ann, ...admitAs(who.publicKeyHex, null, account), { relation: 'grant', subject: `acct:${account}`, role: 'owner', target: PAGE })).toBe('ok')
    for (const key of [passkey, other]) expect(await log.say(ann, ...admitKeyringAs(key.id, 'owner', 'approval', false))).toBe('ok')
    expect(await log.say(ann, { relation: 'bind', topics: ['source'], ...program('one') })).toBe('ok')
    let nonce = 0
    const propose = (...assertions: AuthorityAssertion[]): AuthorityAssertion => ({ relation: 'propose', nonce: (++nonce).toString(16).padStart(32, '0'), expiresAtMs: log.time + 100_000, assertions })
    const agree = (): AuthorityAssertion => ({ relation: 'voice', proposalId: [...log.regs.proposals.keys()].at(-1)!, says: 'yes' })
    /** All three agree. */
    const together = async (...assertions: AuthorityAssertion[]): Promise<string[]> => [await log.say(ann, propose(...assertions)), await log.say(ben, agree()), await log.say(cem, agree())]
    const rule = (by: LogPrincipalIdentity): AuthorityAssertion => ({ relation: 'approval', approval: { origin: HOME, on: ['topic:source'], by: [by.id] } })
    const rebind = (text: string): AuthorityAssertion => ({ relation: 'rebind', topics: ['source'], ...program(text), from: { programHash: log.regs.bindingOf('source')!.programHash, revision: log.regs.bindingOf('source')!.revision ?? 0 } })
    return { log, ann, ben, cem, passkey, other, propose, agree, together, rule, rebind }
  }
  const bySigners: AuthorityAssertion = { relation: 'quorum', quorum: { gated: ['govern'], approvers: 'signers' } }
  const byOne: AuthorityAssertion = { relation: 'quorum', quorum: { gated: ['govern'], need: 1, approvers: 'holders:govern' } }
  const ALL = ['ok', 'ok', 'ok']

  it('a group says whose approval counts, and whoever agrees last adds nothing of their own', async () => {
    const { log, ann, ben, cem, passkey, propose, agree, together, rule, rebind } = await shared(), yes = approvedBy(passkey, HOME)
    expect(await log.say(ann, bySigners)).toBe('ok')
    expect(await log.say(ann, propose(rule(passkey)))).toBe('ok')
    expect(await log.say(ben, agree())).toBe('ok')
    expect(log.regs.approval).toBeNull()
    expect(await log.say(cem, agree())).toBe('ok')
    expect(log.regs.approval).toMatchObject({ by: [passkey.id] })

    expect(await log.say(ann, rebind('two'))).toBe('APPROVAL_REQUIRED')
    expect(await log.say(yes, rebind('two'))).toBe('ok')
    expect(await log.say(ann, propose({ relation: 'default_role', role: 'reader' }))).toBe('ok')
    expect(await log.say(ben, agree())).toBe('ok')
    expect(await log.say(cem, agree(), rebind('three'))).toBe('AUTHORITY_MALFORMED')
    expect(await log.say(cem, agree())).toBe('ok')
    expect(await together(rebind('three'))).toEqual(ALL)
    expect(log.regs.bindingOf('source')?.module).toBe(program('three').module)
  })

  it('a group puts another approver in the place of one who is gone, by its own proposal', async () => {
    const { log, ann, passkey, other, together, rule, rebind } = await shared()
    expect(await log.say(ann, bySigners)).toBe('ok')
    expect(await together(rule(passkey))).toEqual(ALL)
    expect(await log.say(ann, { relation: 'revoke_device', principalHex: passkey.id })).toBe('ok')
    expect(await log.say(approvedBy(passkey, HOME), rebind('two'))).not.toBe('ok')
    expect(await log.say(ann, rule(other))).toBe('AUTHORITY_QUORUM_REQUIRED')
    expect(await together(rule(other))).toEqual(ALL)
    expect(await log.say(approvedBy(other, HOME), rebind('two'))).toBe('ok')
    expect(await together({ relation: 'approval', approval: null })).toEqual(ALL)
    expect(log.regs.approval).toBeNull()
  })

  it('one of a group can neither name themselves, nor set a quorum of one and be the group with it', async () => {
    const first = await shared()
    expect(await first.log.say(first.ann, first.rule(first.ann))).toBe('AUTHORITY_UNAUTHORIZED')
    expect(await first.log.say(first.ann, byOne)).toBe('ok')
    expect(await first.log.say(first.ann, first.propose(first.rule(first.ann)))).toBe('AUTHORITY_UNAUTHORIZED')
    expect(first.log.regs.approval).toBeNull()

    // Also where the group itself let one of them govern alone
    const { log, ann, passkey, propose, together, rule, rebind } = await shared()
    expect(await log.say(ann, bySigners)).toBe('ok')
    expect(await together(rule(passkey), byOne)).toEqual(ALL)
    for (const change of [rule(ann), { relation: 'approval', approval: null } as const, rebind('two')]) expect(await log.say(ann, propose(change))).toBe('APPROVAL_REQUIRED')
    expect(log.regs.approval).toMatchObject({ by: [passkey.id] })
  })

  it('nobody approves whom only a sign-in service let in', () => {
    const [owner, ben, phone, laptop] = keys(4) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = page({ creator: owner.id, signers: genesisSigners(owner.publicKeyHex, undefined, { devices: [owner.id, ben.id], need: 2 }) })
    p.ok(owner, [...admitAs(ben.publicKeyHex, null, 'ben'), grant('acct:ben', 'owner'), grant('acct:dora', 'owner')])
    for (const d of [phone, laptop]) expect(p.join(d, 'dora').ok).toBe(true)
    p.ok(owner, [bySigners])
    const setRule = (...by: LogPrincipalIdentity[]) => {
      p.ok(owner, [{ relation: 'propose', nonce: by.length.toString(16).padStart(32, '0'), expiresAtMs: p.now() + 10_000_000, assertions: [{ relation: 'approval', approval: { origin: HOME, on: ['topic:source'], by: by.map(k => k.id).sort() } }] }])
      const res = p.submit(ben, [{ relation: 'voice', proposalId: [...p.regs().proposals.keys()].at(-1)!, says: 'yes' }])
      return res.ok ? 'ok' : res.code
    }
    expect(setRule(phone)).toBe('APPROVAL_NOBODY')
    // One of the owners confirms one of the two devices
    p.ok(owner, admitAs(phone.publicKeyHex, null, 'dora'))
    expect(setRule(phone, laptop)).toBe('ok')
    const counts = (by: LogPrincipalIdentity) => approvedHere(p.regs(), { id: id(1), by: by.id, says: [], along: [], shown: [], approved: true, askedFrom: HOME })
    expect([phone, laptop].map(counts)).toEqual([true, false])
  })

  it('a group counts by people, so its rule names no number of keys', async () => {
    const { log, together, passkey } = await shared()
    expect(await log.say(log.owner, bySigners)).toBe('ok')
    expect((await together({ relation: 'approval', approval: { origin: HOME, on: ['topic:source'], by: [passkey.id], need: 2 } })).at(-1)).toBe('AUTHORITY_MALFORMED')
  })

  it('an owner\'s quorum of one stands for no approval', async () => {
    const p = await owned(['topic:source'])
    expect(await p.log.say(p.owner, p.rule)).toBe('ok')
    expect(await p.log.say(p.owner, byOne)).toBe('ok')
    expect(await p.log.say(p.owner, { relation: 'propose', nonce: '1'.repeat(32), expiresAtMs: T0 + 100_000, assertions: [{ relation: 'approval', approval: null }] })).toBe('APPROVAL_REQUIRED')
    expect(p.log.regs.approval).not.toBeNull()
  })

  it('nor does one of two, whatever they change by a proposal that says nothing of it itself', async () => {
    const p = await owned(['topic:source']), { log, owner, admin } = p
    for (const change of [goesBy(7), goesBy(9, 'other'), p.rule]) expect(await log.say(owner, change)).toBe('ok')
    expect(await log.say(p.yes, follow(p, 'desk'))).toBe('ok')
    const changes = [goesBy(8), goesBy(7), { relation: 'source', name: 'desk', rule: null }, follow(p, 'other'), { relation: 'approval', approval: null }] as const satisfies readonly AuthorityAssertion[]
    let nonce = 0
    const propose = (change: AuthorityAssertion): AuthorityAssertion => ({ relation: 'propose', nonce: (++nonce).toString(16).padStart(32, '0'), expiresAtMs: log.time + 100_000, assertions: [change] })
    expect(await log.say(owner, byOne)).toBe('ok')
    // The proposal carries it out by itself
    for (const change of changes) expect(await log.say(owner, propose(change))).toBe('APPROVAL_REQUIRED')
    expect(await log.say(owner, propose({ relation: 'quorum', quorum: { gated: ['govern'], need: 2, approvers: 'holders:govern' } }))).toBe('ok')
    // The second one does
    const before = log.regs.sources.get('desk')
    for (const change of changes) {
      expect(await log.say(owner, propose(change))).toBe('ok')
      expect(await log.say(admin, { relation: 'voice', proposalId: [...log.regs.proposals.keys()].at(-1)!, says: 'yes' })).toBe('APPROVAL_REQUIRED')
    }
    expect([log.regs.sources.get('desk'), log.regs.bindingOf('source')?.follows?.source, log.regs.approval === null]).toEqual([before, 'desk', false])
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
  const params = { logId: id(1), creator: owner.id, now: () => T0, assertions: [{ relation: 'default_role', role: 'reader' }] as const }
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

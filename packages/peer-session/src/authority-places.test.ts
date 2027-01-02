/** Rules that stand at places (docs/POWERS.md §2.3, §3): what a subtree decides about itself and what it can't reach, and what holds at a place because it was said there or above it. */
import { ACCOUNTS, PAGE, rowIdOf, type Held, type Place, type Rule } from '@chronolog/authority'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { rulesAt } from './authority-acts.js'
import { admitAs, agent, agentOf, expectReplay, grant, loan, page, pid, powerId, rekey, START, wholeCheck, type Page } from './authority-page.fixture.js'
import { registerRowChanges, registersFromRows } from './authority-index.js'
import { readStatement } from './authority-relations.js'
import { isBindSealed } from './authority-rights.js'
import { lawCommit, lawId, signLawClaim, signLawRefutation, type Law } from './laws.js'
import { AuthorityRegisters, lawCommitsAt, lawPolicyAt, lawShownAt, proposalIdOf } from './authority-registers.js'
import { historyRetentionOf, signsAs } from './authority-asked.js'
import { registryAt } from './authority-names.js'
import type { AuthorityAssertion, AuthorityGenesis } from './authority-statements.js'
import { agree, approvedFirst, ruleStatement } from './log-session-rules.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { programRef } from './program-bodies.js'
import { placeOf } from '@chronolog/protocol'

const DAY = 86_400_000, GAMES = 'topic:games'
const rule = (at: Place, may: readonly Held[], ways: Rule['ways'], more: { readonly fixed?: true; readonly instead?: string } = {}): AuthorityAssertion => ruleStatement({ at, may, ways, ...more })
/** Ben and Cem together, as a group that stands where the rule does or above it. */
const both = agree({ of: 'grp:both', need: 2 })
const pair = (at: Place): AuthorityAssertion[] => ['acct:ben', 'acct:cem'].map(who => ({ relation: 'group_member', at, group: 'grp:both', member: who }))
const keeps = (at: Place, days: number): AuthorityAssertion => ({ relation: 'history_retention', at, retention: { keep: 'auto', minAgeMs: days * DAY } })
const digest = (of: string): string => bytesToHex(sha256Sync(utf8(of)))

const program = (text: string) => ({ module: programRef(utf8(text)), exportName: 'default', imports: {}, builtins: {}, initialState: null })
/** A page that may bind such a program: a binding names an interpreter that its topic allows. */
const NONE = { verifier: 'none', policy: 'none' } as const, RUNS: Partial<AuthorityGenesis> = { settings: { authority: { order: NONE }, '/': { order: NONE, allows: ['quickjs'] } } }

/** Ben and Cem own `games`, are a group there, and have nothing above it. */
function world(more: Partial<AuthorityGenesis> = {}) {
  const p = page(more), [ben, cem] = [createLogIdentity(), createLogIdentity()]
  p.ok(p.owner, [...admitAs(ben.id, null, 'ben'), ...admitAs(cem.id, null, 'cem'), grant('acct:ben', 'owner', GAMES), grant('acct:cem', 'owner', GAMES), ...pair('games')])
  let n = 0
  const propose = (who: LogPrincipalIdentity, ...assertions: AuthorityAssertion[]) => {
    const nonce = (++n).toString(16).padStart(32, '0')
    return { res: p.submit(who, [{ relation: 'propose', nonce, expiresAtMs: p.now() + DAY, assertions }]), id: proposalIdOf(p.genesis.logId, nonce, assertions) }
  }
  const voice = (who: LogPrincipalIdentity, proposalId: string) => p.submit(who, [{ relation: 'voice', proposalId, says: 'yes' }])
  const at = (place: Place) => rulesAt(p.regs(), place)
  return { ...p, p, ben, cem, propose, voice, at }
}
const refused = (code: string) => ({ ok: false, code })
function expectSameFromStore(p: Pick<Page, 'regs'>): void {
  const bytes = (regs: AuthorityRegisters) => encodeKernelCbor(regs.toRecord())
  for (const back of [AuthorityRegisters.fromRecord(p.regs().toRecord()), registersFromRows(registerRowChanges(null, p.regs()))]) {
    expect(bytes(back)).toEqual(bytes(p.regs()))
    expect([...back.ruleAt]).toEqual([...p.regs().ruleAt])
  }
}

describe('a place that governs itself', () => {
  it('decides what is done there, and nothing that is done above it or beside it', () => {
    const w = world()
    w.ok(w.owner, [rule('games', ['govern'], [both])])
    const id = w.at('games')[0]!.id
    for (const who of [w.owner, w.ben, w.cem]) expect(w.submit(who, [keeps('games', 5)])).toMatchObject({ ...refused('AUTHORITY_RULE_ASKS'), rules: [id] })
    const own = w.propose(w.ben, keeps('games/7', 5))
    expect(own.res.ok).toBe(true)
    expect(w.voice(w.cem, own.id).ok).toBe(true)
    expect([historyRetentionOf(w.regs(), 'games/7').minAgeMs, w.regs().proposals.size]).toEqual([5 * DAY, 0])
    for (const place of ['/', 'shop', '*']) {
      expect(w.propose(w.ben, keeps(place, 5)).res).toMatchObject(refused('AUTHORITY_UNAUTHORIZED'))
      // Nor beside something that is theirs to decide
      expect(w.propose(w.ben, keeps('games', 5), keeps(place, 5)).res).toMatchObject(refused('AUTHORITY_UNAUTHORIZED'))
    }
    expect(w.propose(w.ben, grant('acct:ben', 'owner')).res).toMatchObject(refused('AUTHORITY_UNAUTHORIZED'))
    expectReplay(w.p)
  })

  it('has a rule that leaves nothing to those above only from them, and whoever governs above ends any other', () => {
    const w = world(), open = rule('games', ['govern'], ['above', both])
    expect(w.submit(w.ben, [rule('games', ['govern'], [both])])).toMatchObject(refused('AUTHORITY_RULE_ABOVE'))
    expect(w.submit(w.ben, [open]).ok).toBe(true)
    expect(w.submit(w.ben, [{ relation: 'end', id: w.at('games')[0]!.id }])).toMatchObject(refused('AUTHORITY_RULE_ASKS'))
    expect(w.submit(w.owner, [keeps('games', 2)]).ok).toBe(true)
    expect(w.submit(w.owner, [{ relation: 'end', id: w.at('games')[0]!.id }]).ok).toBe(true)
    expect([w.regs().rules.size, w.regs().ruleAt.size]).toEqual([0, 0])
  })

  it('goes by the rules before the entry: no entry gets out of one by another that it writes', () => {
    const w = world()
    w.ok(w.owner, [rule('games', ['govern'], [both])])
    const old = w.at('games')[0]!.id
    for (const says of [[rule('games', ['govern'], ['here', 'above'], { instead: old }), keeps('games', 1)], [{ relation: 'end' as const, id: old }, keeps('games', 1)], [rule('games/7', ['govern'], ['here', 'above']), keeps('games/7', 1)]])
      expect(w.submit(w.ben, says)).toMatchObject({ ...refused('AUTHORITY_RULE_ASKS'), rules: [old] })
  })

  it('names the rules that it decided on by the proposal, and by whose power they stand', () => {
    const w = world()
    w.ok(w.owner, [rule('games', ['govern'], [both])])
    const old = w.at('games')[0]!.id, asked = w.propose(w.ben, keeps('games', 3), rule('games', ['moderate'], ['above', both]))
    expect(w.voice(w.cem, asked.id).ok).toBe(true)
    // To write a rule is decided by the old one, and is nobody's power. That its voters have `moderate` from now on is ben's to give: the old rule says nothing of it
    expect(w.at('games').find(r => r.id !== old)).toMatchObject({ id: rowIdOf(asked.id, 1), made: { key: w.ben.id, by: [powerId(w.regs(), 'acct:ben', 'owner', GAMES)] }, may: ['moderate'] })
    expectSameFromStore(w)
    expectReplay(w.p)
  })
})

it('what some lines of somebody are good for is asked of those, whatever another line of theirs meets', () => {
  const w = world(RUNS), law = 'c'.repeat(64), key = createLogIdentity(), bot = agentOf(key), binds = (topic: string, more: object = {}): AuthorityAssertion => ({ relation: 'bind', topics: [topic], ...program('one'), ...more })
  // Ben binds anything under a law, and has all there is in `games`, where those from above decide or both who own it
  w.ok(w.owner, [{ relation: 'power', who: 'acct:ben', may: ['bind'], at: '/', laws: [law] }, rule('games', ['bind'], ['above', both])])
  w.ok(w.ben, [agent(bot, 'ben'), rekey(bot, 'ben', key), loan(`acct:${bot}`, ['bind'])])
  const [asked] = w.at('games')
  // The one from above meets the rule and has the law; the other one has no law, and takes Cem
  for (const who of [w.ben, key]) {
    expect(w.submit(who, [binds('games/x')])).toMatchObject({ ...refused('AUTHORITY_RULE_ASKS'), rules: [asked!.id] })
    expect(w.submit(who, [binds('games/x', { laws: [law] })])).toMatchObject(refused('AUTHORITY_LAW_NOT_SHOWN'))
    expect(w.submit(who, [binds('shop')])).toMatchObject(refused('AUTHORITY_LAWS_DROPPED'))
  }
  const { res, id } = w.propose(w.ben, binds('games/x'))
  expect([res.ok, w.voice(w.cem, id).ok, w.regs().bindingOf('games/x')?.made.by]).toEqual([true, true, [powerId(w.regs(), 'acct:ben', 'owner', GAMES)]])
  expectReplay(w.p)
})

describe('a name that stands for many topics', () => {
  /** The owner binds all of `names`, each alone. */
  const bound = (...names: string[]) => {
    const w = page(RUNS)
    for (const name of names) w.ok(w.owner, [{ relation: 'bind', topics: [name], ...program('one') }])
    const rebind = (name: string) => {
      const { programHash, revision } = w.regs().bindingOf(name)!
      return w.submit(w.owner, [{ relation: 'rebind', topics: [name], ...program('two'), from: { programHash, revision } }])
    }
    return { ...w, rebind }
  }

  it('gets no other program where that of one of these topics is sealed', () => {
    const w = bound('account/*', 'shop')
    w.ok(w.owner, [rule('account/7', ['rebind'], [])])
    expect(['account/*', 'shop'].map(name => isBindSealed(w.state(), name))).toEqual([true, false])
    expect(w.rebind('account/*')).toMatchObject(refused('AUTHORITY_SEALED'))
    expect(w.rebind('shop').ok).toBe(true)
    w.ok(w.owner, [{ relation: 'end', id: rulesAt(w.regs(), 'account/7')[0]!.id }])
    expect(w.rebind('account/*').ok).toBe(true)
  })

  it('is bound for the first time only if the rules at each of these topics let it', () => {
    const w = bound()
    w.ok(w.owner, [rule('account/7', ['bind'], [])])
    expect(w.submit(w.owner, [{ relation: 'bind', topics: ['account/*'], ...program('one') }])).toMatchObject(refused('AUTHORITY_SEALED'))
  })

  it('goes by every place above one of them too, and by none that is above others', () => {
    for (const [at, holds] of [['totals', true], ['totals/*', true], ['totals/7', true], ['totals/7/*', true], ['totals/7/eur', true], ['totals/7/eur/x', false], ['total/7', false]] as const) {
      const w = bound('totals/*/*')
      w.ok(w.owner, [rule(at, ['rebind'], [])])
      expect([at, w.rebind('totals/*/*').ok]).toEqual([at, !holds])
    }
  })

  it('leaves out a topic that has a program of its own', () => {
    const w = bound('account/7', 'account/*')
    w.ok(w.owner, [rule('account/7', ['rebind'], [])])
    expect([w.rebind('account/7'), w.rebind('account/*').ok]).toMatchObject([refused('AUTHORITY_SEALED'), true])
  })

  it('takes the word of whoever decides about one of them', () => {
    const w = bound('account/*')
    w.ok(w.owner, [...admitAs(createLogIdentity().id, null, 'ben'), ...admitAs(createLogIdentity().id, null, 'cem'), ...pair('account/7'), rule('account/7', ['bind'], [both])])
    expect(w.rebind('account/*')).toMatchObject({ ...refused('AUTHORITY_RULE_ASKS'), rules: [rulesAt(w.regs(), 'account/7')[0]!.id] })
  })
})

describe('a rule', () => {
  it('stands at no name with more than one `*`: it would hold nothing back there', () => {
    const w = world(RUNS)
    expect(() => rule('money/*/*', ['rebind'], [])).toThrow('RULE_INVALID')
    expect(readStatement('rule', { at: 'money/*/*', may: ['rebind'], ways: [] })).toBeNull()
    expect(readStatement('grant', { subject: 'acct:ben', role: 'owner', target: 'topic:money/*/*' })).toBeNull()
    // At the first one it holds for all that the name stands for
    w.ok(w.owner, [{ relation: 'bind', topics: ['money/*/*'], ...program('one') }, rule('money/*', ['rebind'], [])])
    expect(isBindSealed(w.state(), 'money/*/*')).toBe(true)
    expect([placeOf('money/*/*', undefined), placeOf('money/*', undefined)]).toEqual(['topic:money/*', 'topic:money/*'])
  })

  it('can be in the genesis, and holds from the first entry on', () => {
    const w = page({ rules: [{ at: '/', may: ['laws'], ways: [] }, { at: 'games', may: ['retention'], ways: [] }] })
    expect([...w.regs().rules.values()].map(({ id, at, made }) => [id, at, made.by, made.key])).toEqual([[rowIdOf(w.genesis.logId, 0), '/', [], w.owner.id], [rowIdOf(w.genesis.logId, 1), 'games', [], w.owner.id]])
    expect(w.submit(w.owner, [{ relation: 'law_policy', at: 'games', policy: null }])).toMatchObject(refused('AUTHORITY_SEALED'))
    expect([w.submit(w.owner, [keeps('games/7', 2)]), w.submit(w.owner, [keeps('/', 2)]).ok]).toMatchObject([refused('AUTHORITY_SEALED'), true])
  })

  it('is ended and replaced by its id, and a place has sixteen at most', () => {
    const w = world(), nobody = digest('no rule')
    // (what `end` names may be a power or an invitation as well)
    expect(w.submit(w.owner, [{ relation: 'end', id: nobody }])).toMatchObject(refused('AUTHORITY_ROW_UNKNOWN'))
    expect(w.submit(w.owner, [rule('games', ['moderate'], ['here'], { instead: nobody })])).toMatchObject(refused('AUTHORITY_RULE_UNKNOWN'))
    const one = rule('games', ['moderate'], ['here', 'above'])
    w.ok(w.owner, Array.from({ length: 16 }, () => one))
    expect(w.submit(w.owner, [one])).toMatchObject(refused('AUTHORITY_MALFORMED'))
    // One in the place of another is no more than there were
    expect(w.submit(w.owner, [rule('games', ['moderate'], ['here', 'above'], { instead: w.at('games')[0]!.id })]).ok).toBe(true)
    expect(w.at('games')).toHaveLength(16)
    expect(w.submit(w.owner, [rule('shop', ['moderate'], ['here', 'above'])]).ok).toBe(true)
  })

  it('that is fixed or has no way ends by who governs above it, and at `/` by nobody', () => {
    const w = world()
    w.ok(w.owner, [rule('games', ['moderate'], ['here', 'above'], { fixed: true }), rule('/', ['hosts'], [])])
    const [fixed] = w.at('games'), [sealed] = w.at('/')
    expect(w.submit(w.ben, [{ relation: 'end', id: fixed!.id }])).toMatchObject(refused('AUTHORITY_SEALED'))
    expect(w.submit(w.owner, [{ relation: 'end', id: fixed!.id }]).ok).toBe(true)
    expect(w.submit(w.owner, [{ relation: 'end', id: sealed!.id }])).toMatchObject(refused('AUTHORITY_SEALED'))
  })

  it('that one voice is enough for is met by whoever has that voice, without a proposal, and no other', () => {
    const w = world()
    w.ok(w.owner, [rule('games', ['govern'], [agree({ of: 'acct:ben', need: 1 })])])
    expect(w.submit(w.cem, [keeps('games', 1)])).toMatchObject(refused('AUTHORITY_RULE_ASKS'))
    expect(w.submit(w.ben, [keeps('games', 1)]).ok).toBe(true)
    // Where there is time to object it is proposed like anything else. That this is so from now on takes the one voice, too
    expect(w.submit(w.ben, [rule('games', ['govern'], ['above', agree({ of: 'acct:ben', need: 1, waitMs: DAY })], { instead: w.at('games')[0]!.id })]).ok).toBe(true)
    expect(w.submit(w.ben, [keeps('games', 2)])).toMatchObject(refused('AUTHORITY_RULE_ASKS'))
    expectReplay(w.p)
  })
})

describe('a rule about coming in', () => {
  it('is met by somebody with `admit`, and with it goes whoever waited', () => {
    const w = world({ powers: [{ who: ACCOUNTS, may: ['role:writer'], at: '/' }] }), [fay, gus] = [createLogIdentity(), createLogIdentity()]
    w.ok(w.owner, [ruleStatement(approvedFirst('unnamed'))])
    expect([w.join(fay, 'fay').ok, w.join(gus, 'gus').ok, w.regs().joinRequests.size]).toEqual([true, true, 2])
    expect(w.submit(w.ben, [{ relation: 'answer_join', key: fay.id, yes: true }]).ok).toBe(false)
    expect(w.submit(w.owner, [{ relation: 'answer_join', key: fay.id, yes: true }]).ok).toBe(true)
    expect([w.regs().devices.has(fay.id), w.regs().joinRequests.size]).toEqual([true, 1])
    // Another rule in its place still has them wait
    w.ok(w.owner, [ruleStatement({ ...approvedFirst('every'), instead: w.at('/')[0]!.id })])
    expect(w.regs().joinRequests.size).toBe(1)
    w.ok(w.owner, [{ relation: 'end', id: w.at('/')[0]!.id }])
    expect(w.regs().joinRequests.size).toBe(0)
    expect([w.join(gus, 'gus').ok, w.regs().devices.has(gus.id)]).toEqual([true, true])
  })
})

describe('what is said at a place', () => {
  it('holds there and below: how much history is kept, and who signs', () => {
    const w = world()
    w.ok(w.owner, [keeps('/', 9)])
    expect(w.submit(w.ben, [keeps('games', 4)]).ok).toBe(true)
    expect(w.submit(w.ben, [keeps('/', 4)])).toMatchObject(refused('AUTHORITY_UNAUTHORIZED'))
    expect(['/', 'games', 'games/7', 'shop'].map(at => historyRetentionOf(w.regs(), at).minAgeMs / DAY)).toEqual([9, 4, 4, 9])
    expect([GAMES, 'topic:games/7', 'topic:shop', PAGE].map(target => signsAs(w.genesis, w.regs(), w.ben.publicKeyHex, ['govern'], target))).toEqual([true, true, false, false])
    expect(w.submit(w.ben, [{ relation: 'history_retention', at: 'games', retention: null }]).ok).toBe(true)
    expect(historyRetentionOf(w.regs(), 'games').minAgeMs).toBe(9 * DAY)
    expectSameFromStore(w)
  })

  it('a name means another program below the place that says so, and a rule can keep one name or all', () => {
    const w = world(), entry = (at: Place, name: string, n: string): AuthorityAssertion => ({ relation: 'registry_entry', at, registry: 'interpreter', name, ref: `cas:sha256-${n.repeat(64)}`, profile: 'p' })
    w.ok(w.owner, [entry('/', 'own-js', '1')])
    expect(w.submit(w.ben, [entry('games', 'own-js', '2')]).ok).toBe(true)
    const means = (at: Place) => registryAt(w.regs(), 'own-js', w.now() + 2, at)?.ref.at(-1)
    expect([means('/'), means('shop'), means('games'), means('games/7')]).toEqual(['1', '1', '2', '2'])
    // Before it was said it was what it was above
    expect(registryAt(w.regs(), 'own-js', START, 'games')).toBeUndefined()
    expect(w.submit(w.ben, [{ ...entry('games', 'own-js', '3'), registry: 'proof' } as AuthorityAssertion])).toMatchObject(refused('AUTHORITY_MALFORMED'))
    w.ok(w.owner, [rule('games', ['registry:own-js'], [])])
    expect([w.submit(w.ben, [entry('games/7', 'own-js', '4')]), w.submit(w.ben, [entry('games', 'other-js', '4')]).ok]).toMatchObject([refused('AUTHORITY_SEALED'), true])
    expectSameFromStore(w)
    expectReplay(w.p)
  })

  it('a law is shown by those whom the place trusts, for what is there and below, and a conviction from above reaches it', () => {
    const w = world(), [near, far] = [createLogIdentity(), createLogIdentity()], [program, law, proof, marks] = ['program', 'law', 'proof', 'marks'].map(digest) as [string, string, string, string]
    const trusts = (at: Place, who: LogPrincipalIdentity): AuthorityAssertion => ({ relation: 'law_policy', at, policy: { liars: 0, checkers: pid(who) } })
    w.ok(w.owner, [...admitAs(near.id, 'reader', 'near'), ...admitAs(far.id, 'reader', 'far')])
    expect(w.submit(w.ben, [trusts('games', near)]).ok).toBe(true)
    expect(['/', 'games/7', 'shop'].map(at => lawPolicyAt(w.regs(), at)?.checkers)).toEqual([undefined, pid(near), undefined])
    const shows = (who: LogPrincipalIdentity, at: Place): AuthorityAssertion => ({ relation: 'law_show', at, program, law, by: 'claims', from: proof, marks, claims: [signLawClaim(w.genesis.logId, who, { law, program, proof, marks })] })
    const commits = (who: LogPrincipalIdentity, at: Place): AuthorityAssertion => ({ relation: 'law_commit', at, program, law, commitment: lawCommit(law, program, proof, who.id, marks) })
    const shown = () => ['/', 'games', 'games/7', 'shop'].map(at => lawShownAt(w.regs(), program, law, at))
    expect(w.submit(far, [commits(far, 'games')])).toMatchObject(refused('AUTHORITY_LAW_NOT_CHECKER'))
    for (const at of ['/', 'shop']) expect([at, w.submit(near, [commits(near, at)])]).toMatchObject([at, refused('AUTHORITY_LAW_DISABLED')])
    w.ok(near, [commits(near, 'games')])
    w.ok(near, [shows(near, 'games')])
    expect(shown()).toEqual([false, true, true, false])
    // What the log's own checkers say holds everywhere
    w.ok(w.owner, [trusts('/', far)])
    const wrong = signLawRefutation(w.genesis.logId, [far], { law, program, proof, reason: 'no' }), convict: AuthorityAssertion = { relation: 'law_convict', at: '/', program, law, proof, reason: 'no', refuters: wrong.refuters, signatures: wrong.signatures }
    expectSameFromStore(w)
    w.ok(far, [convict])
    expect(shown()).toEqual([false, false, false, false])
    expectReplay(w.p)
  })

  it('a conviction by the checkers of a place says nothing above it', () => {
    const w = world(), [near, far] = [createLogIdentity(), createLogIdentity()], [program, law, proof, marks] = ['program', 'law', 'proof', 'marks'].map(digest) as [string, string, string, string]
    const trusts = (at: Place, who: LogPrincipalIdentity): AuthorityAssertion => ({ relation: 'law_policy', at, policy: { liars: 0, checkers: pid(who) } })
    w.ok(w.owner, [...admitAs(near.id, 'reader', 'near'), ...admitAs(far.id, 'reader', 'far'), trusts('/', far), trusts('games', near)])
    w.ok(far, [{ relation: 'law_commit', at: '/', program, law, commitment: lawCommit(law, program, proof, far.id, marks) }])
    w.ok(far, [{ relation: 'law_show', at: '/', program, law, by: 'claims', from: proof, marks, claims: [signLawClaim(w.genesis.logId, far, { law, program, proof, marks })] }])
    expect(lawShownAt(w.regs(), program, law, 'games')).toBe(true)
    const wrong = signLawRefutation(w.genesis.logId, [near], { law, program, proof, reason: 'no' })
    const convicts = (at: Place): AuthorityAssertion => ({ relation: 'law_convict', at, program, law, proof, reason: 'no', refuters: wrong.refuters, signatures: wrong.signatures })
    expect(w.submit(near, [convicts('games')])).toMatchObject(refused('AUTHORITY_LAW_NOT_SHOWN'))
    expect(w.submit(near, [convicts('/')])).toMatchObject(refused('AUTHORITY_LAW_NOT_CHECKER'))
    expect(lawShownAt(w.regs(), program, law, '/')).toBe(true)
  })

  it('what a checker commits to for one place counts at no other', () => {
    const w = world(), near = createLogIdentity(), [program, law, proof, marks] = ['program', 'law', 'proof', 'marks'].map(digest) as [string, string, string, string]
    const policy = { liars: 0, checkers: pid(near) }, said = { program, law }
    w.ok(w.owner, [...admitAs(near.id, 'reader', 'near'), { relation: 'law_policy', at: 'games', policy }, { relation: 'law_policy', at: 'shop', policy }])
    const commits = (at: Place): AuthorityAssertion => ({ relation: 'law_commit', at, ...said, commitment: lawCommit(law, program, proof, near.id, marks) })
    const shows = (at: Place): AuthorityAssertion => ({ relation: 'law_show', at, ...said, by: 'claims', from: proof, marks, claims: [signLawClaim(w.genesis.logId, near, { law, program, proof, marks })] })
    w.ok(near, [commits('games')])
    expect(w.submit(near, [commits('games')])).toMatchObject(refused('AUTHORITY_LAW_ALREADY_COMMITTED'))
    expect(w.submit(near, [shows('shop')])).toMatchObject(refused('AUTHORITY_LAW_UNCOMMITTED'))
    w.ok(near, [commits('shop')])
    expect(['/', 'games', 'shop'].map(at => lawCommitsAt(w.regs(), at).map(({ checker }) => checker))).toEqual([[], [near.id], [near.id]])
    w.ok(near, [shows('games')])
    expect(['/', 'games', 'shop'].map(at => lawShownAt(w.regs(), program, law, at))).toEqual([false, true, false])
    expectSameFromStore(w)
    expectReplay(w.p)
  })

  it('whoever may bind at a place shows a law by proof there, and nowhere else', () => {
    const p = page({}, { ...wholeCheck, lawProof: () => ({ ok: true, output: null }) }), ben = createLogIdentity(), lawSpec: Law = { checker: digest('checker'), asks: ['keeps(', ')'], shell: null, of: 'answer' }
    const program = digest('program'), law = lawId(lawSpec), shows = (at: Place): AuthorityAssertion => ({ relation: 'law_show', at, program, law, lawSpec, by: 'proof', from: digest('proof') })
    p.ok(p.owner, [...admitAs(ben.id, null, 'ben'), grant('acct:ben', 'owner', GAMES)])
    for (const at of ['/', 'shop']) expect([at, p.submit(ben, [shows(at)])]).toMatchObject([at, refused('AUTHORITY_UNAUTHORIZED')])
    p.ok(ben, [shows('games')])
    expect(['/', 'games', 'games/7', 'shop'].map(at => lawShownAt(p.regs(), program, law, at))).toEqual([false, true, true, false])
  })
})

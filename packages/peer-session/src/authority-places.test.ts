/** Rules that stand at places (docs/POWERS.md §2.3, §3): what a subtree decides about itself and what it can't reach, and what holds at a place because it was said there or above it. */
import { PAGE, rowIdOf, type Held, type Place, type Rule } from '@chronolog/authority'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { rulesAt } from './authority-acts.js'
import { expectReplay, grant, page, START, type Page } from './authority-page.fixture.js'
import { registerRowChanges, registersFromRows } from './authority-index.js'
import { lawCommit, signLawClaim, signLawRefutation } from './laws.js'
import { AuthorityRegisters, admitAs, historyRetentionOf, lawPolicyAt, lawShownAt, proposalIdOf, registryAt, signsAs, type AuthorityAssertion, type AuthorityGenesis } from './datalog-authority.js'
import { agree, approvedFirst, ruleStatement } from './log-session-rules.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'

const DAY = 86_400_000, GAMES = 'topic:games'
const rule = (at: Place, may: readonly Held[], ways: Rule['ways'], more: { readonly fixed?: true; readonly instead?: string } = {}): AuthorityAssertion => ruleStatement({ at, may, ways, ...more })
const both = agree({ of: ['acct:ben', 'acct:cem'], need: 2 })
const keeps = (at: Place, days: number): AuthorityAssertion => ({ relation: 'history_retention', at, retention: { keep: 'auto', minAgeMs: days * DAY } })
const digest = (of: string): string => bytesToHex(sha256Sync(utf8(of)))

/** Ben and Cem own `games` and have nothing above it. */
function world(more: Partial<AuthorityGenesis> = {}) {
  const p = page(more), [ben, cem] = [createLogIdentity(), createLogIdentity()]
  p.ok(p.owner, [...admitAs(ben.id, null, 'ben'), ...admitAs(cem.id, null, 'cem'), grant('acct:ben', 'owner', GAMES), grant('acct:cem', 'owner', GAMES)])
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

  it('names the rules that it decided on by the proposal, and by whose decision they stand', () => {
    const w = world()
    w.ok(w.owner, [rule('games', ['govern'], [both])])
    const old = w.at('games')[0]!.id, asked = w.propose(w.ben, keeps('games', 3), rule('games', ['moderate'], ['above', both]))
    expect(w.voice(w.cem, asked.id).ok).toBe(true)
    expect(w.at('games').find(r => r.id !== old)).toMatchObject({ id: rowIdOf(asked.id, 1), by: old, author: w.ben.id, may: ['moderate'] })
    expectSameFromStore(w)
    expectReplay(w.p)
  })
})

describe('a rule', () => {
  it('can be in the genesis, and holds from the first entry on', () => {
    const w = page({ rules: [{ at: '/', may: ['laws'], ways: [] }, { at: 'games', may: ['retention'], ways: [] }] })
    expect([...w.regs().rules.values()].map(({ id, at, by, author }) => [id, at, by, author])).toEqual([[rowIdOf(w.genesis.logId, 0), '/', null, w.owner.id], [rowIdOf(w.genesis.logId, 1), 'games', null, w.owner.id]])
    expect(w.submit(w.owner, [{ relation: 'law_policy', at: 'games', policy: null }])).toMatchObject(refused('AUTHORITY_SEALED'))
    expect([w.submit(w.owner, [keeps('games/7', 2)]), w.submit(w.owner, [keeps('/', 2)]).ok]).toMatchObject([refused('AUTHORITY_SEALED'), true])
  })

  it('is ended and replaced by its id, and a place has sixteen at most', () => {
    const w = world(), nobody = digest('no rule')
    for (const change of [{ relation: 'end', id: nobody } as const, rule('games', ['moderate'], ['here'], { instead: nobody })]) expect(w.submit(w.owner, [change])).toMatchObject(refused('AUTHORITY_RULE_UNKNOWN'))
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
    w.ok(w.owner, [rule('games', ['govern'], [agree({ of: ['acct:ben'], need: 1 })])])
    expect(w.submit(w.cem, [keeps('games', 1)])).toMatchObject(refused('AUTHORITY_RULE_ASKS'))
    expect(w.submit(w.ben, [keeps('games', 1)]).ok).toBe(true)
    // Where there is time to object it is proposed like anything else. That this is so from now on takes the one voice, too
    expect(w.submit(w.ben, [rule('games', ['govern'], ['above', agree({ of: ['acct:ben'], need: 1, waitMs: DAY })], { instead: w.at('games')[0]!.id })]).ok).toBe(true)
    expect(w.submit(w.ben, [keeps('games', 2)])).toMatchObject(refused('AUTHORITY_RULE_ASKS'))
    expectReplay(w.p)
  })
})

describe('a rule about coming in', () => {
  it('is met by somebody with `admit`, and with it goes whoever waited', () => {
    const w = world({ grants: [{ subject: '@signed-in', role: 'writer', target: PAGE }] }), [fay, gus] = [createLogIdentity(), createLogIdentity()]
    w.ok(w.owner, [ruleStatement(approvedFirst('unnamed'))])
    expect([w.join(fay, 'fay').ok, w.join(gus, 'gus').ok, w.regs().joinRequests.size]).toEqual([true, true, 2])
    expect(w.submit(w.ben, [{ relation: 'approve_join', principalHex: fay.id }]).ok).toBe(false)
    expect(w.submit(w.owner, [{ relation: 'approve_join', principalHex: fay.id }]).ok).toBe(true)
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
    expect([GAMES, 'topic:games/7', 'topic:shop', PAGE].map(target => signsAs(w.genesis, w.regs(), w.ben.publicKeyHex, ['owner'], target))).toEqual([true, true, false, false])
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
    const trusts = (at: Place, who: LogPrincipalIdentity): AuthorityAssertion => ({ relation: 'law_policy', at, policy: { liars: 0, checkers: [who.publicKeyHex] } })
    w.ok(w.owner, [...admitAs(near.id, 'reader', 'near'), ...admitAs(far.id, 'reader', 'far')])
    expect(w.submit(w.ben, [trusts('games', near)]).ok).toBe(true)
    expect(['/', 'games/7', 'shop'].map(at => lawPolicyAt(w.regs(), at)?.checkers)).toEqual([undefined, [near.publicKeyHex], undefined])
    const shows = (who: LogPrincipalIdentity): AuthorityAssertion => ({ relation: 'law_show', program, law, by: 'claims', from: proof, marks, claims: [signLawClaim(w.genesis.logId, who, { law, program, proof, marks })] })
    const commits = (who: LogPrincipalIdentity): AuthorityAssertion => ({ relation: 'law_commit', program, law, commitment: lawCommit(law, program, proof, who.id, marks) })
    const shown = () => ['/', 'games', 'games/7', 'shop'].map(at => lawShownAt(w.regs(), program, law, at))
    expect(w.submit(far, [commits(far)])).toMatchObject(refused('AUTHORITY_LAW_NOT_CHECKER'))
    w.ok(near, [commits(near)])
    w.ok(near, [shows(near)])
    expect(shown()).toEqual([false, true, true, false])
    // What the log's own checkers say holds everywhere
    w.ok(w.owner, [trusts('/', far)])
    const wrong = signLawRefutation(w.genesis.logId, [far], { law, program, proof, reason: 'no' }), convict: AuthorityAssertion = { relation: 'law_convict', program, law, proof, reason: 'no', refuters: wrong.refuters, signatures: wrong.signatures }
    expectSameFromStore(w)
    w.ok(far, [convict])
    expect(shown()).toEqual([false, false, false, false])
    expectReplay(w.p)
  })

  it('a conviction by the checkers of a place says nothing above it', () => {
    const w = world(), [near, far] = [createLogIdentity(), createLogIdentity()], [program, law, proof, marks] = ['program', 'law', 'proof', 'marks'].map(digest) as [string, string, string, string]
    const trusts = (at: Place, who: LogPrincipalIdentity): AuthorityAssertion => ({ relation: 'law_policy', at, policy: { liars: 0, checkers: [who.publicKeyHex] } })
    w.ok(w.owner, [...admitAs(near.id, 'reader', 'near'), ...admitAs(far.id, 'reader', 'far'), trusts('/', far), trusts('games', near)])
    w.ok(far, [{ relation: 'law_commit', program, law, commitment: lawCommit(law, program, proof, far.id, marks) }])
    w.ok(far, [{ relation: 'law_show', program, law, by: 'claims', from: proof, marks, claims: [signLawClaim(w.genesis.logId, far, { law, program, proof, marks })] }])
    expect(lawShownAt(w.regs(), program, law, 'games')).toBe(true)
    const wrong = signLawRefutation(w.genesis.logId, [near], { law, program, proof, reason: 'no' })
    expect(w.submit(near, [{ relation: 'law_convict', program, law, proof, reason: 'no', refuters: wrong.refuters, signatures: wrong.signatures }])).toMatchObject(refused('AUTHORITY_LAW_NOT_SHOWN'))
    expect(lawShownAt(w.regs(), program, law, '/')).toBe(true)
  })
})

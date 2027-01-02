/** Who counts where enough have to agree: what the rights module answers, by the names of a log, and which rules it lets nobody write since nobody could meet them. */
import { describe, expect, it } from 'vitest'
import { ACCOUNTS, agreesOf, MEMBERS, type Enough, type RuleRow } from '@chronolog/authority'
import { bytesToHex } from '@chronolog/canonical'
import { signMLDSA65Sync } from '@chronolog/crypto'
import { acceptMessage } from './authority-credentials.js'
import { admitAs, GOVERNORS, grant, HOUR, LOG, member, page, quorumRule } from './authority-page.fixture.js'
import { genesisSigners } from './authority-signers.js'
import { speaksFor, votersOf } from './authority-voters.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { agree, ruleStatement } from './log-session-rules.js'

const keys = (n: number): LogPrincipalIdentity[] => Array.from({ length: n }, createLogIdentity)

describe('who counts by a group', () => {
  it('is whoever was put into it, whatever anybody may', () => {
    const p = page(), [dan] = keys(1) as [LogPrincipalIdentity], REFEREES = 'grp:referees', leaves = (who: string): AuthorityAssertion => ({ relation: 'group_member', at: '/', group: REFEREES, member: who, remove: true })
    p.ok(p.owner, [...admitAs(dan.publicKeyHex, 'writer', 'dan'), member(REFEREES, 'acct:owner'), ruleStatement({ at: 'games', may: ['bind'], ways: ['above', agree({ of: REFEREES, need: 2 })] })])
    const voters = (): readonly string[] => {
      const rule = [...p.regs().rules.values()].find(({ may }) => may.includes('bind'))!, [enough] = agreesOf(rule), { id: _, ...same } = rule
      const all = votersOf(p.state(), rule, enough!, p.now())
      // One that isn't in force is asked the same
      expect(votersOf(p.state(), same, enough!, p.now())).toEqual(all)
      expect(speaksFor(p.state(), rule, enough!, dan.id, [], p.now())).toBe(all.includes('acct:dan') ? 'acct:dan' : null)
      return all
    }
    expect(voters()).toEqual(['acct:owner'])
    // All rights there are make nobody one of them, and being one of them takes none
    p.ok(p.owner, [grant('acct:dan', 'owner')])
    expect(voters()).toEqual(['acct:owner'])
    p.ok(p.owner, [member('grp:linesmen', 'acct:dan'), member(REFEREES, 'grp:linesmen')])
    expect(voters()).toEqual(['acct:dan', 'acct:owner'])
    p.ok(p.owner, [leaves('grp:linesmen')])
    expect(voters()).toEqual(['acct:owner'])
    p.ok(p.owner, [member(REFEREES, 'acct:dan')])
    expect(voters()).toEqual(['acct:dan', 'acct:owner'])
    p.ok(p.owner, [leaves('acct:dan')])
    expect(voters()).toEqual(['acct:owner'])
  })

  it('is no agent, whoever runs it: only a rule that names it, or a group it was put into, counts it', () => {
    const p = page(), [bot, ann] = keys(2) as [LogPrincipalIdentity, LogPrincipalIdentity], who = 'acct:agent:bot'
    p.ok(p.owner, [...admitAs(bot.publicKeyHex, 'writer', 'agent:bot'), ...admitAs(ann.publicKeyHex, 'writer', 'ann'), member('grp:bots', who)])
    const asks = (of: Enough['of']) => {
      const rule: Pick<RuleRow, 'at' | 'may'> = { at: '/', may: ['bind'] }, enough: Enough = { of, need: 1 }
      return [votersOf(p.state(), rule, enough, p.now()), speaksFor(p.state(), rule, enough, bot.id, [], p.now())]
    }
    expect(asks(MEMBERS)).toEqual([['acct:ann', 'acct:owner'], null])
    expect(asks(ACCOUNTS)).toEqual([['acct:ann', 'acct:owner'], null])
    for (const named of [who, 'grp:bots']) expect(asks(named)).toEqual([[who], who])
  })
})

describe('a rule that one of a group meets', () => {
  it('asks nobody else, and passes at once what they propose all the same', () => {
    const p = page(), route = (branch: string): AuthorityAssertion => ({ relation: 'route', key: 'default', branch })
    const proposes = (n: number, branch: string) => p.submit(p.owner, [{ relation: 'propose', nonce: String(n).padStart(32, '0'), expiresAtMs: p.now() + HOUR, assertions: [route(branch)] }])
    expect(proposes(1, 'a')).toMatchObject({ ok: false, code: 'AUTHORITY_NOTHING_ASKED' })
    p.ok(p.owner, [member(GOVERNORS, 'acct:owner'), ruleStatement(quorumRule(1))])
    p.ok(p.owner, [route('b')])
    expect([proposes(2, 'c').ok, p.regs().routes.get('default'), p.regs().proposals.size]).toEqual([true, 'c', 0])
  })
})

describe('a rule about governing the page that nobody could meet', () => {
  const setUp = () => {
    const [owner, passkey] = keys(2) as [LogPrincipalIdentity, LogPrincipalIdentity]
    const p = page({ creator: owner.id, signers: genesisSigners(owner.publicKeyHex, undefined, { proofs: { [passkey.id]: 'passkey' } }) })
    p.ok(owner, [member(GOVERNORS, 'acct:owner')])
    return { p, owner, passkey }
  }
  const LOCKS = { ok: false, code: 'AUTHORITY_TOO_FEW_DECIDE' }

  it('is refused where it takes a kind of key that nobody has, and so is taking the last such key away', () => {
    // An approval keyring is a passkey's. A key that signs for the log leaves by a step of the signers, not this way
    const { p, owner } = setUp(), [ring, hosted] = keys(2) as [LogPrincipalIdentity, LogPrincipalIdentity], byPasskey = ruleStatement(quorumRule(1, { keys: ['passkey'] }))
    expect(p.submit(owner, [byPasskey])).toMatchObject(LOCKS)
    // One whose secret a host may have too speaks for nobody
    p.ok(owner, [{ relation: 'admit', key: hosted.id, at: '/', as: { keyring: 'approval' } }])
    expect(p.submit(owner, [byPasskey])).toMatchObject(LOCKS)
    p.ok(owner, [{ relation: 'admit', key: ring.id, at: '/', as: { keyring: 'approval', hostHeld: false } }])
    p.ok(owner, [byPasskey])
    expect(p.submit(owner, [{ relation: 'revoke_keyring', principalHex: ring.id, keeps: [] }])).toMatchObject(LOCKS)
  })

  it('is refused where its only way is for something else, or leaves out the only one who counts', () => {
    const { p, owner } = setUp()
    expect(p.submit(owner, [ruleStatement(quorumRule(1, { acts: ['bind'] }))])).toMatchObject(LOCKS)
    expect(p.submit(owner, [ruleStatement(quorumRule(1, { notAuthor: true }))])).toMatchObject(LOCKS)
    // Beside one that isn't, it shuts nobody out
    p.ok(owner, [ruleStatement({ at: '/', may: ['govern'], ways: [agree({ of: GOVERNORS, need: 1, acts: ['bind'] }), agree({ of: GOVERNORS, need: 1 })] })])
  })

  it('is taken where agents count by the head, and there are enough with them', () => {
    const { p, owner } = setUp(), agents = keys(2)
    for (const [i, key] of agents.entries()) {
      const id = `agent:bot-${i}`, signatureHex = bytesToHex(signMLDSA65Sync(key.signingSeed, acceptMessage(LOG, id, 'owner', key.publicKeyHex)))
      p.ok(owner, [{ relation: 'agent', id, person: 'owner', at: '/' }])
      p.ok(owner, [{ relation: 'rekey', id, key: { keyHex: key.publicKeyHex, signatureHex } }])
    }
    const heads = (need: number) => ruleStatement(quorumRule(need, { each: 'agent' }))
    expect(p.submit(owner, [heads(4)])).toMatchObject(LOCKS)
    p.ok(owner, [heads(3)])
    const [rule] = [...p.regs().rules.values()] as [RuleRow]
    expect(votersOf(p.state(), rule, agreesOf(rule)[0]!, p.now())).toEqual(['acct:agent:bot-0', 'acct:agent:bot-1', 'acct:owner'])
  })
})

import { beforeAll, describe, expect, it } from 'vitest'
import { PAGE, placeOfTarget } from '@chronolog/authority'
import { holdersOf, can, capsOf, authorityStateOf } from './authority-rights.js'
import { bytesToHex, type PrincipalId } from '@chronolog/canonical'
import { preloadStateTree } from '@chronolog/state-tree'
import { registerRowChanges, registersFromRows } from './authority-index.js'
import { AuthorityTree } from './authority-tree.js'
import { readStatement, writeStatement } from './authority-relations.js'
import { decodeRecord, encodeRecord } from './log-session-storage.js'
import { changeCircle, circleId, circlesLeftWithoutKeeper, settleCircles, CIRCLE_MAX_MEMBERS, CIRCLE_MAX_STARTED, type CircleAssertion, type Circles } from './circles.js'
import { groupAdmits } from './authority-asked.js'
import { applyAuthorityEntry, createAuthorityEntry } from './authority-fold.js'
import { AuthorityRegisters } from './authority-registers.js'
import { deviceSubjectOf } from './authority-values.js'
import { signJoinAttestation } from './authority-credentials.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { agree, ruleStatement } from './log-session-rules.js'
import { buildLogGenesis, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { admitAs, admitKeyringAs, GOVERNORS, member } from './authority-page.fixture.js'

const RANDOM = '01'.repeat(16)
const lists = (l: Partial<Pick<CircleAssertion, 'keepers' | 'members' | 'gone'>>) => ({ keepers: [], members: [], gone: [], ...l })

describe('the list of a circle', () => {
  const key = (n: number) => n.toString(16).padStart(64, '0') as PrincipalId
  const [ann, ben, cem] = [1, 2, 3].map(key) as [PrincipalId, PrincipalId, PrincipalId]
  const id = circleId(ann, RANDOM)
  const change = (circles: Circles, author: PrincipalId, circle: string, l: Partial<CircleAssertion>) => {
    const r = changeCircle(circles, author, { relation: 'circle', circle, ...lists(l) }, () => false)
    return 'reason' in r ? r.reason : r
  }

  it('has one written form', () => {
    const a: CircleAssertion = { relation: 'circle', circle: id, keepers: [ann], members: [ben, cem], gone: [] }
    expect(id).toBe(`circle:${'0'.repeat(63)}1:${'01'.repeat(16)}`)
    expect(readStatement(...writeStatement(a))).toEqual(a)
    for (const wrong of [
      { ...a, members: [ann] }, { ...a, keepers: [], members: [] }, { ...a, circle: `${id}0` }, { ...a, circle: 'default' },
    ]) expect(readStatement(...writeStatement(wrong))).toBeNull()
    // Written in one order, whatever order they are given in, and read in no other
    const [relation, fields] = writeStatement({ ...a, members: [cem, ben] }) as [string, { readonly members: readonly Uint8Array[] }]
    expect(readStatement(relation, fields)).toEqual(a)
    for (const members of [[...fields.members].reverse(), [fields.members[0], ...fields.members]]) expect(readStatement(relation, { ...fields, members })).toBeNull()
  })

  it('has limits for its members and for what one key starts', () => {
    const many = Array.from({ length: CIRCLE_MAX_MEMBERS }, (_, i) => key(100 + i))
    expect(change(new Map(), ann, id, { keepers: [ann], members: many })).toMatch(/at most 256 members/)
    let circles = change(new Map(), ann, id, { keepers: [ann], members: many.slice(1) }) as Circles
    expect(change(circles, ann, id, { members: [many[0]!] })).toMatch(/at most 256 members/)
    for (let i = 1; i < CIRCLE_MAX_STARTED; i++) circles = change(circles, ann, circleId(ann, i.toString(16).padStart(32, '0')), { keepers: [ann] }) as Circles
    const next = circleId(ann, 'f'.repeat(32))
    expect(change(circles, ann, next, { keepers: [ann] })).toMatch(/starts at most/)
    // One nobody is in any more counts no longer
    circles = change(circles, ann, circleId(ann, '1'.padStart(32, '0')), { gone: [ann] }) as Circles
    expect(change(circles, ann, next, { keepers: [ann] })).toBeInstanceOf(Map)
  })

  it('names the circles that would lose their last keeper', () => {
    const circles = [{ id, keepers: [ann], members: [ben] }], left = (leaving: PrincipalId[], among = circles) => circlesLeftWithoutKeeper(among, new Set(leaving)).map(c => c.id)
    expect(left([ann])).toEqual([id])
    expect(left([ben])).toEqual([])
    // Nobody is left who could miss a keeper
    expect(left([ann, ben])).toEqual([])
    expect(left([ann], [{ id, keepers: [ann, ben], members: [] }])).toEqual([])
  })

  it('names only what changed, and nobody who does not read', () => {
    const before: Circles = new Map([[id, new Map([[ann, true], [ben, false]])]])
    expect(settleCircles(before, before, () => true)).toEqual({ circles: before, changed: [] })
    expect(settleCircles(before, before, m => m !== ben)).toEqual({ circles: new Map([[id, new Map([[ann, true]])]]), changed: [id] })
    expect(settleCircles(before, before, () => false)).toEqual({ circles: new Map(), changed: [] })
    expect(settleCircles(new Map(), before, m => m !== ben).stranger).toBe(ben)
  })
})

describe('circles in the log', () => {
  beforeAll(() => preloadStateTree())
  const T0 = 1_000_000
  const who = () => createLogIdentity()
  const [owner, admin, ben, benPhone, cem, stranger, issuer, code] = Array.from({ length: 8 }, who) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
  const pid = (k: LogPrincipalIdentity) => k.id
  const ids = (...keys: LogPrincipalIdentity[]) => keys.map(pid).sort()
  const id = circleId(pid(ben), RANDOM), target = `keys:${id}`
  const circle = (l: Partial<CircleAssertion>, circle = id): AuthorityAssertion => ({ relation: 'circle', circle, ...lists(l) })
  const epoch = (n: number, group = id): AuthorityAssertion => ({ relation: 'group_epoch', group, epoch: n.toString(16).padStart(64, 'a'), pseudonyms: [] })

  /** A page with an owner, an administrator, and the writers Ben and Cem. Ben started a circle and is alone in it. */
  class Page {
    readonly genesis = buildLogGenesis({ creator: owner, creatorAccountId: 'ann', createdAtMs: T0, trustedIssuers: [issuer.publicKeyHex] }).genesis
    readonly rules = authorityGenesisOf(this.genesis)
    regs = AuthorityRegisters.initial(this.rules)
    time = T0

    constructor() {
      this.act(owner, ...admitAs(admin.publicKeyHex, 'admin', 'ada'))
      this.act(owner, ...admitAs(ben.publicKeyHex, 'writer', 'ben'))
      this.act(owner, ...admitAs(cem.publicKeyHex, 'writer', 'cem'))
      this.act(ben, circle({ keepers: ids(ben) }), epoch(1))
    }

    /** 'ok', or the code and reason of the refusal. */
    try(by: LogPrincipalIdentity, ...assertions: AuthorityAssertion[]): string {
      this.time += 1
      // As a session does: who starts a key says whose leaving they know of
      const said = assertions.map(a => { const left = a.relation === 'group_epoch' ? this.regs.groups.get(a.group)?.left : ''; return left ? { ...a, left } as AuthorityAssertion : a })
      const fact = createAuthorityEntry({ logId: this.genesis.logId, author: by, authorTimeMs: this.time, assertions: said })
      const result = applyAuthorityEntry(this.rules, this.regs, fact.said, this.time)
      if (!result.ok) return `${result.code}: ${result.reason}`
      this.regs = result.registers
      return 'ok'
    }
    act(by: LogPrincipalIdentity, ...assertions: AuthorityAssertion[]): this {
      expect(this.try(by, ...assertions)).toBe('ok')
      return this
    }
    get state() { return authorityStateOf(this.rules, this.regs) }
    reads(k: LogPrincipalIdentity): boolean {
      const yes = groupAdmits(this.rules, this.regs, id, k.publicKeyHex, this.time)
      expect(can(this.state, deviceSubjectOf(k.publicKeyHex), 'read', target, this.time)).toBe(yes)
      expect(this.regs.circles.get(id)?.has(pid(k)) === true).toBe(yes)
      return yes
    }
    signIn(device: LogPrincipalIdentity, accountId: string): AuthorityAssertion {
      const claim = { issuedAtMs: this.time, expiresAtMs: this.time + 60_000 }
      return { relation: 'join', attestation: { accountId, issuerHex: issuer.publicKeyHex, signatureHex: signJoinAttestation(issuer.signingSeed, { logId: this.genesis.logId, deviceHex: device.publicKeyHex, accountId, ...claim }), ...claim } }
    }
  }

  it('whoever governs the page is in none, and cannot get in', () => {
    const p = new Page()
    expect(p.reads(ben)).toBe(true)
    for (const governs of [owner, admin]) {
      expect(p.reads(governs)).toBe(false)
      expect(capsOf(p.state, deviceSubjectOf(governs.publicKeyHex), target, p.time)).toEqual([])
      expect(p.try(governs, circle({ keepers: ids(governs) }))).toMatch(/UNAUTHORIZED.*only its members/)
      expect(p.try(governs, epoch(2))).toMatch(/UNAUTHORIZED/)
      expect(p.try(governs, { relation: 'group_pseudonyms', group: id, epoch: 'a1'.padStart(64, 'a'), pseudonyms: ['b'.repeat(64)] })).toMatch(/UNAUTHORIZED/)
      // Nothing is granted on a circle's key, nor cut off or asked there
      expect(p.try(governs, { relation: 'power', who: deviceSubjectOf(governs.publicKeyHex), may: ['role:reader'], at: placeOfTarget(target) })).toMatch(/MALFORMED/)
      expect(p.try(governs, { relation: 'rule', at: `keys ${id}`, may: ['*'], ways: ['here', 'above'] })).toMatch(/MALFORMED/)
    }
    expect(holdersOf(p.state, 'read', target, p.time)).toEqual([deviceSubjectOf(ben.publicKeyHex)])
    expect(p.regs.staleGroups.has(id)).toBe(false)
  })

  it('nobody else starts one under a member’s name, or starts one that exists', () => {
    const p = new Page()
    const other = circleId(pid(ben), '02'.repeat(16))
    expect(p.try(admin, circle({ keepers: ids(admin) }, other))).toMatch(/UNAUTHORIZED/)
    expect(p.try(ben, circle({ keepers: ids(cem) }, other))).toMatch(/whoever starts a circle keeps it/)
    expect(p.try(stranger, circle({ keepers: ids(stranger) }, circleId(pid(stranger), RANDOM)))).not.toBe('ok')
    expect(p.try(admin, epoch(1, other))).toMatch(/UNAUTHORIZED/)
    // Not even with an epoch of its own: the name stands for no group of the page
    expect(p.try(ben, epoch(1, other))).toMatch(/UNAUTHORIZED/)
  })

  it('a keeper adds and removes, a member only leaves, and each change is due a new key', () => {
    const p = new Page()
    p.act(ben, circle({ members: ids(cem) }))
    expect(p.regs.staleGroups.has(id)).toBe(true)
    // Any member makes it, a plain one too; the page's courier does not
    expect(p.try(owner, epoch(2))).toMatch(/UNAUTHORIZED/)
    p.act(cem, epoch(2))
    expect(p.regs.staleGroups.has(id)).toBe(false)
    expect(p.try(cem, circle({ members: ids(admin) }))).toMatch(/only a keeper/)
    expect(p.try(cem, circle({ keepers: ids(cem) }))).toMatch(/only a keeper/)
    expect(p.try(cem, circle({ gone: ids(ben) }))).toMatch(/only a keeper/)
    p.act(ben, circle({ keepers: ids(cem) }))
    // The same people in it: the key stays
    expect(p.regs.staleGroups.has(id)).toBe(false)
    p.act(cem, circle({ gone: ids(ben) }), epoch(3))
    expect(p.reads(ben)).toBe(false)
    expect(p.regs.staleGroups.has(id)).toBe(false)
    expect(p.try(ben, epoch(4))).toMatch(/UNAUTHORIZED/)
    expect(p.try(ben, circle({ members: ids(ben) }))).toMatch(/only its members/)
  })

  it('whoever leaves makes no key with it that they would then know', () => {
    const p = new Page().act(ben, circle({ members: ids(cem) }), epoch(2))
    expect(p.try(cem, circle({ gone: ids(cem) }), epoch(3))).toMatch(/UNAUTHORIZED/)
    p.act(cem, epoch(3), circle({ gone: ids(cem) }))
    expect(p.regs.staleGroups.has(id)).toBe(true)
    p.act(ben, epoch(4))
    expect(p.regs.staleGroups.has(id)).toBe(false)
  })

  it('takes nobody who does not read the page, and loses who does not any more', () => {
    const p = new Page()
    expect(p.try(ben, circle({ members: ids(stranger) }))).toMatch(/does not read this page/)
    p.act(ben, circle({ members: ids(cem) }), epoch(2))
    p.act(admin, { relation: 'revoke_device', principalHex: cem.publicKeyHex })
    expect(p.reads(cem)).toBe(false)
    expect(p.regs.staleGroups.has(id)).toBe(true)
    // Let in again, they are not in the circle by that
    p.act(owner, ...admitAs(cem.publicKeyHex, 'writer', 'cem'))
    expect(p.reads(cem)).toBe(false)
    p.act(ben, epoch(3))
    p.act(owner, { relation: 'ban', subject: 'acct:ben', banned: true })
    expect(p.regs.circles.size).toBe(0)
  })

  it('a device adds one its own person approved, and none an administrator or the sign-in service calls theirs', () => {
    const p = new Page().act(ben, circle({ members: ids(cem) }), epoch(2))
    // Signed in as Cem, and no more than that
    p.act(benPhone, p.signIn(benPhone, 'cem'))
    expect(p.try(benPhone, circle({ members: ids(benPhone) }))).toMatch(/only its members/)
    expect(p.try(cem, circle({ members: ids(benPhone) }))).toMatch(/only a keeper/)
    // An administrator names a key of theirs as Ben's: it is in nothing of Ben's
    p.act(admin, ...admitAs(stranger.publicKeyHex, 'writer', 'ben'))
    expect(p.reads(stranger)).toBe(false)
    expect(p.try(stranger, circle({ keepers: ids(stranger) }))).toMatch(/only its members/)
  })

  it('a plain member adds its own person’s next device and code, and nobody else’s', () => {
    const p = new Page().act(ben, circle({ members: ids(admin) }), epoch(2))
    p.act(admin, ...admitAs(benPhone.publicKeyHex, null, 'ada'), ...admitKeyringAs(code.publicKeyHex, 'reader', 'home'))
    // Let in to the page, they are not in the circle by that
    expect([p.reads(benPhone), p.reads(code)]).toEqual([false, false])
    p.act(admin, circle({ members: ids(benPhone, code) }), epoch(3))
    expect([p.reads(benPhone), p.reads(code)]).toEqual([true, true])
    expect(p.try(admin, circle({ members: ids(cem) }))).toMatch(/only a keeper/)
  })

  it('without a keeper it only gets smaller', () => {
    const p = new Page().act(ben, circle({ members: ids(cem) }), epoch(2)).act(ben, circle({ gone: ids(ben) })).act(cem, epoch(3))
    expect(p.try(cem, circle({ members: ids(admin) }))).toMatch(/only a keeper/)
    p.act(cem, circle({ gone: ids(cem) }))
    expect(p.regs.circles.size).toBe(0)
    // Its name is used up: whoever started it does not come back to its keys, under whatever epoch or none
    const again = circle({ keepers: ids(ben) })
    for (const n of [1, 2, 3, 4]) expect(p.try(ben, again, epoch(n))).toMatch(/ended/)
    for (const acts of [[again], [epoch(4), again]]) expect(p.try(ben, ...acts)).not.toBe('ok')
    expect(p.regs.circles.size).toBe(0)
  })

  it('no rule that counts people changes one, and no proposal names one', () => {
    const p = new Page().act(owner, { relation: 'power', who: 'acct:ada', may: ['role:owner'], at: '/' }).act(owner, member(GOVERNORS, 'acct:ann'), member(GOVERNORS, 'acct:ada'), ruleStatement({ at: '/', may: ['admit', 'govern'], ways: [agree({ of: GOVERNORS, need: 2 })] }))
    p.act(ben, circle({ members: ids(cem) }), epoch(2))
    expect(p.try(owner, { relation: 'propose', nonce: 'a'.repeat(32), expiresAtMs: p.time + 100_000, assertions: [circle({ members: ids(owner) }) as never] })).not.toBe('ok')
  })

  it('is stored row by row, and gives nobody a say on the page', () => {
    const p = new Page()
    const before = p.regs
    p.act(ben, circle({ members: ids(cem) }), epoch(2))
    expect(registerRowChanges(before, p.regs).filter(r => r.field === 'circles')).toHaveLength(1)
    // Read back in whatever order, it is the same circle under the same root
    const back = registersFromRows(registerRowChanges(null, p.regs).map(row => ({ ...row, value: decodeRecord(encodeRecord(row.value)) })))
    expect(back.circles).toEqual(p.regs.circles)
    const turned = p.regs.clone()
    turned.circles = new Map([...p.regs.circles].map(([k, c]) => [k, new Map([...c].reverse())]))
    const root = bytesToHex(AuthorityTree.of(p.regs).root)
    expect(bytesToHex(AuthorityTree.of(before).next(p.regs).root)).toBe(root)
    for (const regs of [back, turned]) expect(bytesToHex(AuthorityTree.of(regs).root)).toBe(root)
    expect(can(p.state, deviceSubjectOf(cem.publicKeyHex), 'courier', PAGE, p.time)).toBe(false)
  })
})

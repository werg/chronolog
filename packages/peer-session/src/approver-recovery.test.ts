import { GUEST } from '@chronolog/authority'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { admitAs, GOVERNORS, member, quorumRule, speaksAs, ending, grant, powerId } from './authority-page.fixture.js'
import { createAuthorityEntry } from './authority-fold.js'
import { deviceSubjectOf } from './authority-values.js'
import { proposalIdOf } from './authority-registers.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { notaryPolicy } from './log-anchors.js'
import { LogEntrance } from './log-entrance.js'
import { asksRules, LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, deriveLogPrincipal, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { approvedFirst, ruleStatement } from './log-session-rules.js'
import { handIn } from './entries.fixture.js'

const [ADA, BEN, CEM] = ['acct:ada', 'acct:ben', 'acct:cem']
const GROUP = 'grp:approvers'
type Approvers = 'none' | typeof GROUP

/**
 * A page that holds every join for approval (not `ordinary`: a sign-in lets a device in;
 * `keysOnly`: there is no sign-in). Ada made it, with a recovery code; Ben owns it too where he
 * is an approver, with a code of his own; Cem is a writer, an approver where `cem` says so, with a code.
 */
async function page(options: { readonly approvers: Approvers; readonly ben?: boolean; readonly cem?: boolean; readonly ordinary?: boolean; readonly keysOnly?: boolean }) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const [ada, ben, cem] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().voterId, { quietMs: 60_000, intervalMs: 0 }), creator: ada, creatorAccountId: ADA, powers: [],
    trustedIssuers: options.keysOnly === true ? [] : [host.identity.publicKeyHex],
  })
  const open = async (identity: LogPrincipalIdentity) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    return app
  }
  /** A device of `identity` that has not opened the log. */
  const enter = (identity: LogPrincipalIdentity) => new LogEntrance({ host, logId: genesis.logId, identity })
  const code = (n: number) => deriveLogPrincipal(new Uint8Array(32).fill(n), 'tendriller/keyring/v1', { salt: hexToBytes(genesis.logId) })
  const [adaCode, benCode, cemCode] = [code(1), code(2), code(3)]
  const a = await open(ada)
  const must = async (assertions: readonly AuthorityAssertion[]) => {
    const res = await a.session.submitAuthority(assertions)
    if (!res.ok) throw new Error(JSON.stringify(res))
  }
  expect((await a.enrollKeyring(adaCode, { scope: 'recovery', may: ['role:owner'], hostHeld: false })).accountId).toBe(ADA)
  await must([{ relation: 'words', at: '/', name: 'helper', may: ['admit', 'read', 'write'] }])
  await must([...admitAs(ben.publicKeyHex, null, BEN), ...admitAs(cem.publicKeyHex, null, CEM),
    { relation: 'power', who: `acct:${CEM}`, may: ['role:helper'], at: '/' },
    ...(options.ben === true ? [{ relation: 'power', who: `acct:${BEN}`, may: ['role:owner'], at: '/' } as const] : [])])
  const b = await open(ben), c = await open(cem)
  if (options.ben === true) expect((await b.enrollKeyring(benCode, { scope: 'recovery', may: ['role:owner'], hostHeld: false })).accountId).toBe(BEN)
  expect((await c.enrollKeyring(cemCode, { scope: 'recovery', may: ['role:helper'], hostHeld: false })).accountId).toBe(CEM)
  await a.sync()
  if (options.ordinary !== true && options.keysOnly !== true) await must([ruleStatement(approvedFirst('every'))])
  const people = [ADA, ...(options.ben === true ? [BEN] : []), ...(options.cem === true ? [CEM] : [])]
  if (options.approvers === GROUP) await must([...people.map(p => member(GROUP, `acct:${p}`)), ruleStatement(quorumRule(people.length, { of: GROUP }))])
  await b.sync(); await c.sync()
  const attest = (d: LogPrincipalIdentity, accountId: string) => host.issueJoinAttestation(genesis.logId, { deviceHex: d.publicKeyHex, accountId, issuedAtMs: Date.now() })
  /** A new device that signed in as `accountId` and waits. */
  const waiting = async (accountId: string) => {
    const identity = createLogIdentity()
    const app = await open(identity)
    await app.join({ accountId, attestation: attest(identity, accountId) })
    expect(app.isMember()).toBe(false)
    return app
  }
  const approves = (app: LogApplicationSession, hex: string = app.publicKeyHex) => speaksAs(app.session.authority!.latest().state, hex) !== null
  const close = async (...apps: LogApplicationSession[]) => { for (const s of [a, b, c, ...apps]) await s.close() }
  return { host, genesis, open, enter, ada, ben, cem, a, b, c, adaCode, benCode, cemCode, attest, waiting, approves, close, must }
}

/** What takes `govern`, which the rule is about. */
const change: AuthorityAssertion = { relation: 'words', at: '/', name: 'guest', may: ['read'] }
const codeOf = (p: Promise<unknown>): Promise<string> => p.then(() => 'done', (e: { code?: string; message: string }) => e.code ?? e.message)

describe('a person who lost every device comes back with a recovery code, on a page that approves each device', () => {
  for (const approvers of ['none', GROUP] as const) {
    it(`a sole owner, among members who approve nothing (approvers: ${approvers})`, async () => {
      const p = await page({ approvers })
      const n = await p.waiting(ADA)
      if (approvers === 'none') expect(n.approvalByProposal()).toBe(null)
      else expect(n.approvalByProposal()).toEqual({ code: 'APPROVAL_BY_PROPOSAL', principalHex: n.id, accountId: ADA, proposalId: null, endorsements: 0, threshold: 1, missing: 1 })
      // The host's word alone is nothing, and other codes are none of Ada's
      expect(await codeOf(n.defineWords('guest', ['read']))).not.toBe('done')
      expect(await codeOf(n.approveJoinWith(p.cemCode))).toBe('AUTHORITY_UNAUTHORIZED')
      expect(await n.approveJoinWith(p.adaCode)).toEqual({ applied: true })
      expect([n.isMember(), n.can('govern')]).toEqual([true, true])
      expect(n.approvalByProposal()).toBe(null)
      if (approvers === 'none') await n.defineWords('guest', ['read'])
      else {
        expect(p.approves(n)).toBe(true)
        expect((await n.propose([change])).applied).toBe(true)
      }
      expect(n.words().get('guest')).toEqual(['read'])
      // The lost device goes on the new one's word, though it made the page
      await n.removeDevice(p.ada.publicKeyHex)
      expect(n.members().map(m => m.principalHex)).not.toContain(p.ada.id)
      // The code stays: it is for the next time too
      expect(n.keyrings({ accountId: ADA })).toMatchObject([{ principalHex: p.adaCode.id, keyringOwner: { accountId: ADA, principalHex: p.ada.id } }])
      const again = await p.waiting(ADA)
      expect(await again.approveJoinWith(p.adaCode)).toEqual({ applied: true })
      expect(again.can('govern')).toBe(true)
      await p.close(n, again)
    }, 180_000)
  }

  it('one of two approvers, with the other\'s agreement', async () => {
    const p = await page({ approvers: GROUP, ben: true })
    const n = await p.waiting(ADA)
    expect(await n.approveJoinWith(p.adaCode)).toEqual({ applied: false })
    const proposal = p.b.proposals()[0]?.proposalId ?? (await p.b.sync(), p.b.proposals()[0]!.proposalId)
    expect(n.approvalByProposal()).toMatchObject({ accountId: ADA, proposalId: proposal, endorsements: 1, threshold: 2, missing: 1 })
    // An approver sees what is missing for another's device; a member who is none does not
    expect(p.b.approvalByProposal(n.id)).toMatchObject({ missing: 1 })
    await p.c.sync()
    expect(p.c.approvalByProposal(n.id)).toBe(null)
    expect((await p.b.voice(proposal, 'yes')).applied).toBe(true)
    await n.sync()
    expect([n.isMember(), p.approves(n)]).toEqual([true, true])
    // Its own old device goes with no proposal
    await n.removeDevice(p.ada.publicKeyHex)
    expect(p.approves(n, p.ada.id)).toBe(false)
    const { proposalId, applied } = await n.propose([change])
    expect(applied).toBe(false)
    await p.b.sync()
    expect((await p.b.voice(proposalId, 'yes')).applied).toBe(true)
    await p.close(n)
  }, 180_000)

  it('an approver who owns nothing', async () => {
    const p = await page({ approvers: GROUP, cem: true })
    const n = await p.waiting(CEM)
    // The host and the other approver alone do not make it Cem's
    await p.a.sync()
    expect(await codeOf(p.a.answerJoin(n.id, true))).toBe('AUTHORITY_RULE_ASKS')
    expect(p.a.approvalByProposal(n.id)).toMatchObject({ accountId: CEM, missing: 2 })
    const { applied } = await p.a.propose([{ relation: 'answer_join', key: n.id, yes: true }])
    expect(applied).toBe(false)
    await n.sync()
    expect(n.isMember()).toBe(false)
    // Cem's code endorses what is there
    expect(await n.approveJoinWith(p.cemCode)).toEqual({ applied: true })
    expect([n.isMember(), p.approves(n)]).toEqual([true, true])
    await p.close(n)
  }, 180_000)
})

describe('a recovery code belongs to one person', () => {
  it('counts for nobody else, whatever the host attests, and never as a second person', async () => {
    const p = await page({ approvers: GROUP, ben: true })
    // Ada's code and a host that says the new device is Ben's
    const n = await p.waiting(BEN)
    const approve: AuthorityAssertion = { relation: 'answer_join', key: n.id, yes: true }
    const as = async (id: LogPrincipalIdentity, a: AuthorityAssertion) => { const r = await n.session.submitAuthorityAs(id, [a]); return r.ok ? 'ok' : r.code }
    const propose = (a: AuthorityAssertion, nonce: string): AuthorityAssertion => ({ relation: 'propose', nonce: nonce.repeat(16), expiresAtMs: Date.now() + 1e7, assertions: [a] })
    expect(await as(p.adaCode, approve)).toBe('AUTHORITY_RULE_ASKS')
    // It may ask, as whoever was let in, and that is no voice
    const asks = async (a: AuthorityAssertion, nonce: string) => {
      const said = await as(p.adaCode, propose(a, nonce))
      await n.sync()
      return [said, n.session.authority!.latest().registers.proposals.get(proposalIdOf(p.genesis.logId, nonce.repeat(16), [a]))?.voices]
    }
    expect(await asks(approve, 'a1')).toEqual(['ok', {}])
    const { proposalId } = await p.a.propose([approve])
    await n.sync()
    expect(await as(p.adaCode, { relation: 'voice', proposalId, says: 'yes' })).toBe('AUTHORITY_UNAUTHORIZED')
    // For anything but its person's own device it votes for nobody
    expect(await asks(change, 'a2')).toEqual(['ok', {}])
    const mine = await p.waiting(ADA)
    // Ada and Ada's code are one of the two
    await p.a.sync()
    const own = await p.a.propose([{ relation: 'answer_join', key: mine.id, yes: true }])
    await mine.sync()
    expect(await mine.approveJoinWith(p.adaCode)).toEqual({ applied: false })
    expect(mine.approvalByProposal()).toMatchObject({ proposalId: own.proposalId, endorsements: 1, missing: 1 })
    // Nor is it a voice for that device with more than it asked for
    await n.sync()
    expect(await asks({ relation: 'answer_join', key: mine.id, yes: true, gives: [{ who: GUEST, may: ['role:owner'], at: '/' }] }, 'a3')).toEqual(['ok', {}])
    await p.close(n, mine)
  }, 180_000)

  it('is enrolled by no device that only the host vouches for', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const [ada, phone, code] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const genesis = await createLog(host, {
      finality: notaryPolicy(host.info().voterId, { quietMs: 60_000, intervalMs: 0 }), creator: ada, creatorAccountId: ADA, trustedIssuers: [host.identity.publicKeyHex],
    })
    const open = async (identity: LogPrincipalIdentity) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const attest = (d: LogPrincipalIdentity) => host.issueJoinAttestation(genesis.logId, { deviceHex: d.publicKeyHex, accountId: ADA, issuedAtMs: Date.now() })
    // On a page that takes the host's word the phone is in at once, as Ada
    const b = await open(phone)
    await b.join({ accountId: ADA, attestation: attest(phone) })
    expect(b.members().find(m => m.principalHex === phone.id)).toMatchObject({ accountId: ADA, attested: true })
    expect(await codeOf(b.enrollKeyring(code, { scope: 'recovery', may: ['role:owner'], hostHeld: false }))).toBe('AUTHORITY_UNCONFIRMED')
    const a = await open(ada)
    await a.sync()
    await a.rule(approvedFirst('every'))
    const laptop = createLogIdentity()
    const n = await open(laptop)
    await n.join({ accountId: ADA, attestation: attest(laptop) })
    expect(await codeOf(n.approveJoinWith(code))).toBe('AUTHORITY_UNAUTHORIZED')
    expect(n.isMember()).toBe(false)
    // Ada makes it hers from a device the page approved
    await a.enrollKeyring(code, { scope: 'recovery', may: ['role:owner'], hostHeld: false })
    expect(await a.session.submitAuthority([member(GOVERNORS, `acct:${ADA}`)])).toMatchObject({ ok: true })
    await a.rule(quorumRule(1))
    expect(a.keyrings().map(k => k.keyringOwner?.accountId)).toEqual([ADA])
    expect(await n.approveJoinWith(code)).toEqual({ applied: true })
    expect([n.isMember(), n.can('govern')]).toEqual([true, true])
    for (const s of [a, b, n]) await s.close()
  }, 180_000)

  it('a rule that takes two is refused to one person and their code', async () => {
    const p = await page({ approvers: 'none' })
    await p.must([member(GOVERNORS, `acct:${ADA}`)])
    const refused = await p.a.rule(quorumRule(2)).catch((e: Error) => e)
    expect(refused).toMatchObject({ code: 'AUTHORITY_TOO_FEW_DECIDE', message: expect.stringContaining('a person counts once') })
    await p.close()
  }, 180_000)

  it('goes when its person is banned, not when the device that made it is removed', async () => {
    const p = await page({ approvers: 'none', ben: true })
    await p.a.sync()
    await p.a.removeDevice(p.ben.publicKeyHex)
    expect(p.a.keyrings({ accountId: BEN })).toHaveLength(1)
    await p.must([{ relation: 'ban', subject: `acct:${BEN}`, banned: true }])
    await p.a.sync()
    expect(p.a.keyrings({ accountId: BEN })).toEqual([])
    expect(p.a.keyrings({ accountId: ADA })).toHaveLength(1)
    await p.close()
  }, 180_000)
})

describe('taking a recovery code back', () => {
  it('its person does, or an owner; then it lets nobody in, and neither does what it signed before and shows only now', async () => {
    const p = await page({ approvers: GROUP })
    const thief = await p.waiting(ADA)
    const approve: AuthorityAssertion = { relation: 'answer_join', key: thief.id, yes: true }
    // Signed with the stolen code, and held back
    const held = createAuthorityEntry({ logId: p.genesis.logId, author: p.adaCode, authorTimeMs: Date.now(), assertions: [{ relation: 'propose', nonce: 'b1'.repeat(16), expiresAtMs: Date.now() + 1e7, assertions: [approve] }] })
    await new Promise(r => setTimeout(r, 5))
    await p.c.sync(); await p.a.sync()
    expect(p.a.keyrings({ accountId: ADA }).map(k => k.keyringOwner)).toEqual([{ accountId: ADA, principalHex: p.ada.id, atMs: expect.any(Number) as number, agreed: true, hostHeld: false }])
    expect(await codeOf(p.c.revokeKeyring(p.adaCode.id))).not.toBe('done')
    await p.a.revokeKeyring(p.adaCode.publicKeyHex)
    expect(p.a.keyrings({ accountId: ADA })).toEqual([])
    // An owner takes back another's; that is governance
    await p.a.propose([{ relation: 'revoke_keyring', principalHex: p.cemCode.id, keeps: [] }])
    expect(p.a.keyrings()).toEqual([])
    // The log takes it, at its time before the keyring went: the keyring's end undoes it
    expect(await handIn(p.host, p.genesis.logId, { domain: 'authority', ...held })).toMatchObject({ ok: true })
    for (const app of [p.a, p.c, thief]) {
      await app.sync()
      const view = app.session.authority!
      expect(view.atTime(held.said.head.at!).registers.returned.get(thief.id)?.keyringHex).toBe(p.adaCode.id)
      expect(app.members().map(m => m.principalHex)).not.toContain(thief.id)
    }
    expect(p.approves(p.a, thief.id)).toBe(false)
    expect(await codeOf(thief.approveJoinWith(p.adaCode))).not.toBe('done')
    await p.close(thief)
  }, 180_000)

  it('its person does at once, also while two have to agree on governing; the other owner alone does not', async () => {
    const p = await page({ approvers: GROUP, ben: true })
    await p.a.sync()
    const ofAda: AuthorityAssertion = { relation: 'revoke_keyring', principalHex: p.adaCode.id, keeps: [] }
    expect(await p.b.session.submitAuthority([ofAda])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
    expect(p.a.keyrings({ accountId: ADA })).toHaveLength(1)
    await p.a.revokeKeyring(p.adaCode.publicKeyHex)
    await p.b.sync()
    expect([p.a.keyrings({ accountId: ADA }), p.b.keyrings({ accountId: ADA })]).toEqual([[], []])
    // Ada is one of the two as before
    const { proposalId, applied } = await p.a.propose([change])
    expect(applied).toBe(false)
    await p.b.sync()
    expect((await p.b.voice(proposalId, 'yes')).applied).toBe(true)
    await p.close()
  }, 180_000)

  it('goes by its own word while two have to agree; a new one that owns takes both', async () => {
    const p = await page({ approvers: GROUP, ben: true, ordinary: true })
    const code = await p.open(p.adaCode), next = createLogIdentity()
    await p.a.sync()
    // Neither the code nor Ada's device gives a new key what governs without the other owner
    for (const app of [code, p.a]) expect(await codeOf(app.enrollKeyring(next, { scope: 'recovery', may: ['role:owner'], hostHeld: false }))).toBe('AUTHORITY_RULE_ASKS')
    expect(await codeOf(p.a.enrollKeyring(next, { scope: 'recovery', may: ['role:admin'], hostHeld: false }))).toBe('done')
    await code.sync()
    await code.revokeKeyring(p.adaCode.publicKeyHex)
    await p.a.sync()
    expect(p.a.keyrings({ accountId: ADA }).map(k => k.principalHex)).toEqual([next.id])
    await p.close(code)
  }, 180_000)

  it('keeps whom it let in and its person knows of', async () => {
    const p = await page({ approvers: 'none' })
    const n = await p.waiting(ADA)
    await n.approveJoinWith(p.adaCode)
    await n.revokeKeyring(p.adaCode.publicKeyHex)
    expect([n.isMember(), n.can('govern'), n.keyrings({ accountId: ADA }).length]).toEqual([true, true, 0])
    await p.a.sync()
    expect(p.a.members().find(m => m.principalHex === n.id)?.returned).toMatchObject({ keyringHex: p.adaCode.id })
    await p.close(n)
  }, 180_000)
})

describe('one person\'s devices', () => {
  it('who comes back with the code removes the old device, and the old one cannot remove them', async () => {
    const p = await page({ approvers: GROUP })
    const n = await p.waiting(ADA)
    await n.approveJoinWith(p.adaCode)
    await p.a.sync()
    // Whoever holds the lost device: not directly, and not by a proposal it alone decides
    const remove: AuthorityAssertion = { relation: 'revoke_device', principalHex: n.id }
    expect(await codeOf(p.a.removeDevice(n.id))).toBe('AUTHORITY_DEVICE_RETURNED')
    expect(await codeOf(p.a.propose([remove]))).toBe('AUTHORITY_DEVICE_RETURNED')
    expect(await codeOf(p.a.propose([{ relation: 'ban', subject: `pid:${n.id}`, banned: true }]))).not.toBe('done')
    await n.removeDevice(p.ada.publicKeyHex)
    await p.a.sync()
    expect([p.a.isMember(), n.isMember()]).toEqual([false, true])
    await p.close(n)
  }, 180_000)

  it('a removed device removes none of them, and takes no code back', async () => {
    const p = await page({ approvers: 'none' })
    const n = await p.waiting(ADA)
    await p.a.sync()
    await p.a.answerJoin(n.publicKeyHex, true)
    await n.sync()
    const tries = async (app: LogApplicationSession) => {
      const out: string[] = []
      for (const assertion of [{ relation: 'revoke_device', principalHex: p.ada.id }, { relation: 'revoke_keyring', principalHex: p.adaCode.id, keeps: [] }] satisfies AuthorityAssertion[]) {
        const r = await app.session.submitAuthority([assertion])
        out.push(r.ok ? 'done' : r.code)
      }
      return out
    }
    await p.a.removeDevice(n.publicKeyHex)
    await n.sync()
    expect(await tries(n)).toEqual(['AUTHORITY_UNAUTHORIZED', 'AUTHORITY_UNAUTHORIZED'])
    await p.close(n)
  }, 180_000)

  it('a device that is in and signs in as another account waits like a new one', async () => {
    const p = await page({ approvers: GROUP })
    // Cem's phone comes in by its own request, and Cem's first device was admitted by its key
    const phone = createLogIdentity()
    const n = await p.open(phone)
    await n.join({ accountId: CEM, attestation: p.attest(phone, CEM) })
    await p.a.sync()
    await p.a.answerJoin(phone.publicKeyHex, true)
    await n.sync()
    expect(n.isMember()).toBe(true)
    for (const [app, id] of [[n, phone], [p.c, p.cem]] as const) {
      await app.join({ accountId: ADA, attestation: p.attest(id, ADA) })
      await p.a.sync()
      for (const view of [app, p.a]) {
        expect(view.members().find(m => m.principalHex === id.id)?.accountId).toBe(CEM)
        expect([p.approves(view, id.id), view.can('govern', { who: id.id })]).toEqual([false, false])
        expect(view.joinRequests().find(r => r.principalHex === id.id)?.accountId).toBe(ADA)
      }
    }
    await p.close(n)
  }, 180_000)
})

describe('a keyring whose secret the host has too, enrolled by an approver', () => {
  it('goes like any key: whoever may admit removes it, approver or not', async () => {
    const p = await page({ approvers: GROUP })
    const host = createLogIdentity(), own = createLogIdentity()
    const must = async (enrolled: Promise<unknown>) => {
      const refused = await enrolled.catch((e: unknown) => e)
      if (asksRules(refused)) expect((await p.a.propose(refused.assertions)).applied).toBe(true)
    }
    await must(p.a.enrollKeyring(host, { scope: 'central', may: ['role:reader'] }))
    await must(p.a.enrollKeyring(own, { scope: 'approval', may: ['role:reader'], hostHeld: false }))
    await p.c.sync()
    // Cem may admit and approves nothing: the passkey keyring speaks for Ada, and the host's keyring for nobody
    expect(await codeOf(p.c.removeDevice(own.publicKeyHex))).toBe('AUTHORITY_RULE_ASKS')
    expect(await codeOf(p.c.removeDevice(host.publicKeyHex))).toBe('done')
    await p.a.sync()
    expect(p.a.members().map(m => m.principalHex)).not.toContain(host.id)
    await p.close()
  }, 180_000)
})

describe('a keyring that manages the page for its person, whose secret no host has', () => {
  const homePage = async (options: Parameters<typeof page>[0]) => {
    const p = await page(options)
    const home = createLogIdentity()
    const enrolled = await p.a.enrollKeyring(home, { scope: 'home', may: ['role:owner'], hostHeld: false }).catch((e: unknown) => e)
    if (asksRules(enrolled)) expect((await p.a.propose(enrolled.assertions)).applied).toBe(true)
    const h = await p.open(home)
    expect(h.can('govern')).toBe(true)
    /** A device of Ada's that Home lets in by its key. */
    const phone = async () => {
      const identity = createLogIdentity()
      await h.admit({ key: identity.id, as: { account: ADA } })
      return p.open(identity)
    }
    const has = async (app: LogApplicationSession, hex: string) => { await app.sync(); return app.members().some(m => m.principalHex === hex) }
    return { ...p, home, h, phone, has }
  }
  const central = () => { const k = createLogIdentity(); return { hex: k.id, admit: { key: k.id, gives: [{ may: ['role:reader'] }], as: { keyring: 'central' }, wrapKeyHex: bytesToHex(k.wrapPublicKey) } } }

  for (const options of [{ ordinary: true }, {}]) {
    const name = 'ordinary' in options ? 'an ordinary page' : 'a page that approves each device'
    it(`lets in and removes devices and other keyrings, and the device that enrolled it removes those keyrings too, on ${name}`, async () => {
      const p = await homePage({ approvers: 'none', ...options })
      const visitor = createLogIdentity()
      await p.h.admit({ key: visitor.id, gives: [{ may: ['role:reader'] }] })
      await p.h.removeDevice(visitor.publicKeyHex)
      expect(await p.has(p.a, visitor.id)).toBe(false)
      const [first, second] = [central(), central()]
      await p.h.admit(first.admit)
      expect(p.h.members().find(m => m.principalHex === first.hex)).toMatchObject({ keyringOwner: { accountId: ADA }, returned: { keyringHex: p.home.id } })
      await p.h.removeDevice(first.hex)
      expect(await p.has(p.a, first.hex)).toBe(false)
      await p.h.admit(second.admit)
      await p.a.sync()
      await p.a.removeDevice(second.hex)
      expect(await p.has(p.h, second.hex)).toBe(false)
      const n = await p.phone()
      await p.a.sync()
      if (!('ordinary' in options)) {
        const refused = await p.a.removeDevice(n.publicKeyHex).catch((e: unknown) => e as { code: string; message: string })
        expect(refused).toMatchObject({ code: 'AUTHORITY_DEVICE_RETURNED', message: expect.stringContaining('(home)') as string })
      }
      await p.h.removeDevice(n.publicKeyHex)
      expect(await p.has(p.a, n.id)).toBe(false)
      await p.close(p.h, n)
    }, 180_000)

    if ('ordinary' in options) continue
    it(`an older device removes none of what a returned one let in: a code it made, nor a keyring that code let in, on ${name}`, async () => {
      const p = await homePage({ approvers: 'none', ...options })
      const n = await p.phone()
      const made = createLogIdentity()
      await n.enrollKeyring(made, { scope: 'recovery', may: ['role:owner'], hostHeld: false })
      const k = await p.open(made), below = central()
      await k.admit(below.admit)
      await p.a.sync()
      const remove = (principalHex: string) => codeOf(p.a.session.submitAuthority([{ relation: 'revoke_device', principalHex }]).then(r => { if (!r.ok) throw Object.assign(new Error(), { code: r.code }) }))
      for (const hex of [n.publicKeyHex, made.publicKeyHex, below.hex]) {
        expect(await codeOf(p.a.removeDevice(hex))).toBe('AUTHORITY_DEVICE_RETURNED')
        expect(await remove(hex)).toBe('AUTHORITY_DEVICE_RETURNED')
      }
      // What came in later may
      await n.sync()
      for (const hex of [below.hex, made.publicKeyHex, p.ada.publicKeyHex]) await n.removeDevice(hex)
      expect(await p.has(n, p.ada.id)).toBe(false)
      await p.close(p.h, n, k)
    }, 180_000)
  }

  for (const options of [{ approvers: 'none', keysOnly: true }, { approvers: GROUP }] as const) {
    it(`a device it let in outlasts the old one after the old one took the keyring back (approvers: ${options.approvers}${'keysOnly' in options ? ', no sign-in' : ''})`, async () => {
      const p = await homePage(options)
      let n: LogApplicationSession
      if ('keysOnly' in options) n = await p.phone()
      else { n = await p.waiting(ADA); expect(await n.approveJoinWith(p.home)).toEqual({ applied: true }) }
      await p.a.sync()
      await p.a.removeDevice(p.home.publicKeyHex)
      expect([await p.has(n, p.home.id), n.isMember(), n.can('govern')]).toEqual([false, true, true])
      expect(await codeOf(p.a.removeDevice(n.id))).toBe('AUTHORITY_DEVICE_RETURNED')
      if (options.approvers !== 'none') expect(await codeOf(p.a.propose([{ relation: 'revoke_device', principalHex: n.id }]))).toBe('AUTHORITY_DEVICE_RETURNED')
      await n.removeDevice(p.ada.publicKeyHex)
      // Home comes back on the phone's word; the old device does not
      const again = await n.enrollKeyring(p.home, { scope: 'home', may: ['role:owner'], hostHeld: false }).catch((e: unknown) => e)
      if (asksRules(again)) expect((await n.propose(again.assertions)).applied).toBe(true)
      await p.a.sync()
      expect([await p.has(n, p.home.id), p.a.isMember()]).toEqual([true, false])
      expect(await codeOf(p.a.enrollKeyring(createLogIdentity(), { scope: 'recovery' }))).not.toBe('done')
      await p.close(p.h, n)
    }, 180_000)
  }

  it('on an ordinary page either device removes the other, and the person signs in again', async () => {
    const p = await homePage({ approvers: 'none', ordinary: true })
    const n = await p.phone()
    await p.a.sync()
    await p.a.removeDevice(n.publicKeyHex)
    const next = createLogIdentity(), m = await p.open(next)
    await m.join({ accountId: ADA, attestation: p.attest(next, ADA) })
    expect([m.isMember(), m.can('govern')]).toEqual([true, false])
    await p.a.sync()
    await p.a.confirmDevice(next.id)
    await m.removeDevice(p.ada.id)
    expect([m.can('govern'), m.members().some(x => x.principalHex === p.ada.id)]).toEqual([true, false])
    await p.close(p.h, n, m)
  }, 180_000)

  it('a page that starts to approve every device while an old one is misused: the code wins from then on, also when the old one stops the approving', async () => {
    const p = await page({ approvers: 'none', ordinary: true })
    const phone = createLogIdentity(), n = await p.open(phone)
    await n.join({ accountId: ADA, attestation: p.attest(phone, ADA) })
    const mode = async (app: LogApplicationSession, on: boolean) => {
      const res = await app.session.submitAuthority(on ? [ruleStatement(approvedFirst('every'))] : app.rules('/').filter(rule => rule.may.includes('enter')).map(({ id }) => ({ relation: 'end', id })))
      expect(res).toMatchObject({ ok: true })
    }
    await p.a.sync()
    await p.a.confirmDevice(phone.id)
    await mode(n, true)
    // Who came in before stands as they did
    await p.a.sync()
    await p.a.removeDevice(phone.publicKeyHex)
    const back = await p.waiting(ADA)
    expect(await back.approveJoinWith(p.adaCode)).toEqual({ applied: true })
    await p.a.sync()
    expect(await codeOf(p.a.removeDevice(back.id))).toBe('AUTHORITY_DEVICE_RETURNED')
    await mode(p.a, false)
    expect(await codeOf(p.a.removeDevice(back.id))).toBe('AUTHORITY_DEVICE_RETURNED')
    await back.sync()
    await back.removeDevice(p.ada.publicKeyHex)
    expect(back.members().map(m => m.principalHex)).not.toContain(p.ada.id)
    await p.close(n, back)
  }, 180_000)

  it(`an administrator removes the host's keyring that an owner let in, and no code that lets somebody in`, async () => {
    const p = await homePage({ approvers: 'none', ordinary: true })
    const admin = createLogIdentity(), [first, second] = [central(), central()]
    await p.a.admit({ key: admin.id, gives: [{ may: ['role:admin'] }], as: { account: 'acct:dora' } })
    for (const k of [first, second]) await p.a.admit(k.admit)
    const d = await p.open(admin)
    await d.removeDevice(first.hex)
    expect(await p.has(p.a, first.hex)).toBe(false)
    const before = d.members().map(m => m.principalHex).sort()
    for (const code of [p.adaCode, p.home, p.cemCode]) {
      expect(await codeOf(d.removeDevice(code.id))).toBe('AUTHORITY_UNAUTHORIZED')
      expect((await d.session.submitAuthority([{ relation: 'revoke_device', principalHex: code.id }])).ok).toBe(false)
    }
    expect(d.members().map(m => m.principalHex).sort()).toEqual(before)
    // A member who may not admit removes neither
    expect(await codeOf((await p.open(createLogIdentity())).removeDevice(second.hex))).not.toBe('done')
    await p.close(p.h, d)
  }, 180_000)

  it(`an administrator does not take the way in from another administrator's code first`, async () => {
    const p = await homePage({ approvers: 'none', ordinary: true })
    const [admin, code, late] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    await p.a.admit({ key: admin.id, gives: [{ may: ['role:admin'] }], as: { account: 'acct:dora' } })
    await p.must([{ relation: 'power', who: `acct:${BEN}`, may: ['role:admin'], at: '/' }])
    await p.b.sync()
    await p.b.enrollKeyring(code, { scope: 'recovery', may: ['role:admin'], hostHeld: false })
    await p.b.enrollKeyring(late, { scope: 'paper' })
    const d = await p.open(admin), subject = deviceSubjectOf(code.publicKeyHex), paper = deviceSubjectOf(late.publicKeyHex)
    const tries = async (assertions: readonly AuthorityAssertion[]) => {
      const r = await d.session.submitAuthority(assertions)
      return r.ok ? 'done' : r.code
    }
    const had = { who: subject, may: ['role:admin'], at: '/' } as const, regs = () => d.session.authority!.latest().registers
    /** What ends a role there, by the ids that the administrator's own device has of it. */
    const ends = (who: string) => ending(regs(), who, 'admin')
    for (const assertions of [
      ends(subject),
      [...ends(subject), { relation: 'revoke_device', principalHex: code.id }],
      [...ends(subject), grant(subject, 'reader')],
      [{ relation: 'power', ...had, until: Date.now() + 3_600_000, instead: powerId(regs(), subject, 'admin') }],
      [{ relation: 'ban', subject: `pid:${code.id}`, banned: true }],
      [{ relation: 'revoke_keyring', principalHex: code.id, keeps: [] }],
    ] satisfies AuthorityAssertion[][]) expect(await tries(assertions), JSON.stringify(assertions)).toBe('AUTHORITY_UNAUTHORIZED')
    // To give something, which takes nothing away, is still an administrator's
    expect(await tries([grant(subject, 'reader')])).toBe('done')
    // A code that lets nobody in is no way back; one that is given `admit` later is, however it got it
    expect(await tries([{ relation: 'power', who: paper, may: ['role:admin'], at: '/' }])).toBe('done')
    expect(await tries(ends(paper))).toBe('AUTHORITY_UNAUTHORIZED')
    expect(await tries([{ relation: 'revoke_device', principalHex: late.id }])).toBe('AUTHORITY_UNAUTHORIZED')
    // Nor through a group the code is in
    expect(await tries([{ relation: 'group_member', at: '/', group: 'grp:codes', member: paper }])).toBe('done')
    expect(await tries([{ relation: 'power', who: 'grp:codes', may: ['role:admin'], at: '/' }])).toBe('done')
    await d.sync(); await p.must(ends(paper))
    await d.sync()
    for (const assertion of [{ relation: 'group_member', at: '/', group: 'grp:codes', member: paper, remove: true }, { relation: 'group_member', at: '/', group: 'grp:codes', member: paper, until: Date.now() + 3_600_000 },
      ...ends('grp:codes')] satisfies AuthorityAssertion[]) expect(await tries([assertion]), JSON.stringify(assertion)).toBe('AUTHORITY_UNAUTHORIZED')
    // Its person may, whichever way
    await p.b.sync()
    expect(await p.b.session.submitAuthority(ending(p.b.session.authority!.latest().registers, subject, 'admin'))).toMatchObject({ ok: true })
    await p.b.removeDevice(code.publicKeyHex)
    await d.sync()
    expect(d.keyrings({ accountId: BEN }).map(k => k.principalHex)).toEqual([late.id])
    await p.close(p.h, d)
  }, 180_000)

  it('a code that only reads goes on an administrator\'s word, and its person sees who took it', async () => {
    const p = await homePage({ approvers: 'none', ordinary: true })
    const [admin, code] = [createLogIdentity(), createLogIdentity()]
    await p.a.admit({ key: admin.id, gives: [{ may: ['role:admin'] }], as: { account: 'acct:dora' } })
    await p.b.sync()
    await p.a.enrollKeyring(code, { scope: 'paper' })
    const d = await p.open(admin)
    await d.removeDevice(code.publicKeyHex)
    await p.a.sync()
    expect(p.a.keyrings({ accountId: ADA }).map(k => k.principalHex)).not.toContain(code.id)
    const gone = { keyringHex: code.id, scope: 'paper', accountId: ADA, principalHex: p.ada.id, removedByHex: admin.id }
    expect(p.a.removedKeyrings(ADA)).toMatchObject([gone])
    expect([p.a.removedKeyrings(BEN), d.removedKeyrings(ADA).length]).toEqual([[], 1])
    await p.a.enrollKeyring(code, { scope: 'paper' })
    expect(p.a.removedKeyrings(ADA)).toEqual([])
    await p.close(p.h, d)
  }, 180_000)

  it('an administrator taking back a keyring that lets in nobody any more does not remove an owner\'s device with it', async () => {
    const p = await homePage({ approvers: 'none', ordinary: true })
    const n = await p.phone()
    const admin = createLogIdentity()
    await p.a.admit({ key: admin.id, gives: [{ may: ['role:admin'] }], as: { account: 'acct:dora' } })
    await p.must([...ending(p.a.session.authority!.latest().registers, deviceSubjectOf(p.home.publicKeyHex), 'owner'),
      { relation: 'power', who: deviceSubjectOf(p.home.publicKeyHex), may: ['role:reader'], at: '/' }])
    const d = await p.open(admin)
    expect(await d.session.submitAuthority([{ relation: 'revoke_keyring', principalHex: p.home.id, keeps: [] }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Named, it stays
    await d.removeDevice(p.home.publicKeyHex)
    expect([await p.has(d, p.home.id), await p.has(d, n.id)]).toEqual([false, true])
    await p.close(p.h, n, d)
  }, 180_000)

  it('taken back, takes along what a keyring it let in admitted, unless named', async () => {
    const p = await homePage({ approvers: 'none', ordinary: true })
    const [below, phone, kept] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    await p.h.admit({ key: below.id, gives: [{ may: ['role:owner'] }], as: { keyring: 'recovery' }, wrapKeyHex: bytesToHex(below.wrapPublicKey) })
    const k = await p.open(below)
    for (const d of [phone, kept]) await k.admit({ key: d.id, as: { account: ADA } })
    await p.a.sync()
    // As from a device that knew only of `kept`
    await p.must([{ relation: 'revoke_keyring', principalHex: p.home.id, keeps: [deviceSubjectOf(kept.publicKeyHex).slice(4)] }])
    const left = p.a.members().map(m => m.principalHex)
    expect([p.home, below, phone, kept].map(d => left.includes(d.id))).toEqual([false, false, false, true])
    await p.close(p.h, k)
  }, 180_000)
})

describe('helpers', () => {
  it('bring an approver back on a page where the approvers are named as a group', async () => {
    const p = await page({ approvers: GROUP })
    const helpers = [createLogIdentity(), createLogIdentity()]
    // One approver is enough there, so Ada's own word does it at once
    const asked = await p.a.setGuardians({ guardians: helpers.map((h, i) => ({ publicKeyHex: h.id, wrapPublicKey: h.wrapPublicKey, label: `helper ${i}` })), threshold: 2, delayMs: 0 })
    expect([asked, p.a.guardians !== null]).toEqual([null, true])
    const laptop = createLogIdentity()
    const n = await p.open(laptop)
    const { code } = await n.requestRecovery({ attestation: p.attest(laptop, ADA) })
    for (const h of helpers) await p.enter(h).approveRecovery(laptop.publicKeyHex, { code })
    await n.completeRecovery()
    expect([n.isMember(), p.approves(n)]).toEqual([true, true])
    expect((await n.propose([change])).applied).toBe(true)
    await n.removeDevice(p.ada.publicKeyHex)
    expect(p.approves(n, p.ada.id)).toBe(false)
    await p.close(n)
  }, 180_000)
})

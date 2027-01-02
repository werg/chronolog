import { handIn, said, written, sealed } from './entries.fixture.js'
import { AUTHORITY_DOMAIN, principalIdHexSync, principalOf, type PrincipalId, KEY_SCHEME } from '@chronolog/canonical'
import { createHash } from 'node:crypto'
import { evaluateLogAuthority } from './log-entries.js'
import { describe, expect, it } from 'vitest'
import { agreesOf, ANYONE, NEVER, PAGE, SIGNED_IN, STANDARD_WORDS_REF, type Held, type Place, type Rule, rowIdOf, type RuleRow, GUEST, UNNAMED } from '@chronolog/authority'
import { RIGHTS_REF, rightsWork } from '@chronolog/authority/rights'
import { capsOf, cohortUntil, rulesAsked, authorityStateOf } from './authority-rights.js'
import { epochReaderExpired, capable, isMember, opensWrites, pageRoleOf, groupAdmits } from './authority-asked.js'
import { applyAuthorityEntry, createAuthorityEntry, replayAuthority, verifyHostRequestSignature, signHostRequest, type HostRequestAction } from './authority-fold.js'
import { admissionKey, AuthorityRegisters, founderPower, MAX_RECOVERY_REQUESTS, RECOVERY_REQUEST_TTL_MS, MAX_JOIN_REQUESTS_PER_ACCOUNT, MAX_PROPOSALS_PER_ACCOUNT, proposalIdOf } from './authority-registers.js'
import { canDecideDerivation, credentialNote, guestMaySignal, guestStanding, pageOpensTo, signInviteRedeem, signJoinAttestation, visitorOf } from './authority-credentials.js'
import { deviceSubjectOf } from './authority-values.js'
import { registryAt } from './authority-names.js'
import type { AuthorityAssertion, AuthorityGenesis } from './authority-statements.js'
import { genesisSigners } from './authority-signers.js'
import { writeStatement } from './authority-relations.js'
import { rulesAt } from './authority-acts.js'
import { admitAs, admitKeyringAs, agent, given, grant, inviteOf, revoke, saying, wholeCheck, type Told } from './authority-page.fixture.js'
import { votersOf } from './authority-voters.js'
import { approvedFirst, onlyHere, ruleStatement } from './log-session-rules.js'
import { anchorBinding } from './domain-records.js'
import { registerRowChanges, registersFromRows } from './authority-index.js'
import { encodeKernelCbor, type LogEntry } from '@chronolog/kernel'
import { createPseudonym, createLogIdentity, deriveLogPrincipal, generateEpochKey, groupEpoch, LogSession, REQUEST_FRESHNESS_MS, sealGroupLockbox, addGroupPseudonyms, admitPrincipal, createLog, rotateGroupEpoch } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import type { BootRequest, BootResponse, LogPrincipalIdentity } from './log-session.js'
import { RECOVERY_COMMITMENTS } from './log-recovery.js'
import { createGuardians, openRecoveryShare, rebuildRecoveryKeyring, sealRecoveryShare } from './recovery-shares.js'
import type { DomainProgram } from '@chronolog/kernel'
import { recoveryOf, type StandingRecovery } from './authority-standing.js'
import { newestNo, keyNo, keptLockbox } from './log-testing.js'
import { QUICKJS_INTERPRETER_REF, SEQUENCE_REGISTRY, STANDARD_REGISTRY, ZK_SHOWN_VERIFIER_NAME, ZK_SHOWN_VERIFIER_REF } from './program-registry.js'
import { epochKeyCommitment } from '@chronolog/crypto'

const LOG = 'f'.repeat(64)
/** A key group (its name is 64 hex characters, or `default`). */
const G = 'a'.repeat(64)
const KEYS = `keys:${G}`, AT_KEYS: Place = `keys ${G}`
/** What the genesis gives on a page open to anyone (every key reads and writes), and to every sign-in. */
const OPEN = [{ who: SIGNED_IN, may: ['role:writer'], at: '/' }, { who: ANYONE, may: ['role:writer'], at: '/' }]

const pidOf = (who: LogPrincipalIdentity): string => deviceSubjectOf(who.publicKeyHex)
/** The subject an account acts as (`acct:<account id>`; this file's account ids start `acct:` too). */
const account = (accountId: string): string => `acct:${accountId}`
const rule = (at: Place, may: readonly Held[], ways: Rule['ways'], more: Partial<Rule> & { readonly instead?: string } = {}): AuthorityAssertion => ruleStatement({ at, may, ways, ...more })
/** What is given further up counts here only for who governs there. */
const own = (at: Place): AuthorityAssertion => ruleStatement(onlyHere(at))
/** Who comes in waits for somebody who lets them in: whom the page doesn't name, or everybody. */
const approval = (which: 'unnamed' | 'every', instead?: string): AuthorityAssertion => ruleStatement({ ...approvedFirst(which), ...(instead === undefined ? {} : { instead }) })
/** So many of these have to agree, by default of those who let people in. */
const agreed = (need: number, of: readonly string[] = ['has:admit']): Rule['ways'] => [{ agree: { of: of, need } }]
const ruleAbout = (regs: AuthorityRegisters, at: Place, act: Held): RuleRow => rulesAt(regs, at).find(r => r.may.includes(act))!
const ending = (regs: AuthorityRegisters, at: Place, act: Held): AuthorityAssertion => ({ relation: 'end', id: ruleAbout(regs, at, act).id })

/** A page under the standard rule set and roles: the creator (account `acct:owner`) owns it, `issuer` says who signs in, and `powers`: `writer` goes to every sign-in. */
function setup({ powers = [{ who: SIGNED_IN, may: ['role:writer'], at: '/' }], ...overrides }: Partial<AuthorityGenesis> = {}) {
  const issuer = createLogIdentity()
  const owner = createLogIdentity()
  const genesis: AuthorityGenesis = {
    logId: LOG,
    creator: owner.id, signers: genesisSigners(owner.publicKeyHex),
    creatorAccountId: 'acct:owner',
    rights: RIGHTS_REF,
    words: STANDARD_WORDS_REF, interpreter: QUICKJS_INTERPRETER_REF,
    powers: [{ who: account('acct:owner'), may: ['*'], at: '/' }, { who: pidOf(issuer), may: ['vouch'], at: '/' }, ...powers],
    maxAttestationSkewMs: 300_000,
    ...overrides,
  }
  let regs = AuthorityRegisters.initial(genesis)
  const history: { entry: LogEntry; timeMs: number }[] = []
  const submit = (author: LogPrincipalIdentity, told: readonly Told[], timeMs = 1_000) => {
    const fact = createAuthorityEntry({ logId: LOG, author, authorTimeMs: timeMs, assertions: saying(regs, told) })
    const res = applyAuthorityEntry(genesis, regs, fact.said, timeMs, wholeCheck)
    if (res.ok) {
      regs = res.registers
      history.push({ entry: fact.said, timeMs })
    }
    return res
  }
  /** Whether `who` holds `cap` on `target` (the page by default), at the registers' time or `at`. */
  const can = (who: LogPrincipalIdentity, cap: string, target: string = PAGE, at?: number) => capable(genesis, regs, who.publicKeyHex, cap, target, at)
  /** Whether `who` is a member: a key the page knows, not removed, that reads it. */
  const member = (who: LogPrincipalIdentity) => isMember(genesis, regs, who.publicKeyHex)
  /** The standard role `who`'s capabilities on the page amount to (null: none). */
  const role = (who: LogPrincipalIdentity | string) => pageRoleOf(genesis, regs, typeof who === 'string' ? who : who.publicKeyHex)
  const join = (device: LogPrincipalIdentity, accountId: string, issuedAtMs: number, nowMs: number, signer = issuer) =>
    submit(
      device,
      [
        { relation: 'join', attestation: { accountId, issuerHex: signer.publicKeyHex, issuedAtMs, expiresAtMs: issuedAtMs + 60_000, signatureHex: signJoinAttestation(signer.signingSeed, {
            logId: LOG,
            deviceHex: device.publicKeyHex,
            accountId,
            issuedAtMs,
            expiresAtMs: issuedAtMs + 60_000,
          }) } },
      ],
      nowMs,
    )
  return { genesis, issuer, owner, submit, can, member, role, join, history, regs: () => regs }
}

/** Replaying the page's facts gives the same registers, and so does a stored record of them. */
function expectReplayAgrees(s: ReturnType<typeof setup>): void {
  const replayed = replayAuthority(s.genesis, s.history, wholeCheck)
  expect(replayed.rejected).toBe(0)
  expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
  expect(encodeKernelCbor(AuthorityRegisters.fromRecord(s.regs().toRecord()).toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
}

describe('authority as signed facts', () => {
  it('admits only through holders of admit; an admin appoints admins, never owners', () => {
    const { owner, submit, can } = setup()
    const [writer, admin, peer, stranger] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]

    expect(submit(stranger, admitAs(stranger.id, 'owner'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(submit(owner, admitAs(writer.id, 'writer')).ok).toBe(true)
    expect(submit(writer, admitAs(stranger.id, 'writer'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(submit(owner, admitAs(admin.id, 'admin')).ok).toBe(true)
    // An admin holds every capability of admin, so it appoints another; owner needs govern, which it lacks
    expect(submit(admin, admitAs(peer.id, 'admin')).ok).toBe(true)
    expect(submit(admin, admitAs(stranger.id, 'owner'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(submit(admin, admitAs(stranger.id, 'reader')).ok).toBe(true)

    expect([can(writer, 'write'), can(stranger, 'read'), can(stranger, 'write'), can(peer, 'admit'), can(peer, 'govern')]).toEqual([true, true, false, true, false])
  })

  it('removes devices with the right authority and keeps the creator', () => {
    const { owner, submit, can, member } = setup()
    const writer = createLogIdentity()
    const admin = createLogIdentity()
    submit(owner, admitAs(writer.publicKeyHex, 'writer'))
    submit(owner, admitAs(admin.publicKeyHex, 'admin'))

    expect(submit(writer, [{ relation: 'revoke_device', principalHex: admin.id }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(submit(admin, [{ relation: 'revoke_device', principalHex: owner.id }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(submit(admin, [{ relation: 'revoke_device', principalHex: writer.id }]).ok).toBe(true)
    expect([member(writer), can(writer, 'read')]).toEqual([false, false])
    // A device can always remove itself
    expect(submit(admin, [{ relation: 'revoke_device', principalHex: admin.id }]).ok).toBe(true)
    expect(member(admin)).toBe(false)
    expect(can(owner, 'govern')).toBe(true)
  })

  it('removes what a key was given and its memberships with it: re-admitted, it starts from nothing', () => {
    const s = setup()
    const w = createLogIdentity()
    expect(s.submit(s.owner, [
      ...admitAs(w.publicKeyHex, 'writer', undefined, [{ role: 'reader', target: KEYS }]),
      { relation: 'group_member', at: '/', group: 'grp:team', member: pidOf(w) },
    ]).ok).toBe(true)
    const held = () => s.regs().powersOf(pidOf(w)).map(({ may, at }) => `${may.join()} ${at}`).sort()
    expect(held()).toEqual(['role:reader ' + AT_KEYS, 'role:writer /'])
    expect([...s.regs().groupMembers.values()].map(m => m.member)).toEqual([pidOf(w)])
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: w.id }]).ok).toBe(true)
    expect(held()).toEqual([])
    expect(s.regs().groupMembers.size).toBe(0)
    // Re-admitted with no grant, it holds nothing it held before
    expect(s.submit(s.owner, admitAs(w.id, null)).ok).toBe(true)
    expect([s.regs().revoked.has(w.id), s.member(w), s.can(w, 'read', KEYS)]).toEqual([false, false, false])
    expectReplayAgrees(s)
  })

  it('re-admitting a removed key drops its old account binding unless the admitter dominates that account', () => {
    const s = setup()
    const laptop = createLogIdentity()
    const admin = createLogIdentity()
    // The owner's second device signs in as the owner's account: once the first one confirmed it, it holds owner through it
    expect(s.join(laptop, 'acct:owner', 1_000, 1_000).ok).toBe(true)
    expect(s.can(laptop, 'govern')).toBe(false)
    expect(s.submit(s.owner, admitAs(laptop.id, null, 'acct:owner')).ok).toBe(true)
    expect(s.can(laptop, 'govern')).toBe(true)
    expect(s.submit(s.owner, admitAs(admin.id, 'admin')).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: laptop.id }]).ok).toBe(true)
    expect(s.can(laptop, 'read')).toBe(false)
    // An administrator cannot bring it back as the owner's account: it does not dominate owner
    expect(s.submit(admin, admitAs(laptop.id, null, 'acct:owner'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Re-admitted as a bare key, it starts from nothing: no account, no owner
    expect(s.submit(admin, admitAs(laptop.id, 'reader')).ok).toBe(true)
    expect(s.regs().accounts.has(laptop.id)).toBe(false)
    expect([s.can(laptop, 'read'), s.can(laptop, 'admit'), s.can(laptop, 'govern')]).toEqual([true, false, false])
    // The owner dominates its own account and may bind it again
    expect(s.submit(s.owner, admitAs(laptop.id, null, 'acct:owner')).ok).toBe(true)
    expect(s.can(laptop, 'govern')).toBe(true)
    // A member's removed device that an administrator dominates comes back with its account, as before
    const phone = createLogIdentity()
    expect(s.submit(s.owner, [grant(account('acct:bob'), 'writer')]).ok).toBe(true)
    expect(s.join(phone, 'acct:bob', 1_000, 1_000).ok).toBe(true)
    expect(s.submit(admin, [{ relation: 'revoke_device', principalHex: phone.id }]).ok).toBe(true)
    expect(s.submit(admin, admitAs(phone.id, null)).ok).toBe(true)
    expect([s.regs().accounts.get(phone.id), s.can(phone, 'write'), s.can(phone, 'admit')]).toEqual(['acct:bob', true, false])
    expectReplayAgrees(s)
  })

  it('an invitation gives what it gives once: a retried redemption brings nothing back that was ended', () => {
    const s = setup({ powers: [] })
    const inviteKey = createLogIdentity()
    const guest = createLogIdentity()
    const other = createLogIdentity()
    const redeem = (who: LogPrincipalIdentity, inviteId = inviteOf(s.regs(), inviteKey.publicKeyHex)): AuthorityAssertion[] => [{
      relation: 'redeem', inviteId, signatureHex: signInviteRedeem(inviteKey.signingSeed, { logId: LOG, inviteId, deviceHex: who.publicKeyHex }),
    }]
    expect(s.submit(s.owner, [{ relation: 'invite', publicKeyHex: inviteKey.publicKeyHex, people: 2, until: 5_000, gives: [{ who: GUEST, may: ['role:writer'], at: '/' }] }], 1_000).ok).toBe(true)
    expect(s.submit(guest, redeem(guest), 1_100).ok).toBe(true)
    expect(s.can(guest, 'write')).toBe(true)
    // A retry spends no second use and changes nothing
    expect(s.submit(guest, redeem(guest), 1_200).ok).toBe(true)
    expect(s.regs().invites.get(inviteOf(s.regs(), inviteKey.publicKeyHex))?.uses).toBe(1)
    // Demoted to reader, it cannot redeem its way back to writer (not even after the invite expired)
    expect(s.submit(s.owner, [grant(pidOf(guest), 'reader'), revoke(pidOf(guest), 'writer')], 1_300).ok).toBe(true)
    expect(s.submit(guest, redeem(guest), 1_400).ok).toBe(true)
    expect([s.can(guest, 'read'), s.can(guest, 'write')]).toEqual([true, false])
    // A new device still redeems the invite while it lasts
    expect(s.submit(other, redeem(other), 1_500).ok).toBe(true)
    expect(s.can(other, 'write')).toBe(true)
    expect(s.submit(guest, redeem(guest), 6_000).ok).toBe(true)
    expect(s.can(guest, 'write')).toBe(false)
    expectReplayAgrees(s)
  })

  it('keeps nothing of a redemption that was declined: the next one needs an invitation in force, with a use left', () => {
    const s = setup({ powers: [] }), key = createLogIdentity()
    const redeem = (who: LogPrincipalIdentity, inviteId = inviteOf(s.regs(), key.publicKeyHex)): AuthorityAssertion[] => [{
      relation: 'redeem', inviteId, signatureHex: signInviteRedeem(key.signingSeed, { logId: LOG, inviteId, deviceHex: who.publicKeyHex }),
    }]
    const [again, late] = [createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [approval('unnamed'), { relation: 'invite', publicKeyHex: key.publicKeyHex, people: 3, until: 5_000, gives: [{ who: GUEST, may: ['role:writer'], at: '/' }] }], 1_000).ok).toBe(true)
    for (const who of [again, late]) {
      expect(s.submit(who, redeem(who), 1_100).ok).toBe(true)
      expect(s.submit(s.owner, [{ relation: 'answer_join', key: who.id, yes: false }], 1_200).ok).toBe(true)
    }
    expect(s.regs().invites.get(inviteOf(s.regs(), key.publicKeyHex))).toMatchObject({ uses: 2, waiting: [] })
    // While it is in force it may ask again, for another use
    expect(s.submit(again, redeem(again), 1_300).ok).toBe(true)
    expect(s.regs().invites.get(inviteOf(s.regs(), key.publicKeyHex))?.uses).toBe(3)
    expect(s.submit(late, redeem(late), 1_400)).toMatchObject({ ok: false, code: 'AUTHORITY_INVITE_EXHAUSTED' })
    expect(s.submit(s.owner, [ending(s.regs(), '/', 'enter')], 5_500).ok).toBe(true)
    expect(s.submit(late, redeem(late), 6_000)).toMatchObject({ ok: false, code: 'AUTHORITY_INVITE_EXPIRED' })
    expect(s.can(late, 'write')).toBe(false)
    expectReplayAgrees(s)
  })

  it('lifting a ban needs dominance over the banned principal, as banning does', () => {
    const s = setup()
    const [mod, admin, writer] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [{ relation: 'words', at: '/', name: 'mod', may: ['decide', 'introduce', 'moderate', 'read', 'write'] }]).ok).toBe(true)
    expect(s.submit(s.owner, [
      ...admitAs(mod.publicKeyHex, 'mod'),
      ...admitAs(admin.publicKeyHex, 'admin'),
      ...admitAs(writer.publicKeyHex, 'writer'),
    ]).ok).toBe(true)
    // A moderator bans and lifts the ban on a principal it dominates
    expect(s.submit(mod, [{ relation: 'ban', subject: `pid:${writer.id}`, banned: true }]).ok).toBe(true)
    expect(s.can(writer, 'write')).toBe(false)
    expect(s.submit(mod, [{ relation: 'ban', subject: `pid:${writer.id}`, banned: false }]).ok).toBe(true)
    expect(s.can(writer, 'write')).toBe(true)
    // It cannot lift the owner's ban on an administrator (admit, bind, courier, anchor are not its own)
    expect(s.submit(s.owner, [{ relation: 'ban', subject: `pid:${admin.id}`, banned: true }]).ok).toBe(true)
    expect(s.submit(mod, [{ relation: 'ban', subject: `pid:${admin.id}`, banned: false }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect([s.regs().banned.has(pidOf(admin)), s.can(admin, 'admit')]).toEqual([true, false])
    expect(s.submit(s.owner, [{ relation: 'ban', subject: `pid:${admin.id}`, banned: false }]).ok).toBe(true)
    expect(s.can(admin, 'admit')).toBe(true)
    expectReplayAgrees(s)
  })

  it('banning an account, and lifting that, needs dominance over the account and every device of it that is not removed', () => {
    const s = setup()
    const [mod, host, co, laptop, old, guest] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [
      { relation: 'words', at: '/', name: 'mod', may: ['decide', 'introduce', 'moderate', 'read', 'write'] },
      { relation: 'words', at: '/', name: 'host', may: ['admit', 'decide', 'introduce', 'read', 'write'] },
    ])).toMatchObject({ ok: true })
    expect(s.submit(s.owner, [
      ...admitAs(mod.publicKeyHex, 'mod'), ...admitAs(host.publicKeyHex, 'host'),
      // What its devices are given is the account's, and each of them has it
      ...admitAs(co.publicKeyHex, 'owner', 'acct:co'), ...admitAs(laptop.publicKeyHex, 'reader', 'acct:co'),
      ...admitAs(guest.publicKeyHex, 'writer', 'acct:guest'), ...admitAs(old.publicKeyHex, 'owner', 'acct:guest'),
    ])).toMatchObject({ ok: true })
    const ban = (accountId: string, banned: boolean): AuthorityAssertion[] => [{ relation: 'ban', subject: `acct:${accountId}`, banned }]
    for (const who of [mod, host]) {
      expect(s.submit(who, ban('acct:co', true))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
      expect(s.submit(who, ban('acct:guest', true))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    }
    expect([s.can(co, 'govern'), s.can(guest, 'write')]).toEqual([true, true])
    // Removing a device takes no role from the account. Once it is a writer only, `admit` is enough, as `moderate` is
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: old.id }]).ok).toBe(true)
    expect(s.submit(host, ban('acct:guest', true))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [revoke('acct:acct:guest', 'owner')])).toMatchObject({ ok: true })
    for (const who of [mod, host]) {
      expect(s.submit(who, ban('acct:guest', true)).ok).toBe(true)
      expect(s.can(guest, 'write')).toBe(false)
      expect(s.submit(who, ban('acct:guest', false)).ok).toBe(true)
      expect(s.can(guest, 'write')).toBe(true)
    }
    // Lifting a ban gives the devices back what they hold, so it is judged like banning
    expect(s.submit(s.owner, ban('acct:co', true)).ok).toBe(true)
    expect(s.can(co, 'govern')).toBe(false)
    for (const who of [mod, host]) expect(s.submit(who, ban('acct:co', false))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // A writer bans nobody, and nobody bans the creator, by key or account
    expect(s.submit(guest, ban('acct:nobody', true))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, ban('acct:owner', true))).toMatchObject({ ok: false })
    expectReplayAgrees(s)
  })

  it('signals and links hold back a joined device of a banned account, not only its key, also where anyone may write', () => {
    const s = setup({ powers: OPEN })
    const device = createLogIdentity(), stranger = createLogIdentity()
    expect(s.submit(s.owner, admitAs(device.id, 'writer', 'acct:a')).ok).toBe(true)
    expect(guestMaySignal(s.regs(), device.id, null, 1_000)).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'ban', subject: 'acct:acct:a', banned: true }]).ok).toBe(true)
    expect([guestMaySignal(s.regs(), device.id, null, 1_000), guestMaySignal(s.regs(), stranger.id, null, 1_000)]).toEqual([false, true])
  })

  it('marks a key group stale at the first fact past the end of what a reader was given, and its next epoch clears it', () => {
    const s = setup({ powers: [] })
    const reader = createLogIdentity()
    const name = (displayName: string): AuthorityAssertion => ({ relation: 'display_name', displayName })
    expect(s.submit(s.owner, [...admitAs(reader.id, null), grant(pidOf(reader), 'reader', PAGE, 2_000)], 1_000).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'group_epoch', group: G, epoch: 'c1'.repeat(32), pseudonyms: [] }], 1_100).ok).toBe(true)
    expect(s.can(reader, 'read', KEYS)).toBe(true)
    // Before the expiry nothing narrows read
    expect(s.submit(s.owner, [name('Owner')], 1_500).ok).toBe(true)
    expect(s.regs().staleGroups.has(G)).toBe(false)
    // The first fact past it marks the group, as revoking the grant would have
    expect(s.submit(s.owner, [name('Owner again')], 2_500).ok).toBe(true)
    expect([s.can(reader, 'read', KEYS), s.regs().staleGroups.has(G)]).toEqual([false, true])
    // The next epoch goes only to current readers and clears the mark; later facts do not set it again
    expect(s.submit(s.owner, [{ relation: 'group_epoch', group: G, epoch: 'c2'.repeat(32), pseudonyms: [], left: s.regs().groups.get(G)!.left }], 2_600).ok).toBe(true)
    expect(s.regs().staleGroups.has(G)).toBe(false)
    expect(s.submit(s.owner, [name('Owner')], 3_000).ok).toBe(true)
    expect(s.regs().staleGroups.has(G)).toBe(false)
    expectReplayAgrees(s)
  })

  it('a key made without knowing exactly which departures the log has leaves the group waiting for another: every set of three known against every true one', () => {
    const base = setup(), gone = Array.from({ length: 3 }, () => createLogIdentity())
    const removals = gone.map((who, i) => createAuthorityEntry({ logId: LOG, author: base.owner, authorTimeMs: 2_000 + i, assertions: [{ relation: 'revoke_device', principalHex: who.id }] }))
    /** The page with these of the three removals on its log, then what is said in `more`. */
    const fold = (which: number, more: readonly { readonly said: LogEntry; readonly at: number }[] = []) => {
      const { genesis } = base, admitted = createAuthorityEntry({ logId: LOG, author: base.owner, authorTimeMs: 1_000, assertions: [...gone.flatMap(who => admitAs(who.id, 'reader')), { relation: 'group_epoch', group: G, epoch: 'c1'.repeat(32), pseudonyms: [] }] })
      let regs = AuthorityRegisters.initial(genesis)
      for (const { said, at } of [{ said: admitted.said, at: 1_000 }, ...removals.map((r, i) => ({ said: r.said, at: 2_000 + i })).filter((_, i) => (which >> i & 1) === 1), ...more]) {
        const res = applyAuthorityEntry(genesis, regs, said, at)
        if (!res.ok) throw new Error(`${res.code}: ${res.reason}`)
        regs = res.registers
      }
      return regs
    }
    for (let known = 0; known < 8; known++) {
      const { left } = fold(known).groups.get(G)!
      const { said } = createAuthorityEntry({ logId: LOG, author: base.owner, authorTimeMs: 3_000, assertions: [{ relation: 'group_epoch', group: G, epoch: 'c2'.repeat(32), pseudonyms: [], ...(left === '' ? {} : { left }) }] })
      for (let real = 0; real < 8; real++) {
        const regs = fold(real, [{ said, at: 3_000 }])
        // Also where as many left as it knew of, but not the same ones
        expect(regs.staleGroups.has(G), `known ${known}, on the log ${real}`).toBe(known !== real)
        expect(regs.groups.get(G)!.currentEpoch).toBe('c2'.repeat(32))
        // The next one, made knowing what the log has, settles it
        const again = regs.groups.get(G)!.left
        const next = createAuthorityEntry({ logId: LOG, author: base.owner, authorTimeMs: 4_000, assertions: [{ relation: 'group_epoch', group: G, epoch: 'c3'.repeat(32), pseudonyms: [], ...(again === '' ? {} : { left: again }) }] })
        expect(fold(real, [{ said, at: 3_000 }, { said: next.said, at: 4_000 }]).staleGroups.has(G)).toBe(false)
      }
    }
  })

  it('on a quiet log, content sealed under the epoch an expired reader held is refused from its expiry on, and any writer starts the next epoch without it', () => {
    const s = setup({ powers: [] })
    const reader = createLogIdentity()
    const writer = createLogIdentity()
    const first = 'c1'.repeat(32), second = 'c2'.repeat(32)
    const epoch = (epoch: string): AuthorityAssertion => ({ relation: 'group_epoch', group: G, epoch, pseudonyms: [] })
    expect(s.submit(s.owner, [...admitAs(reader.id, null), grant(pidOf(reader), 'reader', PAGE, 2_000), ...admitAs(writer.id, 'writer')], 1_000).ok).toBe(true)
    expect(s.submit(s.owner, [epoch(first)], 1_100).ok).toBe(true)
    const quiet = s.regs()
    expect(quiet.groups.get(G)!.startedMs).toBe(1_100)
    // No authority fact follows the expiry: content through it is the reader's, content after it is not
    const expired = (epoch: string, t: number): boolean => epochReaderExpired(s.genesis, quiet, G, epoch, t)
    expect([1_500, 2_000, 2_001, 9_000].map(t => expired(first, t))).toEqual([false, false, true, true])
    // Only the current epoch is judged here (nothing is sealed under an older one, a newer one started later)
    expect(expired(second, 9_000)).toBe(false)
    // Keys are given out at the keying device's clock: the expired reader is no recipient after its `until`
    expect([groupAdmits(s.genesis, quiet, G, reader.id), groupAdmits(s.genesis, quiet, G, reader.id, 2_001)]).toEqual([true, false])
    // A writer without courier may start the next epoch once the expiry passed, not before
    expect(s.submit(writer, [epoch(second)], 1_900)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(writer, [epoch(second)], 2_500).ok).toBe(true)
    const rotated = s.regs()
    expect(rotated.groups.get(G)).toMatchObject({ currentEpoch: second, startedMs: 2_500 })
    expect(epochReaderExpired(s.genesis, rotated, G, second, 9_000)).toBe(false)
    expect(rotated.staleGroups.has(G)).toBe(false)
    expectReplayAgrees(s)
  })

  it('has each topic in the domain of the nearest name above it that begins one, else in the root', () => {
    const order = anchorBinding(), s = setup({ settings: { [AUTHORITY_DOMAIN]: { order }, '/': { order }, b: { order }, 'b/c': { order } } })
    const writer = createLogIdentity()
    expect(s.submit(s.owner, admitAs(writer.id, 'writer')).ok).toBe(true)
    const may = () => ['misc', 'bee', 'b', 'b/x', 'b/c', 'b/c/x'].filter(topic => s.can(writer, 'write', `topic:${topic}`))
    expect(may()).toEqual(['misc', 'bee', 'b', 'b/x', 'b/c', 'b/c/x'])
    // A rule holds the page's grant back from all that is below it, whatever history that has
    expect(s.submit(s.owner, [own('b')]).ok).toBe(true)
    expect(may()).toEqual(['misc', 'bee'])
    expect(s.submit(s.owner, [own('*')]).ok).toBe(true)
    expect(may()).toEqual([])
  })

  it('self-admits with a fresh trusted attestation; the page, not the device, decides what it holds', () => {
    const { owner, submit, can, join } = setup()
    const rogue = createLogIdentity()
    const phone = createLogIdentity()
    const laptop = createLogIdentity()

    expect(join(phone, 'acct:bob', 1_000, 1_000, rogue)).toMatchObject({ ok: false, code: 'AUTHORITY_SELF_ADMISSION_REJECTED' })
    expect(join(phone, 'acct:bob', 1_000, 1_000_000)).toMatchObject({ ok: false, code: 'AUTHORITY_SELF_ADMISSION_REJECTED' })
    expect(join(phone, 'acct:bob', 1_000, 1_500).ok).toBe(true)
    // @signed-in holds writer here
    expect([can(phone, 'write'), can(phone, 'admit')]).toEqual([true, false])
    // Admission was decided at its position: it outlives the attestation's expiry
    expect(can(phone, 'write', PAGE, 10_000_000)).toBe(true)

    // A grant to an account reaches every device that signs in as it
    expect(submit(owner, [grant(account('acct:carol'), 'admin')]).ok).toBe(true)
    expect(join(laptop, 'acct:carol', 2_000, 2_000).ok).toBe(true)
    // It reads and writes. The rest waits until somebody says that the device is Carol's
    expect([can(laptop, 'write'), can(laptop, 'admit')]).toEqual([true, false])
    expect(submit(owner, admitAs(laptop.id, null, 'acct:carol')).ok).toBe(true)
    expect(can(laptop, 'admit')).toBe(true)

    // A removed device cannot rejoin by itself
    submit(owner, [{ relation: 'revoke_device', principalHex: phone.id }])
    expect(join(phone, 'acct:bob', 3_000, 3_000)).toMatchObject({ ok: false, code: 'AUTHORITY_SELF_ADMISSION_REJECTED' })
  })

  it('takes an attestation from an issuer whose clock runs a little ahead, and until the expiry its issuer set', () => {
    const { can, join } = setup()
    const early = createLogIdentity()
    const late = createLogIdentity()
    const future = createLogIdentity()
    // Issued 10 s "after" the log's clock: within the skew
    expect(join(early, 'acct:bob', 20_000, 10_000).ok).toBe(true)
    expect(can(early, 'write', PAGE, 10_000)).toBe(true)
    // Used 59 s after issue: still before its expiry (one minute here)
    expect(join(late, 'acct:bob', 1_000, 60_000).ok).toBe(true)
    // Issued further ahead than the skew allows
    expect(join(future, 'acct:bob', 1_000_000, 10_000)).toMatchObject({ ok: false, code: 'AUTHORITY_SELF_ADMISSION_REJECTED' })
  })

  it('creates a page closed to anonymous joins unless its genesis gives @anyone something', async () => {
    const service = new LogService(), visitor = createLogIdentity()
    const { logId } = await createLog(service, { creator: createLogIdentity(), creatorAccountId: 'acct:owner' })
    const join = createAuthorityEntry({ logId, author: visitor, authorTimeMs: Date.now(), assertions: [{ relation: 'join' }] })
    expect(await handIn(service, logId, { domain: 'authority', ...join })).toMatchObject({ ok: false })
  })

  it('takes open joins only on a page that gives @anyone something, and an open join holds what @anyone holds', () => {
    const closed = setup()
    const climber = createLogIdentity()
    expect(closed.submit(climber, [{ relation: 'join' }])).toMatchObject({ ok: false, code: 'AUTHORITY_NOT_OPEN' })
    expect(closed.member(climber)).toBe(false)
    const { submit, can, member } = setup({ powers: OPEN })
    const visitor = createLogIdentity()
    expect(submit(visitor, [{ relation: 'join' }]).ok).toBe(true)
    expect([member(visitor), can(visitor, 'write'), can(visitor, 'admit')]).toEqual([true, true, false])
  })

  it('gives an open join no more than @anyone has, where newcomers get more by default', () => {
    const newcomers = { who: UNNAMED, may: ['role:writer'], at: '/' }
    for (const may of [['role:reader'], ['decide', 'read', 'write']]) {
      const s = setup({ powers: [newcomers, { who: ANYONE, may, at: '/' }] }), visitor = createLogIdentity()
      expect(s.submit(visitor, [{ relation: 'join' }]).ok).toBe(true)
      expect([s.member(visitor), s.can(visitor, 'write'), s.can(visitor, 'introduce')]).toEqual([true, may.includes('write'), false])
      expect(s.regs().admissions.has(admissionKey(pidOf(visitor), '/'))).toBe(false)
      expectReplayAgrees(s)
    }
    // Where it has as much, it is in
    const s = setup({ powers: [newcomers, { who: ANYONE, may: ['role:writer'], at: '/' }] }), visitor = createLogIdentity()
    expect(s.submit(visitor, [{ relation: 'join' }]).ok).toBe(true)
    expect(s.regs().admissions.has(admissionKey(pidOf(visitor), '/'))).toBe(true)
  })

  it('tells a banned key that it is banned when it joins an open page', () => {
    const s = setup({ powers: OPEN }), visitor = createLogIdentity()
    expect(s.submit(s.owner, [{ relation: 'ban', subject: pidOf(visitor), banned: true }]).ok).toBe(true)
    expect(s.submit(visitor, [{ relation: 'join' }])).toMatchObject({ ok: false, code: 'AUTHORITY_BANNED' })
  })

  it('takes nothing out of the rules: neither a withdrawal nor a hiding may name the authority', () => {
    const s = setup()
    for (const a of [{ relation: 'withdraw', domain: 'authority', factIds: ['b'.repeat(64)] }, { relation: 'hide', domain: 'authority', height: 1, factIds: ['b'.repeat(64)] }] as AuthorityAssertion[])
      expect(s.submit(s.owner, [a])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
  })

  it('has no program of this build in its registers, and knows the standard names all the same', () => {
    const regs = setup().regs(), refs = [...STANDARD_REGISTRY, ...SEQUENCE_REGISTRY].map(([, { ref }]) => ref)
    expect([...regs.registry.values()].flat().map(s => s.ref).filter(ref => refs.includes(ref))).toEqual([])
    for (const [name, entry] of STANDARD_REGISTRY) expect(registryAt(regs, name, 1, '/')).toEqual(entry)
    // No domain begins under one, and no entry named it
    expect(registryAt(regs, 'sequencer', 1, '/')).toBeUndefined()
  })

  it('has the program that the log named for a name from then on, and before it the standard one', () => {
    const s = setup(), rotated = `cas:sha256-${'1'.repeat(64)}`
    expect(s.submit(s.owner, [{ relation: 'registry_entry', at: '/', name: ZK_SHOWN_VERIFIER_NAME, ...STANDARD_REGISTRY.get(ZK_SHOWN_VERIFIER_NAME)!, ref: rotated }], 5_000).ok).toBe(true)
    expect([4_000, 5_001].map(at => registryAt(s.regs(), ZK_SHOWN_VERIFIER_NAME, at, '/')?.ref)).toEqual([ZK_SHOWN_VERIFIER_REF, rotated])
  })

  it('takes the joining device\'s wrap key in its join fact, and from a device waiting as a join request', () => {
    const s = setup({ powers: OPEN })
    const wrap = (who: LogPrincipalIdentity) => ({ relation: 'wrap_key' as const, wrapKeyHex: Buffer.from(who.wrapPublicKey).toString('hex') })
    const visitor = createLogIdentity()
    expect(s.submit(visitor, [{ relation: 'join' }, wrap(visitor)]).ok).toBe(true)
    expect(s.regs().wrapKeys.get(visitor.id)).toBe(wrap(visitor).wrapKeyHex)
    // Nothing else rides along with a join
    const other = createLogIdentity()
    expect(s.submit(other, [{ relation: 'join' }, wrap(other), wrap(other)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(other, [wrap(other), { relation: 'join' }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    // A key that reads nothing publishes no wrap key
    const closed = setup()
    expect(closed.submit(other, [wrap(other)])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // A device that waits for approval publishes its wrap key with its request: the approver seals at once
    expect(s.submit(s.owner, [approval('unnamed')]).ok).toBe(true)
    expect(s.submit(other, [{ relation: 'join' }, wrap(other)]).ok).toBe(true)
    expect(s.regs().joinRequests.has(other.id)).toBe(true)
    expect(s.regs().wrapKeys.get(other.id)).toBe(wrap(other).wrapKeyHex)
    expect(s.member(other)).toBe(false)
  })

  it('takes the name a join carries: the member\'s at once, its request\'s until approved', () => {
    const s = setup({ powers: OPEN })
    const wrap = (who: LogPrincipalIdentity) => ({ relation: 'wrap_key' as const, wrapKeyHex: Buffer.from(who.wrapPublicKey).toString('hex') })
    const name = (displayName: string | null) => ({ relation: 'display_name' as const, displayName })
    const attested = (device: LogPrincipalIdentity, accountId: string): AuthorityAssertion => ({ relation: 'join', attestation: { accountId, issuerHex: s.issuer.publicKeyHex, issuedAtMs: 1_000, expiresAtMs: 61_000, signatureHex: signJoinAttestation(s.issuer.signingSeed, { logId: LOG, deviceHex: device.publicKeyHex, accountId, issuedAtMs: 1_000, expiresAtMs: 61_000 }) } })
    const named = () => Object.fromEntries(s.regs().displayNames)
    // An open join: the device's key is named
    const visitor = createLogIdentity()
    expect(s.submit(visitor, [{ relation: 'join' }, wrap(visitor), name('Vera')]).ok).toBe(true)
    expect(named()[`pid:${visitor.id}`]).toBe('Vera')
    // An attested join names the account, for every device of it; a join without a wrap key may still carry one
    const laptop = createLogIdentity()
    expect(s.submit(laptop, [attested(laptop, 'acct:ada'), wrap(laptop), name('Ada')]).ok).toBe(true)
    const phone = createLogIdentity()
    expect(s.submit(phone, [attested(phone, 'acct:ada'), name('Ada L.')]).ok).toBe(true)
    expect(named()['acct:acct:ada']).toBe('Ada L.')
    // The name comes last, once; a join never clears a name
    const other = createLogIdentity()
    expect(s.submit(other, [{ relation: 'join' }, name('X'), wrap(other)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(other, [{ relation: 'join' }, wrap(other), name('X'), name('Y')])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(other, [{ relation: 'join' }, wrap(other), name(null)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    // A key that reads nothing names no one
    expect(setup().submit(other, [name('X')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Under approval (on a page no longer open to anyone) the name waits with the request: approvers
    // see it, and it is the member's once let in
    expect(s.submit(s.owner, [revoke(ANYONE, 'writer'), approval('unnamed')]).ok).toBe(true)
    const grace = createLogIdentity()
    expect(s.submit(grace, [attested(grace, 'acct:grace'), wrap(grace), name('Grace')]).ok).toBe(true)
    expect(s.regs().joinRequests.get(grace.id)).toMatchObject({ accountId: 'acct:grace', displayName: 'Grace' })
    expect(named()['acct:acct:grace']).toBeUndefined()
    expect(s.submit(s.owner, [{ relation: 'answer_join', key: grace.id, yes: true }]).ok).toBe(true)
    expect(named()['acct:acct:grace']).toBe('Grace')
    // Admitted directly, it keeps the name for the identity it claimed; bound to another account, it names no one
    const guest = createLogIdentity()
    expect(s.submit(guest, [attested(guest, 'acct:guest'), wrap(guest), name('Guest')]).ok).toBe(true)
    expect(s.submit(s.owner, admitAs(guest.id, 'reader', 'acct:guest')).ok).toBe(true)
    expect(named()['acct:acct:guest']).toBe('Guest')
    const claimant = createLogIdentity()
    expect(s.submit(claimant, [attested(claimant, 'acct:mallory'), name('Ada')]).ok).toBe(true)
    expect(s.submit(s.owner, admitAs(claimant.id, 'writer', 'acct:other')).ok).toBe(true)
    expect(named()['acct:acct:other']).toBeUndefined()
    // A declined request takes its name with it
    const late = createLogIdentity()
    expect(s.submit(late, [attested(late, 'acct:late'), name('Late')]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'answer_join', key: late.id, yes: false }]).ok).toBe(true)
    expect(named()['acct:acct:late']).toBeUndefined()
    // Replay agrees
    expect(Object.fromEntries(replayAuthority(s.genesis, s.history, wholeCheck).registers.displayNames)).toEqual(named())
  })
})

describe('a page that holds every account back', () => {
  const held = (powers: AuthorityGenesis['powers'] = []) => {
    const s = setup({ powers })
    const admin = createLogIdentity()
    expect(s.submit(s.owner, [...admitAs(admin.id, 'admin', 'acct:admin'), approval('every')]).ok).toBe(true)
    return { ...s, admin }
  }

  it('binds a key to the account it signed in as only for an admitter who holds what the account holds', () => {
    const s = held()
    const phone = createLogIdentity()
    expect(s.join(phone, 'acct:owner', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.get(phone.id)?.accountId).toBe('acct:owner')
    expect(s.submit(s.admin, admitAs(phone.id, 'reader', 'acct:owner'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, admitAs(phone.id, null, 'acct:owner')).ok).toBe(true)
    expect(s.can(phone, 'govern')).toBe(true)
    expectReplayAgrees(s)
  })

  it('counts an account as approved only by who holds what it holds; a sign-in, or an admitter below it, leaves it attested', () => {
    const s = setup({ powers: [] })
    const [admin, phone, tablet, code] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, admitAs(admin.id, 'admin', 'acct:admin')).ok).toBe(true)
    // Both ask while Bea's account holds nothing; then it owns the page
    for (const d of [phone, tablet]) expect(s.join(d, 'acct:bea', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.size).toBe(2)
    expect(s.submit(s.owner, [{ relation: 'power', who: 'acct:acct:bea', may: ['role:owner'], at: '/' }]).ok).toBe(true)
    // On a page that takes the sign-in's word an admitter may let it in as that account, and approves nothing by it
    expect(s.submit(admin, admitAs(phone.id, null, 'acct:bea')).ok).toBe(true)
    expect([s.role(phone), s.can(phone, 'govern'), s.regs().settledJoins.get(phone.id)]).toEqual(['writer', false, false])
    expect(s.submit(s.owner, admitAs(tablet.id, null, 'acct:bea')).ok).toBe(true)
    expect(s.regs().settledJoins.get(tablet.id)).not.toBe(false)
    // So the phone enrolls no keyring: a device the page approved does
    const enroll: AuthorityAssertion = { relation: 'admit', key: code.id, at: '/', as: { keyring: 'recovery' } }
    expect(s.submit(phone, [enroll])).toMatchObject({ ok: false, code: 'AUTHORITY_UNCONFIRMED' })
    expect(s.submit(tablet, [enroll], 2_000).ok).toBe(true)
    expect(s.regs().keyringOwners.get(code.id)).toEqual({ accountId: 'acct:bea', principalHex: tablet.id, atMs: 2_000 })
    // Then nobody enrolls it away
    expect(s.submit(s.owner, [enroll], 3_000).ok).toBe(true)
    expect(s.regs().keyringOwners.get(code.id)?.accountId).toBe('acct:bea')
    expectReplayAgrees(s)
    // Approving the phone itself makes its account its own
    expect(s.submit(tablet, admitAs(phone.id, null, 'acct:bea'), 4_000).ok).toBe(true)
    expect(s.regs().settledJoins.get(phone.id)).not.toBe(false)
  })

  it('gives a key it has not let in the standing of a guest', () => {
    const s = held(OPEN), { genesis, issuer } = s
    const fresh = createLogIdentity()
    const attestation = { issuerHex: issuer.publicKeyHex, issuedAtMs: 1_000, expiresAtMs: 61_000,
      signatureHex: signJoinAttestation(issuer.signingSeed, { logId: LOG, deviceHex: fresh.publicKeyHex, accountId: 'acct:owner', issuedAtMs: 1_000, expiresAtMs: 61_000 }) }
    const fact = written(fresh, { logId: LOG, domain: 'app', at: 1_000, commands: [{ topic: 'book', command: 'sign', input: 1 }], notes: [credentialNote('acct:owner', attestation)] })
    const standing = (regs = s.regs()) => [guestStanding(genesis, regs, fact.said, 'book', 1_000)?.joins ?? false,
      pageOpensTo(genesis, regs, fresh.publicKeyHex, 'acct:owner', 1_000), canDecideDerivation(genesis, regs, fresh.publicKeyHex, { entry: fact.said, timeMs: 1_000 }),
      canDecideDerivation(genesis, regs, fresh.publicKeyHex), opensWrites(regs)]
    expect(standing()).toEqual([false, false, false, false, false])
    // Not on a page that lets sign-ins in: there the same key writes as what its account holds
    expect(s.submit(s.owner, [ending(s.regs(), '/', 'enter')]).ok).toBe(true)
    expect(standing()).toEqual([true, true, true, true, true])
  })
})

describe('authority facts on the service', () => {
  it('stores authority facts on the authority domain, and derives who may do what from the signed facts alone', async () => {
    const host = new LogService()
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, creatorAccountId: 'acct:owner' })

    const forged = createAuthorityEntry({
      logId: genesis.logId,
      author: writer,
      authorTimeMs: 1,
      assertions: admitAs(writer.publicKeyHex, 'owner'),
    })
    const refused = await handIn(host, genesis.logId, { domain: 'authority', ...forged })
    expect(refused.ok).toBe(false)

    const admitted = await admitPrincipal(host, genesis.logId, {
      admitter: owner,
      principalHex: writer.id,
      role: 'writer',
    })
    const boot = await host.boot({ logId: genesis.logId })
    const entries = boot.deltaEntries['authority']!
    // The admission is placed at the time its author signed; no service receipt places it
    const last = entries.at(-1)!
    expect(last.at).toBe(admitted.authorityTimeMs)
    expect(last).not.toHaveProperty('receipt')
    const { registers } = evaluateLogAuthority(genesis, entries.map(e => said(e.entry!)))
    expect(registers.powersOf(pidOf(writer))).toMatchObject([{ who: pidOf(writer), may: ['role:writer'], at: '/', made: { key: owner.id, by: [founderPower(genesis)] } }])
  })
})

describe('host intake of encrypted envelopes', () => {
  async function privateLog(extra?: { readonly ingressRateLimit?: { readonly maxPerWindow: number; readonly windowMs?: number } }) {
    const host = new LogService()
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const group = 'a'.repeat(64)
    const groupKey = generateEpochKey()
    // One pseudonym per member: the log lists only their hashes
    const ownerPseudonym = createPseudonym()
    const writerPseudonym = createPseudonym()
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'acct:owner',
      settings: { '/': { readers: { group } } },
      initialGroups: [groupEpoch(group, groupKey, [ownerPseudonym.publicKey, writerPseudonym.publicKey])],
      ...extra,
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.id, role: 'writer' })
    const factBy = (author: LogPrincipalIdentity) =>
      written(author, { logId: genesis.logId, domain: '/', at: Date.now(), commands: [{ topic: 'notes', command: 'add', input: { text: 'x' } }] })
    return { host, owner, writer, group, genesis, groupKey, factBy, ownerPseudonym, writerPseudonym }
  }

  it('rejects a sealed entry that claims someone else as its author', async () => {
    const { host, writer, group, genesis, groupKey, factBy } = await privateLog()
    const intruder = createLogIdentity()
    const seal = { group, key: groupKey }, own = await sealed(factBy(intruder), intruder, seal)
    // Signed honestly as itself: a non-member may not write
    const asSelf = await handIn(host, genesis.logId, { domain: '/', ...own })
    expect(asSelf.ok).toBe(false)
    // In the writer's name: the signature isn't the writer's
    const spoofed = await handIn(host, genesis.logId, {
      domain: '/',
      ...await sealed(factBy(writer), intruder, seal),
    })
    expect(spoofed.ok).toBe(false)
    if (!spoofed.ok) expect(spoofed).toMatchObject({ code: 'UNAUTHORIZED', reason: 'not on this log' })

    const honest = await sealed(factBy(writer), writer, seal)
    expect((await handIn(host, genesis.logId, { domain: '/', ...honest })).ok).toBe(true)
  })

  it('accepts hidden authors only under pseudonyms the log lists for the epoch', async () => {
    const { host, owner, writer, group, genesis, groupKey, factBy, writerPseudonym } = await privateLog()
    const hiddenAs = (seed: Uint8Array) =>
      sealed(factBy(writer), writer, { group, key: groupKey, hidden: seed })
    expect((await handIn(host, genesis.logId, { domain: '/', ...await hiddenAs(writerPseudonym.seed) })).ok).toBe(true)
    // A pseudonym the log never listed is refused, whoever holds the epoch key
    const stranger = createPseudonym()
    const unlisted = await handIn(host, genesis.logId, { domain: '/', ...await hiddenAs(stranger.seed) })
    expect(unlisted.ok).toBe(false)
    if (!unlisted.ok) expect(unlisted).toMatchObject({ code: 'UNAUTHORIZED', reason: 'not on this log' })
    // Claiming a listed pseudonym without its seed holds no signature
    const own = await hiddenAs(stranger.seed)
    const claimed = await handIn(host, genesis.logId, {
      domain: '/',
      entry: own.entry, keys: [[KEY_SCHEME, writerPseudonym.publicKey]],
    })
    expect(claimed.ok).toBe(false)
    // Members added mid-epoch get pseudonyms listed by a courier of the group (a writer is none)
    await expect(
      addGroupPseudonyms(host, genesis.logId, { admitter: writer, group, epoch: epochKeyCommitment(groupKey), pseudonyms: [stranger.publicKey] }),
    ).rejects.toThrow(/AUTHORITY_UNAUTHORIZED/u)
    await addGroupPseudonyms(host, genesis.logId, { admitter: owner, group, epoch: epochKeyCommitment(groupKey), pseudonyms: [stranger.publicKey] })
    expect((await handIn(host, genesis.logId, { domain: '/', ...await hiddenAs(stranger.seed) })).ok).toBe(true)
  })

  it('rate-limits each hidden sender as its pseudonym, at the per-member limit', async () => {
    const { host, writer, group, genesis, groupKey, factBy, ownerPseudonym, writerPseudonym } = await privateLog({
      ingressRateLimit: { maxPerWindow: 2, windowMs: 3_600_000 },
    })
    const hiddenAs = async (seed: Uint8Array) =>
      handIn(host, genesis.logId, {
        domain: '/',
        ...await sealed(factBy(writer), writer, { group, key: groupKey, hidden: seed }),
      })
    expect((await hiddenAs(writerPseudonym.seed)).ok).toBe(true)
    expect((await hiddenAs(writerPseudonym.seed)).ok).toBe(true)
    const third = await hiddenAs(writerPseudonym.seed)
    if (!third.ok && third.code === 'INGRESS_RATE_LIMITED') expect(third.principalHex).toBe(principalIdHexSync(writerPseudonym.publicKey))
    else expect.fail('expected INGRESS_RATE_LIMITED')
    // Another member's pseudonym has its own budget
    expect((await hiddenAs(ownerPseudonym.seed)).ok).toBe(true)
  })

  it('rate-limits by the window the log names', async () => {
    const clock = { ms: 1_000_000 }
    const host = new LogService({ now: () => clock.ms })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'acct:owner',
      ingressRateLimit: { maxPerWindow: 2, windowMs: 10_000 },
    })
    const post = () =>
      handIn(host, genesis.logId, {
        domain: '/',
        ...written(owner, { logId: genesis.logId, domain: '/', at: clock.ms, commands: [{ topic: 'notes', command: 'add', input: { text: 'x' } }] }),
      })
    expect((await post()).ok).toBe(true)
    expect((await post()).ok).toBe(true)
    const third = await post()
    expect(third.ok).toBe(false)
    if (!third.ok) expect(third.code).toBe('INGRESS_RATE_LIMITED')
    clock.ms += 10_000 // the next 10 s window
    expect((await post()).ok).toBe(true)
    await expect(
      createLog(host, { creator: owner, creatorAccountId: 'acct:owner', ingressRateLimit: { maxPerWindow: 2, windowMs: 0 } }),
    ).rejects.toThrow(/INGRESS_WINDOW_INVALID/u)
  })

  it('refuses an entry in clear for a private domain', async () => {
    const { host, writer, genesis } = await privateLog()
    const entry = written(writer, { logId: genesis.logId, domain: '/', at: 5, commands: [{ topic: 'notes', command: 'add', input: {} }] })
    expect(await handIn(host, genesis.logId, { domain: '/', ...entry })).toMatchObject({ ok: false, code: 'ENTRY_INVALID' })
  })
})

describe('host actions need signed facts or signed requests', () => {
  async function teamLog() {
    const clock = { ms: Date.now() }
    const host = new LogService({ now: () => clock.ms })
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const outsider = createLogIdentity()
    const group = 'b'.repeat(64)
    const key1 = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'acct:owner',
      settings: { '/': { readers: { group } } },
      initialGroups: [groupEpoch(group, key1)],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.id, role: 'writer' })
    // The writer acts after its admission, in authored order
    clock.ms++
    const box = (recipient: LogPrincipalIdentity, epochKey = key1) =>
      sealGroupLockbox({
        logId: genesis.logId,
        group,
        epochKey,
        recipientHex: recipient.id,
        recipientWrapPublicKey: recipient.wrapPublicKey,
      })
    const req = <B>(signer: LogPrincipalIdentity, action: HostRequestAction, body: B, logId = genesis.logId) =>
      signHostRequest({ to: host.address, action, logId, body, issuedAtMs: Date.now(), signer })
    return { host, clock, owner, writer, outsider, group, key1, genesis, box, req }
  }

  it('stores only lockboxes from readers that match the on-log key commitment, once', async () => {
    const { host, owner, writer, outsider, group, genesis, box, req } = await teamLog()
    const good = await box(writer)
    expect((await host.storeLockboxes(genesis.logId, req(outsider, 'store_lockboxes', { lockboxes: [good] }))).ok).toBe(false)
    const forged = await box(writer, generateEpochKey())
    expect((await host.storeLockboxes(genesis.logId, req(owner, 'store_lockboxes', { lockboxes: [forged] }))).ok).toBe(false)
    const request = req(owner, 'store_lockboxes', { lockboxes: [good] })
    expect((await host.storeLockboxes(genesis.logId, request)).ok).toBe(true)
    expect((await host.storeLockboxes(genesis.logId, request)).ok).toBe(false) // replayed nonce
    // A slot is written once: another sealing of the same key for it is answered as present, per
    // slot, and the first box stays
    const replacement = await box(writer)
    const other = await box(owner)
    expect(await host.storeLockboxes(genesis.logId, req(owner, 'store_lockboxes', { lockboxes: [replacement, other, other] }))).toEqual({ ok: true, present: [0, 2] })
    expect(await keptLockbox(host, genesis.logId, group, 1, writer.id, writer)).toEqual(good)
    expect(await keptLockbox(host, genesis.logId, group, 1, owner.id, owner)).toEqual(other)
  })

  it('refuses requests issued too far from the service clock, so a replay cannot outlive its nonce', async () => {
    const { host, clock, owner, writer, genesis, box } = await teamLog()
    const good = await box(writer)
    const at = (issuedAtMs: number) =>
      signHostRequest({ to: host.address, action: 'store_lockboxes', logId: genesis.logId, body: { lockboxes: [good] }, issuedAtMs, signer: owner })
    expect(await host.storeLockboxes(genesis.logId, at(clock.ms - REQUEST_FRESHNESS_MS - 1))).toEqual({ ok: false, reason: `REQUEST_STALE:${clock.ms}` })
    expect(await host.storeLockboxes(genesis.logId, at(clock.ms + REQUEST_FRESHNESS_MS + 1))).toEqual({ ok: false, reason: `REQUEST_STALE:${clock.ms}` })
    const request = at(clock.ms)
    expect((await host.storeLockboxes(genesis.logId, request)).ok).toBe(true)
    // Once its nonce is forgotten, the request is already stale
    clock.ms += REQUEST_FRESHNESS_MS + 1
    expect(await host.storeLockboxes(genesis.logId, request)).toEqual({ ok: false, reason: `REQUEST_STALE:${clock.ms}` })
  })

  it('accepts a signed boot only while fresh', async () => {
    const { host, clock, writer, genesis } = await teamLog()
    const bootAs = (issuedAtMs: number) => signHostRequest({ to: host.address, action: 'read', logId: genesis.logId, body: null, issuedAtMs, signer: writer })
    const proof = bootAs(clock.ms)
    expect((await host.boot({ logId: genesis.logId, reader: proof })).authenticated).toBe(true)
    expect((await host.boot({ logId: genesis.logId, reader: proof })).authenticated).toBe(true)
    const old = bootAs(clock.ms - REQUEST_FRESHNESS_MS - 1)
    await expect(host.boot({ logId: genesis.logId, reader: old })).rejects.toThrow('REQUEST_STALE')
  })

  it('keeps an opened key and pseudonym only if the log named them, then writes hidden under the pseudonym', async () => {
    // A service that answers boots with a lockbox of its own choosing
    let forged: Awaited<ReturnType<typeof sealGroupLockbox>> | null = null
    class LyingService extends LogService {
      override async boot(request: BootRequest): Promise<BootResponse> {
        const res = await super.boot(request)
        return forged === null ? res : { ...res, lockboxes: [forged] }
      }
    }
    const host = new LyingService()
    const owner = createLogIdentity()
    const member = createLogIdentity()
    const group = 'c'.repeat(64)
    const key1 = generateEpochKey()
    const pseudonym = createPseudonym()
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'acct:owner',
      settings: { '/': { readers: { group }, authorTime: 'sealed' } },
      initialGroups: [groupEpoch(group, key1, [pseudonym.publicKey])],
    })
    const seal = (epochKey: Uint8Array, pseudonymSeed: Uint8Array) =>
      sealGroupLockbox({
        logId: genesis.logId,
        group,
        epochKey,
        recipientHex: member.id,
        recipientWrapPublicKey: member.wrapPublicKey,
        pseudonymSeed,
      })
    await admitPrincipal(host, genesis.logId, {
      admitter: owner,
      principalHex: member.id,
      role: 'writer',
      lockboxes: [await seal(key1, pseudonym.seed)],
    })
    const notes: DomainProgram = {
      hash: 'd'.repeat(64),
      reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
    }
    const session = () =>
      new LogSession({
        logId: genesis.logId,
        identity: member,
        host,
        genesis,
        programs: [notes],
        initialBindings: [{ topic: 'notes', programHash: notes.hash, initialState: [] }],
      })

    for (const lie of [await seal(generateEpochKey(), pseudonym.seed), await seal(key1, createPseudonym().seed)]) {
      forged = lie
      const lied = session()
      expect((await lied.bootFromHost()).unwrappedLockboxCount).toBe(0)
      expect(keyNo(lied, group, 1)).toBeNull()
    }

    forged = null
    const honest = session()
    expect((await honest.bootFromHost()).unwrappedLockboxCount).toBe(1)
    expect(keyNo(honest, group, 1)?.key).toEqual(key1)
    await honest.authorCommand({ topic: 'notes', command: 'add', input: { text: 'quiet' } })
    const synced = await honest.syncWithHost()
    expect(synced.rejected).toEqual([])
    expect(synced.pushedCount).toBe(1)
  })

  it('rotates groups only through couriers of the group', async () => {
    const { host, owner, writer, group, genesis, box, req } = await teamLog()
    const key2 = generateEpochKey()
    const boxes = [await box(owner, key2), await box(writer, key2)]
    // A writer reads the group but carries no keys (courier)
    await expect(
      rotateGroupEpoch(host, genesis.logId, { rotator: writer, next: groupEpoch(group, key2), newLockboxes: boxes }),
    ).rejects.toThrow(/AUTHORITY_UNAUTHORIZED/u)
    const rot = await rotateGroupEpoch(host, genesis.logId, { rotator: owner, next: groupEpoch(group, key2), newLockboxes: boxes })
    expect(rot.authorityTimeMs).toBeGreaterThan(0)
    expect((await host.standing(genesis.logId, req(writer, 'standing', {}))).epochs).toEqual({ [group]: epochKeyCommitment(key2) })
  })

  it('deletes a log only for a holder of govern', async () => {
    const { host, owner, writer, outsider, genesis, req } = await teamLog()

    await expect(host.deleteLog(req(writer, 'delete_log', {}))).rejects.toThrow(/govern/u)
    await expect(host.deleteLog(req(outsider, 'delete_log', {}))).rejects.toThrow(/govern/u)
    expect((await host.deleteLog(req(owner, 'delete_log', {}))).deletedLogId).toBe(genesis.logId)
  })
})

describe('key groups as targets', () => {
  it('a rule limits read on a key group to what is given there; only who governs above it reaches past it', () => {
    const s = setup()
    const [admin, writer, listed] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [...admitAs(admin.id, 'admin'), ...admitAs(writer.id, 'writer'), ...admitAs(listed.id, 'reader')]).ok).toBe(true)
    const admits = (d: LogPrincipalIdentity) => groupAdmits(s.genesis, s.regs(), G, d.publicKeyHex)
    // Without one, every reader of the page holds the group's keys
    expect([admin, writer, listed, s.owner].map(admits)).toEqual([true, true, true, true])
    // To write it takes govern: an admin may not
    expect(s.submit(admin, [own(AT_KEYS)])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [own(AT_KEYS), grant(pidOf(listed), 'reader', KEYS)]).ok).toBe(true)
    expect([admin, writer, listed, s.owner].map(admits)).toEqual([false, false, true, true])
    // Nothing else from above reaches below it either: the admin carries no keys there
    expect([s.can(admin, 'courier', KEYS), s.can(admin, 'courier')]).toEqual([false, true])
    // Its end gives the group back to every reader
    expect(s.submit(s.owner, [ending(s.regs(), AT_KEYS, '*')]).ok).toBe(true)
    expect([admin, writer].map(admits)).toEqual([true, true])
    expectReplayAgrees(s)
  })

  it('names device keys by principal id: a full ML-DSA-65 key is no subject, its pid is', () => {
    const s = setup()
    const [listed, other] = [createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [own(AT_KEYS)]).ok).toBe(true)
    expect(s.submit(s.owner, [grant(listed.id, 'reader', KEYS)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(s.owner, [grant(`pid:${'F'.repeat(64)}`, 'reader', KEYS)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(s.owner, [grant(pidOf(listed), 'reader', KEYS)]).ok).toBe(true)
    expect(groupAdmits(s.genesis, s.regs(), G, listed.id)).toBe(true)
    expect(groupAdmits(s.genesis, s.regs(), G, other.id)).toBe(false)
  })
})

describe('open pages, organization groups and join requests', () => {
  const groupJoin = (s: ReturnType<typeof setup>, device: LogPrincipalIdentity, accountId: string, groups: string[], signed = groups, nowMs = 1_000) =>
    s.submit(device, [{ relation: 'join', attestation: { accountId, issuerHex: s.issuer.publicKeyHex, issuedAtMs: nowMs, expiresAtMs: nowMs + 60_000, signatureHex: signJoinAttestation(s.issuer.signingSeed, { logId: LOG, deviceHex: device.publicKeyHex, accountId, issuedAtMs: nowMs, expiresAtMs: nowMs + 60_000, groups: signed }), ...(groups.length > 0 ? { groups } : {}) } }], nowMs)

  it('opens and closes the page to anyone after genesis; an open join holds only while @anyone has something', () => {
    const s = setup()
    const visitor = createLogIdentity()
    expect(s.submit(visitor, [{ relation: 'join' }])).toMatchObject({ ok: false, code: 'AUTHORITY_NOT_OPEN' })
    // Only a holder of admit (and of what the role gives) opens the page
    expect(s.submit(visitor, [grant(ANYONE, 'writer')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [grant(ANYONE, 'writer')]).ok).toBe(true)
    expect(s.submit(visitor, [{ relation: 'join' }]).ok).toBe(true)
    expect([s.member(visitor), s.can(visitor, 'write'), s.role(visitor)]).toEqual([true, true, 'writer'])
    // Narrowing @anyone to reader narrows the visitor with it
    expect(s.submit(s.owner, [revoke(ANYONE, 'writer'), grant(ANYONE, 'reader')]).ok).toBe(true)
    expect([s.can(visitor, 'read'), s.can(visitor, 'write'), s.role(visitor)]).toEqual([true, false, 'reader'])
    // Closing it takes the visitor's membership away
    expect(s.submit(s.owner, [revoke(ANYONE, 'reader')]).ok).toBe(true)
    expect([s.member(visitor), s.role(visitor)]).toEqual([false, null])
    expectReplayAgrees(s)
  })

  it('holds open joins back as requests while the page requires approval', () => {
    const s = setup({ powers: OPEN })
    const visitor = createLogIdentity()
    expect(s.submit(s.owner, [approval('unnamed')]).ok).toBe(true)
    expect(s.submit(visitor, [{ relation: 'join' }]).ok).toBe(true)
    expect(s.member(visitor)).toBe(false)
    expect(s.regs().joinRequests.get(visitor.id)).toEqual({ requestedAtMs: 1_000 })
  })

  it('gives devices of organization group members what the page gives the group, only while it does', () => {
    const s = setup({ powers: [{ who: SIGNED_IN, may: ['role:reader'], at: '/' }] })
    const [ada, bob, eve] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(ada, [grant('org:github-org:acme', 'writer')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [grant('org:github-org:acme', 'writer')]).ok).toBe(true)
    expect(groupJoin(s, ada, 'gh:ada', ['github-org:acme', 'google-domain:acme.com']).ok).toBe(true)
    expect(groupJoin(s, bob, 'gh:bob', ['github-org:other']).ok).toBe(true)
    expect([s.can(ada, 'write'), s.can(bob, 'write'), s.can(bob, 'read')]).toEqual([true, false, true])
    expect(s.role(ada)).toBe('writer')
    // A device cannot claim groups its attestation did not name
    expect(groupJoin(s, eve, 'gh:eve', ['github-org:acme'], [])).toMatchObject({ ok: false, code: 'AUTHORITY_ATTESTATION_INVALID' })
    // Revoking the group's grant leaves what @signed-in holds
    expect(s.submit(s.owner, [revoke('org:github-org:acme', 'writer')]).ok).toBe(true)
    expect([s.can(ada, 'write'), s.can(ada, 'read')]).toEqual([false, true])
    expect(s.role(ada)).toBe('reader')
  })

  it('keeps join requests fair: one account cannot push out others', () => {
    const s = setup()
    expect(s.submit(s.owner, [approval('unnamed')]).ok).toBe(true)
    const honest = createLogIdentity()
    expect(groupJoin(s, honest, 'mail:honest', []).ok).toBe(true)
    for (let i = 0; i < MAX_JOIN_REQUESTS_PER_ACCOUNT + 4; i++) expect(groupJoin(s, createLogIdentity(), 'mail:flood', []).ok).toBe(true)
    const requests = [...s.regs().joinRequests.values()]
    expect(requests.filter(r => r.accountId === 'mail:flood')).toHaveLength(MAX_JOIN_REQUESTS_PER_ACCOUNT)
    expect(s.regs().joinRequests.has(honest.id)).toBe(true)
  })

  it('gives @unnamed to whoever was given nothing by name; a sign-in that the page gives nothing waits, and a device holds what its account holds', () => {
    const s = setup()
    const before = createLogIdentity()
    expect(s.join(before, 'acct:early', 1_000, 1_000).ok).toBe(true)
    expect(s.role(before)).toBe('writer')
    expect(given(s.regs(), UNNAMED)).toEqual([])

    // It is given as everything is: by whoever has it to give. An unknown role is malformed
    const admin = createLogIdentity()
    expect(s.submit(s.owner, admitAs(admin.id, 'admin')).ok).toBe(true)
    expect(s.submit(before, [grant(UNNAMED, 'reader')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(admin, [grant(UNNAMED, 'reader')]).ok).toBe(true)
    expect([given(s.regs(), UNNAMED), s.submit(admin, [revoke(UNNAMED, 'reader')]).ok]).toEqual([['role:reader'], true])
    expect(s.submit(s.owner, [{ relation: 'power', who: UNNAMED, may: ['role:nobody'], at: '/' }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })

    // Taking @signed-in's grant away: the device that joined through it holds nothing now
    expect(s.submit(s.owner, [revoke(SIGNED_IN, 'writer')]).ok).toBe(true)
    expect([s.role(before), s.member(before)]).toEqual([null, false])
    // A sign-in the page grants nothing waits as a join request; the owner's account, or an organization grant, admits
    const stranger = createLogIdentity()
    expect(s.join(stranger, 'acct:stranger', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.get(stranger.id)?.accountId).toBe('acct:stranger')
    expect(s.regs().settledJoins.has(stranger.id)).toBe(false)
    expect(s.member(stranger)).toBe(false)
    const ownerTablet = createLogIdentity()
    expect(s.join(ownerTablet, 'acct:owner', 1_000, 1_000).ok).toBe(true)
    expect([s.role(ownerTablet), s.can(ownerTablet, 'write'), s.can(ownerTablet, 'govern')]).toEqual(['writer', true, false])
    expect(s.submit(s.owner, [grant('org:github-org:acme', 'writer')]).ok).toBe(true)
    const colleague = createLogIdentity()
    expect(groupJoin(s, colleague, 'acct:colleague', ['github-org:acme']).ok).toBe(true)
    expect(s.can(colleague, 'write')).toBe(true)

    // Approving with no role and no default: the device holds what its account gets, now and later
    expect(s.submit(admin, [{ relation: 'answer_join', key: colleague.id, yes: true }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(admin, [{ relation: 'answer_join', key: stranger.id, yes: true }]).ok).toBe(true)
    expect([s.regs().settledJoins.get(stranger.id), s.regs().accounts.get(stranger.id)]).toEqual([true, 'acct:stranger'])
    expect(s.role(stranger)).toBe(null)
    expect(s.submit(admin, [grant(account('acct:stranger'), 'writer')]).ok).toBe(true)
    expect(s.can(stranger, 'write')).toBe(true)
    expect(s.submit(admin, [revoke(account('acct:stranger'), 'writer'), grant(account('acct:stranger'), 'reader')]).ok).toBe(true)
    expect([s.can(stranger, 'read'), s.can(stranger, 'write')]).toEqual([true, false])
    // Taking the account's grant away leaves the device what its other sources give: none here
    expect(s.submit(admin, [revoke(account('acct:stranger'), 'reader')]).ok).toBe(true)
    expect([s.role(stranger), s.member(stranger)]).toEqual([null, false])

    // Where there is something for them, whoever is let in has it without being given it
    expect(s.submit(s.owner, [{ relation: 'power', who: UNNAMED, may: ['role:reader'], at: '/' }, approval('unnamed')]).ok).toBe(true)
    const late = createLogIdentity()
    expect(s.join(late, 'acct:late', 1_000, 1_000).ok).toBe(true)
    expect(s.submit(admin, [{ relation: 'answer_join', key: late.id, yes: true }]).ok).toBe(true)
    expect([s.role(late), s.can(late, 'write'), given(s.regs(), account('acct:late'))]).toEqual(['reader', false, []])

    // A device of an account holding owner needs an owner's approval, as granting owner does
    expect(s.submit(admin, [grant(account('acct:boss'), 'owner')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [grant(account('acct:boss'), 'owner'), approval('every', ruleAbout(s.regs(), '/', 'enter').id)]).ok).toBe(true)
    const boss = createLogIdentity()
    expect(s.join(boss, 'acct:boss', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.has(boss.id)).toBe(true)
    expect(s.submit(admin, [{ relation: 'answer_join', key: boss.id, yes: true }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [{ relation: 'answer_join', key: boss.id, yes: true }]).ok).toBe(true)
    expect(s.role(boss)).toBe('owner')
    // Only an owner ends what makes one. Whoever was given nothing else by name is among the others again
    expect(s.submit(admin, [revoke(account('acct:boss'), 'owner')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [revoke(account('acct:boss'), 'owner')]).ok).toBe(true)
    expect(s.role(boss)).toBe('reader')

    // Membership and role agree for every device, and replay agrees with the registers
    for (const d of [before, stranger, ownerTablet, colleague, late, boss, admin]) {
      expect(s.member(d), d.id.slice(0, 8)).toBe(s.role(d) !== null)
    }
    expectReplayAgrees(s)
  })

  it('what whoever wasn\'t named gets takes the vote of those whom a rule names for that', () => {
    const s = setup()
    const [a, b] = [createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [
      ...admitAs(a.publicKeyHex, 'admin', 'acct:a'),
      ...admitAs(b.publicKeyHex, 'admin', 'acct:b'),
      rule('/', ['admit'], agreed(2), { to: UNNAMED }),
    ]).ok).toBe(true)
    // Anybody else gets it from one alone
    expect(s.submit(a, [grant(account('acct:c'), 'reader')]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'power', who: UNNAMED, may: ['role:reader'], at: '/' }])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
    const nonce = '1'.repeat(32)
    const assertions: AuthorityAssertion[] = [{ relation: 'power', who: UNNAMED, may: ['role:reader'], at: '/' }]
    expect(s.submit(a, [{ relation: 'propose', nonce, expiresAtMs: 1_000_000, assertions }]).ok).toBe(true)
    expect(given(s.regs(), UNNAMED)).toEqual([])
    expect(s.submit(b, [{ relation: 'voice', proposalId: proposalIdOf(LOG, nonce, assertions), says: 'yes' }]).ok).toBe(true)
    expect(given(s.regs(), UNNAMED)).toEqual(['role:reader'])
  })
})

describe('where several have to agree', () => {
  it('puts nobody back among the approvers without a vote once their time has ended, also where nothing was said since', () => {
    const s = setup(), [ann, ben, dan] = [createLogIdentity(), createLogIdentity(), createLogIdentity()], board = 'grp:board'
    const into = (who: string, untilMs?: number): AuthorityAssertion => ({ relation: 'group_member', at: '/', group: board, member: account(`acct:${who}`), ...(untilMs === undefined ? {} : { until: untilMs }) })
    expect(s.submit(s.owner, [...admitAs(ann.id, 'admin', 'acct:ann'), ...admitAs(ben.id, null, 'acct:ben'), ...admitAs(dan.id, null, 'acct:dan'), into('ann'), into('ben'), into('dan', 5_000),
      rule('/', ['govern'], agreed(2, [board]))]).ok).toBe(true)
    // Nor for longer than the vote said
    for (const longer of [into('dan'), into('dan', 6_000)]) expect(s.submit(ann, [longer], 4_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
    // Nor for less long: who is asked is for them to say
    expect(s.submit(ann, [into('dan', 4_800)], 4_500)).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
    expect(s.submit(ann, [into('dan')], 9_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
  })

  const nonce = (i: number) => i.toString(16).padStart(32, '0')
  /** An owner, two admins of account a (two devices), one of account b, and a writer. */
  function org(overrides?: Partial<AuthorityGenesis>) {
    const s = setup(overrides)
    const [a1, a2, b, writer] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [
      ...admitAs(a1.publicKeyHex, 'admin', 'acct:a'),
      ...admitAs(a2.publicKeyHex, 'admin', 'acct:a'),
      ...admitAs(b.publicKeyHex, 'admin', 'acct:b'),
      ...admitAs(writer.publicKeyHex, 'writer', 'acct:w'),
    ]).ok).toBe(true)
    const propose = (who: LogPrincipalIdentity, told: readonly Told[], n: number, expiresAtMs = 1_000_000, timeMs = 1_000) => {
      const assertions = saying(s.regs(), told)
      const res = s.submit(who, [{ relation: 'propose', nonce: nonce(n), expiresAtMs, assertions }], timeMs)
      return { res, id: proposalIdOf(LOG, nonce(n), assertions) }
    }
    const endorse = (who: LogPrincipalIdentity, proposalId: string, timeMs = 1_000) => s.submit(who, [{ relation: 'voice', proposalId, says: 'yes' }], timeMs)
    /** Who counts where it takes several to govern. */
    const approvers = () => { const row = ruleAbout(s.regs(), '/', 'govern'); return votersOf(authorityStateOf(s.genesis, s.regs()), row, agreesOf(row)[0]!, s.regs().timeMs) }
    return { ...s, a1, a2, b, writer, propose, endorse, approvers }
  }
  const QUORUM = rule('/', ['govern'], agreed(2))
  const route = (branch: string): AuthorityAssertion => ({ relation: 'route', key: 'default', branch })

  it('a rule about governing is written by who governs, asks for all that takes it, and leaves day-to-day work direct', () => {
    const s = org()
    // An admin (admit, not govern) cannot write it; an owner can
    expect(s.submit(s.a1, [QUORUM])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [QUORUM]).ok).toBe(true)
    expect(ruleAbout(s.regs(), '/', 'govern')).toMatchObject({ may: ['govern'], ways: agreed(2), made: { key: s.owner.id, by: [founderPower(s.genesis)] } })
    expect(s.approvers()).toEqual(['acct:acct:a', 'acct:acct:b', 'acct:acct:owner'])

    // Whoever tries it is told which rule to ask
    for (const gated of [
      [{ relation: 'words', at: '/', name: 'mod', may: ['moderate', 'read'] }],
      [own(AT_KEYS)],
      [route('main')],
      [ending(s.regs(), '/', 'govern')],
    ] as AuthorityAssertion[][]) {
      expect(s.submit(s.owner, gated), gated[0]!.relation).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS', rules: [ruleAbout(s.regs(), '/', 'govern').id], assertions: gated })
    }
    for (const who of [s.a1, s.writer]) expect(s.submit(who, [route('main')])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })

    // Day-to-day work stays direct, and so does what is given to whoever wasn't named
    expect(s.submit(s.a1, [grant(UNNAMED, 'reader')]).ok).toBe(true)
    expect(s.submit(s.a1, [revoke(UNNAMED, 'reader')]).ok).toBe(true)
    const reader = createLogIdentity()
    expect(s.submit(s.a1, admitAs(reader.id, 'reader')).ok).toBe(true)
    expect(s.submit(s.a1, [{ relation: 'revoke_device', principalHex: reader.id }]).ok).toBe(true)
    expect(s.submit(s.a1, [approval('unnamed')]).ok).toBe(true)
    expect(s.join(createLogIdentity(), 'acct:owner', 1_000, 1_000).ok).toBe(true)
    // Lifting that is governance again
    expect(s.submit(s.owner, [ending(s.regs(), '/', 'enter')])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
  })

  it('whoever gives a word that a rule is about needs what the rule asks: an owner alone makes no owner', () => {
    const s = org()
    expect(s.submit(s.owner, [QUORUM]).ok).toBe(true)
    expect(s.submit(s.owner, [grant(account('acct:sock'), 'owner')])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
  })

  it('applies a proposal once enough different people agree; a person counts once', () => {
    const s = org()
    expect(s.submit(s.owner, [QUORUM]).ok).toBe(true)
    // A writer may propose, and has no voice
    const asked = s.propose(s.writer, [route('main')], 1)
    expect([asked.res.ok, s.regs().proposals.get(asked.id)]).toMatchObject([true, { guest: true, voices: {} }])
    const { res, id } = s.propose(s.a1, [{ relation: 'power', who: UNNAMED, may: ['role:reader'], at: '/' }, route('main')], 2)
    expect(res.ok).toBe(true)
    expect(Object.keys(s.regs().proposals.get(id)!.voices)).toEqual(['acct:acct:a'])
    // a's second device adds no account
    expect(s.endorse(s.a2, id).ok).toBe(true)
    expect(s.regs().proposals.has(id)).toBe(true)
    expect(given(s.regs(), UNNAMED)).toEqual([])
    expect(s.endorse(s.writer, id)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // b's voice makes two people: both assertions apply in that fact
    expect(s.endorse(s.b, id).ok).toBe(true)
    expect(s.regs().proposals.has(id)).toBe(false)
    expect(given(s.regs(), UNNAMED)).toEqual(['role:reader'])
    expect(s.regs().routes.get('default')).toBe('main')
    expect(s.endorse(s.b, id)).toMatchObject({ ok: false, code: 'AUTHORITY_PROPOSAL_UNKNOWN' })
  })

  it('checks each proposed assertion as its holder would, and refuses the fact that fails one', () => {
    const s = org()
    expect(s.submit(s.owner, [QUORUM]).ok).toBe(true)
    // Only the founder ends what the founder began with: those who decide govern together, but are not them
    expect(s.propose(s.a1, [revoke(account('acct:owner'), 'owner')], 3).res).toMatchObject({ ok: false, code: 'AUTHORITY_FOUNDER' })
    expect(s.regs().proposals.size).toBe(0)
    // A device cannot propose what it does for itself
    expect(s.submit(s.a1, [{ relation: 'propose', nonce: nonce(4), expiresAtMs: 1_000_000, assertions: [{ relation: 'join' }] }]))
      .toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
  })

  it('lapses, withdraws, and counts only those who are still here', () => {
    const s = org()
    expect(s.submit(s.owner, [QUORUM]).ok).toBe(true)
    const lapsing = s.propose(s.a1, [route('main')], 5, 2_000)
    expect(lapsing.res.ok).toBe(true)
    expect(s.endorse(s.b, lapsing.id, 2_001)).toMatchObject({ ok: false, code: 'AUTHORITY_PROPOSAL_EXPIRED' })
    expect(s.propose(s.a1, [route('main')], 6, 2_000 + 31 * 24 * 3600_000).res).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })

    const w = s.propose(s.b, [route('main')], 7)
    expect(s.submit(s.a1, [{ relation: 'withdraw_proposal', proposalId: w.id }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.b, [{ relation: 'withdraw_proposal', proposalId: w.id }]).ok).toBe(true)
    expect(s.endorse(s.a1, w.id)).toMatchObject({ ok: false, code: 'AUTHORITY_PROPOSAL_UNKNOWN' })

    // a1 proposes, b agrees and leaves: what b says later counts no more
    const counted = s.propose(s.a1, [route('beta')], 8)
    expect(s.endorse(s.b, counted.id).ok).toBe(true)
    expect(s.regs().routes.get('default')).toBe('beta')
    const later = s.propose(s.a1, [route('gamma')], 9)
    expect(s.submit(s.b, [{ relation: 'revoke_device', principalHex: s.b.id }]).ok).toBe(true)
    expect(s.endorse(s.b, later.id)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.endorse(s.owner, later.id).ok).toBe(true)
    expect(s.regs().routes.get('default')).toBe('gamma')
  })

  // Those who agreed decide: for a proposer who has left since, the one whose voice made it pass stands in
  it('applies a proposal whose proposer left, once enough of those who are still here agree', () => {
    const s = org()
    expect(s.submit(s.owner, [QUORUM]).ok).toBe(true)
    const gone = s.propose(s.b, [route('beta')], 8)
    expect(s.submit(s.b, [{ relation: 'revoke_device', principalHex: s.b.id }]).ok).toBe(true)
    expect(s.endorse(s.a1, gone.id).ok).toBe(true)
    expect(s.regs().routes.get('default')).toBe(undefined)
    expect(s.endorse(s.owner, gone.id)).toMatchObject({ ok: true })
    expect(s.regs().routes.get('default')).toBe('beta')
  })

  it('refuses a rule or a removal that leaves too few to decide who governs, and changes the rule only by its own decision', () => {
    const s = org(), id = () => ruleAbout(s.regs(), '/', 'govern').id
    // Three people let others in: if four had to agree nobody could govern any more
    expect(s.submit(s.owner, [rule('/', ['govern'], agreed(4))])).toMatchObject({ ok: false, code: 'AUTHORITY_TOO_FEW_DECIDE' })
    expect(s.submit(s.owner, [rule('/', ['govern'], agreed(3))]).ok).toBe(true)
    // b leaving (itself, or removed by proposal) would leave two
    expect(s.submit(s.b, [{ relation: 'revoke_device', principalHex: s.b.id }])).toMatchObject({ ok: false, code: 'AUTHORITY_TOO_FEW_DECIDE' })
    expect(s.propose(s.a1, [{ relation: 'revoke_device', principalHex: s.b.id }], 9).res).toMatchObject({ ok: false, code: 'AUTHORITY_TOO_FEW_DECIDE' })
    // a's devices are one person's: one of them may leave
    expect(s.submit(s.a2, [{ relation: 'revoke_device', principalHex: s.a2.id }]).ok).toBe(true)
    // Asking fewer and removing b together is fine
    const was = id(), both = s.propose(s.a1, [rule('/', ['govern'], agreed(2), { instead: was }), { relation: 'revoke_device', principalHex: s.b.id }], 10)
    expect(s.endorse(s.owner, both.id).ok).toBe(true)
    expect(s.endorse(s.b, both.id).ok).toBe(true)
    // The rule was theirs to change by what it decided. The entry says for all its rows by which powers it was done, and b's device went by what a has
    const made = ruleAbout(s.regs(), '/', 'govern'), theirs = s.regs().powersOf(account('acct:a')).map(({ id }) => id)
    expect(made).toMatchObject({ ways: agreed(2), made: { key: s.a1.id } })
    expect(made.made.by.some(id => theirs.includes(id))).toBe(true)
    expect(id()).not.toBe(was)
    expect(s.regs().revoked.has(s.b.id)).toBe(true)
    // With the rule goes what was proposed under it; who governs acts alone again
    s.propose(s.a1, [route('x')], 11)
    const lift = s.propose(s.a1, [ending(s.regs(), '/', 'govern')], 12)
    expect(s.endorse(s.owner, lift.id).ok).toBe(true)
    expect([s.regs().rules.size, s.regs().ruleAt.size, s.regs().proposals.size]).toEqual([0, 0, 0])
    expect(s.submit(s.owner, [route('main')]).ok).toBe(true)
    expectReplayAgrees(s)
  })

  it('applies at once what the proposer\'s voice alone is enough for, keeps proposals bounded, and replays to the same registers', () => {
    const s = org()
    expect(s.submit(s.owner, [QUORUM]).ok).toBe(true)
    for (let i = 0; i < MAX_PROPOSALS_PER_ACCOUNT + 3; i++) expect(s.propose(s.a1, [route(`b${i}`)], 100 + i).res.ok).toBe(true)
    expect(s.propose(s.b, [route('mine')], 200).res.ok).toBe(true)
    const byKey = [...s.regs().proposals.values()].map(p => p.proposerKey)
    expect(byKey.filter(k => k === 'acct:acct:a')).toHaveLength(MAX_PROPOSALS_PER_ACCOUNT)
    expect(byKey).toContain('acct:acct:b')
    // Where one voice is enough, and one device has it, it acts alone: by proposal, or without one
    const one = s.propose(s.a1, [rule('/', ['govern'], agreed(1, [pidOf(s.a1)]), { instead: ruleAbout(s.regs(), '/', 'govern').id })], 300)
    expect(s.endorse(s.b, one.id).ok).toBe(true)
    expect(s.approvers()).toEqual(['acct:acct:a'])
    const solo = s.propose(s.a1, [route('solo')], 301)
    expect(solo.res.ok).toBe(true)
    expect(s.regs().proposals.has(solo.id)).toBe(false)
    expect(s.regs().routes.get('default')).toBe('solo')
    expect(s.submit(s.a1, [route('alone')]).ok).toBe(true)
    expect(s.regs().routes.get('default')).toBe('alone')
    // Nobody else does, whoever governs the page
    expect(s.submit(s.owner, [route('other')])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
    // What takes nobody else isn't proposed
    expect(s.propose(s.a1, [grant('org:github-org:acme', 'writer')], 302).res).toMatchObject({ ok: false, code: 'AUTHORITY_NOTHING_ASKED' })
    expectReplayAgrees(s)
  })

  describe('whom nobody lists', () => {
    /** Two have to agree when something is given to any of these. */
    const unlisted = (to: readonly string[] = ['@anyone', '@invite', '@signed-in', 'org:*']): AuthorityAssertion[] => to.map(whom => rule('/', ['admit'], agreed(2), { to: whom }))
    const REFUSED = { ok: false, code: 'AUTHORITY_RULE_ASKS' }
    const under = (to?: readonly string[]) => {
      const s = org({ powers: [] })
      expect(s.submit(s.owner, unlisted(to)).ok).toBe(true)
      return s
    }
    const joins = (member: string, group = 'grp:all'): AuthorityAssertion => ({ relation: 'group_member', at: '/', group, member })

    // An organization is in a group that nothing is given to. Neither half alone gives it anything, and whichever comes second opens the page
    it('two halves that open the page only together take the vote, in either order', () => {
      const ACME = 'org:github-org:acme', halves = [joins('grp:inner'), grant('grp:all', 'reader')]
      for (const [first, second] of [[halves[0]!, halves[1]!], [halves[1]!, halves[0]!]] as const) {
        const s = under()
        expect(s.submit(s.b, [joins(ACME, 'grp:inner')]).ok).toBe(true)
        expect(s.submit(s.a1, [first]).ok).toBe(true)
        expect(s.submit(s.b, [second])).toMatchObject(REFUSED)
        const { id } = s.propose(s.b, [second], 1)
        expect(s.endorse(s.a1, id).ok).toBe(true)
        expect(cohortUntil(authorityStateOf(s.genesis, s.regs()), ACME, ['read'], PAGE)).toBe(NEVER)
        expectReplayAgrees(s)
      }
      // Both in one fact
      const s = under()
      expect(s.submit(s.a1, [joins(ACME, 'grp:inner')]).ok).toBe(true)
      expect(s.submit(s.b, halves)).toMatchObject(REFUSED)
    })

    it('gates only what gives them more: closing, shortening and what others get stay direct', () => {
      const s = org({ powers: [] })
      expect(s.submit(s.owner, [grant(ANYONE, 'reader'), grant(SIGNED_IN, 'writer', PAGE, 5_000), ...unlisted()]).ok).toBe(true)
      expect(s.submit(s.a1, [grant(SIGNED_IN, 'writer', PAGE, 9_000)])).toMatchObject(REFUSED)
      const [held] = s.regs().powersOf(SIGNED_IN)
      expect(s.submit(s.a1, [{ ...grant(SIGNED_IN, 'writer', PAGE, 9_000), instead: held!.id } as AuthorityAssertion])).toMatchObject(REFUSED)
      expect(s.submit(s.a1, [{ ...grant(SIGNED_IN, 'writer', PAGE, 4_000), instead: held!.id } as AuthorityAssertion]).ok).toBe(true)
      expect(s.regs().powersOf(SIGNED_IN)).toMatchObject([{ until: 4_000, instead: held!.id }])
      // Every sign-in reads already, as anybody does; to write is more
      expect(s.submit(s.a1, [grant('org:github-org:acme', 'reader')]).ok).toBe(true)
      expect(s.submit(s.a1, [grant('org:github-org:acme', 'writer')])).toMatchObject(REFUSED)
      expect(s.submit(s.a1, [revoke(ANYONE, 'reader')]).ok).toBe(true)
      expect(s.submit(s.a1, [grant(ANYONE, 'reader')])).toMatchObject(REFUSED)
      expect(s.submit(s.a1, [grant(account('acct:x'), 'writer'), grant('grp:team', 'writer')]).ok).toBe(true)
    })

    it('a role with more in it, what a rule kept back, and entry without approval are more', () => {
      const visitor = (...caps: string[]): AuthorityAssertion => ({ relation: 'words', at: '/', name: 'visitor', may: [...caps].sort() })
      const s = org({ powers: [] })
      expect(s.submit(s.owner, [visitor('read')]).ok).toBe(true)
      expect(s.submit(s.owner, [
        grant(SIGNED_IN, 'visitor'), own(AT_KEYS), rule('/', ['enter'], ['named']), ...unlisted(),
      ]).ok).toBe(true)
      expect(s.submit(s.owner, [ending(s.regs(), AT_KEYS, '*')])).toMatchObject(REFUSED)
      expect(s.submit(s.owner, [visitor('read', 'write')])).toMatchObject(REFUSED)
      expect(s.submit(s.owner, [ending(s.regs(), '/', 'enter')])).toMatchObject(REFUSED)
      expect(s.submit(s.owner, [revoke(SIGNED_IN, 'visitor')]).ok).toBe(true)
      // Now they hold nothing it could give them
      expect(s.submit(s.owner, [ending(s.regs(), '/', 'enter')]).ok).toBe(true)
    })

    it('an invitation takes the vote: a new one, and what the role of an open one gives', () => {
      const key = createLogIdentity()
      const invite: AuthorityAssertion = { relation: 'invite', publicKeyHex: key.publicKeyHex, people: 2, until: 5_000, gives: [{ who: GUEST, may: ['role:guest'], at: '/' }] }
      const guest = (...caps: string[]): AuthorityAssertion => ({ relation: 'words', at: '/', name: 'guest', may: [...caps].sort() })
      const s = under()
      expect(s.submit(s.owner, [guest('read')]).ok).toBe(true)
      expect(s.submit(s.a1, [invite])).toMatchObject(REFUSED)
      const { id } = s.propose(s.a1, [invite], 1)
      expect(s.endorse(s.b, id).ok).toBe(true)
      expect(s.submit(s.owner, [guest('read', 'write')])).toMatchObject(REFUSED)
      expect(s.submit(s.owner, [guest('read')]).ok).toBe(true)
      // Once it has ended, its role is anybody's to change
      expect(s.submit(s.owner, [guest('read', 'write')], 5_001).ok).toBe(true)
      expectReplayAgrees(s)
    })

    it('names one organization without the others, and only those who decide change the rule', () => {
      const s = under(['org:github-org:acme']), row = () => ruleAbout(s.regs(), '/', 'admit')
      expect(s.submit(s.a1, [grant('org:github-org:other', 'reader')]).ok).toBe(true)
      expect(s.submit(s.a1, [grant('org:github-org:acme', 'reader')])).toMatchObject(REFUSED)
      for (const change of [[ending(s.regs(), '/', 'admit')], [rule('/', ['admit'], agreed(2), { to: 'org:*', instead: row().id })]]) expect(s.submit(s.owner, change)).toMatchObject(REFUSED)
      const { id } = s.propose(s.owner, [ending(s.regs(), '/', 'admit')], 1)
      expect(s.endorse(s.a1, id).ok).toBe(true)
      expect(s.regs().rules.size).toBe(0)
    })
  })

  it('takes a rule in one form only, and counts nobody who was just let in', () => {
    const s = setup({ powers: OPEN })
    const [a, b] = [createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [...admitAs(a.id, 'admin', 'acct:a'), ...admitAs(b.id, 'admin', 'acct:b')]).ok).toBe(true)
    const { at, may, ways } = writeStatement(QUORUM)[1] as Record<'at' | 'may' | 'ways', unknown>
    const says = (value: unknown) => applyAuthorityEntry(s.genesis, s.regs(), written(s.owner, { logId: LOG, domain: 'authority', at: 1_000, says: [{ relation: 'rule', value }] }).said, 1_000, wholeCheck)
    expect(says({ at, may, ways }).ok).toBe(true)
    for (const bad of [
      { at, may, ways, more: 1 }, { at, may: [], ways }, { at, may: ['seal', 'govern'], ways }, { at, may: ['govern', 'govern'], ways }, { at: 'two words here', may, ways }, { at, may, ways: ['above'] },
      ...[0, 1.5].map(need => ({ at, may, ways: [{ agree: { of: ['has:admit'], need } }] })), { at, may, ways: [{ agree: { of: [], need: 1 } }] }, { at, may, ways: [{ agree: { of: ['council'], need: 1 } }] },
    ]) expect(says(bad), JSON.stringify(bad)).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    // Fresh writers whom somebody lets in, and open joins, have no voice
    expect(s.submit(s.owner, [QUORUM]).ok).toBe(true)
    const voters = () => { const row = ruleAbout(s.regs(), '/', 'govern'); return votersOf(authorityStateOf(s.genesis, s.regs()), row, agreesOf(row)[0]!, s.regs().timeMs) }, before = voters()
    expect(before).toEqual(['acct:acct:a', 'acct:acct:b', 'acct:acct:owner'])
    const fresh = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(a, fresh.slice(0, 2).flatMap(d => admitAs(d.id, 'writer'))).ok).toBe(true)
    expect(s.submit(fresh[2]!, [{ relation: 'join' }]).ok).toBe(true)
    expect(voters()).toEqual(before)
    for (const [i, d] of fresh.entries()) {
      const assertions = [route('x')], id = proposalIdOf(LOG, nonce(400 + i), assertions)
      expect(s.submit(d, [{ relation: 'propose', nonce: nonce(400 + i), expiresAtMs: 1_000_000, assertions }]).ok).toBe(true)
      expect(s.regs().proposals.get(id)).toMatchObject({ guest: true, voices: {} })
      expect(s.submit(d, [{ relation: 'voice', proposalId: id, says: 'yes' }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    }
  })

  it('seals the authority only by a vote where something it freezes takes one', () => {
    const s = org(), seal = rule('/', ['admit', 'govern'], [])
    expect(s.submit(s.owner, [rule('/', ['moderate'], agreed(2, ['acct:owner', 'acct:a', 'acct:b'].map(account)))]).ok).toBe(true)
    expect(s.submit(s.owner, [seal])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
    expect(s.endorse(s.a1, s.propose(s.owner, [seal], 504).id).ok).toBe(true)
    expect(s.submit(s.owner, [grant(account('acct:w'), 'reader')])).toMatchObject({ ok: false, code: 'AUTHORITY_SEALED' })
  })

  it('takes a vote for what is given on a topic also through a group, by a rule that ends, or from somebody', () => {
    const s = org(), dan = createLogIdentity(), mods = 'grp:mods', a = 'topic:a', b = 'topic:b'
    expect(s.submit(s.owner, [{ relation: 'words', at: '/', name: 'mod', may: ['moderate', 'read'] }]).ok).toBe(true)
    expect(s.submit(s.owner, [...admitAs(dan.id, 'reader', 'acct:dan'), grant(mods, 'mod', a), grant(account('acct:a'), 'mod', PAGE), own('b')]).ok).toBe(true)
    expect(s.submit(s.owner, [rule('/', ['moderate'], agreed(2, ['acct:owner', 'acct:a', 'acct:b'].map(account)))]).ok).toBe(true)
    // The group began where it was first named, at `a`: one of that name at `/` would be another, which has nothing
    expect([s.regs().powersOf(`${mods}@a`).length, s.regs().powersOf(mods).length]).toEqual([1, 0])
    const into: AuthorityAssertion = { relation: 'group_member', at: 'a', group: mods, member: account('acct:dan') }, lift = ending(s.regs(), 'b', '*')
    for (const alone of [grant(account('acct:dan'), 'mod', a), into, lift]) expect(s.submit(s.owner, [alone]), alone.relation).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
    const { id } = s.propose(s.owner, [into, lift], 500)
    expect(s.endorse(s.a1, id).ok).toBe(true)
    expect([s.can(dan, 'moderate', a), s.can(s.a1, 'moderate', b)]).toEqual([true, true])
    expect(s.submit(s.owner, [{ ...into, remove: true }])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
  })

  it('makes nobody an approver by a right one admin gives, also somebody who has signed in', () => {
    const s = org(), [x, y, z] = [createLogIdentity(), createLogIdentity(), createLogIdentity()], council = 'grp:council'
    for (const [d, id] of [[x, 'acct:x'], [y, 'acct:y']] as const) expect(s.join(d, id, 1_000, 1_000).ok).toBe(true)
    expect(s.submit(s.owner, [...['acct:owner', 'acct:a', 'acct:b'].map((id): AuthorityAssertion => ({ relation: 'group_member', at: '/', group: council, member: account(id) })), grant(council, 'reader')]).ok).toBe(true)
    for (const [of, voice] of [['has:admit', grant(account('acct:x'), 'admin')], [council, { relation: 'group_member', at: '/', group: council, member: account('acct:x') }]] as const) {
      const old = rulesAt(s.regs(), '/')[0]
      expect((old === undefined ? s.submit(s.owner, [rule('/', ['govern'], agreed(2, [of]))]) : s.endorse(s.a1, s.propose(s.owner, [rule('/', ['govern'], agreed(2, [of]), { instead: old.id })], 503).id)).ok).toBe(true)
      const before = s.approvers()
      // One admin would have two voices more, and with their own the whole decision
      expect(s.submit(s.a1, [voice])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
      expect(s.approvers()).toEqual(before)
    }
    // Nor somebody who has no device here yet
    expect(s.submit(s.a1, [{ relation: 'group_member', at: '/', group: council, member: account('acct:z') }])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
    // An approver's next device signs in as before, and whoever signs in for the first time is let in
    const more = createLogIdentity()
    expect([s.join(more, 'acct:a', 1_000, 1_000).ok, s.join(z, 'acct:z', 1_000, 1_000).ok]).toEqual([true, true])
    expectReplayAgrees(s)
  })

  it('makes an invitation that gives a voice only by a vote, and then lets it in', () => {
    const s = org(), { issuer } = s, key = createLogIdentity(), friend = createLogIdentity()
    const invite = (role: string, by = key): AuthorityAssertion => ({ relation: 'invite', publicKeyHex: by.publicKeyHex, people: 1, until: 900_000, gives: [{ who: GUEST, may: [`role:${role}`], at: '/' }] })
    expect(s.submit(s.owner, [QUORUM]).ok).toBe(true)
    // One admin would redeem it with a second account of their own, signing in by the same fact
    expect(s.submit(s.a1, [invite('admin')])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
    expect(s.submit(s.a1, [invite('writer', createLogIdentity())]).ok).toBe(true)
    expect(s.endorse(s.b, s.propose(s.a1, [invite('admin')], 505).id).ok).toBe(true)
    const at = { issuedAtMs: 1_000, expiresAtMs: 61_000 }, accountId = 'acct:friend', inviteId = inviteOf(s.regs(), key.publicKeyHex)
    expect(s.submit(friend, [
      { relation: 'join', attestation: { accountId, issuerHex: issuer.publicKeyHex, signatureHex: signJoinAttestation(issuer.signingSeed, { logId: LOG, deviceHex: friend.publicKeyHex, accountId, ...at }), ...at } },
      { relation: 'redeem', inviteId, signatureHex: signInviteRedeem(key.signingSeed, { logId: LOG, inviteId, deviceHex: friend.publicKeyHex }) },
    ]).ok).toBe(true)
    expect(s.approvers()).toContain('acct:acct:friend')
    expectReplayAgrees(s)
  })

  it('makes no device an approver of an account outside a proposal, except its own attested sign-in', () => {
    const s = org()
    // The approvers are a group: the owner's, a's and b's accounts, and v, y and z, who have no device yet
    expect(s.submit(s.owner, ['acct:owner', 'acct:a', 'acct:b', 'acct:v', 'acct:y', 'acct:z'].map(id => ({ relation: 'group_member', at: '/', group: 'grp:council', member: account(id) }))).ok).toBe(true)
    expect(s.submit(s.owner, [rule('/', ['govern'], agreed(2, ['grp:council']))]).ok).toBe(true)
    const before = s.approvers()
    expect(before).toEqual(['acct:acct:a', 'acct:acct:b', 'acct:acct:owner'])
    // The attack: one person admits keys bound to approver accounts, then proposes and endorses with them
    const [ky, kz] = [createLogIdentity(), createLogIdentity()]
    for (const who of [s.owner, s.a1]) {
      expect(s.submit(who, admitAs(ky.id, 'reader', 'acct:y'))).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
    }
    expect(s.approvers()).toEqual(before)
    expect(s.propose(ky, [route('x')], 500).res).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Binding a key to an account the approvers do not name stays day to day
    expect(s.submit(s.a1, admitAs(kz.id, 'reader', 'acct:k')).ok).toBe(true)
    // y's own device, attested by the sign-in service, counts for y
    const yDevice = createLogIdentity()
    expect(s.join(yDevice, 'acct:y', 1_000, 1_000).ok).toBe(true)
    expect(s.approvers()).toContain('acct:acct:y')
    // An attested join request for z, approved by an admitter with its attested account, counts for z
    expect(s.submit(s.a1, [approval('unnamed')]).ok).toBe(true)
    const zDevice = createLogIdentity()
    expect(s.join(zDevice, 'acct:z', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.get(zDevice.id)?.accountId).toBe('acct:z')
    expect(s.submit(s.a1, admitAs(zDevice.id, 'reader', 'acct:z')).ok).toBe(true)
    expect(s.approvers()).toContain('acct:acct:z')
    // A page that holds every account back takes no sign-in's word for a vote: the approvers let the device in
    expect(s.submit(s.a1, [approval('every', ruleAbout(s.regs(), '/', 'enter').id)]).ok).toBe(true)
    const vDevice = createLogIdentity()
    expect(s.join(vDevice, 'acct:v', 1_000, 1_000).ok).toBe(true)
    const letIn: AuthorityAssertion = { relation: 'answer_join', key: vDevice.id, yes: true, gives: [{ who: GUEST, may: ['role:reader'], at: '/' }] }
    for (const alone of [[letIn], admitAs(vDevice.publicKeyHex, 'reader', 'acct:v')]) {
      expect(s.submit(s.a1, alone)).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
    }
    expect(s.endorse(s.b, s.propose(s.a1, [letIn], 502).id).ok).toBe(true)
    expect(s.approvers()).toContain('acct:acct:v')
    // The same binding by proposal applies
    const bind = s.propose(s.a1, admitAs(ky.publicKeyHex, 'reader', 'acct:y'), 501)
    expect(s.endorse(s.b, bind.id).ok).toBe(true)
    expect(s.regs().accounts.get(ky.id)).toBe('acct:y')
    expectReplayAgrees(s)
  })
})

describe('keyrings', () => {
  // Keys are slow to make: one pool for the block
  const [keyring, admin, device] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]

  it('admits a keyring under its scope and no account: it holds its role only, never what an account or @signed-in holds', () => {
    const s = setup()
    expect(s.submit(s.owner, [...admitKeyringAs(keyring.id, 'reader', 'recovery')]).ok).toBe(true)
    const regs = s.regs()
    expect(regs.keyringScopes.get(keyring.id)).toBe('recovery')
    expect(regs.accounts.has(keyring.id)).toBe(false)
    // The page gives @signed-in writer: the keyring signed in as nothing, so it only reads
    expect(s.role(keyring)).toBe('reader')
    expect(s.can(keyring, 'write')).toBe(false)
    // The scope survives a restore from register rows
    expect(registersFromRows(registerRowChanges(null, regs)).keyringScopes.get(keyring.id)).toBe('recovery')
    // Removing it drops its scope, and re-admitting it may give another
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: keyring.id }]).ok).toBe(true)
    expect(s.regs().keyringScopes.has(keyring.id)).toBe(false)
    expect(s.submit(s.owner, [...admitKeyringAs(keyring.id, 'reader', 'account')]).ok).toBe(true)
    expect(s.regs().keyringScopes.get(keyring.id)).toBe('account')
    expectReplayAgrees(s)
  })

  it('never lets a key be both a keyring and an account device, nor change a keyring\'s scope in place', () => {
    const s = setup()
    expect(s.submit(s.owner, [...admitKeyringAs(keyring.id, 'reader', 'recovery'), ...admitAs(device.id, 'reader', 'acct:owner')]).ok).toBe(true)
    // A keyring bound to an account later, or signing in as one
    expect(s.submit(s.owner, [{ relation: 'admit', key: keyring.id, at: '/', as: { account: 'acct:owner' } }])).toMatchObject({ ok: false, code: 'AUTHORITY_KEYRING_ACCOUNT' })
    expect(s.join(keyring, 'acct:owner', 1_000, 1_000)).toMatchObject({ ok: false, code: 'AUTHORITY_KEYRING_ACCOUNT' })
    // An account's device admitted as a keyring
    expect(s.submit(s.owner, [{ relation: 'admit', key: device.id, at: '/', as: { keyring: 'recovery' } }])).toMatchObject({ ok: false, code: 'AUTHORITY_KEYRING_ACCOUNT' })
    // Another scope in place
    expect(s.submit(s.owner, [{ relation: 'admit', key: keyring.id, at: '/', as: { keyring: 'account' } }])).toMatchObject({ ok: false, code: 'AUTHORITY_KEYRING_SCOPE' })
    // The same scope again is a no-op re-admission
    expect(s.submit(s.owner, [{ relation: 'admit', key: keyring.id, at: '/', as: { keyring: 'recovery' } }]).ok).toBe(true)
    expect(s.regs().keyringScopes.get(keyring.id)).toBe('recovery')
    expect(s.regs().accounts.has(keyring.id)).toBe(false)
    expectReplayAgrees(s)
  })

  it('enrolls an owner keyring only for an enroller who could grant owner, or whose scope\'s keyrings own the page', () => {
    const s = setup()
    expect(s.submit(s.owner, [...admitAs(admin.id, 'admin', 'acct:admin')]).ok).toBe(true)
    expect(s.submit(admin, admitKeyringAs(keyring.id, 'owner', 'recovery')).ok).toBe(false)
    expect(s.regs().devices.has(keyring.id)).toBe(false)
    expect(s.submit(admin, admitKeyringAs(keyring.id, 'reader', 'recovery', false)).ok).toBe(true)
    expect(s.submit(s.owner, [grant(deviceSubjectOf(keyring.id), 'owner')]).ok).toBe(true)
    expect(s.role(keyring)).toBe('owner')
    // A new keyring of a scope holds what the scope holds: an admin cannot add one to an owning scope
    expect(s.submit(s.owner, [grant('keyring:central', 'owner')]).ok).toBe(true)
    expect(s.submit(admin, admitKeyringAs(device.id, 'reader', 'central'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, admitKeyringAs(device.id, 'reader', 'central', false)).ok).toBe(true)
    expect(s.role(device)).toBe('owner')
    // One that a host has too owns nothing by it
    const held = createLogIdentity()
    expect(s.submit(s.owner, admitKeyringAs(held.id, 'reader', 'central')).ok).toBe(true)
    expect([s.can(held, 'admit'), s.can(held, 'govern')]).toEqual([true, false])
    expectReplayAgrees(s)
  })

  it('grants to the keyrings of a scope reach each keyring of it, and nothing else', () => {
    const s = setup()
    // A key group only the recovery keyrings read (with the owner, who governs)
    expect(s.submit(s.owner, [own(AT_KEYS), grant('keyring:recovery', 'reader', KEYS)]).ok).toBe(true)
    expect(s.submit(s.owner, [
      ...admitKeyringAs(keyring.publicKeyHex, 'reader', 'recovery'),
      ...admitKeyringAs(admin.publicKeyHex, 'reader', 'central'),
      ...admitAs(device.publicKeyHex, 'reader', 'acct:keyring-like'),
    ]).ok).toBe(true)
    expect([keyring, admin, device].map(k => s.can(k, 'read', KEYS))).toEqual([true, false, false])
    expect(groupAdmits(s.genesis, s.regs(), G, keyring.id)).toBe(true)
    // Removing the keyring takes the scope's grants from it
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: keyring.id }]).ok).toBe(true)
    expect(s.can(keyring, 'read', KEYS)).toBe(false)
    expectReplayAgrees(s)
  })

  it('refuses an admit that is not { key, at, as? }, with a key by its id, as one thing at most', () => {
    const s = setup()
    const at = (value: unknown) => written(s.owner, { logId: LOG, domain: 'authority', at: 1_000, says: [{ relation: 'admit', value }] }).said
    const key = new Uint8Array(Buffer.from(keyring.id, 'hex')), whole = new Uint8Array(Buffer.from(keyring.publicKeyHex, 'hex'))
    // A whole key, the id as text, a field of null, one nobody knows, both an account and a scope, no place, one that is none
    expect(applyAuthorityEntry(s.genesis, s.regs(), at({ key, at: '/' }), 1_000)).toMatchObject({ ok: true })
    for (const value of [{ key: whole, at: '/' }, { key: keyring.id, at: '/' }, { key, at: '/', as: null }, { key, at: '/', more: 1 }, { key, at: '/', as: { account: 'acct:a', keyring: 'recovery' } }, { key }, { key, at: 'two words here' }]) {
      expect(applyAuthorityEntry(s.genesis, s.regs(), at(value), 1_000)).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    }
  })

  it('derives a keyring from a recovery code, pinned', () => {
    // A fixed recovery code: existing codes keep opening what they opened (the digests are the ones
    // Tendriller's shipping pin, 59b7c6a5, derives)
    const code = Uint8Array.from({ length: 32 }, (_, i) => i)
    const salt = Buffer.from('0123456789abcdef'.repeat(4), 'hex')
    const bare = deriveLogPrincipal(code, 'tendriller/keyring/v1', { salt })
    const digest = (b: Uint8Array) => createHash('sha256').update(b).digest('hex')
    expect(digest(bare.publicKey)).toBe('5e32815530d07812a9850c8bc4f3449b3b3bb6a134f178f03895de140b4a829d')
    expect(digest(bare.wrapPublicKey)).toBe('9b90a413dd2501dceb4bf5243648d0f5b82ef60816b2c1d520ce51a706cdbec8')
  })
})

describe('guardian recovery', () => {
  const attest = (issuer: LogPrincipalIdentity, device: LogPrincipalIdentity, accountId: string, issuedAtMs: number) => ({
    issuerHex: issuer.publicKeyHex, issuedAtMs, expiresAtMs: issuedAtMs + 60_000,
    signatureHex: signJoinAttestation(issuer.signingSeed, { logId: LOG, deviceHex: device.publicKeyHex, accountId, issuedAtMs, expiresAtMs: issuedAtMs + 60_000 }),
  })
  /** What a request commits to: these tests compare no numbers, except the one that says so. */
  const COMMITMENTS = Array.from({ length: RECOVERY_COMMITMENTS }, (_, i) => i.toString(16).padStart(64, '0'))
  // Keys are slow to make: one pool for the block
  const guardianKeys = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const spare = [createLogIdentity(), createLogIdentity()]
  /** Guardian `i` reseals its share to `device` at `timeMs`. */
  const answerFor = (s: ReturnType<typeof setup>) => async (i: number, device: LogPrincipalIdentity, timeMs: number) => {
    const g = s.regs().guardians!
    const mine = g.guardians.find(x => x.principalHex === guardianKeys[i]!.id)!
    const share = await openRecoveryShare({ logId: LOG, keyringHex: g.keyringHex, shareIndex: mine.shareIndex, sealed: mine.sealedShare, recipient: guardianKeys[i]! })
    const sealedShare = await sealRecoveryShare({ logId: LOG, keyringHex: g.keyringHex, shareIndex: mine.shareIndex, share, recipientHex: device.publicKeyHex, recipientWrapPublicKey: device.wrapPublicKey })
    return s.submit(guardianKeys[i]!, [{ relation: 'recovery_share', principalHex: device.id, sealedShare }], timeMs)
  }
  const rebuildFor = (s: ReturnType<typeof setup>) => (device: LogPrincipalIdentity) =>
    rebuildRecoveryKeyring({ logId: LOG, recovery: recoveryOf(s.regs(), device.id) ?? { ...s.regs().guardians!, shares: [] }, recipient: device })
  async function withGuardians(options: { readonly delayMs?: number; readonly threshold?: number } = {}) {
    const s = setup()
    const config = await createGuardians({
      logId: LOG, guardians: guardianKeys.map((g, i) => ({ publicKeyHex: g.id, wrapPublicKey: g.wrapPublicKey, label: `g${i}` })),
      threshold: options.threshold ?? 2, delayMs: options.delayMs ?? 5_000,
    })
    expect(s.submit(s.owner, [{ relation: 'guardians', guardians: config }]).ok).toBe(true)
    // The guardians recover the owner's account: a requesting device carries the issuer's sign-in for it
    const request = (device: LogPrincipalIdentity, timeMs = 1_000, accountId: string | null = 'acct:owner') =>
      s.submit(device, [{
        relation: 'recovery_request', commitments: COMMITMENTS, wrapKeyHex: Buffer.from(device.wrapPublicKey).toString('hex'), label: 'new laptop',
        ...(accountId !== null ? { attestation: attest(s.issuer, device, accountId, timeMs) } : {}),
      }], timeMs)
    return { ...s, config, answer: answerFor(s), request, rebuild: rebuildFor(s) }
  }

  it('sets a reader keyring bound to the setter\'s account; guardians hold nothing, and only they change the keyring', async () => {
    const s = await withGuardians()
    const g = s.regs().guardians!
    expect(g).toMatchObject({ threshold: 2, delayMs: 5_000, accountId: 'acct:owner', setAtMs: 1_000 })
    expect(g).not.toHaveProperty('role')
    expect(s.role(g.keyringHex)).toBe('reader')
    expect(s.regs().wrapKeys.get(principalOf(g.keyringHex))).toBe(g.keyringWrapKeyHex)
    // A reader of the page: it holds a key group that no rule is about, not one that is for others
    expect(groupAdmits(s.genesis, s.regs(), G, g.keyringHex)).toBe(true)
    expect(s.submit(s.owner, [own(AT_KEYS), grant(account('acct:other'), 'reader', KEYS)]).ok).toBe(true)
    expect(groupAdmits(s.genesis, s.regs(), G, g.keyringHex)).toBe(false)
    // Guardians are not members and hold no role
    for (const k of guardianKeys) expect([s.role(k), s.member(k)]).toEqual([null, false])
    // Only guardians change the keyring
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: g.keyringHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_KEYRING' })
    expect(s.submit(s.owner, admitAs(g.keyringHex, 'admin'))).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_KEYRING' })
  })

  it('recovers the account onto a new device with threshold shares, after the delay, and only then', async () => {
    const s = await withGuardians()
    const device = spare[0]!
    expect(s.request(device, 1_000).ok).toBe(true)
    expect(s.regs().recoveryRequests.get(device.id)).toMatchObject({ requestedAtMs: 1_000, label: 'new laptop', shares: {} })
    // A retry keeps the request (its delay does not restart)
    expect(s.request(device, 3_000).ok).toBe(true)
    expect(s.regs().recoveryRequests.get(device.id)!.requestedAtMs).toBe(1_000)
    // Before the delay, a guardian is refused; a non-guardian always
    expect(await s.answer(0, device, 5_999)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_DELAY' })
    const stranger = spare[1]!
    const someShare = s.regs().guardians!.guardians[0]!.sealedShare
    expect(s.submit(stranger, [{ relation: 'recovery_share', principalHex: device.id, sealedShare: someShare }], 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_NOT_GUARDIAN' })
    // A guardian's share stands alone in its fact
    expect(s.submit(guardianKeys[0]!, [{ relation: 'recovery_share', principalHex: device.id, sealedShare: someShare }, { relation: 'join' }], 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect((await s.answer(0, device, 6_000)).ok).toBe(true)
    // One share is below the threshold: the device cannot rebuild the keyring, and the log refuses a recover
    await expect(s.rebuild(device)).rejects.toThrow('RECOVERY_SHARES_BELOW_THRESHOLD')
    expect((await s.answer(1, device, 6_500)).ok).toBe(true)
    const keyring = await s.rebuild(device)
    expect(keyring.id).toBe(s.regs().guardians!.keyringHex)
    // Only the keyring recovers, and only a pending request
    expect(s.submit(device, [{ relation: 'recover', principalHex: device.id }], 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(keyring, [{ relation: 'recover', principalHex: stranger.id }], 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN' })
    expect(s.submit(keyring, admitAs(stranger.id, 'reader'), 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_KEYRING' })
    expect(s.submit(keyring, [{ relation: 'recover', principalHex: device.id }], 7_000).ok).toBe(true)
    // The device joins the account and holds what it holds: the creator's account owns the page
    expect(s.regs().accounts.get(device.id)).toBe('acct:owner')
    expect(s.role(device)).toBe('owner')
    expect(s.can(device, 'govern')).toBe(true)
    expect(s.regs().wrapKeys.get(device.id)).toBe(Buffer.from(device.wrapPublicKey).toString('hex'))
    expect(s.regs().recoveryRequests.size).toBe(0)
    // Used up: the keyring cannot recover it again
    expect(s.submit(keyring, [{ relation: 'recover', principalHex: device.id }], 8_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN' })
    expectReplayAgrees(s)
  })

  it('refuses a recover below the threshold even when the keyring signs it', async () => {
    const s = await withGuardians({ delayMs: 0 })
    const device = spare[0]!
    expect(s.request(device).ok).toBe(true)
    expect((await s.answer(2, device, 1_000)).ok).toBe(true)
    // Threshold guardians colluding off-log rebuild the secret: the log still wants threshold on-log shares
    const offLog = await (async () => {
      const g = s.regs().guardians!
      const shares: StandingRecovery['shares'][number][] = []
      for (const i of [0, 1]) {
        const mine = g.guardians.find(x => x.principalHex === guardianKeys[i]!.id)!
        const share = await openRecoveryShare({ logId: LOG, keyringHex: g.keyringHex, shareIndex: mine.shareIndex, sealed: mine.sealedShare, recipient: guardianKeys[i]! })
        shares.push({ shareIndex: mine.shareIndex, shareCommitment: mine.shareCommitment,
          sealed: await sealRecoveryShare({ logId: LOG, keyringHex: g.keyringHex, shareIndex: mine.shareIndex, share, recipientHex: device.publicKeyHex, recipientWrapPublicKey: device.wrapPublicKey }) })
      }
      return rebuildRecoveryKeyring({ logId: LOG, recovery: { ...g, shares }, recipient: device })
    })()
    expect(s.submit(offLog, [{ relation: 'recover', principalHex: device.id }])).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_BELOW_THRESHOLD' })
  })

  it('lets the account\'s devices, an admitter or the requester cancel; nothing answers a cancelled request', async () => {
    const s = await withGuardians({ delayMs: 0 })
    const device = spare[0]!, stranger = spare[1]!
    expect(s.request(device).ok).toBe(true)
    expect(s.submit(stranger, [{ relation: 'cancel_recovery', principalHex: device.id }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // A device of the owner's account (signed in) cancels
    const ownerLaptop = createLogIdentity()
    expect(s.join(ownerLaptop, 'acct:owner', 1_000, 1_000).ok).toBe(true)
    expect((await s.answer(0, device, 1_000)).ok).toBe(true)
    expect(s.submit(ownerLaptop, [{ relation: 'cancel_recovery', principalHex: device.id }]).ok).toBe(true)
    expect(await s.answer(1, device, 2_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN' })
    // A new request starts over, without the old shares
    expect(s.request(device, 3_000).ok).toBe(true)
    expect(s.regs().recoveryRequests.get(device.id)!.shares).toEqual({})
    expect(s.submit(device, [{ relation: 'cancel_recovery', principalHex: device.id }]).ok).toBe(true)
    expect(s.request(device, 4_000).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'cancel_recovery', principalHex: device.id }]).ok).toBe(true)
    // A removed device asks for nothing
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: stranger.id }]).ok).toBe(true)
    expect(s.request(stranger)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
  })

  it('retires the replaced keyring: its groups rotate, its requests go, and its secret recovers nothing', async () => {
    const s = await withGuardians({ delayMs: 0 })
    expect(s.submit(s.owner, [{ relation: 'group_epoch', group: G, epoch: 'c1'.repeat(32), pseudonyms: [] }]).ok).toBe(true)
    const device = spare[0]!
    expect(s.request(device).ok).toBe(true)
    expect((await s.answer(0, device, 1_000)).ok).toBe(true)
    expect((await s.answer(1, device, 1_000)).ok).toBe(true)
    const oldKeyring = await s.rebuild(device)
    const replacement = await createGuardians({ logId: LOG, guardians: guardianKeys.slice(0, 2).map(g => ({ publicKeyHex: g.id, wrapPublicKey: g.wrapPublicKey })), threshold: 2, delayMs: 0 })
    expect(s.submit(s.owner, [{ relation: 'guardians', guardians: replacement }]).ok).toBe(true)
    expect(s.regs().revoked.has(oldKeyring.id)).toBe(true)
    expect(s.regs().staleGroups.has(G)).toBe(true)
    expect(s.regs().recoveryRequests.size).toBe(0)
    expect(s.submit(oldKeyring, [{ relation: 'recover', principalHex: device.id }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Clearing removes the keyring too
    const current = s.regs().guardians!.keyringHex
    expect(s.submit(s.owner, [{ relation: 'guardians', guardians: null }]).ok).toBe(true)
    expect(s.regs().guardians).toBe(null)
    expect(s.regs().revoked.has(principalOf(current))).toBe(true)
    expect(s.request(device)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_NOT_SET' })
    expect(s.regs().toRecord().guardians).toBe(null)
  })

  it('takes requests for an account only from devices signed in as it, so other accounts cannot flood them out', async () => {
    const s = await withGuardians({ delayMs: 0 })
    const device = spare[0]!, eve = spare[1]!
    expect(s.request(device).ok).toBe(true)
    // No sign-in, another account's, an untrusted issuer's, a stale one, or one for another device: refused
    expect(s.request(eve, 1_000, null)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_ACCOUNT' })
    expect(s.request(eve, 1_000, 'acct:eve')).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_ACCOUNT' })
    const wrapKeyHex = Buffer.from(eve.wrapPublicKey).toString('hex')
    expect(s.submit(eve, [{ relation: 'recovery_request', commitments: COMMITMENTS, wrapKeyHex, attestation: attest(eve, eve, 'acct:owner', 1_000) }])).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_ACCOUNT' })
    expect(s.submit(eve, [{ relation: 'recovery_request', commitments: COMMITMENTS, wrapKeyHex, attestation: attest(s.issuer, eve, 'acct:owner', 1_000) }], 1_000_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_ACCOUNT' })
    expect(s.submit(eve, [{ relation: 'recovery_request', commitments: COMMITMENTS, wrapKeyHex, attestation: attest(s.issuer, device, 'acct:owner', 1_000) }])).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_ACCOUNT' })
    expect([...s.regs().recoveryRequests.keys()]).toEqual([device.id])
    // A device the log knows as the account (its attested join) asks without carrying the sign-in again
    const laptop = createLogIdentity()
    expect(s.join(laptop, 'acct:owner', 1_000, 1_000).ok).toBe(true)
    expect(s.request(laptop, 1_000, null).ok).toBe(true)
  })

  it('hands on the values of a number people compare: the guardian\'s first, each once, and other commitments begin anew', async () => {
    const s = await withGuardians(), [device, other] = spare as [LogPrincipalIdentity, LogPrincipalIdentity], [g0, g1] = guardianKeys as [LogPrincipalIdentity, LogPrincipalIdentity]
    const [one, two] = ['aa'.repeat(32), 'bb'.repeat(32)], say = (who: LogPrincipalIdentity, valueHex: string, guardian = g0, of = device) => s.submit(who, [{ relation: 'recovery_number', deviceHex: of.id, guardianHex: guardian.id, valueHex }])
    expect(say(g0, one)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN' })
    expect(s.request(device).ok).toBe(true)
    // Before the delay of the shares: a number says nothing but that both see the same
    expect(say(device, two)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_NUMBER' })
    for (const who of [other, g1, s.owner]) expect(say(who, one)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_NUMBER' })
    expect(say(other, one, other)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_NOT_GUARDIAN' })
    expect([say(g0, one).ok, say(g0, one).ok, say(device, two).ok, say(device, two).ok]).toEqual([true, true, true, true])
    for (const who of [g0, device]) expect(say(who, 'cc'.repeat(32))).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_NUMBER' })
    expect(recoveryOf(s.regs(), device.id)!.numbers).toEqual([{ principalHex: g0.id, shareIndex: 1, label: 'g0', valueHex: one, opened: true, shared: false }])
    expect(s.request(device, 2_000).ok).toBe(true)
    expect(recoveryOf(s.regs(), device.id)!.numbers).toHaveLength(1)
    const anew = [...COMMITMENTS].reverse(), wrapKeyHex = Buffer.from(device.wrapPublicKey).toString('hex')
    expect(s.submit(device, [{ relation: 'recovery_request', wrapKeyHex, commitments: anew, attestation: attest(s.issuer, device, 'acct:owner', 3_000) }], 3_000).ok).toBe(true)
    expect(s.regs().recoveryRequests.get(device.id)).toMatchObject({ requestedAtMs: 1_000, commitments: anew, numbers: {} })
  })

  it('without an account, refuses new requests when full instead of evicting, and never drops one holding a share', async () => {
    const s = setup()
    const owner = createLogIdentity()
    // An owner device with no account sets guardians: anyone may ask
    expect(s.submit(s.owner, admitAs(owner.id, 'owner')).ok).toBe(true)
    const config = await createGuardians({ logId: LOG, guardians: [{ publicKeyHex: guardianKeys[0]!.publicKeyHex, wrapPublicKey: guardianKeys[0]!.wrapPublicKey }], threshold: 1, delayMs: 0 })
    expect(s.submit(owner, [{ relation: 'guardians', guardians: config }]).ok).toBe(true)
    expect(s.regs().guardians!.accountId).toBe(undefined)
    expect(s.regs().guardians!.principalHex).toBe(owner.id)
    const ask = (d: LogPrincipalIdentity, t: number) => s.submit(d, [{ relation: 'recovery_request', commitments: COMMITMENTS, wrapKeyHex: Buffer.from(d.wrapPublicKey).toString('hex') }], t)
    const real = spare[0]!
    expect(ask(real, 1_000).ok).toBe(true)
    expect(s.submit(guardianKeys[0]!, [{ relation: 'recovery_share', principalHex: real.id, sealedShare: config.guardians[0]!.sealedShare }], 1_000).ok).toBe(true)
    const flood = Array.from({ length: MAX_RECOVERY_REQUESTS }, () => createLogIdentity())
    for (const d of flood.slice(0, MAX_RECOVERY_REQUESTS - 1)) expect(ask(d, 1_000).ok).toBe(true)
    // Full: one request per device, and the next one is refused, never an eviction
    expect(ask(flood.at(-1)!, 2_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_REQUESTS_FULL' })
    expect(s.regs().recoveryRequests.size).toBe(MAX_RECOVERY_REQUESTS)
    expect(ask(real, 2_000).ok).toBe(true) // a retry of a pending request is no new one
    // Requests no guardian answered lapse a while after their ready time; the answered one stays
    const later = 1_000 + RECOVERY_REQUEST_TTL_MS + 1
    expect(ask(flood.at(-1)!, later).ok).toBe(true)
    expect(s.regs().recoveryRequests.size).toBe(2)
    expect(s.regs().recoveryRequests.has(real.id)).toBe(true)
  })

  it('is governance: an admin sets no guardians, what a key-only setter was given moves to the recovered key, and where several have to agree it is proposed', async () => {
    const s = setup()
    const [admin, keyOnly, helper] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [...admitAs(admin.id, 'admin', 'acct:a'), ...admitAs(keyOnly.id, 'owner', undefined, [{ role: 'reader', target: KEYS }])]).ok).toBe(true)
    const make = () => createGuardians({ logId: LOG, guardians: [{ publicKeyHex: guardianKeys[0]!.publicKeyHex, wrapPublicKey: guardianKeys[0]!.wrapPublicKey }], threshold: 1, delayMs: 0 })
    expect(s.submit(admin, [{ relation: 'guardians', guardians: await make() }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, admitAs(helper.id, 'reader', 'acct:helper')).ok).toBe(true)
    expect(s.submit(keyOnly, [{ relation: 'power', who: account('acct:helper'), may: ['moderate'], at: '/', from: 'me' }]).ok).toBe(true)
    // A key without an account sets them: the recovered key takes its grants
    expect(s.submit(keyOnly, [{ relation: 'guardians', guardians: await make() }]).ok).toBe(true)
    const device = spare[1]!
    expect(s.submit(device, [{ relation: 'recovery_request', commitments: COMMITMENTS, wrapKeyHex: Buffer.from(device.wrapPublicKey).toString('hex') }]).ok).toBe(true)
    expect((await answerFor(s)(0, device, 1_000)).ok).toBe(true)
    const keyring = await rebuildFor(s)(device)
    // Recovery is no way out of a ban
    const ban = (banned: boolean): AuthorityAssertion => ({ relation: 'ban', subject: `pid:${keyOnly.id}`, banned })
    expect(s.submit(s.owner, [ban(true)]).ok).toBe(true)
    expect(s.submit(keyring, [{ relation: 'recover', principalHex: device.id }])).toMatchObject({ ok: false, code: 'AUTHORITY_BANNED' })
    expect(s.submit(s.owner, [ban(false)]).ok).toBe(true)
    expect(s.submit(keyring, [{ relation: 'recover', principalHex: device.id }]).ok).toBe(true)
    expect(s.regs().accounts.has(device.id)).toBe(false)
    expect([s.role(device), s.can(device, 'read', KEYS)]).toEqual(['owner', true])
    // What the old key lent is the new one's loan, and the guardians stand behind that one from now on
    expect([s.can(helper, 'moderate'), s.regs().powersOf(account('acct:helper')).find(p => p.from !== undefined)?.lender, s.regs().guardians!.principalHex]).toEqual([true, pidOf(device), device.id])
    // Where several govern together, one alone sets no guardians
    const b = createLogIdentity()
    expect(s.submit(s.owner, [...admitAs(b.id, 'admin', 'acct:b'), rule('/', ['govern'], agreed(2))]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'guardians', guardians: await make() }])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
  })
})

describe('the decide capability', () => {
  it('lets holders of decide on the page decide derivations: members by role, keys and accounts by grant, any key through @anyone, never the banned', () => {
    // An invitation-only page: no sign-in decides by itself
    const s = setup({ powers: [] })
    const writer = createLogIdentity()
    const reader = createLogIdentity()
    const worker = createLogIdentity()
    const anon = createLogIdentity()
    expect(s.submit(s.owner, [...admitAs(writer.id, 'writer', 'acct:writer'), ...admitAs(reader.id, 'reader', 'acct:reader')]).ok).toBe(true)
    const decides = (who: LogPrincipalIdentity, opts?: Parameters<typeof canDecideDerivation>[3]) => canDecideDerivation(s.genesis, s.regs(), who.publicKeyHex, opts)
    expect([s.owner, writer, reader, worker, anon].map(d => decides(d))).toEqual([true, true, false, false, false])

    // A role that only decides: defining it is govern; a compute worker holds it
    const decider: AuthorityAssertion = { relation: 'words', at: '/', name: 'decider', may: ['decide'] }
    expect(s.submit(writer, [decider])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [decider]).ok).toBe(true)
    expect(s.submit(s.owner, admitAs(worker.id, 'decider')).ok).toBe(true)
    expect([decides(worker), s.can(worker, 'read'), s.can(worker, 'write')]).toEqual([true, false, false])
    // A ban overrides the grant
    expect(s.submit(s.owner, [{ relation: 'ban', subject: `pid:${worker.id}`, banned: true }]).ok).toBe(true)
    expect(decides(worker)).toBe(false)

    // An open page: @anyone's writer grant decides for any key, whose first write joins as a writer
    expect(s.submit(s.owner, [grant(ANYONE, 'writer')]).ok).toBe(true)
    expect(decides(anon)).toBe(true)
    const first = written(anon, { logId: LOG, domain: 'notes', at: 1_000 }).said, visitor = visitorOf(s.genesis, s.regs(), first, 1_000)!
    expect(guestStanding(s.genesis, s.regs(), first, 'notes', 1_000)).toEqual({ account: null, joins: true })
    expect([visitor.account, capsOf(visitor.state, pidOf(anon), PAGE, 1_000)]).toEqual([null, ['decide', 'introduce', 'read', 'write']])
    expect(s.submit(s.owner, [revoke(ANYONE, 'writer')]).ok).toBe(true)
    expect(decides(anon)).toBe(false)

    // A signed-in guest decides through its account's grant, with the credential its fact carries
    const bot = createLogIdentity()
    const nowMs = 1_700_000_000_000
    const botBody = { logId: s.genesis.logId, deviceHex: bot.publicKeyHex, accountId: 'acct:bot', issuedAtMs: nowMs - 1_000, expiresAtMs: nowMs + 60_000 }
    const botNotes = [credentialNote(botBody.accountId, {
      issuerHex: s.issuer.publicKeyHex, issuedAtMs: botBody.issuedAtMs, expiresAtMs: botBody.expiresAtMs, signatureHex: signJoinAttestation(s.issuer.signingSeed, botBody),
    })]
    const by = (who: LogPrincipalIdentity, logId = s.genesis.logId) => written(who, { logId, domain: 'notes', at: nowMs, notes: botNotes }).said
    expect(s.submit(s.owner, [grant(account('acct:bot'), 'decider')]).ok).toBe(true)
    expect(decides(bot, { entry: by(bot), timeMs: nowMs })).toBe(true)
    expect(decides(bot, { entry: by(bot), timeMs: botBody.expiresAtMs + 1 })).toBe(false)
    expect(decides(bot, { entry: by(anon), timeMs: nowMs })).toBe(false)
    expect(decides(bot, { entry: by(bot, 'e'.repeat(64)), timeMs: nowMs })).toBe(false)
    expect(decides(bot)).toBe(false)
    // Banning the account overrides its grant
    expect(s.submit(s.owner, [{ relation: 'ban', subject: 'acct:acct:bot', banned: true }]).ok).toBe(true)
    expect(decides(bot, { entry: by(bot), timeMs: nowMs })).toBe(false)
  })

  // A ban names a key the page may never have admitted: its subject still resolves, so a banned
  // guest key loses what @anyone holds
  it('bans a key that never joined: a banned guest writes nothing', () => {
    const s = setup({ powers: OPEN })
    const guest = createLogIdentity()
    const fact = written(guest, { logId: LOG, domain: 'notes', at: 1_000 }).said
    expect(guestStanding(s.genesis, s.regs(), fact, 'notes', 1_000)).toEqual({ account: null, joins: true })
    expect(s.submit(s.owner, [{ relation: 'ban', subject: `pid:${guest.id}`, banned: true }]).ok).toBe(true)
    expect(guestStanding(s.genesis, s.regs(), fact, 'notes', 1_000)).toBeUndefined()
  })
})

describe('powers and rules of a place', () => {
  it('refuses a change that leaves no one governing for good (the non-bricking probe)', () => {
    const s = setup()
    const own = revoke(account('acct:owner'), 'owner')
    expect(s.submit(s.owner, [own])).toMatchObject({ ok: false, code: 'AUTHORITY_UNGOVERNABLE' })
    // An expiring owner grant does not keep the page governable
    expect(s.submit(s.owner, [grant(account('acct:co'), 'owner', PAGE, 1_000_000)]).ok).toBe(true)
    expect(s.submit(s.owner, [own])).toMatchObject({ ok: false, code: 'AUTHORITY_UNGOVERNABLE' })
    // A lasting one does
    expect(s.submit(s.owner, [grant(account('acct:co'), 'owner')]).ok).toBe(true)
    expect(s.regs().powersOf(account('acct:co')).map(({ until }) => until).sort()).toEqual([1_000_000, undefined])
    expect(s.submit(s.owner, [own]).ok).toBe(true)
    expect(s.can(s.owner, 'govern')).toBe(false)
  })

  it('lets a rule that kept something back end only for who has that there', () => {
    const s = setup(), [head, dan] = [createLogIdentity(), createLogIdentity()], vault = 'topic:vault'
    const lift = (): AuthorityAssertion => ending(s.regs(), 'vault', '*')
    expect(s.submit(s.owner, [{ relation: 'words', at: '/', name: 'head', may: ['admit', 'govern', 'read'] }]).ok).toBe(true)
    expect(s.submit(s.owner, [...admitAs(head.id, 'head'), ...admitAs(dan.id, 'writer'), own('vault')]).ok).toBe(true)
    // The head governs and may not write: not by a grant, nor by the end of the rule
    expect(s.submit(head, [grant(pidOf(dan), 'writer', vault)])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(head, [lift()])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Nor for longer than they may themselves
    expect(s.submit(s.owner, [grant(pidOf(head), 'writer', vault, 1_000_000)]).ok).toBe(true)
    expect(s.submit(head, [lift()])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.can(dan, 'write', vault)).toBe(false)
    expect(s.submit(s.owner, [lift()]).ok).toBe(true)
    expect(s.can(dan, 'write', vault)).toBe(true)
    // What everybody signed in has on the page is kept back too
    expect(s.submit(s.owner, [revoke(pidOf(dan), 'writer'), own('vault')]).ok).toBe(true)
    expect(s.submit(head, [lift()])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // What the others have until noon takes having it until noon
    expect(s.submit(s.owner, [grant(pidOf(dan), 'writer', PAGE, 5_000), revoke(SIGNED_IN, 'writer'), revoke(pidOf(head), 'writer', vault), grant(pidOf(head), 'writer', vault, 4_000)]).ok).toBe(true)
    expect(s.submit(head, [lift()])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [grant(pidOf(head), 'writer', vault, 5_000)]).ok).toBe(true)
    expect(s.submit(head, [lift()]).ok).toBe(true)
    expect(s.submit(s.owner, [grant(SIGNED_IN, 'writer'), revoke(pidOf(head), 'writer', vault), revoke(pidOf(dan), 'writer'), own('vault')]).ok).toBe(true)
    // One that keeps nothing back from anybody is the head's to write and to end
    expect(s.submit(s.owner, [lift(), revoke(SIGNED_IN, 'writer')]).ok).toBe(true)
    for (const change of [() => own('vault'), lift]) expect(s.submit(head, [change()]).ok).toBe(true)
  })

  it('gives past a rule only what whoever gives it has there: by a group that governs, by one role in place of two, or by a role that comes to govern', () => {
    const s = setup(), [ann, dan] = [createLogIdentity(), createLogIdentity()], vault = 'topic:vault', heads = 'grp:heads'
    const role = (name: string, ...caps: string[]): AuthorityAssertion => ({ relation: 'words', at: '/', name, may: [...caps].sort() })
    expect(s.submit(s.owner, [role('gov', 'govern', 'read'), role('both', 'govern', 'read', 'write'), role('pen', 'read', 'write')]).ok).toBe(true)
    expect(s.submit(s.owner, [...admitAs(ann.id, null, 'acct:ann'), ...admitAs(dan.id, null, 'acct:dan'), grant(account('acct:ann'), 'admin'), grant(heads, 'gov'),
      own('vault')]).ok).toBe(true)
    const refused = { ok: false, code: 'AUTHORITY_UNAUTHORIZED' }, into: AuthorityAssertion = { relation: 'group_member', at: '/', group: heads, member: account('acct:dan') }
    expect(s.submit(ann, [grant(account('acct:dan'), 'writer', vault)])).toMatchObject(refused)
    // What the heads have on the page beside the role that governs they haven't in the vault, so it is hers to give
    expect(s.submit(ann, [grant(heads, 'writer')]).ok).toBe(true)
    // Ann governs now, and writes on the page: by two roles, and so not in the vault
    expect(s.submit(s.owner, [grant(account('acct:ann'), 'gov')]).ok).toBe(true)
    expect(s.can(ann, 'write', vault)).toBe(false)
    for (const past of [grant(account('acct:dan'), 'both'), grant(heads, 'both'), role('writer', 'govern', 'read', 'write'), { relation: 'invite' as const, publicKeyHex: createLogIdentity().publicKeyHex, people: 1, until: 5_000, gives: [{ who: GUEST, may: ['role:both'], at: '/' }] }]) expect(s.submit(ann, [past])).toMatchObject(refused)
    // `gov` alone she has in the vault too, and she lets people in where she gives it
    expect(s.submit(ann, [grant(account('acct:dan'), 'gov')]).ok).toBe(true)
    expect([s.can(dan, 'govern', vault), s.can(dan, 'write', vault)]).toEqual([true, false])
    // Whom somebody puts into a group gets it there too
    expect(s.submit(s.owner, [grant(heads, 'both')]).ok).toBe(true)
    expect(s.submit(ann, [into])).toMatchObject(refused)
    expect(s.submit(s.owner, [into]).ok).toBe(true)
    expect(s.can(dan, 'write', vault)).toBe(true)
    // By two roles of the group it is as by two of one's own
    expect(s.submit(s.owner, [revoke(heads, 'both')]).ok).toBe(true)
    expect(s.can(dan, 'write', vault)).toBe(false)
  })

  it('makes somebody owner without looking at every topic that keeps its own people', () => {
    const lookups = (rooms: number): number => {
      const s = setup(), eve = createLogIdentity()
      expect(s.submit(s.owner, admitAs(eve.id, null, 'acct:eve')).ok).toBe(true)
      expect(s.submit(s.owner, Array.from({ length: rooms }, (_, i) => own(`room${i}`))).ok).toBe(true)
      const before = rightsWork.reads
      expect(s.submit(s.owner, [grant(account('acct:eve'), 'owner')]).ok).toBe(true)
      return rightsWork.reads - before
    }
    expect(lookups(60)).toBe(lookups(1))
  })

  it('takes the last role on the page from somebody only for who has what everybody signed in has there', () => {
    const s = setup({ powers: [{ who: UNNAMED, may: ['role:writer'], at: '/' }] }), [helper, dan] = [createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [{ relation: 'words', at: '/', name: 'helper', may: ['admit', 'read'] }]).ok).toBe(true)
    expect(s.submit(s.owner, [...admitAs(helper.id, null, 'acct:helper'), grant(account('acct:helper'), 'helper'), ...admitAs(dan.id, null, 'acct:dan'), grant(account('acct:dan'), 'reader')]).ok).toBe(true)
    expect([s.can(helper, 'write'), s.can(dan, 'write')]).toEqual([false, false])
    // Everybody writes here to whom the page gives nothing by name. The helper doesn't, so Dan doesn't get it by them
    const back = revoke(account('acct:dan'), 'reader')
    expect(s.submit(helper, [back])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // One role for another leaves nobody without one
    expect(s.submit(helper, [back, grant(account('acct:dan'), 'helper')]).ok).toBe(true)
    expect(s.can(dan, 'write')).toBe(false)
    expect(s.submit(s.owner, [revoke(account('acct:dan'), 'helper')]).ok).toBe(true)
    expect(s.can(dan, 'write')).toBe(true)
    // An agent without a key has nothing, whatever everybody has, and so gets nothing
    expect(s.submit(s.owner, [agent('agent:tidy', 'acct:dan'), grant(account('agent:tidy'), 'reader')]).ok).toBe(true)
    expect(s.submit(helper, [revoke(account('agent:tidy'), 'reader')]).ok).toBe(true)
  })

  it('protects what the founder began with: a co-owner may not touch it, the founder may', () => {
    const s = setup()
    const co = createLogIdentity()
    expect(s.submit(s.owner, [grant(account('acct:co'), 'owner')]).ok).toBe(true)
    expect(s.submit(s.owner, admitAs(co.id, null, 'acct:co')).ok).toBe(true)
    expect(s.can(co, 'govern')).toBe(true)
    expect(s.submit(co, [revoke(account('acct:owner'), 'owner')])).toMatchObject({ ok: false, code: 'AUTHORITY_FOUNDER' })
    expect(s.can(s.owner, 'govern')).toBe(true)
    expect(s.submit(s.owner, [revoke(account('acct:owner'), 'owner')]).ok).toBe(true)
    expect([s.can(s.owner, 'govern'), s.can(co, 'govern')]).toEqual([false, true])
  })

  it('lets an admin appoint an admin, never an owner, nor end what makes one', () => {
    const s = setup()
    const [admin, writer] = [createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [...admitAs(admin.id, 'admin'), ...admitAs(writer.id, 'writer'), grant(account('acct:co'), 'owner')]).ok).toBe(true)
    expect(s.submit(admin, [grant(account('acct:ally'), 'admin')]).ok).toBe(true)
    expect(s.submit(admin, [grant(account('acct:ally'), 'owner')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(admin, [revoke(account('acct:co'), 'owner')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // A writer holds no admit: it grants nothing
    expect(s.submit(writer, [grant(account('acct:ally'), 'reader')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // An unknown role is malformed
    expect(s.submit(s.owner, [grant(account('acct:ally'), 'nobody')])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
  })

  it('lets a courier carry a group\'s keys, and never write', () => {
    const s = setup()
    const [courier, writer] = [createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [...admitAs(courier.id, 'courier'), ...admitAs(writer.id, 'writer')]).ok).toBe(true)
    expect([s.can(courier, 'courier', KEYS), s.can(courier, 'read', KEYS), s.can(courier, 'write', 'topic:notes'), s.can(courier, 'write')]).toEqual([true, true, false, false])
    const epoch: AuthorityAssertion = { relation: 'group_epoch', group: G, epoch: 'c1'.repeat(32), pseudonyms: [] }
    expect(s.submit(writer, [epoch])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(courier, [epoch]).ok).toBe(true)
    expect(newestNo(s.regs(), G)).toBe(1)
  })

  it('gives anchor only to keys, accounts and named groups (AUTHORITY_ANCHOR_UNBOUNDED)', () => {
    const s = setup()
    expect(s.submit(s.owner, [grant(SIGNED_IN, 'admin')])).toMatchObject({ ok: false, code: 'AUTHORITY_ANCHOR_UNBOUNDED' })
    expect(s.submit(s.owner, [grant(ANYONE, 'owner')])).toMatchObject({ ok: false, code: 'AUTHORITY_ANCHOR_UNBOUNDED' })
    expect(s.submit(s.owner, [grant('org:github-org:acme', 'admin', 'topic:social')])).toMatchObject({ ok: false, code: 'AUTHORITY_ANCHOR_UNBOUNDED' })
    expect(s.submit(s.owner, [grant(account('acct:ally'), 'admin'), grant('grp:finality', 'admin')]).ok).toBe(true)
    // A role without anchor goes to anyone
    expect(s.submit(s.owner, [grant(ANYONE, 'courier')]).ok).toBe(true)
  })

  it('refuses a read-only grant where a rule limits read in a public domain (AUTHORITY_READ_NOT_PRIVATE); a key group is private by nature', () => {
    const s = setup()
    const reader = createLogIdentity()
    expect(s.submit(s.owner, [...admitAs(reader.publicKeyHex, 'reader'), rule('social', ['write'], ['here', 'above']), own('club'), own(AT_KEYS)]).ok).toBe(true)
    // Everybody can read what is public: a rule about read there promises what nothing keeps
    expect(s.submit(s.owner, [grant(account('acct:ally'), 'reader', 'topic:club')])).toMatchObject({ ok: false, code: 'AUTHORITY_READ_NOT_PRIVATE' })
    // One about writing leaves the page's readers what they read
    expect([s.can(reader, 'read', 'topic:social'), s.can(reader, 'read', KEYS)]).toEqual([true, false])
    for (const [role, target] of [['reader', 'topic:social'], ['writer', 'topic:social'], ['writer', 'topic:club'], ['reader', KEYS]] as const) expect(s.submit(s.owner, [grant(account('acct:ally'), role, target)]).ok).toBe(true)
  })

  it('a rule without ways seals who has what at a place: nothing given there changes after, and only who governs or may seal, and has all that it freezes, writes it', () => {
    const s = setup()
    const admin = createLogIdentity()
    expect(s.submit(s.owner, [...admitAs(admin.id, 'admin'), grant(account('acct:ally'), 'reader', KEYS)]).ok).toBe(true)
    const seal = rule(AT_KEYS, ['admit'], [])
    expect(s.submit(admin, [seal])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [seal]).ok).toBe(true)
    expect([AT_KEYS, '/'].map(at => rulesAsked(authorityStateOf(s.genesis, s.regs()), 'admit', at).map(rule => rule.at))).toEqual([[AT_KEYS], []])
    expect(s.submit(s.owner, [grant(account('acct:other'), 'reader', KEYS)])).toMatchObject({ ok: false, code: 'AUTHORITY_SEALED' })
    expect(s.submit(s.owner, [revoke(account('acct:ally'), 'reader', KEYS)])).toMatchObject({ ok: false, code: 'AUTHORITY_SEALED' })
    // Other targets stay open
    expect(s.submit(s.owner, [grant(account('acct:other'), 'reader')]).ok).toBe(true)
    expectReplayAgrees(s)
  })

})

describe('evaluation work', () => {
  it('admits one member with the same questions and rows read at 1,000 and 10,000 members', () => {
    const owner = createLogIdentity()
    const newcomer = createLogIdentity()
    const measure = (n: number) => {
      // A page of its own (the engine is kept per page), with n writers already in it
      const logId = n.toString(16).padStart(64, 'e')
      const genesis: AuthorityGenesis = {
        logId, creator: owner.id, signers: genesisSigners(owner.publicKeyHex), creatorAccountId: 'acct:owner',
        rights: RIGHTS_REF, words: STANDARD_WORDS_REF, interpreter: QUICKJS_INTERPRETER_REF, powers: [{ who: account('acct:owner'), may: ['*'], at: '/' }], maxAttestationSkewMs: 300_000,
      }
      const regs = AuthorityRegisters.initial(genesis), made = { key: owner.id, atMs: 1, by: [founderPower(genesis)] }
      for (let i = 0; i < n; i++) {
        const id = (i + 1).toString(16).padStart(64, '0') as PrincipalId, who = deviceSubjectOf(id)
        regs.devices.set(id, { made })
        regs.admissions.set(admissionKey(who, '/'), { made })
        regs.setPower({ who, may: ['role:writer'], at: '/', id: rowIdOf(id, 0), made })
      }
      const admitted = (regs: AuthorityRegisters, hex: string, at: number) =>
        applyAuthorityEntry(genesis, regs, createAuthorityEntry({ logId, author: owner, authorTimeMs: at, assertions: admitAs(hex, 'writer') }).said, at)
      // The registers were filled by hand: the first fact finds the writers' cohort new
      const first = admitted(regs, createLogIdentity().publicKeyHex, 999)
      if (!first.ok) throw new Error(`${first.code}: ${first.reason}`)
      const before = { ...rightsWork }
      const res = admitted(first.registers, newcomer.publicKeyHex, 1_000)
      if (!res.ok) throw new Error(`${res.code}: ${res.reason}`)
      expect(capable(genesis, res.registers, newcomer.id, 'write')).toBe(true)
      return { calls: rightsWork.calls - before.calls, reads: rightsWork.reads - before.reads }
    }
    const [small, large] = [measure(1_000), measure(10_000)]
    // One more writer changes that writer's own rows, and nothing of anybody else is read for it
    expect(large).toEqual(small)
  })

  it('replayAuthority folds mixed admissions, powers and their ends, memberships, and rejected ungovernable facts as they do one by one', () => {
    const owner = createLogIdentity()
    const logId = 'c'.repeat(64)
    const genesis: AuthorityGenesis = {
      logId,
      creator: owner.id, signers: genesisSigners(owner.publicKeyHex),
      creatorAccountId: 'owner',
      rights: RIGHTS_REF,
      words: STANDARD_WORDS_REF, interpreter: QUICKJS_INTERPRETER_REF,
      powers: [{ who: account('owner'), may: ['*'], at: '/' }],
      maxAttestationSkewMs: 300_000,
    }
    const members = Array.from({ length: 40 }, () => createLogIdentity())
    const facts: { readonly entry: LogEntry; readonly timeMs: number }[] = []
    let t = 1_000
    for (let i = 0; i < members.length; i++) {
      const m = members[i]!
      facts.push({
        timeMs: ++t,
        entry: createAuthorityEntry({
          logId, author: owner, authorTimeMs: t,
          assertions: admitAs(m.publicKeyHex, i % 2 === 0 ? 'writer' : 'reader'),
        }).said,
      })
    }
    for (let i = 0; i < 15; i++) {
      facts.push({
        timeMs: ++t,
        entry: createAuthorityEntry({
          logId, author: members[i]!, authorTimeMs: t,
          assertions: [{ relation: 'display_name', displayName: `Peer ${i}` }],
        }).said,
      })
    }
    // End a power + add group membership + attempt a rejected end of the founder's own (ungovernable)
    facts.push({
      timeMs: ++t,
      entry: createAuthorityEntry({
        logId, author: owner, authorTimeMs: t,
        assertions: [
          { relation: 'end', id: rowIdOf(facts[0]!.entry.id, 1) },
          { relation: 'group_member', at: '/', group: 'grp:core', member: deviceSubjectOf(members[1]!.publicKeyHex) },
        ],
      }).said,
    })
    facts.push({
      timeMs: ++t,
      entry: createAuthorityEntry({
        logId, author: owner, authorTimeMs: t,
        assertions: [{ relation: 'end', id: founderPower(genesis) }],
      }).said,
    })

    const fast = replayAuthority(genesis, facts)
    let oracleRegs = AuthorityRegisters.initial(genesis)
    let oracleRejected = 0
    for (const { entry, timeMs } of facts) {
      const res = applyAuthorityEntry(genesis, oracleRegs, entry, timeMs)
      if (!res.ok) { oracleRejected++; continue }
      oracleRegs = res.registers
    }

    expect(fast.rejected).toBe(1)
    expect(fast.rejected).toBe(oracleRejected)
    expect(fast.registers.toRecord()).toEqual(oracleRegs.toRecord())
    expect(fast.registers.displayNames.size).toBe(15)
    expect([fast.registers.powersOf(deviceSubjectOf(members[0]!.id)), fast.registers.groupMembers.size]).toEqual([[], 1])
  })
})

describe('a signed host request', () => {
  it('holds for the request it was made of, and not with one byte of a large body changed', async () => {
    const signer = createLogIdentity()
    const body = { nodes: [new Uint8Array(2 * 1024 * 1024).fill(7)] }
    const request = signHostRequest({ action: 'fetch_lockbox', to: 'service', logId: 'log', body, issuedAtMs: 1, signer })
    expect(verifyHostRequestSignature(request)).toBe(true)
    const changed = body.nodes[0]!.slice()
    changed[changed.length - 1] = 8
    expect(verifyHostRequestSignature({ ...request, body: { nodes: [changed] } })).toBe(false)
  })
})

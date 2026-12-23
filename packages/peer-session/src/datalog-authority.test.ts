import { createHash } from 'node:crypto'
import { evaluateLogAuthority } from './log-entries.js'
import { signCheckpointClaim, verifyCheckpointClaim } from './log-signatures.js'
import { describe, expect, it } from 'vitest'
import {
  ANYONE,
  authorityCounters,
  cohortUntil,
  NEVER,
  PAGE,
  resetAuthorityCounters,
  SIGNED_IN,
  STANDARD_AUTHORITY_RULES_REF,
  STANDARD_ROLES_REF,
} from '@chronolog/authority'
import { STANDARD_AUTHORITY_RULES } from '@chronolog/datalog'
import {
  admitAs,
  admitKeyringAs,
  applyAuthorityFact,
  authorityEvaluationCounters,
  AuthorityRegisters,
  authorityStateOf,
  epochReaderExpired,
  canDecideDerivation,
  capable,
  createAuthorityFact,
  credentialPart,
  delegatedGrants,
  deviceSubjectOf,
  evaluationOf,
  grantKey,
  guestMaySignal,
  guestStanding,
  isMember,
  opensWrites,
  pageOpensTo,
  pageRoleOf,
  parseDelegation,
  replayAuthority,
  resetAuthorityEvaluationCounters,
  inviteIdOf,
  signInviteRedeem,
  signJoinAttestation,
} from './datalog-authority.js'
import { genesisSigners } from './authority-signers.js'
import { MAX_RECOVERY_REQUESTS, RECOVERY_REQUEST_TTL_MS, delegationViewChanges, delegationViewEntries, delegationViewRoot, groupAdmits, keyFingerprint, MAX_JOIN_REQUESTS_PER_ACCOUNT, MAX_PROPOSALS_PER_ACCOUNT, parseQuorum, proposalEndorsements, proposalIdOf, quorumApproverAccounts, signHostRequest } from './datalog-authority.js'
import type { AuthorityAssertion, AuthorityGenesis, DelegationGrant, DelegationViewChanges, HostRequestAction, QuorumConfig } from './datalog-authority.js'
import { programRef } from './program-bodies.js'
import { domainRecordOf } from './domain-records.js'
import { authorityRecordOf } from './log-session-genesis.js'
import { isGenesisOf } from './genesis-parts.js'
import { registerRowChanges, registersFromRows } from './authority-index.js'
import { encodeKernelCbor, signFact } from '@chronolog/kernel'
import {
  createPseudonym,
  createLogIdentity,
  deriveLogPrincipal,
  encryptFactForGroup,
  generateEpochKey,
  groupEpoch,
  LogService,
  LogSession,
  REQUEST_FRESHNESS_MS,
  sealGroupLockbox,
  activateForeignImport,
  addGroupPseudonyms,
  admitPrincipal,
  buildLogGenesis,
  createLog,
  publishExportedView,
  rotateGroupEpoch,
} from './log-session.js'
import type { BootRequest, BootResponse, LogPrincipalIdentity } from './log-session.js'
import { LogAuthorityView } from './log-authority-view.js'
import { createGuardians, openRecoveryShare, rebuildRecoveryKeyring, sealRecoveryShare } from './log-recovery.js'
import type { DomainProgram } from '@chronolog/kernel'

const LOG = 'f'.repeat(64)
/** A key group (its name is 64 hex characters, or `default`). */
const G = 'a'.repeat(64)
const KEYS = `keys:${G}`
/** The genesis grants of a page open to anyone (every key reads and writes), and to every sign-in. */
const OPEN = [{ subject: SIGNED_IN, role: 'writer', target: PAGE }, { subject: ANYONE, role: 'writer', target: PAGE }]

const grant = (subject: string, role: string, target: string = PAGE, untilMs?: number): AuthorityAssertion =>
  ({ relation: 'grant', subject, role, target, ...(untilMs !== undefined ? { untilMs } : {}) })
const revokeGrant = (subject: string, role: string, target: string = PAGE): AuthorityAssertion => ({ relation: 'revoke_grant', subject, role, target })
const pidOf = (who: LogPrincipalIdentity): string => deviceSubjectOf(who.publicKeyHex)
/** The subject an account acts as (`acct:<account id>`; this file's account ids start `acct:` too). */
const account = (accountId: string): string => `acct:${accountId}`

/** The changes from the grants `base` holds (null: none) to the cut `grants`, unchecked (a test may send a bad cut). */
function changesOf(base: ReadonlyMap<string, DelegationGrant> | null, grants: readonly DelegationGrant[]): DelegationViewChanges {
  const key = (g: DelegationGrant): string => (g.accountId !== undefined ? `account:${g.accountId}` : g.deviceHex)
  try {
    return delegationViewChanges(base, new Map(grants.map(g => [key(g), g])))
  } catch {
    return { set: grants, removed: [] }
  }
}

/** A page under the standard rule set and roles: the creator (account `acct:owner`) owns it, and `writer` goes to every sign-in. */
function setup(overrides?: Partial<AuthorityGenesis>) {
  const issuer = createLogIdentity()
  const owner = createLogIdentity()
  const genesis: AuthorityGenesis = {
    logId: LOG,
    creatorPublicKeyHex: owner.publicKeyHex, signers: genesisSigners(owner.publicKeyHex),
    creatorAccountId: 'acct:owner',
    authorityRules: STANDARD_AUTHORITY_RULES_REF,
    roles: STANDARD_ROLES_REF,
    grants: [{ subject: SIGNED_IN, role: 'writer', target: PAGE }],
    trustedIssuers: [issuer.publicKeyHex],
    maxAttestationSkewMs: 300_000,
    ...overrides,
  }
  let regs = AuthorityRegisters.initial(genesis)
  const history: { fact: ReturnType<typeof createAuthorityFact>; timeMs: number }[] = []
  const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[], timeMs = 1_000) => {
    const fact = createAuthorityFact({ logId: LOG, author, authorTimeMs: timeMs, assertions })
    const res = applyAuthorityFact(genesis, regs, evaluationOf(genesis, regs), fact, timeMs)
    if (res.ok) {
      regs = res.registers
      history.push({ fact, timeMs })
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
        {
          relation: 'join',
          accountId,
          issuerHex: signer.publicKeyHex,
          issuedAtMs,
          expiresAtMs: issuedAtMs + 60_000,
          signatureHex: signJoinAttestation(signer.signingSeed, {
            logId: LOG,
            deviceHex: device.publicKeyHex,
            accountId,
            issuedAtMs,
            expiresAtMs: issuedAtMs + 60_000,
          }),
        },
      ],
      nowMs,
    )
  return { genesis, issuer, owner, submit, can, member, role, join, history, regs: () => regs }
}

/** Replaying the page's facts gives the same registers, and so does a stored record of them. */
function expectReplayAgrees(s: ReturnType<typeof setup>): void {
  const replayed = replayAuthority(s.genesis, s.history)
  expect(replayed.rejected).toBe(0)
  expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
  expect(encodeKernelCbor(AuthorityRegisters.fromRecord(s.regs().toRecord()).toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
}

describe('authority as signed facts', () => {
  it('admits only through holders of admit; an admin appoints admins, never owners', () => {
    const { owner, submit, can } = setup()
    const [writer, admin, peer, stranger] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]

    expect(submit(stranger, admitAs(stranger.publicKeyHex, 'owner'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(submit(owner, admitAs(writer.publicKeyHex, 'writer')).ok).toBe(true)
    expect(submit(writer, admitAs(stranger.publicKeyHex, 'writer'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(submit(owner, admitAs(admin.publicKeyHex, 'admin')).ok).toBe(true)
    // An admin holds every capability of admin, so it appoints another; owner needs govern, which it lacks
    expect(submit(admin, admitAs(peer.publicKeyHex, 'admin')).ok).toBe(true)
    expect(submit(admin, admitAs(stranger.publicKeyHex, 'owner'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(submit(admin, admitAs(stranger.publicKeyHex, 'reader')).ok).toBe(true)

    expect([can(writer, 'write'), can(stranger, 'read'), can(stranger, 'write'), can(peer, 'admit'), can(peer, 'govern')]).toEqual([true, true, false, true, false])
  })

  it('removes devices with the right authority and keeps the creator', () => {
    const { owner, submit, can, member } = setup()
    const writer = createLogIdentity()
    const admin = createLogIdentity()
    submit(owner, admitAs(writer.publicKeyHex, 'writer'))
    submit(owner, admitAs(admin.publicKeyHex, 'admin'))

    expect(submit(writer, [{ relation: 'revoke_device', principalHex: admin.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(submit(admin, [{ relation: 'revoke_device', principalHex: owner.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(submit(admin, [{ relation: 'revoke_device', principalHex: writer.publicKeyHex }]).ok).toBe(true)
    expect([member(writer), can(writer, 'read')]).toEqual([false, false])
    // A device can always remove itself
    expect(submit(admin, [{ relation: 'revoke_device', principalHex: admin.publicKeyHex }]).ok).toBe(true)
    expect(member(admin)).toBe(false)
    expect(can(owner, 'govern')).toBe(true)
  })

  it('removes a key\'s grants and memberships with it: re-admitted, it starts from nothing', () => {
    const s = setup()
    const w = createLogIdentity()
    expect(s.submit(s.owner, [
      ...admitAs(w.publicKeyHex, 'writer', undefined, [{ role: 'reader', target: KEYS }]),
      { relation: 'group_member', group: 'grp:team', member: pidOf(w) },
    ]).ok).toBe(true)
    const held = () => [...s.regs().grants.values()].filter(g => g.subject === pidOf(w)).map(g => `${g.role}@${g.target}`).sort()
    expect(held()).toEqual([`reader@${KEYS}`, `writer@${PAGE}`])
    expect([...s.regs().groupMembers.values()].map(m => m.member)).toEqual([pidOf(w)])
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: w.publicKeyHex }]).ok).toBe(true)
    expect(held()).toEqual([])
    expect(s.regs().groupMembers.size).toBe(0)
    // Re-admitted with no grant, it holds nothing it held before
    expect(s.submit(s.owner, admitAs(w.publicKeyHex, null)).ok).toBe(true)
    expect([s.regs().revoked.has(w.publicKeyHex), s.member(w), s.can(w, 'read', KEYS)]).toEqual([false, false, false])
    expectReplayAgrees(s)
  })

  it('re-admitting a removed key drops its old account binding unless the admitter dominates that account', () => {
    const s = setup()
    const laptop = createLogIdentity()
    const admin = createLogIdentity()
    // The owner's second device signs in as the owner's account: it holds owner through it
    expect(s.join(laptop, 'acct:owner', 1_000, 1_000).ok).toBe(true)
    expect(s.can(laptop, 'govern')).toBe(true)
    expect(s.submit(s.owner, admitAs(admin.publicKeyHex, 'admin')).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: laptop.publicKeyHex }]).ok).toBe(true)
    expect(s.can(laptop, 'read')).toBe(false)
    // An administrator cannot bring it back as the owner's account: it does not dominate owner
    expect(s.submit(admin, admitAs(laptop.publicKeyHex, null, 'acct:owner'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Re-admitted as a bare key, it starts from nothing: no account, no owner
    expect(s.submit(admin, admitAs(laptop.publicKeyHex, 'reader')).ok).toBe(true)
    expect(s.regs().accounts.has(laptop.publicKeyHex)).toBe(false)
    expect([s.can(laptop, 'read'), s.can(laptop, 'admit'), s.can(laptop, 'govern')]).toEqual([true, false, false])
    // The owner dominates its own account and may bind it again
    expect(s.submit(s.owner, admitAs(laptop.publicKeyHex, null, 'acct:owner')).ok).toBe(true)
    expect(s.can(laptop, 'govern')).toBe(true)
    // A member's removed device that an administrator dominates comes back with its account, as before
    const phone = createLogIdentity()
    expect(s.submit(s.owner, [grant(account('acct:bob'), 'writer')]).ok).toBe(true)
    expect(s.join(phone, 'acct:bob', 1_000, 1_000).ok).toBe(true)
    expect(s.submit(admin, [{ relation: 'revoke_device', principalHex: phone.publicKeyHex }]).ok).toBe(true)
    expect(s.submit(admin, admitAs(phone.publicKeyHex, null)).ok).toBe(true)
    expect([s.regs().accounts.get(phone.publicKeyHex), s.can(phone, 'write'), s.can(phone, 'admit')]).toEqual(['acct:bob', true, false])
    expectReplayAgrees(s)
  })

  it('a redeemed invite gives its grant once: a retried redemption keeps a revoked grant revoked', () => {
    const s = setup({ grants: [] })
    const inviteKey = createLogIdentity()
    const guest = createLogIdentity()
    const other = createLogIdentity()
    const inviteId = inviteIdOf(inviteKey.publicKeyHex)
    const redeem = (who: LogPrincipalIdentity): AuthorityAssertion[] => [{
      relation: 'redeem', inviteId, signatureHex: signInviteRedeem(inviteKey.signingSeed, { logId: LOG, inviteId, deviceHex: who.publicKeyHex }),
    }]
    expect(s.submit(s.owner, [{ relation: 'invite', publicKeyHex: inviteKey.publicKeyHex, role: 'writer', maxUses: 2, expiresAtMs: 5_000 }], 1_000).ok).toBe(true)
    expect(s.submit(guest, redeem(guest), 1_100).ok).toBe(true)
    expect(s.can(guest, 'write')).toBe(true)
    // A retry spends no second use and changes nothing
    expect(s.submit(guest, redeem(guest), 1_200).ok).toBe(true)
    expect(s.regs().invites.get(inviteId)?.uses).toBe(1)
    // Demoted to reader, it cannot redeem its way back to writer (not even after the invite expired)
    expect(s.submit(s.owner, [grant(pidOf(guest), 'reader'), revokeGrant(pidOf(guest), 'writer')], 1_300).ok).toBe(true)
    expect(s.submit(guest, redeem(guest), 1_400).ok).toBe(true)
    expect([s.can(guest, 'read'), s.can(guest, 'write')]).toEqual([true, false])
    // A new device still redeems the invite while it lasts
    expect(s.submit(other, redeem(other), 1_500).ok).toBe(true)
    expect(s.can(other, 'write')).toBe(true)
    expect(s.submit(guest, redeem(guest), 6_000).ok).toBe(true)
    expect(s.can(guest, 'write')).toBe(false)
    expectReplayAgrees(s)
  })

  it('lifting a ban needs dominance over the banned principal, as banning does', () => {
    const s = setup()
    const [mod, admin, writer] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [{ relation: 'role', name: 'mod', label: 'Moderator', caps: ['decide', 'moderate', 'read', 'write'] }]).ok).toBe(true)
    expect(s.submit(s.owner, [
      ...admitAs(mod.publicKeyHex, 'mod'),
      ...admitAs(admin.publicKeyHex, 'admin'),
      ...admitAs(writer.publicKeyHex, 'writer'),
    ]).ok).toBe(true)
    // A moderator bans and lifts the ban on a principal it dominates
    expect(s.submit(mod, [{ relation: 'ban', subject: writer.publicKeyHex, banned: true }]).ok).toBe(true)
    expect(s.can(writer, 'write')).toBe(false)
    expect(s.submit(mod, [{ relation: 'ban', subject: writer.publicKeyHex, banned: false }]).ok).toBe(true)
    expect(s.can(writer, 'write')).toBe(true)
    // It cannot lift the owner's ban on an administrator (admit, bind, courier, anchor are not its own)
    expect(s.submit(s.owner, [{ relation: 'ban', subject: admin.publicKeyHex, banned: true }]).ok).toBe(true)
    expect(s.submit(mod, [{ relation: 'ban', subject: admin.publicKeyHex, banned: false }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect([s.regs().banned.has(admin.publicKeyHex), s.can(admin, 'admit')]).toEqual([true, false])
    expect(s.submit(s.owner, [{ relation: 'ban', subject: admin.publicKeyHex, banned: false }]).ok).toBe(true)
    expect(s.can(admin, 'admit')).toBe(true)
    expectReplayAgrees(s)
  })

  it('banning an account, and lifting that, needs dominance over the account and every device of it that is not removed', () => {
    const s = setup()
    const [mod, host, co, laptop, old, guest] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [
      { relation: 'role', name: 'mod', label: 'Moderator', caps: ['decide', 'moderate', 'read', 'write'] },
      { relation: 'role', name: 'host', label: 'Host', caps: ['admit', 'decide', 'read', 'write'] },
    ])).toMatchObject({ ok: true })
    expect(s.submit(s.owner, [
      ...admitAs(mod.publicKeyHex, 'mod'), ...admitAs(host.publicKeyHex, 'host'),
      // What its devices are given is the account's, and each of them has it
      ...admitAs(co.publicKeyHex, 'owner', 'acct:co'), ...admitAs(laptop.publicKeyHex, 'reader', 'acct:co'),
      ...admitAs(guest.publicKeyHex, 'writer', 'acct:guest'), ...admitAs(old.publicKeyHex, 'owner', 'acct:guest'),
    ])).toMatchObject({ ok: true })
    const ban = (accountId: string, banned: boolean): AuthorityAssertion[] => [{ relation: 'ban', subject: `account:${accountId}`, banned }]
    for (const who of [mod, host]) {
      expect(s.submit(who, ban('acct:co', true))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
      expect(s.submit(who, ban('acct:guest', true))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    }
    expect([s.can(co, 'govern'), s.can(guest, 'write')]).toEqual([true, true])
    // Removing a device takes no role from the account. Once it is a writer only, `admit` is enough, as `moderate` is
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: old.publicKeyHex }]).ok).toBe(true)
    expect(s.submit(host, ban('acct:guest', true))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [{ relation: 'revoke_grant', subject: 'acct:acct:guest', role: 'owner', target: PAGE }])).toMatchObject({ ok: true })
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
    const s = setup({ grants: OPEN })
    const device = createLogIdentity(), stranger = createLogIdentity()
    expect(s.submit(s.owner, admitAs(device.publicKeyHex, 'writer', 'acct:a')).ok).toBe(true)
    expect(guestMaySignal(s.regs(), device.publicKeyHex, null, 1_000)).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'ban', subject: 'account:acct:a', banned: true }]).ok).toBe(true)
    expect([guestMaySignal(s.regs(), device.publicKeyHex, null, 1_000), guestMaySignal(s.regs(), stranger.publicKeyHex, null, 1_000)]).toEqual([false, true])
  })

  it('marks a key group stale at the first fact past a reader\'s grant expiry, and its next epoch clears it', () => {
    const s = setup({ grants: [] })
    const reader = createLogIdentity()
    const name = (displayName: string): AuthorityAssertion => ({ relation: 'display_name', displayName })
    expect(s.submit(s.owner, [...admitAs(reader.publicKeyHex, null), grant(pidOf(reader), 'reader', PAGE, 2_000)], 1_000).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'group_epoch', group: G, epoch: 1, keyCommitment: 'c1', pseudonyms: [] }], 1_100).ok).toBe(true)
    expect(s.can(reader, 'read', KEYS)).toBe(true)
    // Before the expiry nothing narrows read
    expect(s.submit(s.owner, [name('Owner')], 1_500).ok).toBe(true)
    expect(s.regs().staleGroups.has(G)).toBe(false)
    // The first fact past it marks the group, as revoking the grant would have
    expect(s.submit(s.owner, [name('Owner again')], 2_500).ok).toBe(true)
    expect([s.can(reader, 'read', KEYS), s.regs().staleGroups.has(G)]).toEqual([false, true])
    // The next epoch goes only to current readers and clears the mark; later facts do not set it again
    expect(s.submit(s.owner, [{ relation: 'group_epoch', group: G, epoch: 2, keyCommitment: 'c2', pseudonyms: [] }], 2_600).ok).toBe(true)
    expect(s.regs().staleGroups.has(G)).toBe(false)
    expect(s.submit(s.owner, [name('Owner')], 3_000).ok).toBe(true)
    expect(s.regs().staleGroups.has(G)).toBe(false)
    expectReplayAgrees(s)
  })

  it('on a quiet log, content sealed under the epoch an expired reader held is refused from its expiry on, and any writer starts the next epoch without it', () => {
    const s = setup({ grants: [] })
    const reader = createLogIdentity()
    const writer = createLogIdentity()
    const epoch = (n: number, keyCommitment: string): AuthorityAssertion => ({ relation: 'group_epoch', group: G, epoch: n, keyCommitment, pseudonyms: [] })
    expect(s.submit(s.owner, [...admitAs(reader.publicKeyHex, null), grant(pidOf(reader), 'reader', PAGE, 2_000), ...admitAs(writer.publicKeyHex, 'writer')], 1_000).ok).toBe(true)
    expect(s.submit(s.owner, [epoch(1, 'c1')], 1_100).ok).toBe(true)
    const quiet = s.regs()
    expect(quiet.groups.get(G)!.startedMs).toBe(1_100)
    // No authority fact follows the expiry: content through it is the reader's, content after it is not
    const expired = (n: number, t: number): boolean => epochReaderExpired(() => authorityStateOf(s.genesis, quiet), quiet, G, n, t)
    expect([expired(1, 1_500), expired(1, 2_000), expired(1, 2_001), expired(1, 9_000)]).toEqual([false, false, true, true])
    // Only the current epoch is judged here (an older one is past minWriteEpoch, a newer one started later)
    expect(expired(2, 9_000)).toBe(false)
    // Keys are given out at the keying device's clock: the expired reader is no recipient after its `until`
    expect([groupAdmits(s.genesis, quiet, G, reader.publicKeyHex), groupAdmits(s.genesis, quiet, G, reader.publicKeyHex, 2_001)]).toEqual([true, false])
    // A writer without courier may start the next epoch once the expiry passed, not before
    expect(s.submit(writer, [epoch(2, 'c2')], 1_900)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(writer, [epoch(2, 'c2')], 2_500).ok).toBe(true)
    const rotated = s.regs()
    expect(rotated.groups.get(G)).toMatchObject({ currentEpoch: 2, minWriteEpoch: 2, startedMs: 2_500 })
    expect(epochReaderExpired(() => authorityStateOf(s.genesis, rotated), rotated, G, 2, 9_000)).toBe(false)
    expect(rotated.staleGroups.has(G)).toBe(false)
    expectReplayAgrees(s)
  })

  it('puts a topic no record lists in the default application domain, never the authority domain', () => {
    const a = domainRecordOf({ domain: 'a', topics: ['x'], isDefaultDomain: true })
    const b = domainRecordOf({ domain: 'b', topics: ['y'] })
    // A log's authority genesis lists the authority record first, marked default
    const s = setup({ domains: [authorityRecordOf({ authorityFinality: a.finality }), a, b] })
    const writer = createLogIdentity()
    expect(s.submit(s.owner, admitAs(writer.publicKeyHex, 'writer')).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'target_policy', target: 'domain:a', inherit: false }]).ok).toBe(true)
    // `misc` is the session's: written to `a`, so `a`'s cut holds the page grant back from it
    expect([s.can(writer, 'write', 'topic:misc'), s.can(writer, 'write', 'topic:x'), s.can(writer, 'write', 'topic:y')]).toEqual([false, false, true])
  })

  it('self-admits with a fresh trusted attestation; the page\'s grants, not the device, decide what it holds', () => {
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
    expect(can(laptop, 'admit')).toBe(true)

    // A removed device cannot rejoin by itself
    submit(owner, [{ relation: 'revoke_device', principalHex: phone.publicKeyHex }])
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

  it('takes open joins only on a page that grants @anyone, and an open join holds what @anyone holds', () => {
    const closed = setup()
    const climber = createLogIdentity()
    expect(closed.submit(climber, [{ relation: 'open_join' }])).toMatchObject({ ok: false, code: 'AUTHORITY_OPEN_ROLE_REJECTED' })
    expect(closed.member(climber)).toBe(false)
    const { submit, can, member } = setup({ grants: OPEN })
    const visitor = createLogIdentity()
    expect(submit(visitor, [{ relation: 'open_join' }]).ok).toBe(true)
    expect([member(visitor), can(visitor, 'write'), can(visitor, 'admit')]).toEqual([true, true, false])
  })

  it('takes the joining device\'s wrap key in its join fact, and from a device waiting as a join request', () => {
    const s = setup({ grants: OPEN })
    const wrap = (who: LogPrincipalIdentity) => ({ relation: 'wrap_key' as const, wrapKeyHex: Buffer.from(who.wrapPublicKey).toString('hex') })
    const visitor = createLogIdentity()
    expect(s.submit(visitor, [{ relation: 'open_join' }, wrap(visitor)]).ok).toBe(true)
    expect(s.regs().wrapKeys.get(visitor.publicKeyHex)).toBe(wrap(visitor).wrapKeyHex)
    // Nothing else rides along with a join
    const other = createLogIdentity()
    expect(s.submit(other, [{ relation: 'open_join' }, wrap(other), wrap(other)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(other, [wrap(other), { relation: 'open_join' }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    // A key that reads nothing publishes no wrap key
    const closed = setup()
    expect(closed.submit(other, [wrap(other)])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // A device that waits for approval publishes its wrap key with its request: the approver seals at once
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)
    expect(s.submit(other, [{ relation: 'open_join' }, wrap(other)]).ok).toBe(true)
    expect(s.regs().joinRequests.has(other.publicKeyHex)).toBe(true)
    expect(s.regs().wrapKeys.get(other.publicKeyHex)).toBe(wrap(other).wrapKeyHex)
    expect(s.member(other)).toBe(false)
  })

  it('takes the name a join carries: the member\'s at once, its request\'s until approved', () => {
    const s = setup({ grants: OPEN })
    const wrap = (who: LogPrincipalIdentity) => ({ relation: 'wrap_key' as const, wrapKeyHex: Buffer.from(who.wrapPublicKey).toString('hex') })
    const name = (displayName: string | null) => ({ relation: 'display_name' as const, displayName })
    const attested = (device: LogPrincipalIdentity, accountId: string): AuthorityAssertion => ({
      relation: 'join', accountId, issuerHex: s.issuer.publicKeyHex, issuedAtMs: 1_000, expiresAtMs: 61_000,
      signatureHex: signJoinAttestation(s.issuer.signingSeed, { logId: LOG, deviceHex: device.publicKeyHex, accountId, issuedAtMs: 1_000, expiresAtMs: 61_000 }),
    })
    const named = () => Object.fromEntries(s.regs().displayNames)
    // An open join: the device's key is named
    const visitor = createLogIdentity()
    expect(s.submit(visitor, [{ relation: 'open_join' }, wrap(visitor), name('Vera')]).ok).toBe(true)
    expect(named()[`pk:${visitor.publicKeyHex}`]).toBe('Vera')
    // An attested join names the account, for every device of it; a join without a wrap key may still carry one
    const laptop = createLogIdentity()
    expect(s.submit(laptop, [attested(laptop, 'acct:ada'), wrap(laptop), name('Ada')]).ok).toBe(true)
    const phone = createLogIdentity()
    expect(s.submit(phone, [attested(phone, 'acct:ada'), name('Ada L.')]).ok).toBe(true)
    expect(named()['account:acct:ada']).toBe('Ada L.')
    // The name comes last, once; a join never clears a name
    const other = createLogIdentity()
    expect(s.submit(other, [{ relation: 'open_join' }, name('X'), wrap(other)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(other, [{ relation: 'open_join' }, wrap(other), name('X'), name('Y')])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(other, [{ relation: 'open_join' }, wrap(other), name(null)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    // A key that reads nothing names no one
    expect(setup().submit(other, [name('X')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Under approval (on a page no longer open to anyone) the name waits with the request: approvers
    // see it, and it is the member's once let in
    expect(s.submit(s.owner, [revokeGrant(ANYONE, 'writer'), { relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)
    const grace = createLogIdentity()
    expect(s.submit(grace, [attested(grace, 'acct:grace'), wrap(grace), name('Grace')]).ok).toBe(true)
    expect(s.regs().joinRequests.get(grace.publicKeyHex)).toMatchObject({ accountId: 'acct:grace', displayName: 'Grace' })
    expect(named()['account:acct:grace']).toBeUndefined()
    expect(s.submit(s.owner, [{ relation: 'approve_join', principalHex: grace.publicKeyHex }]).ok).toBe(true)
    expect(named()['account:acct:grace']).toBe('Grace')
    // Admitted directly, it keeps the name for the identity it claimed; bound to another account, it names no one
    const guest = createLogIdentity()
    expect(s.submit(guest, [attested(guest, 'acct:guest'), wrap(guest), name('Guest')]).ok).toBe(true)
    expect(s.submit(s.owner, admitAs(guest.publicKeyHex, 'reader', 'acct:guest')).ok).toBe(true)
    expect(named()['account:acct:guest']).toBe('Guest')
    const claimant = createLogIdentity()
    expect(s.submit(claimant, [attested(claimant, 'acct:mallory'), name('Ada')]).ok).toBe(true)
    expect(s.submit(s.owner, admitAs(claimant.publicKeyHex, 'writer', 'acct:other')).ok).toBe(true)
    expect(named()['account:acct:other']).toBeUndefined()
    // A declined request takes its name with it
    const late = createLogIdentity()
    expect(s.submit(late, [attested(late, 'acct:late'), name('Late')]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'decline_join', principalHex: late.publicKeyHex }]).ok).toBe(true)
    expect(named()['account:acct:late']).toBeUndefined()
    // Replay agrees
    expect(Object.fromEntries(replayAuthority(s.genesis, s.history).registers.displayNames)).toEqual(named())
  })

  // On a page open to anyone every key reads it: a join held for approval is not a member, so its
  // name stays with its request
  it('keeps a held join\'s name with its request on a page open to anyone', () => {
    const s = setup({ grants: OPEN })
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)
    const grace = createLogIdentity()
    const at = { issuedAtMs: 1_000, expiresAtMs: 61_000 }
    expect(s.submit(grace, [
      {
        relation: 'join', accountId: 'acct:grace', issuerHex: s.issuer.publicKeyHex, ...at,
        signatureHex: signJoinAttestation(s.issuer.signingSeed, { logId: LOG, deviceHex: grace.publicKeyHex, accountId: 'acct:grace', ...at }),
      },
      { relation: 'display_name', displayName: 'Grace' },
    ]).ok).toBe(true)
    expect(s.regs().joinRequests.has(grace.publicKeyHex)).toBe(true)
    expect(s.regs().displayNames.has(`pk:${grace.publicKeyHex}`)).toBe(false)
    expect(s.regs().joinRequests.get(grace.publicKeyHex)?.displayName).toBe('Grace')
  })

  it('replays settled authority facts to the same registers and answers', () => {
    const s = setup()
    const writer = createLogIdentity()
    const phone = createLogIdentity()
    s.submit(s.owner, admitAs(writer.publicKeyHex, 'writer'))
    s.join(phone, 'acct:bob', 1_000, 1_100)
    s.submit(s.owner, [{ relation: 'revoke_device', principalHex: writer.publicKeyHex }], 1_200)
    expectReplayAgrees(s)
    const replayed = replayAuthority(s.genesis, s.history).registers
    for (const [d, cap] of [[writer, 'read'], [phone, 'write'], [phone, 'admit'], [s.owner, 'govern']] as const) {
      expect(capable(s.genesis, replayed, d.publicKeyHex, cap), `${cap}`).toBe(s.can(d, cap))
    }
  })
})

describe('a page that holds every account back', () => {
  const held = (grants: AuthorityGenesis['grants'] = []) => {
    const s = setup({ grants })
    const admin = createLogIdentity()
    expect(s.submit(s.owner, [...admitAs(admin.publicKeyHex, 'admin', 'acct:admin'), { relation: 'admission_mode', mode: 'approval' }, { relation: 'approval_scope', scope: 'every' }]).ok).toBe(true)
    return { ...s, admin }
  }

  it('binds a key to the account it signed in as only for an admitter who holds what the account holds', () => {
    const s = held()
    const phone = createLogIdentity()
    expect(s.join(phone, 'acct:owner', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.get(phone.publicKeyHex)?.accountId).toBe('acct:owner')
    expect(s.submit(s.admin, admitAs(phone.publicKeyHex, 'reader', 'acct:owner'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, admitAs(phone.publicKeyHex, null, 'acct:owner')).ok).toBe(true)
    expect(s.can(phone, 'govern')).toBe(true)
    expectReplayAgrees(s)
  })

  it('counts an account as approved only by who holds what it holds; a sign-in, or an admitter below it, leaves it attested', () => {
    const s = setup({ grants: [] })
    const [admin, phone, tablet, code] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, admitAs(admin.publicKeyHex, 'admin', 'acct:admin')).ok).toBe(true)
    // Both ask while Bea's account holds nothing; then it owns the page
    for (const d of [phone, tablet]) expect(s.join(d, 'acct:bea', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.size).toBe(2)
    expect(s.submit(s.owner, [{ relation: 'grant', subject: 'acct:acct:bea', role: 'owner', target: PAGE }]).ok).toBe(true)
    // On a page that takes the sign-in's word an admitter may let it in as that account, and approves nothing by it
    expect(s.submit(admin, admitAs(phone.publicKeyHex, null, 'acct:bea')).ok).toBe(true)
    expect([s.role(phone), s.regs().settledJoins.get(phone.publicKeyHex)]).toEqual(['owner', false])
    expect(s.submit(s.owner, admitAs(tablet.publicKeyHex, null, 'acct:bea')).ok).toBe(true)
    expect(s.regs().settledJoins.get(tablet.publicKeyHex)).not.toBe(false)
    // So a keyring the phone enrolls is nobody's, until a device the page approved enrolls it
    const enroll: AuthorityAssertion = { relation: 'admit', principalHex: code.publicKeyHex, keyringScope: 'recovery' }
    expect(s.submit(phone, [enroll]).ok).toBe(true)
    expect(s.regs().keyringOwners.get(code.publicKeyHex)?.accountId).toBeUndefined()
    expect(s.submit(tablet, [enroll], 2_000).ok).toBe(true)
    expect(s.regs().keyringOwners.get(code.publicKeyHex)).toEqual({ accountId: 'acct:bea', principalHex: tablet.publicKeyHex, atMs: 2_000 })
    // Then nobody enrolls it away
    expect(s.submit(s.owner, [enroll], 3_000).ok).toBe(true)
    expect(s.regs().keyringOwners.get(code.publicKeyHex)?.accountId).toBe('acct:bea')
    expectReplayAgrees(s)
    // Approving the phone itself makes its account its own
    expect(s.submit(tablet, admitAs(phone.publicKeyHex, null, 'acct:bea'), 4_000).ok).toBe(true)
    expect(s.regs().settledJoins.get(phone.publicKeyHex)).not.toBe(false)
  })

  it('gives a key it has not let in the standing of a guest', () => {
    const issuer = createLogIdentity()
    const s = held(OPEN)
    const genesis = { ...s.genesis, trustedIssuers: [issuer.publicKeyHex] }
    const fresh = createLogIdentity()
    const attestation = { issuerHex: issuer.publicKeyHex, issuedAtMs: 1_000, expiresAtMs: 61_000,
      signatureHex: signJoinAttestation(issuer.signingSeed, { logId: LOG, deviceHex: fresh.publicKeyHex, accountId: 'acct:owner', issuedAtMs: 1_000, expiresAtMs: 61_000 }) }
    const fact = signFact({ v: 1, author: fresh.publicKey, authorTime: 1_000, target: { kind: 'log', logId: LOG }, label: 'public',
      parts: [{ kind: 'command', topic: 'book', command: 'sign', input: 1 }, credentialPart('acct:owner', attestation)], nonce: new Uint8Array(12) }, fresh.signingSeed)
    const standing = (regs = s.regs()) => [guestStanding(genesis, regs, fact, 'book', 1_000)?.joins?.caps.includes('write') ?? false,
      pageOpensTo(genesis, regs, fresh.publicKeyHex, 'acct:owner', 1_000), canDecideDerivation(genesis, regs, fresh.publicKeyHex, { fact, timeMs: 1_000 }),
      canDecideDerivation(genesis, regs, fresh.publicKeyHex), opensWrites(regs)]
    expect(standing()).toEqual([false, false, false, false, false])
    // Not on a page that lets sign-ins in: there the same key writes as what its account holds
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'attested' }]).ok).toBe(true)
    expect(standing()).toEqual([true, true, true, true, true])
  })
})

describe('authority facts on the service', () => {
  it('a relation this build does not write is refused by name before signing (AUTHORITY_RELATION_UNKNOWN), at genesis and after', async () => {
    const host = new LogService()
    const owner = createLogIdentity()
    // `group_policy` was removed; an untyped caller passing it got CODEC_INVALID_PART from the codec
    const removed = { relation: 'group_policy', group: 'c3'.repeat(32), policy: { roles: ['writer'] } } as unknown as AuthorityAssertion
    await expect(createLog(host, { creator: owner, initialAuthority: [removed] })).rejects.toThrow(new TypeError('AUTHORITY_RELATION_UNKNOWN:group_policy'))
    expect(() => createAuthorityFact({ logId: LOG, author: owner, authorTimeMs: 1, assertions: [{ relation: 'grnt' } as unknown as AuthorityAssertion] }))
      .toThrow(new TypeError('AUTHORITY_RELATION_UNKNOWN:grnt'))
    // Every relation the type names still writes an object part: the nearest accepted case
    const genesis = await createLog(host, { creator: owner, initialAuthority: [{ relation: 'target_policy', target: `keys:${'c3'.repeat(32)}`, inherit: false }] })
    expect(isGenesisOf(genesis, genesis.logId)).toBe(true)
  })

  it('stores authority facts on the authority domain, and derives grants from the signed facts alone', async () => {
    const host = new LogService()
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, creatorAccountId: 'acct:owner' })

    const forged = createAuthorityFact({
      logId: genesis.logId,
      author: writer,
      authorTimeMs: 1,
      assertions: admitAs(writer.publicKeyHex, 'owner'),
    })
    const refused = await host.submitAuthorityFact(genesis.logId, forged)
    expect(refused.ok).toBe(false)

    const admitted = await admitPrincipal(host, genesis.logId, {
      admitter: owner,
      principalHex: writer.publicKeyHex,
      role: 'writer',
    })
    const boot = await host.boot({ logId: genesis.logId })
    const entries = boot.deltaEntries['authority']!
    // The admission is placed at the time its author signed; no service receipt places it
    const last = entries.at(-1)!
    expect(last.authorTime).toBe(admitted.authorityTimeMs)
    expect(last).not.toHaveProperty('receipt')
    const { registers } = evaluateLogAuthority(genesis, entries.map(e => e.publicFact!))
    expect(registers.grants.get(grantKey(pidOf(writer), 'writer', PAGE))).toEqual({ subject: pidOf(writer), role: 'writer', target: PAGE })
    expect(registers.grants.has(grantKey(pidOf(writer), 'owner', PAGE))).toBe(false)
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
      domains: [{ domain: 'private', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, groupKey, 1, [ownerPseudonym.publicKey, writerPseudonym.publicKey])],
      ...extra,
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const factBy = (author: LogPrincipalIdentity) =>
      signFact(
        {
          v: 1,
          author: author.publicKey,
          // After the writer's admission: authority is read at the fact's author time
          authorTime: Date.now() + 1,
          target: { kind: 'log', logId: genesis.logId },
          label: group,
          parts: [{ kind: 'command', topic: 'notes', command: 'add', input: { text: 'x' } }],
          nonce: globalThis.crypto.getRandomValues(new Uint8Array(16)),
        },
        author.signingSeed,
      )
    return { host, owner, writer, group, genesis, groupKey, factBy, ownerPseudonym, writerPseudonym }
  }

  it('rejects an envelope that claims someone else as its author', async () => {
    const { host, writer, genesis, groupKey, factBy } = await privateLog()
    const intruder = createLogIdentity()
    const own = await encryptFactForGroup({ fact: factBy(intruder), authorSigningSeed: intruder.signingSeed, groupKey, epoch: 1 })
    // Signed honestly as itself: a non-member may not write
    const asSelf = await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: own })
    expect(asSelf.ok).toBe(false)
    // Relabelled as the writer: the outer signature no longer matches
    const spoofed = await host.submitEntry(genesis.logId, {
      domain: 'private',
      encryptedEnvelope: { ...own, author: writer.publicKey },
    })
    expect(spoofed.ok).toBe(false)
    if (!spoofed.ok) expect(spoofed.code).toBe('INVALID_SIGNATURE')

    const honest = await encryptFactForGroup({ fact: factBy(writer), authorSigningSeed: writer.signingSeed, groupKey, epoch: 1 })
    expect((await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: honest })).ok).toBe(true)
  })

  it('accepts hidden-author envelopes only from pseudonyms the log lists for the epoch', async () => {
    const { host, owner, writer, group, genesis, groupKey, factBy, writerPseudonym } = await privateLog()
    const hiddenAs = (seed: Uint8Array) =>
      encryptFactForGroup({ fact: factBy(writer), groupKey, epoch: 1, sealMetadata: true, pseudonymSeed: seed })
    expect((await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: await hiddenAs(writerPseudonym.seed) })).ok).toBe(true)
    // A pseudonym the log never listed is refused, whoever holds the epoch key
    const stranger = createPseudonym()
    const unlisted = await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: await hiddenAs(stranger.seed) })
    expect(unlisted.ok).toBe(false)
    if (!unlisted.ok) expect(unlisted.code).toBe('INVALID_SIGNATURE')
    // Claiming a listed pseudonym without its seed fails the tag
    const own = await hiddenAs(stranger.seed)
    const claimed = await host.submitEntry(genesis.logId, {
      domain: 'private',
      encryptedEnvelope: { ...own, mailboxKey: writerPseudonym.publicKey },
    })
    expect(claimed.ok).toBe(false)
    // Members added mid-epoch get pseudonyms listed by a courier of the group (a writer is none)
    await expect(
      addGroupPseudonyms(host, genesis.logId, { admitter: writer, group, epoch: 1, pseudonyms: [stranger.publicKey] }),
    ).rejects.toThrow(/AUTHORITY_UNAUTHORIZED/u)
    await addGroupPseudonyms(host, genesis.logId, { admitter: owner, group, epoch: 1, pseudonyms: [stranger.publicKey] })
    expect((await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: await hiddenAs(stranger.seed) })).ok).toBe(true)
  })

  it('rate-limits each hidden sender as its pseudonym, at the per-member limit', async () => {
    const { host, writer, genesis, groupKey, factBy, ownerPseudonym, writerPseudonym } = await privateLog({
      ingressRateLimit: { maxPerWindow: 2, windowMs: 3_600_000 },
    })
    const hiddenAs = async (seed: Uint8Array) =>
      host.submitEntry(genesis.logId, {
        domain: 'private',
        encryptedEnvelope: await encryptFactForGroup({ fact: factBy(writer), groupKey, epoch: 1, sealMetadata: true, pseudonymSeed: seed }),
      })
    expect((await hiddenAs(writerPseudonym.seed)).ok).toBe(true)
    expect((await hiddenAs(writerPseudonym.seed)).ok).toBe(true)
    const third = await hiddenAs(writerPseudonym.seed)
    if (!third.ok && third.code === 'INGRESS_RATE_LIMITED') expect(third.principalHex).toBe(`pseudonym:${writerPseudonym.hash}`)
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
      domains: [{ domain: 'pub', isDefaultDomain: true, topics: ['notes'] }],
      ingressRateLimit: { maxPerWindow: 2, windowMs: 10_000 },
    })
    const post = () =>
      host.submitEntry(genesis.logId, {
        domain: 'pub',
        publicFact: signFact(
          {
            v: 1,
            author: owner.publicKey,
            authorTime: clock.ms,
            target: { kind: 'log', logId: genesis.logId },
            label: 'public',
            parts: [{ kind: 'command', topic: 'notes', command: 'add', input: { text: 'x' } }],
            nonce: globalThis.crypto.getRandomValues(new Uint8Array(16)),
          },
          owner.signingSeed,
        ),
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

  it('refuses a fact whose label is not its domain label', async () => {
    const { host, writer, genesis } = await privateLog()
    const publicFact = signFact(
      {
        v: 1,
        author: writer.publicKey,
        authorTime: 5,
        target: { kind: 'log', logId: genesis.logId },
        label: 'public',
        parts: [{ kind: 'command', topic: 'notes', command: 'add', input: {} }],
      },
      writer.signingSeed,
    )
    const res = await host.submitEntry(genesis.logId, { domain: 'private', publicFact })
    expect(res.ok).toBe(false)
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
      domains: [{ domain: 'team', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, key1)],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    // The writer acts after its admission, in authored order
    clock.ms++
    const box = (recipient: LogPrincipalIdentity, epochKey = key1, epoch = 1) =>
      sealGroupLockbox({
        logId: genesis.logId,
        group,
        epoch,
        epochKey,
        recipientPublicKeyHex: recipient.publicKeyHex,
        recipientWrapPublicKey: recipient.wrapPublicKey,
      })
    const req = <B>(signer: LogPrincipalIdentity, action: HostRequestAction, body: B, logId = genesis.logId) =>
      signHostRequest({ action, logId, body, issuedAtMs: Date.now(), signer })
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
    expect(await host.fetchLockbox(genesis.logId, group, 1, writer.publicKeyHex)).toEqual(good)
    expect(await host.fetchLockbox(genesis.logId, group, 1, owner.publicKeyHex)).toEqual(other)
  })

  it('refuses requests issued too far from the service clock, so a replay cannot outlive its nonce', async () => {
    const { host, clock, owner, writer, genesis, box } = await teamLog()
    const good = await box(writer)
    const at = (issuedAtMs: number) =>
      signHostRequest({ action: 'store_lockboxes', logId: genesis.logId, body: { lockboxes: [good] }, issuedAtMs, signer: owner })
    expect(await host.storeLockboxes(genesis.logId, at(clock.ms - REQUEST_FRESHNESS_MS - 1))).toEqual({ ok: false, reason: 'REQUEST_STALE' })
    expect(await host.storeLockboxes(genesis.logId, at(clock.ms + REQUEST_FRESHNESS_MS + 1))).toEqual({ ok: false, reason: 'REQUEST_STALE' })
    const request = at(clock.ms)
    expect((await host.storeLockboxes(genesis.logId, request)).ok).toBe(true)
    // Once its nonce is forgotten, the request is already stale
    clock.ms += REQUEST_FRESHNESS_MS + 1
    expect(await host.storeLockboxes(genesis.logId, request)).toEqual({ ok: false, reason: 'REQUEST_STALE' })
  })

  it('accepts a signed boot once, and only while fresh', async () => {
    const { host, clock, writer, genesis } = await teamLog()
    const bootAs = (issuedAtMs: number) => signHostRequest({ action: 'boot', logId: genesis.logId, body: null, issuedAtMs, signer: writer })
    const proof = bootAs(clock.ms)
    expect((await host.boot({ logId: genesis.logId, reader: proof })).authenticated).toBe(true)
    await expect(host.boot({ logId: genesis.logId, reader: proof })).rejects.toThrow('REQUEST_REPLAYED')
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
      domains: [{ domain: 'team', privacy: { content: { group }, authorTime: 'sealed', author: 'pseudonym' }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, key1, 1, [pseudonym.publicKey])],
    })
    const seal = (epochKey: Uint8Array, pseudonymSeed: Uint8Array) =>
      sealGroupLockbox({
        logId: genesis.logId,
        group,
        epoch: 1,
        epochKey,
        recipientPublicKeyHex: member.publicKeyHex,
        recipientWrapPublicKey: member.wrapPublicKey,
        pseudonymSeed,
      })
    await admitPrincipal(host, genesis.logId, {
      admitter: owner,
      principalHex: member.publicKeyHex,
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
        domains: genesis.domains,
        programs: [notes],
        initialBindings: [{ domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] }],
      })

    for (const lie of [await seal(generateEpochKey(), pseudonym.seed), await seal(key1, createPseudonym().seed)]) {
      forged = lie
      const lied = session()
      expect((await lied.bootFromHost()).unwrappedLockboxCount).toBe(0)
      expect(lied.getGroupKey(group, 1)).toBeNull()
    }

    forged = null
    const honest = session()
    expect((await honest.bootFromHost()).unwrappedLockboxCount).toBe(1)
    expect(honest.getGroupKey(group, 1)?.key).toEqual(key1)
    await honest.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'quiet' } })
    const synced = await honest.syncWithHost()
    expect(synced.rejected).toEqual([])
    expect(synced.pushedCount).toBe(1)
  })

  it('rotates groups only through couriers of the group', async () => {
    const { host, owner, writer, group, genesis, box } = await teamLog()
    const key2 = generateEpochKey()
    const boxes = [await box(owner, key2, 2), await box(writer, key2, 2)]
    // A writer reads the group but carries no keys (courier)
    await expect(
      rotateGroupEpoch(host, genesis.logId, { rotator: writer, next: groupEpoch(group, key2, 2), newLockboxes: boxes }),
    ).rejects.toThrow(/AUTHORITY_UNAUTHORIZED/u)
    const rot = await rotateGroupEpoch(host, genesis.logId, { rotator: owner, next: groupEpoch(group, key2, 2), newLockboxes: boxes })
    expect(rot.minWriteEpoch).toBe(2)
    expect(await host.getGroupEpochInfo(genesis.logId, group)).toEqual({ currentEpoch: 2, minWriteEpoch: 2 })
  })

  it('needs bind to publish exports or declare imports, read to relay an import, govern to delete', async () => {
    const { host, clock, owner, writer, genesis } = await teamLog()
    const body = { domain: 'team', viewName: 'v', entries: [['k', new Uint8Array([1])]] as const }
    const publish = (signer: LogPrincipalIdentity) => publishExportedView(host, genesis.logId, signer, body, { nowMs: () => clock.ms })
    await expect(publish(writer)).rejects.toThrow(/bind/u)
    const cut = await publish(owner)

    clock.ms++
    const later = await publish(owner)

    const imp = { alias: 'self', sourceLogId: genesis.logId, viewName: 'v' }
    const declare = { ...imp, sourceGenesis: genesis }
    const held = async () => (await host.authorityRegisters(genesis.logId)).imports.get('self')!
    await expect(activateForeignImport(host, genesis.logId, { activator: writer, held: null, ...declare, cut: cut.cut })).rejects.toThrow(/bind/u)
    await activateForeignImport(host, genesis.logId, { activator: owner, held: null, ...declare, cut: cut.cut })
    clock.ms++ // The relay depends on the declaration at an earlier author time.
    await activateForeignImport(host, genesis.logId, { activator: writer, held: await held(), ...imp, cut: later.cut })
    clock.ms++ // Authored after the relay of the later cut
    await expect(activateForeignImport(host, genesis.logId, { activator: writer, held: await held(), ...imp, cut: cut.cut })).rejects.toThrow(
      /stale or conflicting exported view/u,
    )
  })

  it('takes an import source\'s exporter only from a genesis that hashes to the source log id', async () => {
    const { host, clock, owner, outsider, genesis } = await teamLog()
    const body = { domain: 'team', viewName: 'v', entries: [['k', new Uint8Array([1])]] as const }
    const cut = await publishExportedView(host, genesis.logId, owner, body, { nowMs: () => clock.ms })
    const imp = { activator: owner, held: null, alias: 'self', sourceLogId: genesis.logId, viewName: 'v', cut: cut.cut }
    await expect(activateForeignImport(host, genesis.logId, imp)).rejects.toThrow(/not the source log genesis/u)
    // A genesis naming another creator (who signs the cuts) no longer hashes to the source log id
    const swapped = { ...genesis, creatorPublicKeyHex: outsider.publicKeyHex }
    await expect(activateForeignImport(host, genesis.logId, { ...imp, sourceGenesis: swapped })).rejects.toThrow(
      /not the source log genesis/u,
    )
    const forgedRoot = {
      ...cut.cut,
      viewRoot: 'e'.repeat(64),
    }
    await expect(
      activateForeignImport(host, genesis.logId, { ...imp, sourceGenesis: genesis, cut: forgedRoot }),
    ).rejects.toThrow(/invalid exported view signature/u)
    await expect(
      activateForeignImport(host, genesis.logId, { ...imp, viewName: 'other', sourceGenesis: genesis }),
    ).rejects.toThrow(/invalid exported view signature/u)
    await activateForeignImport(host, genesis.logId, { ...imp, sourceGenesis: genesis })
  })

  it('deletes a log only for a holder of govern', async () => {
    const { host, owner, writer, outsider, genesis, req } = await teamLog()

    await expect(host.deleteLog(req(writer, 'delete_log', {}))).rejects.toThrow(/govern/u)
    await expect(host.deleteLog(req(outsider, 'delete_log', {}))).rejects.toThrow(/govern/u)
    expect((await host.deleteLog(req(owner, 'delete_log', {}))).deletedLogId).toBe(genesis.logId)
  })

  it('accepts checkpoint claims from holders of anchor on the domain, at their signed cut', async () => {
    const host = new LogService()
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const outsider = createLogIdentity()
    const genesis = await createLog(host, { creator: owner })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const { nowMs: throughMs } = host.info()
    const cut = { logId: genesis.logId, domain: 'public', throughMs, stateRoot: 'e'.repeat(64) }
    const checkpoint = (signer: LogPrincipalIdentity) => ({ domain: cut.domain, throughMs, stateRoot: cut.stateRoot, state: null, claim: signCheckpointClaim(signer, cut) })
    for (const signer of [writer, outsider]) {
      await expect(host.publishCheckpoint(genesis.logId, checkpoint(signer))).rejects.toThrow(/UNAUTHORIZED/u)
    }
    await expect(host.publishCheckpoint(genesis.logId, { ...checkpoint(owner), stateRoot: 'f'.repeat(64) })).rejects.toThrow(/CLAIM_INVALID/u)
    const cp = await host.publishCheckpoint(genesis.logId, checkpoint(owner))
    expect(cp.claim.signer).toEqual(owner.publicKey)
    expect(verifyCheckpointClaim(cp.claim)).toBe(true)
  })
})

describe('key groups as targets', () => {
  it('a private cut limits read on a key group to its grants; only govern holders reach past it', () => {
    const s = setup()
    const [admin, writer, listed] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [...admitAs(admin.publicKeyHex, 'admin'), ...admitAs(writer.publicKeyHex, 'writer'), ...admitAs(listed.publicKeyHex, 'reader')]).ok).toBe(true)
    const admits = (d: LogPrincipalIdentity) => groupAdmits(s.genesis, s.regs(), G, d.publicKeyHex)
    // Without a cut, every reader of the page holds the group's keys
    expect([admin, writer, listed, s.owner].map(admits)).toEqual([true, true, true, true])
    // Cutting inheritance is govern: an admin may not
    expect(s.submit(admin, [{ relation: 'target_policy', target: KEYS, inherit: false }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [{ relation: 'target_policy', target: KEYS, inherit: false }, grant(pidOf(listed), 'reader', KEYS)]).ok).toBe(true)
    expect([admin, writer, listed, s.owner].map(admits)).toEqual([false, false, true, true])
    // Nothing else from above reaches below the cut either: the admin carries no keys there
    expect([s.can(admin, 'courier', KEYS), s.can(admin, 'courier')]).toEqual([false, true])
    // Restoring inheritance gives the group back to every reader
    expect(s.submit(s.owner, [{ relation: 'target_policy', target: KEYS, inherit: true }]).ok).toBe(true)
    expect([admin, writer].map(admits)).toEqual([true, true])
    expectReplayAgrees(s)
  })

  it('names device keys by principal id: a full ML-DSA-65 key is no subject, its pid is', () => {
    const s = setup()
    const [listed, other] = [createLogIdentity(), createLogIdentity()]
    expect(listed.publicKeyHex.length).toBe(3904)
    expect(keyFingerprint(listed.publicKeyHex)).toMatch(/^[0-9a-f]{64}$/u)
    expect(pidOf(listed)).toMatch(/^pid:[0-9a-f]{64}$/u)
    expect(s.submit(s.owner, [{ relation: 'target_policy', target: KEYS, inherit: false }]).ok).toBe(true)
    expect(s.submit(s.owner, [grant(listed.publicKeyHex, 'reader', KEYS)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(s.owner, [grant(`pid:${'F'.repeat(64)}`, 'reader', KEYS)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(s.owner, [grant(`pid:${keyFingerprint(listed.publicKeyHex)}`, 'reader', KEYS)]).ok).toBe(true)
    // The fingerprint is not the principal id: that grant names no key here
    expect(groupAdmits(s.genesis, s.regs(), G, listed.publicKeyHex)).toBe(false)
    expect(s.submit(s.owner, [grant(pidOf(listed), 'reader', KEYS)]).ok).toBe(true)
    expect(groupAdmits(s.genesis, s.regs(), G, listed.publicKeyHex)).toBe(true)
    expect(groupAdmits(s.genesis, s.regs(), G, other.publicKeyHex)).toBe(false)
  })
})

describe('open grants, organization groups and join requests', () => {
  const groupJoin = (s: ReturnType<typeof setup>, device: LogPrincipalIdentity, accountId: string, groups: string[], signed = groups, nowMs = 1_000) =>
    s.submit(device, [{
      relation: 'join', accountId, issuerHex: s.issuer.publicKeyHex, issuedAtMs: nowMs, expiresAtMs: nowMs + 60_000,
      ...(groups.length > 0 ? { groups } : {}),
      signatureHex: signJoinAttestation(s.issuer.signingSeed, { logId: LOG, deviceHex: device.publicKeyHex, accountId, issuedAtMs: nowMs, expiresAtMs: nowMs + 60_000, groups: signed }),
    }], nowMs)

  it('opens and closes the page to anyone after genesis; an open join holds only while @anyone\'s grant stands', () => {
    const s = setup()
    const visitor = createLogIdentity()
    expect(s.submit(visitor, [{ relation: 'open_join' }])).toMatchObject({ ok: false, code: 'AUTHORITY_OPEN_ROLE_REJECTED' })
    // Only a holder of admit (and of what the role gives) opens the page
    expect(s.submit(visitor, [grant(ANYONE, 'writer')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [grant(ANYONE, 'writer')]).ok).toBe(true)
    expect(s.submit(visitor, [{ relation: 'open_join' }]).ok).toBe(true)
    expect([s.member(visitor), s.can(visitor, 'write'), s.role(visitor)]).toEqual([true, true, 'writer'])
    // Narrowing @anyone to reader narrows the visitor with it
    expect(s.submit(s.owner, [revokeGrant(ANYONE, 'writer'), grant(ANYONE, 'reader')]).ok).toBe(true)
    expect([s.can(visitor, 'read'), s.can(visitor, 'write'), s.role(visitor)]).toEqual([true, false, 'reader'])
    // Closing it takes the visitor's membership away
    expect(s.submit(s.owner, [revokeGrant(ANYONE, 'reader')]).ok).toBe(true)
    expect([s.member(visitor), s.role(visitor)]).toEqual([false, null])
    expectReplayAgrees(s)
  })

  it('names the creator\'s account only as createLog\'s creatorAccountId: an identity is keys alone', async () => {
    const service = new LogService()
    const creator = createLogIdentity()
    expect(Object.keys(creator).sort()).toEqual(['publicKey', 'publicKeyHex', 'signingSeed', 'wrapPublicKey', 'wrapSecretKey'])
    const owned = await createLog(service, { creator, creatorAccountId: 'acct:owner' })
    expect(owned.creatorAccountId).toBe('acct:owner')
    expect(AuthorityRegisters.initial(owned).grants.has(grantKey('acct:acct:owner', 'owner', PAGE))).toBe(true)
    // A creator object that carries an account names none: only the option does
    const labelled = { ...creator, accountId: 'acct:owner' } as typeof creator
    expect((await createLog(service, { creator: labelled })).creatorAccountId).toBeUndefined()
  })

  it('creates pages open to every sign-in by default, and to anyone only when the genesis grants @anyone', async () => {
    const service = new LogService()
    const creator = createLogIdentity()
    const attested = await createLog(service, { creator, creatorAccountId: 'acct:owner' })
    const open = await createLog(service, { creator, creatorAccountId: 'acct:owner', grants: OPEN })
    expect(attested.grants).toEqual([{ subject: SIGNED_IN, role: 'writer', target: PAGE }])
    expect(open.grants).toEqual(OPEN)
    const visitor = createLogIdentity()
    const join = (logId: string) => service.submitAuthorityFact(logId, createAuthorityFact({ logId, author: visitor, authorTimeMs: Date.now(), assertions: [{ relation: 'open_join' }] }))
    expect(await join(attested.logId)).toMatchObject({ ok: false })
    expect(await join(open.logId)).toMatchObject({ ok: true })
  })

  it('holds open joins back as requests while the page requires approval', () => {
    const s = setup({ grants: OPEN })
    const visitor = createLogIdentity()
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)
    expect(s.submit(visitor, [{ relation: 'open_join' }]).ok).toBe(true)
    expect(s.member(visitor)).toBe(false)
    expect(s.regs().joinRequests.get(visitor.publicKeyHex)).toEqual({ requestedAtMs: 1_000 })
  })

  it('gives devices of organization group members what the page grants the group, only while the grant stands', () => {
    const s = setup({ grants: [{ subject: SIGNED_IN, role: 'reader', target: PAGE }] })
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
    expect(s.submit(s.owner, [revokeGrant('org:github-org:acme', 'writer')]).ok).toBe(true)
    expect([s.can(ada, 'write'), s.can(ada, 'read')]).toEqual([false, true])
    expect(s.role(ada)).toBe('reader')
  })

  it('keeps join requests fair: one account cannot push out others', () => {
    const s = setup()
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)
    const honest = createLogIdentity()
    expect(groupJoin(s, honest, 'mail:honest', []).ok).toBe(true)
    for (let i = 0; i < MAX_JOIN_REQUESTS_PER_ACCOUNT + 4; i++) expect(groupJoin(s, createLogIdentity(), 'mail:flood', []).ok).toBe(true)
    const requests = [...s.regs().joinRequests.values()]
    expect(requests.filter(r => r.accountId === 'mail:flood')).toHaveLength(MAX_JOIN_REQUESTS_PER_ACCOUNT)
    expect(s.regs().joinRequests.has(honest.publicKeyHex)).toBe(true)
  })

  it('takes the approval default from default_role; a sign-in the page grants nothing waits, and a device holds what its account holds', () => {
    const s = setup()
    const before = createLogIdentity()
    expect(s.join(before, 'acct:early', 1_000, 1_000).ok).toBe(true)
    expect(s.role(before)).toBe('writer')
    // Unset, the register holds null
    expect(s.regs().defaultRole).toBe(null)
    expect(s.regs().toRecord().defaultRole).toBe(null)

    // Setting it is govern: an admin may not; an unknown role is malformed
    const admin = createLogIdentity()
    expect(s.submit(s.owner, admitAs(admin.publicKeyHex, 'admin')).ok).toBe(true)
    expect(s.submit(admin, [{ relation: 'default_role', role: 'reader' }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [{ relation: 'default_role', role: 'nobody' }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })

    // Taking @signed-in's grant away: the device that joined through it holds nothing now
    expect(s.submit(s.owner, [revokeGrant(SIGNED_IN, 'writer')]).ok).toBe(true)
    expect([s.role(before), s.member(before)]).toEqual([null, false])
    // A sign-in the page grants nothing waits as a join request; the owner's account, or an organization grant, admits
    const stranger = createLogIdentity()
    expect(s.join(stranger, 'acct:stranger', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.get(stranger.publicKeyHex)?.accountId).toBe('acct:stranger')
    expect(s.regs().settledJoins.has(stranger.publicKeyHex)).toBe(false)
    expect(s.member(stranger)).toBe(false)
    const ownerTablet = createLogIdentity()
    expect(s.join(ownerTablet, 'acct:owner', 1_000, 1_000).ok).toBe(true)
    expect(s.role(ownerTablet)).toBe('owner')
    expect(s.submit(s.owner, [grant('org:github-org:acme', 'writer')]).ok).toBe(true)
    const colleague = createLogIdentity()
    expect(groupJoin(s, colleague, 'acct:colleague', ['github-org:acme']).ok).toBe(true)
    expect(s.can(colleague, 'write')).toBe(true)

    // Approving with no role and no default: the device holds what its account gets, now and later
    expect(s.submit(admin, [{ relation: 'approve_join', principalHex: colleague.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(admin, [{ relation: 'approve_join', principalHex: stranger.publicKeyHex }]).ok).toBe(true)
    expect([s.regs().settledJoins.get(stranger.publicKeyHex), s.regs().accounts.get(stranger.publicKeyHex)]).toEqual([true, 'acct:stranger'])
    expect(s.role(stranger)).toBe(null)
    expect(s.submit(admin, [grant(account('acct:stranger'), 'writer')]).ok).toBe(true)
    expect(s.can(stranger, 'write')).toBe(true)
    expect(s.submit(admin, [revokeGrant(account('acct:stranger'), 'writer'), grant(account('acct:stranger'), 'reader')]).ok).toBe(true)
    expect([s.can(stranger, 'read'), s.can(stranger, 'write')]).toEqual([true, false])
    // Taking the account's grant away leaves the device what its other sources give: none here
    expect(s.submit(admin, [revokeGrant(account('acct:stranger'), 'reader')]).ok).toBe(true)
    expect([s.role(stranger), s.member(stranger)]).toEqual([null, false])

    // With a default, an approval grants it
    expect(s.submit(s.owner, [{ relation: 'default_role', role: 'reader' }, { relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)
    const late = createLogIdentity()
    expect(s.join(late, 'acct:late', 1_000, 1_000).ok).toBe(true)
    expect(s.submit(admin, [{ relation: 'approve_join', principalHex: late.publicKeyHex }]).ok).toBe(true)
    expect([s.role(late), s.can(late, 'write')]).toEqual(['reader', false])

    // A device of an account holding owner needs an owner's approval, as granting owner does
    expect(s.submit(admin, [grant(account('acct:boss'), 'owner')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [grant(account('acct:boss'), 'owner'), { relation: 'approval_scope', scope: 'every' }]).ok).toBe(true)
    const boss = createLogIdentity()
    expect(s.join(boss, 'acct:boss', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.has(boss.publicKeyHex)).toBe(true)
    expect(s.submit(admin, [{ relation: 'approve_join', principalHex: boss.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [{ relation: 'approve_join', principalHex: boss.publicKeyHex }]).ok).toBe(true)
    expect(s.role(boss)).toBe('owner')
    // Only an owner takes an owner grant away. The approval gave no default beside it: that is for whom the page does not name
    expect(s.submit(admin, [revokeGrant(account('acct:boss'), 'owner')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [revokeGrant(account('acct:boss'), 'owner')]).ok).toBe(true)
    expect(s.role(boss)).toBe(null)

    // Membership and role agree for every device, and replay agrees with the registers
    for (const d of [before, stranger, ownerTablet, colleague, late, boss, admin]) {
      expect(s.member(d), d.publicKeyHex.slice(0, 8)).toBe(s.role(d) !== null)
    }
    expectReplayAgrees(s)
  })

  it('gates the default role under a quorum', () => {
    const s = setup()
    const [a, b] = [createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [
      ...admitAs(a.publicKeyHex, 'admin', 'acct:a'),
      ...admitAs(b.publicKeyHex, 'admin', 'acct:b'),
      { relation: 'quorum', quorum: { gated: ['govern'], threshold: 2, approvers: 'holders:admit' } },
    ]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'default_role', role: 'reader' }])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
    const nonce = '1'.repeat(32)
    const assertions: AuthorityAssertion[] = [{ relation: 'default_role', role: 'reader' }]
    expect(s.submit(a, [{ relation: 'propose', nonce, expiresAtMs: 1_000_000, assertions }]).ok).toBe(true)
    expect(s.regs().defaultRole).toBe(null)
    expect(s.submit(b, [{ relation: 'endorse', proposalId: proposalIdOf(LOG, nonce, assertions) }]).ok).toBe(true)
    expect(s.regs().defaultRole).toBe('reader')
  })
})

describe('quorum governance', () => {
  const nonce = (i: number) => i.toString(16).padStart(32, '0')
  /** An owner, two admins of account a (two devices), one of account b, and a writer; approvers: holders of admit. */
  function org(overrides?: Partial<AuthorityGenesis>) {
    const s = setup(overrides)
    const [a1, a2, b, writer] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [
      ...admitAs(a1.publicKeyHex, 'admin', 'acct:a'),
      ...admitAs(a2.publicKeyHex, 'admin', 'acct:a'),
      ...admitAs(b.publicKeyHex, 'admin', 'acct:b'),
      ...admitAs(writer.publicKeyHex, 'writer', 'acct:w'),
    ]).ok).toBe(true)
    const propose = (who: LogPrincipalIdentity, assertions: AuthorityAssertion[], n: number, expiresAtMs = 1_000_000, timeMs = 1_000) => {
      const res = s.submit(who, [{ relation: 'propose', nonce: nonce(n), expiresAtMs, assertions }], timeMs)
      return { res, id: proposalIdOf(LOG, nonce(n), assertions) }
    }
    const endorse = (who: LogPrincipalIdentity, proposalId: string, timeMs = 1_000) => s.submit(who, [{ relation: 'endorse', proposalId }], timeMs)
    const approvers = () => [...quorumApproverAccounts(s.genesis, s.regs())].sort()
    return { ...s, a1, a2, b, writer, propose, endorse, approvers }
  }
  const QUORUM: QuorumConfig = { gated: ['govern'], threshold: 2, approvers: 'holders:admit' }
  const route = (branch: string): AuthorityAssertion => ({ relation: 'route', key: 'default', branch })

  it('is off by default: governors act alone and the registers hold no quorum and no proposals', () => {
    const s = org()
    expect(s.regs().quorum).toBe(null)
    expect(s.regs().toRecord().quorum).toBe(null)
    expect(s.regs().toRecord().proposals.size).toBe(0)
    expect(s.submit(s.owner, [route('main')]).ok).toBe(true)
    // Proposing needs a quorum
    expect(s.propose(s.a1, [route('beta')], 1).res).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
  })

  it('turns on with govern, gates its gated capabilities, and leaves day-to-day work direct', () => {
    const s = org()
    // An admin (admit, not govern) cannot turn it on; an owner can
    expect(s.submit(s.a1, [{ relation: 'quorum', quorum: QUORUM }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: QUORUM }]).ok).toBe(true)
    expect(s.regs().quorum).toEqual(QUORUM)
    expect(s.approvers()).toEqual(['account:acct:a', 'account:acct:b', 'account:acct:owner'])

    // Governance needs a proposal: a holder or an approver is told so, anyone else is refused
    for (const gated of [
      [{ relation: 'role', name: 'mod', label: 'Moderator', caps: ['moderate', 'read'] }],
      [{ relation: 'target_policy', target: KEYS, inherit: false }],
      [{ relation: 'default_role', role: 'reader' }],
      [route('main')],
      [{ relation: 'quorum', quorum: null }],
    ] as AuthorityAssertion[][]) {
      expect(s.submit(s.owner, gated), gated[0]!.relation).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
    }
    expect(s.submit(s.a1, [route('main')])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
    expect(s.submit(s.writer, [route('main')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })

    // Day-to-day work stays direct
    const reader = createLogIdentity()
    expect(s.submit(s.a1, admitAs(reader.publicKeyHex, 'reader')).ok).toBe(true)
    expect(s.submit(s.a1, [{ relation: 'revoke_device', principalHex: reader.publicKeyHex }]).ok).toBe(true)
    expect(s.submit(s.a1, [{ relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)
    expect(s.join(createLogIdentity(), 'acct:owner', 1_000, 1_000).ok).toBe(true)
    // Lifting approval is governance again
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'attested' }])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
  })

  // Dominance over a gated capability goes through the quorum gate: an owner grants owner (govern)
  // only by proposal
  it('gates granting a gated capability: an owner grant under a quorum is a proposal\'s', () => {
    const s = org()
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: QUORUM }]).ok).toBe(true)
    expect(s.submit(s.owner, [grant(account('acct:sock'), 'owner')])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
  })

  it('applies a proposal once distinct approver accounts reach the threshold; one account counts once', () => {
    const s = org()
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: QUORUM }]).ok).toBe(true)
    // A writer is no approver
    expect(s.propose(s.writer, [route('main')], 1).res).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    const { res, id } = s.propose(s.a1, [{ relation: 'default_role', role: 'reader' }, route('main')], 2)
    expect(res.ok).toBe(true)
    expect(proposalEndorsements(s.genesis, s.regs(), s.regs().proposals.get(id)!)).toBe(1)
    // a's second device adds no account
    expect(s.endorse(s.a2, id).ok).toBe(true)
    expect(s.regs().proposals.has(id)).toBe(true)
    expect(s.regs().defaultRole).toBe(null)
    expect(s.endorse(s.writer, id)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // b's endorsement makes two accounts: both assertions apply in that fact
    expect(s.endorse(s.b, id).ok).toBe(true)
    expect(s.regs().proposals.has(id)).toBe(false)
    expect(s.regs().defaultRole).toBe('reader')
    expect(s.regs().routes.get('default')).toBe('main')
    expect(s.endorse(s.b, id)).toMatchObject({ ok: false, code: 'AUTHORITY_PROPOSAL_UNKNOWN' })
  })

  it('checks each proposed assertion as its holder would, and refuses the fact that fails one', () => {
    const s = org()
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: QUORUM }]).ok).toBe(true)
    // Only the creator changes the creator's owner grant: approvers together govern, but are not the creator
    const { id } = s.propose(s.a1, [revokeGrant(account('acct:owner'), 'owner')], 3)
    expect(s.endorse(s.b, id)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.regs().proposals.has(id)).toBe(true)
    // A device cannot propose what it does for itself
    expect(s.submit(s.a1, [{ relation: 'propose', nonce: nonce(4), expiresAtMs: 1_000_000, assertions: [{ relation: 'open_join' }] }]))
      .toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
  })

  it('lapses, withdraws, and counts only approvers still in the page', () => {
    const s = org()
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: QUORUM }]).ok).toBe(true)
    const lapsing = s.propose(s.a1, [route('main')], 5, 2_000)
    expect(lapsing.res.ok).toBe(true)
    expect(s.endorse(s.b, lapsing.id, 2_001)).toMatchObject({ ok: false, code: 'AUTHORITY_PROPOSAL_EXPIRED' })
    expect(s.propose(s.a1, [route('main')], 6, 2_000 + 31 * 24 * 3600_000).res).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })

    const w = s.propose(s.b, [route('main')], 7)
    expect(s.submit(s.a1, [{ relation: 'withdraw_proposal', proposalId: w.id }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.b, [{ relation: 'withdraw_proposal', proposalId: w.id }]).ok).toBe(true)
    expect(s.endorse(s.a1, w.id)).toMatchObject({ ok: false, code: 'AUTHORITY_PROPOSAL_UNKNOWN' })

    // a1 proposes, b endorses, then leaves: its endorsement no longer counts
    const counted = s.propose(s.a1, [route('beta')], 8)
    expect(s.endorse(s.b, counted.id).ok).toBe(true)
    expect(s.regs().routes.get('default')).toBe('beta')
    const later = s.propose(s.a1, [route('gamma')], 9)
    expect(s.submit(s.b, [{ relation: 'revoke_device', principalHex: s.b.publicKeyHex }]).ok).toBe(true)
    expect(proposalEndorsements(s.genesis, s.regs(), s.regs().proposals.get(later.id)!)).toBe(1)
    expect(s.endorse(s.owner, later.id).ok).toBe(true)
    expect(s.regs().routes.get('default')).toBe('gamma')
  })

  // A proposal applies by the quorum's consent: a proposer that has since left acts through the
  // approver whose endorsement reached the threshold
  it('applies a proposal whose proposer left, once the approvers still in the page reach the threshold', () => {
    const s = org()
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: QUORUM }]).ok).toBe(true)
    const gone = s.propose(s.b, [route('beta')], 8)
    expect(s.submit(s.b, [{ relation: 'revoke_device', principalHex: s.b.publicKeyHex }]).ok).toBe(true)
    expect(s.endorse(s.a1, gone.id).ok).toBe(true)
    expect(s.regs().routes.get('default')).toBe(undefined)
    expect(s.endorse(s.owner, gone.id)).toMatchObject({ ok: true })
    expect(s.regs().routes.get('default')).toBe('beta')
  })

  it('refuses a quorum or a removal its approvers could not reach, and changes the quorum only by proposal', () => {
    const s = org()
    // Three approver accounts: a threshold of four would lock governance
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: { ...QUORUM, threshold: 4 } }])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_LOCKOUT' })
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: { ...QUORUM, threshold: 3 } }]).ok).toBe(true)
    // b leaving (itself, or removed by proposal) would leave two
    expect(s.submit(s.b, [{ relation: 'revoke_device', principalHex: s.b.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_LOCKOUT' })
    const remove = s.propose(s.a1, [{ relation: 'revoke_device', principalHex: s.b.publicKeyHex }], 9)
    expect(s.endorse(s.owner, remove.id).ok).toBe(true)
    expect(s.endorse(s.b, remove.id)).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_LOCKOUT' })
    // a's devices are one account: one of them may leave
    expect(s.submit(s.a2, [{ relation: 'revoke_device', principalHex: s.a2.publicKeyHex }]).ok).toBe(true)
    // Lowering the threshold and removing b together is fine
    const both = s.propose(s.a1, [{ relation: 'quorum', quorum: QUORUM }, { relation: 'revoke_device', principalHex: s.b.publicKeyHex }], 10)
    expect(s.endorse(s.owner, both.id).ok).toBe(true)
    expect(s.endorse(s.b, both.id).ok).toBe(true)
    expect(s.regs().quorum).toEqual(QUORUM)
    expect(s.regs().revoked.has(s.b.publicKeyHex)).toBe(true)
    // Lifting the quorum drops pending proposals; governors act alone again
    s.propose(s.a1, [route('x')], 11)
    const lift = s.propose(s.a1, [{ relation: 'quorum', quorum: null }], 12)
    expect(s.endorse(s.owner, lift.id).ok).toBe(true)
    expect(s.regs().quorum).toBe(null)
    expect(s.regs().proposals.size).toBe(0)
    expect(s.submit(s.owner, [route('main')]).ok).toBe(true)
  })

  it('applies at once when the proposer alone reaches the threshold, keeps proposals bounded, and replays to the same registers', () => {
    const s = org()
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: QUORUM }]).ok).toBe(true)
    for (let i = 0; i < MAX_PROPOSALS_PER_ACCOUNT + 3; i++) expect(s.propose(s.a1, [route(`b${i}`)], 100 + i).res.ok).toBe(true)
    expect(s.propose(s.b, [route('mine')], 200).res.ok).toBe(true)
    const byKey = [...s.regs().proposals.values()].map(p => p.proposerKey)
    expect(byKey.filter(k => k === 'account:acct:a')).toHaveLength(MAX_PROPOSALS_PER_ACCOUNT)
    expect(byKey).toContain('account:acct:b')
    // A threshold of one with one device as the approvers: it acts alone, by proposal
    const one = s.propose(s.a1, [{ relation: 'quorum', quorum: { gated: ['govern'], threshold: 1, approvers: pidOf(s.a1) } }], 300)
    expect(s.endorse(s.b, one.id).ok).toBe(true)
    expect(s.approvers()).toEqual(['account:acct:a'])
    const solo = s.propose(s.a1, [grant('org:github-org:acme', 'writer')], 301)
    expect(solo.res.ok).toBe(true)
    expect(s.regs().proposals.has(solo.id)).toBe(false)
    expect(s.regs().grants.has(grantKey('org:github-org:acme', 'writer', PAGE))).toBe(true)
    expectReplayAgrees(s)
  })

  describe('whom nobody lists', () => {
    const UNLISTED: QuorumConfig = { gated: ['@anyone', '@invite', '@signed-in', 'org:*'], threshold: 2, approvers: 'holders:admit' }
    const REFUSED = { ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' }
    const under = (quorum: QuorumConfig = UNLISTED) => {
      const s = org({ grants: [] })
      expect(s.submit(s.owner, [{ relation: 'quorum', quorum }]).ok).toBe(true)
      return s
    }
    const joins = (member: string, group = 'grp:all'): AuthorityAssertion => ({ relation: 'group_member', group, member })

    // An organization is in a group that nothing is given to. Neither half alone gives it anything, and whichever comes second opens the page
    it('two halves that open the page only together need the quorum, in either order', () => {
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
      const s = org({ grants: [] })
      expect(s.submit(s.owner, [grant(ANYONE, 'reader'), grant(SIGNED_IN, 'writer', PAGE, 5_000), { relation: 'quorum', quorum: UNLISTED }]).ok).toBe(true)
      expect(s.submit(s.a1, [grant(SIGNED_IN, 'writer', PAGE, 9_000)])).toMatchObject(REFUSED)
      expect(s.submit(s.a1, [grant(SIGNED_IN, 'writer', PAGE, 4_000)]).ok).toBe(true)
      // Every sign-in reads already, as anybody does; to write is more
      expect(s.submit(s.a1, [grant('org:github-org:acme', 'reader')]).ok).toBe(true)
      expect(s.submit(s.a1, [grant('org:github-org:acme', 'writer')])).toMatchObject(REFUSED)
      expect(s.submit(s.a1, [revokeGrant(ANYONE, 'reader')]).ok).toBe(true)
      expect(s.submit(s.a1, [grant(ANYONE, 'reader')])).toMatchObject(REFUSED)
      expect(s.submit(s.a1, [grant(account('acct:x'), 'writer'), grant('grp:team', 'writer')]).ok).toBe(true)
    })

    it('a role with more in it, inheritance let through, and entry without approval are more', () => {
      const visitor = (...caps: string[]): AuthorityAssertion => ({ relation: 'role', name: 'visitor', label: 'Visitor', caps })
      const s = org({ grants: [] })
      expect(s.submit(s.owner, [visitor('read')]).ok).toBe(true)
      expect(s.submit(s.owner, [
        grant(SIGNED_IN, 'visitor'), { relation: 'target_policy', target: KEYS, inherit: false }, { relation: 'admission_mode', mode: 'approval' },
        { relation: 'quorum', quorum: UNLISTED },
      ]).ok).toBe(true)
      expect(s.submit(s.owner, [{ relation: 'target_policy', target: KEYS, inherit: true }])).toMatchObject(REFUSED)
      expect(s.submit(s.owner, [visitor('read', 'write')])).toMatchObject(REFUSED)
      expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'attested' }])).toMatchObject(REFUSED)
      expect(s.submit(s.owner, [revokeGrant(SIGNED_IN, 'visitor')]).ok).toBe(true)
      // Now they hold nothing it could give them
      expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'attested' }]).ok).toBe(true)
    })

    it('an invitation is the quorum\'s: a new one, and what the role of an open one gives', () => {
      const key = createLogIdentity()
      const invite: AuthorityAssertion = { relation: 'invite', publicKeyHex: key.publicKeyHex, role: 'guest', maxUses: 2, expiresAtMs: 5_000 }
      const guest = (...caps: string[]): AuthorityAssertion => ({ relation: 'role', name: 'guest', label: 'Guest', caps })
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

    it('is signed in one form, its words in order', () => {
      const fact = createAuthorityFact({ logId: LOG, author: createLogIdentity(), authorTimeMs: 1, assertions: [{ relation: 'quorum', quorum: { ...UNLISTED, gated: ['org:*', '@signed-in', '@invite', '@anyone', '@invite'] } }] })
      // Encoded by hand from RFC 8949, section 4.2.1, not by this code
      expect(fact.parts).toEqual([{ kind: 'assertion', relation: 'quorum', tuple: [
        'a3656761746564846740616e796f6e656740696e766974656a407369676e65642d696e656f72673a2a69617070726f766572736d686f6c646572733a61646d6974697468726573686f6c6402',
      ] }])
    })

    it('names one organization without the others, and only the quorum changes itself', () => {
      const s = under({ ...UNLISTED, gated: ['org:github-org:acme'] })
      expect(s.submit(s.a1, [grant('org:github-org:other', 'reader')]).ok).toBe(true)
      expect(s.submit(s.a1, [grant('org:github-org:acme', 'reader')])).toMatchObject(REFUSED)
      // Whoever signs in with it is signed in
      expect(s.submit(s.a1, [grant(SIGNED_IN, 'reader')])).toMatchObject(REFUSED)
      for (const quorum of [null, UNLISTED]) expect(s.submit(s.owner, [{ relation: 'quorum', quorum }])).toMatchObject(REFUSED)
      const { id } = s.propose(s.owner, [{ relation: 'quorum', quorum: null }], 1)
      expect(s.endorse(s.a1, id).ok).toBe(true)
      expect(s.regs().quorum).toBe(null)
      expect(parseQuorum({ ...UNLISTED, gated: ['@unnamed'] })).toBe(null)
      expect(parseQuorum({ ...UNLISTED, gated: ['org:'] })).toBe(null)
    })
  })

  it('parses quorums strictly, and counts no freshly admitted member as an approver', () => {
    const s = setup({ grants: OPEN })
    const [a, b] = [createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [...admitAs(a.publicKeyHex, 'admin', 'acct:a'), ...admitAs(b.publicKeyHex, 'admin', 'acct:b')]).ok).toBe(true)
    expect(parseQuorum({ threshold: 2, approvers: 'holders:admit', gated: ['seal', 'govern', 'seal'] })).toEqual({ gated: ['govern', 'seal'], threshold: 2, approvers: 'holders:admit' })
    expect(parseQuorum({ threshold: 1, approvers: 'grp:council' })).toEqual({ gated: ['govern'], threshold: 1, approvers: 'grp:council' })
    for (const bad of [
      { threshold: 0, approvers: 'holders:admit' },
      { threshold: 65, approvers: 'holders:admit' },
      { threshold: 1, approvers: 'council' },
      { threshold: 1, approvers: 'holders:admit', gated: [] },
      { threshold: 1, approvers: 'holders:admit', extra: true },
    ]) expect(parseQuorum(bad), JSON.stringify(bad)).toBe(null)
    // A fact carrying one anyway does not decode
    const raw = signFact({
      v: 1, author: s.owner.publicKey, authorTime: 1_000, target: { kind: 'log', logId: LOG }, label: 'public',
      parts: [{ kind: 'assertion', relation: 'quorum', tuple: [Buffer.from(encodeKernelCbor({ threshold: 0, approvers: 'holders:admit' })).toString('hex')] }],
      nonce: new Uint8Array(16),
    }, s.owner.signingSeed)
    expect(applyAuthorityFact(s.genesis, s.regs(), evaluationOf(s.genesis, s.regs()), raw, 1_000)).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    // Fresh writers an admitter lets in, and open joins, are no votes
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: QUORUM }]).ok).toBe(true)
    const before = [...quorumApproverAccounts(s.genesis, s.regs())].sort()
    expect(before).toEqual(['account:acct:a', 'account:acct:b', 'account:acct:owner'])
    const fresh = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(a, fresh.slice(0, 2).flatMap(d => admitAs(d.publicKeyHex, 'writer'))).ok).toBe(true)
    expect(s.submit(fresh[2]!, [{ relation: 'open_join' }]).ok).toBe(true)
    expect([...quorumApproverAccounts(s.genesis, s.regs())].sort()).toEqual(before)
    for (const d of fresh) {
      expect(s.submit(d, [{ relation: 'propose', nonce: nonce(400 + fresh.indexOf(d)), expiresAtMs: 1_000_000, assertions: [route('x')] }]))
        .toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    }
  })

  it('makes no device an approver of an account outside a proposal, except its own attested sign-in', () => {
    const s = org()
    // The approvers are a group: the owner's, a's and b's accounts, and v, y and z, who have no device yet
    expect(s.submit(s.owner, ['acct:owner', 'acct:a', 'acct:b', 'acct:v', 'acct:y', 'acct:z'].map(id => ({ relation: 'group_member' as const, group: 'grp:council', member: account(id) }))).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: { gated: ['govern'], threshold: 2, approvers: 'grp:council' } }]).ok).toBe(true)
    const before = s.approvers()
    expect(before).toEqual(['account:acct:a', 'account:acct:b', 'account:acct:owner'])
    // The attack: one person admits keys bound to approver accounts, then proposes and endorses with them
    const [ky, kz] = [createLogIdentity(), createLogIdentity()]
    for (const who of [s.owner, s.a1]) {
      expect(s.submit(who, admitAs(ky.publicKeyHex, 'reader', 'acct:y'))).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
    }
    expect(s.approvers()).toEqual(before)
    expect(s.propose(ky, [route('x')], 500).res).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Binding a key to an account the approvers do not name stays day to day
    expect(s.submit(s.a1, admitAs(kz.publicKeyHex, 'reader', 'acct:k')).ok).toBe(true)
    // y's own device, attested by the sign-in service, counts for y
    const yDevice = createLogIdentity()
    expect(s.join(yDevice, 'acct:y', 1_000, 1_000).ok).toBe(true)
    expect(quorumApproverAccounts(s.genesis, s.regs()).has('account:acct:y')).toBe(true)
    // An attested join request for z, approved by an admitter with its attested account, counts for z
    expect(s.submit(s.a1, [{ relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)
    const zDevice = createLogIdentity()
    expect(s.join(zDevice, 'acct:z', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.get(zDevice.publicKeyHex)?.accountId).toBe('acct:z')
    expect(s.submit(s.a1, admitAs(zDevice.publicKeyHex, 'reader', 'acct:z')).ok).toBe(true)
    expect(quorumApproverAccounts(s.genesis, s.regs()).has('account:acct:z')).toBe(true)
    // A page that holds every account back takes no sign-in's word for a vote: the approvers let the device in
    expect(s.submit(s.a1, [{ relation: 'approval_scope', scope: 'every' }]).ok).toBe(true)
    const vDevice = createLogIdentity()
    expect(s.join(vDevice, 'acct:v', 1_000, 1_000).ok).toBe(true)
    const letIn: AuthorityAssertion = { relation: 'approve_join', principalHex: vDevice.publicKeyHex, role: 'reader' }
    for (const alone of [[letIn], admitAs(vDevice.publicKeyHex, 'reader', 'acct:v')]) {
      expect(s.submit(s.a1, alone)).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
    }
    expect(s.endorse(s.b, s.propose(s.a1, [letIn], 502).id).ok).toBe(true)
    expect(quorumApproverAccounts(s.genesis, s.regs()).has('account:acct:v')).toBe(true)
    // The same binding by proposal applies
    const bind = s.propose(s.a1, admitAs(ky.publicKeyHex, 'reader', 'acct:y'), 501)
    expect(s.endorse(s.b, bind.id).ok).toBe(true)
    expect(s.regs().accounts.get(ky.publicKeyHex)).toBe('acct:y')
    expectReplayAgrees(s)
  })
})

describe('delegation: grants a source log (a Home) lists', () => {
  /** A Home log on its own service, publishing delegation views (each a new cut its creator signs). */
  async function home() {
    // On the clock of the pages below, whose entries are dated from 1,000 ms on
    const clock = { ms: 500 }
    const host = new LogService({ now: () => clock.ms })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, creatorAccountId: 'acct:home' })
    const publish = (grants: DelegationGrant[], viewName = 'delegation') => {
      clock.ms++
      return publishExportedView(host, genesis.logId, owner, { domain: 'public', viewName, entries: delegationViewEntries(grants), keyMode: 'order-keyed' as const }, { nowMs: () => clock.ms })
    }
    return { host, owner, genesis, publish, clock }
  }
  type Cut = Awaited<ReturnType<Awaited<ReturnType<typeof home>>['publish']>>

  // The cut `grants` as the changes from the cut the import holds (its whole grants when it holds none)
  const importOf = (s: ReturnType<typeof setup>, h: Awaited<ReturnType<typeof home>>, cut: Cut, grants: DelegationGrant[] | undefined, declare = true): Extract<AuthorityAssertion, { relation: 'import' }> => {
    const held = s.regs().imports.get('home')
    const base = held?.sourceLogId === h.genesis.logId && held.viewName === cut.viewName ? held.grants ?? null : null
    return {
      relation: 'import', alias: 'home', sourceLogId: h.genesis.logId, viewName: cut.viewName,
      ...(declare ? { sourceGenesis: h.genesis } : {}),
      cut: cut.cut, ...(grants !== undefined ? { grants: changesOf(base, grants) } : {}),
    }
  }
  const delegate = (delegation: { map: Record<string, string>; max: string; maxStalenessMs?: number } | null): AuthorityAssertion => ({ relation: 'delegate', alias: 'home', delegation })
  const SAME = { owner: 'owner', admin: 'admin', courier: 'courier', writer: 'writer', reader: 'reader' }
  const roleCan = (s: ReturnType<typeof setup>, d: LogPrincipalIdentity, at?: number) =>
    (['govern', 'admit', 'courier', 'write', 'read'] as const).filter(c => s.can(d, c, PAGE, at))

  it('parses a delegation: a map of roles to roles, a max role, an optional staleness bound', () => {
    expect(parseDelegation({ map: { writer: 'writer', admin: 'courier' }, max: 'admin' })).toEqual({ map: { admin: 'courier', writer: 'writer' }, max: 'admin' })
    expect(parseDelegation({ map: {}, max: 'admin' })).toBe(null)
    expect(parseDelegation({ map: { writer: 'Writer' }, max: 'admin' })).toBe(null)
    expect(parseDelegation({ map: { writer: 'writer' }, max: 'admin', extra: 1 })).toBe(null)
  })

  it('gives each listed device the role the map names, while max dominates it and the current cut lists it', async () => {
    const h = await home()
    const s = setup()
    const [laptop, agent, other] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const first: DelegationGrant[] = [{ deviceHex: laptop.publicKeyHex, role: 'admin' }, { deviceHex: agent.publicKeyHex, role: 'writer' }]
    const cut1 = await h.publish(first)
    expect(cut1.viewRoot).toBe(delegationViewRoot('delegation', first))

    // Declaring the import needs bind; the delegation needs govern, and the import's grants
    expect(s.submit(laptop, [importOf(s, h, cut1, first)])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [importOf(s, h, cut1, undefined)]).ok).toBe(true)
    expect(s.submit(s.owner, [delegate({ map: SAME, max: 'writer' })])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(s.owner, [importOf(s, h, cut1, first)]).ok).toBe(true)
    // Imported but not delegated: nothing yet
    expect(roleCan(s, laptop)).toEqual([])
    // The Home's admins carry keys here; max writer does not dominate courier, so they hold nothing yet
    expect(s.submit(s.owner, [delegate({ map: { admin: 'courier', writer: 'writer' }, max: 'writer' })]).ok).toBe(true)
    expect(roleCan(s, laptop)).toEqual([])
    expect(roleCan(s, agent)).toEqual(['write', 'read'])
    expect(delegatedGrants(s.regs())).toEqual([[pidOf(agent), 'writer', PAGE, expect.any(Number)]])
    expect(s.submit(s.owner, [delegate({ map: { admin: 'courier', writer: 'writer' }, max: 'admin' })]).ok).toBe(true)
    expect(roleCan(s, laptop)).toEqual(['courier', 'read'])
    expect(s.role(laptop.publicKeyHex)).toBe('courier')
    expect(roleCan(s, other)).toEqual([])

    // Any reader relays a later cut, with its grants; a cut without the agent takes its grant away
    const second: DelegationGrant[] = [{ deviceHex: laptop.publicKeyHex, role: 'admin' }, { deviceHex: other.publicKeyHex, role: 'writer' }]
    const cut2 = await h.publish(second)
    expect(s.submit(agent, [importOf(s, h, cut2, undefined, false)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(agent, [importOf(s, h, cut2, second, false)]).ok).toBe(true)
    expect(roleCan(s, agent)).toEqual([])
    expect(roleCan(s, other)).toEqual(['write', 'read'])
    // An earlier cut never comes back
    expect(s.submit(other, [importOf(s, h, cut1, first, false)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })

    // Removing the delegation (govern) takes every delegated grant away
    expect(s.submit(laptop, [delegate(null)])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [delegate(null)]).ok).toBe(true)
    expect(roleCan(s, laptop)).toEqual([])
    expect(delegatedGrants(s.regs())).toEqual([])
    expectReplayAgrees(s)
  })

  it('gives a listed account to the devices that sign in as it, past approval, and only while listed', async () => {
    const h = await home()
    // An invitation-only page: a sign-in alone gives nothing
    const s = setup({ grants: [] })
    const grants: DelegationGrant[] = [{ accountId: 'acct:ada', role: 'writer' }]
    const cut1 = await h.publish(grants)
    expect(s.submit(s.owner, [importOf(s, h, cut1, grants), delegate({ map: SAME, max: 'admin' })]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)

    // A page device of ada's (its own key on this log) signs in: the page names its account, so no approval
    const page = createLogIdentity()
    expect(s.join(page, 'acct:ada', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.has(page.publicKeyHex)).toBe(false)
    expect([s.regs().settledJoins.get(page.publicKeyHex), s.regs().accounts.get(page.publicKeyHex)]).toEqual([false, 'acct:ada'])
    expect(s.role(page)).toBe('writer')
    expect(roleCan(s, page)).toEqual(['write', 'read'])
    // An account the cut does not list waits for approval
    const eve = createLogIdentity()
    expect(s.join(eve, 'acct:eve', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.has(eve.publicKeyHex)).toBe(true)
    expect(roleCan(s, eve)).toEqual([])

    // The Home drops ada: her devices that held something only through it hold nothing
    const cut2 = await h.publish([])
    expect(s.submit(s.owner, [importOf(s, h, cut2, [], false)]).ok).toBe(true)
    expect([roleCan(s, page), s.member(page)]).toEqual([[], false])
    // Listed again, the same device is back without signing in again
    const cut3 = await h.publish(grants)
    expect(s.submit(s.owner, [importOf(s, h, cut3, grants, false)]).ok).toBe(true)
    expect(roleCan(s, page)).toEqual(['write', 'read'])

    // A page holding every account back (approval scope every) admits no one on a sign-in alone;
    // approved with no role, the device follows the Home's list
    expect(s.submit(s.owner, [{ relation: 'approval_scope', scope: 'every' }]).ok).toBe(true)
    const tablet = createLogIdentity()
    expect(s.join(tablet, 'acct:ada', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.has(tablet.publicKeyHex)).toBe(true)
    expect([roleCan(s, tablet), s.member(tablet)]).toEqual([[], false])
    expect(s.submit(s.owner, [{ relation: 'approve_join', principalHex: tablet.publicKeyHex }]).ok).toBe(true)
    expect([roleCan(s, tablet), s.member(tablet)]).toEqual([['write', 'read'], true])
    const cut4 = await h.publish([])
    expect(s.submit(s.owner, [importOf(s, h, cut4, [], false)]).ok).toBe(true)
    expect([s.member(tablet), s.role(tablet)]).toEqual([false, null])
    expectReplayAgrees(s)
  })

  it("keeps this page's removals: a removed device holds no delegated grant, whatever the source lists", async () => {
    const h = await home()
    const s = setup()
    const device = createLogIdentity()
    const grants: DelegationGrant[] = [{ deviceHex: device.publicKeyHex, role: 'writer' }]
    const cut1 = await h.publish(grants)
    expect(s.submit(s.owner, [importOf(s, h, cut1, grants), delegate({ map: SAME, max: 'writer' })]).ok).toBe(true)
    expect(roleCan(s, device)).toEqual(['write', 'read'])
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: device.publicKeyHex }]).ok).toBe(true)
    expect([roleCan(s, device), s.role(device)]).toEqual([[], null])
    // A later cut still listing it changes nothing
    const cut2 = await h.publish(grants)
    expect(s.submit(s.owner, [importOf(s, h, cut2, grants, false)]).ok).toBe(true)
    expect(roleCan(s, device)).toEqual([])
  })

  it('refuses grants that are not the cut, a delegated alias pointed elsewhere, a forged source, and an unknown max', async () => {
    const h = await home()
    const s = setup()
    const device = createLogIdentity()
    const grants: DelegationGrant[] = [{ deviceHex: device.publicKeyHex, role: 'reader' }]
    const cut = await h.publish(grants)
    // Grants the root does not commit to (a stronger role, an extra account)
    expect(s.submit(s.owner, [importOf(s, h, cut, [{ deviceHex: device.publicKeyHex, role: 'admin' }])])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(s.owner, [importOf(s, h, cut, [...grants, { accountId: 'acct:x', role: 'reader' }])])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    // A view names accounts or device keys; a source's owner is a source role like any other (the map and max decide)
    expect(() => delegationViewEntries([{ deviceHex: 'not hex', role: 'reader' }])).toThrow(/AUTHORITY_MALFORMED/u)
    expect(delegationViewEntries([{ deviceHex: device.publicKeyHex, role: 'owner' }])).toHaveLength(1)
    // A genesis that does not hash to the source log id, a cut the source creator did not sign
    expect(s.submit(s.owner, [{ ...importOf(s, h, cut, grants), sourceGenesis: { ...h.genesis, creatorPublicKeyHex: s.owner.publicKeyHex } }]))
      .toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    const forged = { ...cut.cut, viewRoot: delegationViewRoot('delegation', [{ deviceHex: device.publicKeyHex, role: 'admin' }]) }
    expect(s.submit(s.owner, [{ ...importOf(s, h, cut, [{ deviceHex: device.publicKeyHex, role: 'admin' }]), cut: forged }]))
      .toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })

    expect(s.submit(s.owner, [importOf(s, h, cut, grants), delegate({ map: SAME, max: 'nobody' })])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(s.owner, [importOf(s, h, cut, grants), delegate({ map: SAME, max: 'reader' })]).ok).toBe(true)
    // While delegated, the alias's source is the delegation's: re-declaring it elsewhere is refused
    const other = await home()
    const otherCut = await other.publish([{ deviceHex: device.publicKeyHex, role: 'admin' }])
    expect(s.submit(s.owner, [{ ...importOf(s, other, otherCut, [{ deviceHex: device.publicKeyHex, role: 'admin' }]) }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(s.owner, [{ relation: 'delegate', alias: 'nothing', delegation: { map: SAME, max: 'reader' } }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
  })

  it('lapses expired grants and stale cuts at authority time', async () => {
    const h = await home()
    const s = setup()
    const [a, b] = [createLogIdentity(), createLogIdentity()]
    const grants: DelegationGrant[] = [{ deviceHex: a.publicKeyHex, role: 'writer', expiresAtMs: 5_000 }, { deviceHex: b.publicKeyHex, role: 'writer' }]
    const cut = await h.publish(grants)
    const t0 = cut.cutTimeMs
    expect(s.submit(s.owner, [importOf(s, h, cut, grants), delegate({ map: SAME, max: 'writer' })], 1_000).ok).toBe(true)
    expect(roleCan(s, a)).toEqual(['write', 'read'])
    // Past its expiry, a's grant holds nothing; expiry is compared at lookup, no fact needed
    expect(roleCan(s, a, 6_000)).toEqual([])
    expect(roleCan(s, b, 6_000)).toEqual(['write', 'read'])
    // A staleness bound lapses the whole cut once it is older than that
    expect(s.submit(s.owner, [delegate({ map: SAME, max: 'writer', maxStalenessMs: 60_000 })], t0 + 1_000).ok).toBe(true)
    expect(roleCan(s, b, t0 + 1_000)).toEqual(['write', 'read'])
    expect(roleCan(s, b, t0 + 61_000)).toEqual([])
    // A fresh cut brings it back
    h.clock.ms = t0 + 61_000
    const fresh = await h.publish(grants)
    expect(s.submit(s.owner, [importOf(s, h, fresh, grants, false)], fresh.cutTimeMs + 1_000).ok).toBe(true)
    expect(roleCan(s, b, fresh.cutTimeMs + 1_000)).toEqual(['write', 'read'])
    expectReplayAgrees(s)
  })

  it('the table programs read ends imported grants too: by their own end, and by the age of the cut', async () => {
    const h = await home()
    const owner = createLogIdentity(), [a, b] = [createLogIdentity(), createLogIdentity()]
    const { genesis } = buildLogGenesis({ creator: owner, createdAtMs: 1_000, domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
    const grants: DelegationGrant[] = [{ deviceHex: a.publicKeyHex, role: 'admin', expiresAtMs: 5_000 }, { deviceHex: b.publicKeyHex, role: 'writer' }]
    const cut = await h.publish(grants)
    const stale = cut.cutTimeMs + 60_000
    const facts = [
      { relation: 'import' as const, alias: 'home', sourceLogId: h.genesis.logId, viewName: cut.viewName, sourceGenesis: h.genesis, cut: cut.cut, grants: changesOf(null, grants) },
      delegate({ map: SAME, max: 'admin', maxStalenessMs: 60_000 }),
    ].map((assertion, i) => createAuthorityFact({ logId: genesis.logId, author: owner, authorTimeMs: 2_000 + i, assertions: [assertion] }))
    const times: readonly (readonly [number, boolean, boolean])[] = [[3_000, true, true], [5_000, true, true], [5_001, false, true], [stale, false, true], [stale + 1, false, false]]
    for (const asked of [times, [...times].reverse()]) {
      const view = new LogAuthorityView(genesis)
      view.ingest(facts)
      for (const [at, first, second] of [...asked, ...asked]) {
        const table = view.grants(at)
        expect([at, table[a.publicKeyHex]?.includes('administrator') ?? false, table[b.publicKeyHex]?.includes('writer') ?? false]).toEqual([at, first, second])
      }
    }
  })

  it('is governance under a quorum, and a source dropping an approver is never refused as a lockout', async () => {
    const h = await home()
    const s = setup()
    const [d1, d2] = [createLogIdentity(), createLogIdentity()]
    const grants: DelegationGrant[] = [{ accountId: 'acct:d1', role: 'admin' }, { accountId: 'acct:d2', role: 'admin' }]
    const cut = await h.publish(grants)
    expect(s.submit(s.owner, [importOf(s, h, cut, grants), delegate({ map: SAME, max: 'admin' })]).ok).toBe(true)
    expect(s.join(d1, 'acct:d1', 1_000, 1_000).ok).toBe(true)
    expect(s.join(d2, 'acct:d2', 1_000, 1_000).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: { gated: ['govern'], threshold: 3, approvers: 'holders:admit' } }]).ok).toBe(true)
    // Delegated admins approve as the accounts they signed in as
    expect([...quorumApproverAccounts(s.genesis, s.regs())].sort()).toEqual(['account:acct:d1', 'account:acct:d2', 'account:acct:owner'])
    expect(s.submit(s.owner, [delegate({ map: SAME, max: 'writer' })])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
    // The Home drops d2: relaying the cut is not this page's to refuse
    const cut2 = await h.publish([grants[0]!])
    expect(s.submit(d1, [importOf(s, h, cut2, [grants[0]!], false)]).ok).toBe(true)
    // Nor is the Home listing d2 again: the delegation consented to its source naming admins
    const cut3 = await h.publish(grants)
    expect(s.submit(d1, [importOf(s, h, cut3, grants, false)]).ok).toBe(true)
    expect(quorumApproverAccounts(s.genesis, s.regs()).size).toBe(3)
    const cut4 = await h.publish([grants[0]!])
    expect(s.submit(d1, [importOf(s, h, cut4, [grants[0]!], false)]).ok).toBe(true)
    expect(quorumApproverAccounts(s.genesis, s.regs()).size).toBe(2)
    // But a fact removing an approver itself still is
    expect(s.submit(d1, [{ relation: 'revoke_device', principalHex: d1.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_LOCKOUT' })
    expectReplayAgrees(s)
  })
})

describe('delegation and quorum votes', () => {
  // Delegated device keys are members, but only a device the page itself admitted votes: otherwise a
  // source would mint votes by listing keys
  it('casts no vote for a device key a source lists: it holds the grant, not a vote', async () => {
    const host = new LogService({ now: () => 500 }) // on the page's clock
    const homeOwner = createLogIdentity()
    const homeGenesis = await createLog(host, { creator: homeOwner, creatorAccountId: 'acct:home' })
    const s = setup()
    const [a, keyed] = [createLogIdentity(), createLogIdentity()]
    const grants: DelegationGrant[] = [{ deviceHex: keyed.publicKeyHex, role: 'admin' }]
    const cut = await publishExportedView(host, homeGenesis.logId, homeOwner, { domain: 'public', viewName: 'delegation', entries: delegationViewEntries(grants), keyMode: 'order-keyed' as const }, { nowMs: () => 500 })
    expect(s.submit(s.owner, [
      ...admitAs(a.publicKeyHex, 'admin', 'acct:a'),
      {
        relation: 'import', alias: 'home', sourceLogId: homeGenesis.logId, viewName: 'delegation', sourceGenesis: homeGenesis,
        cut: cut.cut, grants: changesOf(null, grants),
      },
      { relation: 'delegate', alias: 'home', delegation: { map: { admin: 'admin' }, max: 'admin' } },
      { relation: 'quorum', quorum: { gated: ['govern'], threshold: 2, approvers: 'holders:admit' } },
    ]).ok).toBe(true)
    expect(s.can(keyed, 'admit')).toBe(true)
    expect([...quorumApproverAccounts(s.genesis, s.regs())].sort()).toEqual(['account:acct:a', 'account:acct:owner'])
  })
})

describe('keyrings', () => {
  // Keys are slow to make: one pool for the block
  const [keyring, admin, device] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]

  it('admits a keyring under its scope and no account: it holds its role only, never what an account or @signed-in holds', () => {
    const s = setup()
    expect(s.submit(s.owner, [...admitKeyringAs(keyring.publicKeyHex, 'reader', 'recovery')]).ok).toBe(true)
    const regs = s.regs()
    expect(regs.keyringScopes.get(keyring.publicKeyHex)).toBe('recovery')
    expect(regs.accounts.has(keyring.publicKeyHex)).toBe(false)
    // The page gives @signed-in writer: the keyring signed in as nothing, so it only reads
    expect(s.role(keyring)).toBe('reader')
    expect(s.can(keyring, 'write')).toBe(false)
    // The scope survives a restore from register rows
    expect(registersFromRows(registerRowChanges(null, regs)).keyringScopes.get(keyring.publicKeyHex)).toBe('recovery')
    // Removing it drops its scope, and re-admitting it may give another
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: keyring.publicKeyHex }]).ok).toBe(true)
    expect(s.regs().keyringScopes.has(keyring.publicKeyHex)).toBe(false)
    expect(s.submit(s.owner, [...admitKeyringAs(keyring.publicKeyHex, 'reader', 'account')]).ok).toBe(true)
    expect(s.regs().keyringScopes.get(keyring.publicKeyHex)).toBe('account')
    expectReplayAgrees(s)
  })

  it('never lets a key be both a keyring and an account device, nor change a keyring\'s scope in place', () => {
    const s = setup()
    expect(s.submit(s.owner, [...admitKeyringAs(keyring.publicKeyHex, 'reader', 'recovery'), ...admitAs(device.publicKeyHex, 'reader', 'acct:owner')]).ok).toBe(true)
    // A keyring bound to an account later, or signing in as one
    expect(s.submit(s.owner, [{ relation: 'admit', principalHex: keyring.publicKeyHex, accountId: 'acct:owner' }])).toMatchObject({ ok: false, code: 'AUTHORITY_KEYRING_ACCOUNT' })
    expect(s.join(keyring, 'acct:owner', 1_000, 1_000)).toMatchObject({ ok: false, code: 'AUTHORITY_KEYRING_ACCOUNT' })
    // An account's device admitted as a keyring
    expect(s.submit(s.owner, [{ relation: 'admit', principalHex: device.publicKeyHex, keyringScope: 'recovery' }])).toMatchObject({ ok: false, code: 'AUTHORITY_KEYRING_ACCOUNT' })
    // Both at once does not decode as an admit
    expect(s.submit(s.owner, [{ relation: 'admit', principalHex: admin.publicKeyHex, accountId: 'acct:a', keyringScope: 'recovery' }])).toMatchObject({ ok: false })
    expect(s.regs().devices.has(deviceSubjectOf(admin.publicKeyHex))).toBe(false)
    // Another scope in place
    expect(s.submit(s.owner, [{ relation: 'admit', principalHex: keyring.publicKeyHex, keyringScope: 'account' }])).toMatchObject({ ok: false, code: 'AUTHORITY_KEYRING_SCOPE' })
    // The same scope again is a no-op re-admission
    expect(s.submit(s.owner, [{ relation: 'admit', principalHex: keyring.publicKeyHex, keyringScope: 'recovery' }]).ok).toBe(true)
    expect(s.regs().keyringScopes.get(keyring.publicKeyHex)).toBe('recovery')
    expect(s.regs().accounts.has(keyring.publicKeyHex)).toBe(false)
    expectReplayAgrees(s)
  })

  it('enrolls an owner keyring only for an enroller who could grant owner, or whose scope\'s keyrings own the page', () => {
    const s = setup()
    expect(s.submit(s.owner, [...admitAs(admin.publicKeyHex, 'admin', 'acct:admin')]).ok).toBe(true)
    expect(s.submit(admin, admitKeyringAs(keyring.publicKeyHex, 'owner', 'recovery')).ok).toBe(false)
    expect(s.regs().devices.has(deviceSubjectOf(keyring.publicKeyHex))).toBe(false)
    expect(s.submit(admin, admitKeyringAs(keyring.publicKeyHex, 'reader', 'recovery')).ok).toBe(true)
    expect(s.submit(s.owner, [grant(deviceSubjectOf(keyring.publicKeyHex), 'owner')]).ok).toBe(true)
    expect(s.role(keyring)).toBe('owner')
    // A new keyring of a scope holds what the scope holds: an admin cannot add one to an owning scope
    expect(s.submit(s.owner, [grant('keyring:central', 'owner')]).ok).toBe(true)
    expect(s.submit(admin, admitKeyringAs(device.publicKeyHex, 'reader', 'central'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, admitKeyringAs(device.publicKeyHex, 'reader', 'central')).ok).toBe(true)
    expect(s.role(device)).toBe('owner')
    expectReplayAgrees(s)
  })

  it('grants to the keyrings of a scope reach each keyring of it, and nothing else', () => {
    const s = setup()
    // A key group only the recovery keyrings read (with the owner, who governs)
    expect(s.submit(s.owner, [{ relation: 'target_policy', target: KEYS, inherit: false }, grant('keyring:recovery', 'reader', KEYS)]).ok).toBe(true)
    expect(s.submit(s.owner, [
      ...admitKeyringAs(keyring.publicKeyHex, 'reader', 'recovery'),
      ...admitKeyringAs(admin.publicKeyHex, 'reader', 'central'),
      ...admitAs(device.publicKeyHex, 'reader', 'acct:keyring-like'),
    ]).ok).toBe(true)
    expect([keyring, admin, device].map(k => s.can(k, 'read', KEYS))).toEqual([true, false, false])
    expect(groupAdmits(s.genesis, s.regs(), G, keyring.publicKeyHex)).toBe(true)
    // Removing the keyring takes the scope's grants from it
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: keyring.publicKeyHex }]).ok).toBe(true)
    expect(s.can(keyring, 'read', KEYS)).toBe(false)
    expectReplayAgrees(s)
  })

  it('refuses keyrings in the account form: no keyring:<scope> account, and no keyring_migrate relation', () => {
    const s = setup()
    // `keyring:` names no account: a keyring is admitted under its scope
    expect(s.submit(s.owner, admitAs(keyring.publicKeyHex, 'reader', 'keyring:recovery'))).toMatchObject({ ok: false, code: 'AUTHORITY_KEYRING_ACCOUNT' })
    expect(s.regs().devices.has(deviceSubjectOf(keyring.publicKeyHex))).toBe(false)
    // A fact naming the relation that once moved such keyrings does not decode
    const raw = signFact({
      v: 1, author: s.owner.publicKey, authorTime: 1_000, target: { kind: 'log', logId: LOG }, label: 'public',
      parts: [{ kind: 'assertion', relation: 'keyring_migrate', tuple: ['recovery'] }],
      nonce: new Uint8Array(16),
    }, s.owner.signingSeed)
    expect(applyAuthorityFact(s.genesis, s.regs(), evaluationOf(s.genesis, s.regs()), raw, 1_000)).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    // The scoped form is admitted
    expect(s.submit(s.owner, admitKeyringAs(keyring.publicKeyHex, 'reader', 'recovery')).ok).toBe(true)
  })

  it('encodes admit in one form, [key, account | null, keyring scope | null], and decodes no other', () => {
    const s = setup()
    // admitAs's own parts, with the admit's tuple replaced
    const admitOf = (tuple: unknown[], time: number) => {
      const { signature: _signature, ...fact } = createAuthorityFact({ logId: LOG, author: s.owner, authorTimeMs: time, assertions: admitAs(keyring.publicKeyHex, 'reader') })
      return signFact({ ...fact, parts: fact.parts.map(p => (p.kind === 'assertion' && p.relation === 'admit' ? { ...p, tuple } : p)) }, s.owner.signingSeed)
    }
    const apply = (tuple: unknown[], time: number) => applyAuthorityFact(s.genesis, s.regs(), evaluationOf(s.genesis, s.regs()), admitOf(tuple, time), time)
    // An ordinary admit and a keyring's admit both encode three elements
    const [plain] = admitAs(keyring.publicKeyHex, 'reader')
    const [scoped] = admitKeyringAs(keyring.publicKeyHex, 'reader', 'recovery')
    const partOf = (x: AuthorityAssertion) => createAuthorityFact({ logId: LOG, author: s.owner, authorTimeMs: 1_000, assertions: [x] }).parts[0]
    expect(partOf(plain!)).toEqual({ kind: 'assertion', relation: 'admit', tuple: [keyring.publicKeyHex, null, null] })
    expect(partOf(scoped!)).toEqual({ kind: 'assertion', relation: 'admit', tuple: [keyring.publicKeyHex, null, 'recovery'] })
    // The two-element form, a fourth element, both an account and a scope, or a bad scope: malformed
    for (const tuple of [[keyring.publicKeyHex, null], [keyring.publicKeyHex, 'acct:a'], [keyring.publicKeyHex, null, null, null], [keyring.publicKeyHex, 'acct:a', 'recovery'], [keyring.publicKeyHex, null, 'Bad Scope']]) {
      expect(apply(tuple, 1_000)).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    }
    expect(s.regs().devices.has(deviceSubjectOf(keyring.publicKeyHex))).toBe(false)
    expect(apply([keyring.publicKeyHex, null, null], 1_000).ok).toBe(true)
  })

  it('commits every register, empty or not: one record shape and one row set per state', () => {
    const fresh = new AuthorityRegisters()
    const used = setup()
    expect(used.submit(used.owner, admitKeyringAs(keyring.publicKeyHex, 'reader', 'recovery')).ok).toBe(true)
    const keys = Object.keys(fresh.toRecord())
    expect(keys).toEqual(Object.keys(used.regs().toRecord()))
    expect(keys).toEqual(expect.arrayContaining(['keyringScopes', 'capabilities', 'groupMembers', 'cuts', 'defaultRole', 'guestLimits', 'approvalScope', 'quorum', 'proposals', 'delegations', 'guardians', 'recoveryRequests', 'historyRetention', 'banned', 'withdrawn', 'hidden', 'displayNames', 'domainUses', 'registry']))
    // An unset scalar register still takes its row, so its root does not depend on whether it was ever set
    const scalars = registerRowChanges(null, fresh).filter(row => row.kind === 'v').map(row => row.field)
    expect(scalars).toEqual(expect.arrayContaining(['defaultRole', 'guestLimits', 'approvalScope', 'quorum', 'guardians', 'historyRetention']))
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
  // Keys are slow to make: one pool for the block
  const guardianKeys = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const spare = [createLogIdentity(), createLogIdentity()]
  /** Guardian `i` reseals its share to `device` at `timeMs`. */
  const answerFor = (s: ReturnType<typeof setup>) => async (i: number, device: LogPrincipalIdentity, timeMs: number) => {
    const g = s.regs().guardians!
    const mine = g.guardians.find(x => x.principalHex === guardianKeys[i]!.publicKeyHex)!
    const share = await openRecoveryShare({ logId: LOG, keyringHex: g.keyringHex, shareIndex: mine.shareIndex, sealed: mine.sealedShare, recipient: guardianKeys[i]! })
    const sealedShare = await sealRecoveryShare({ logId: LOG, keyringHex: g.keyringHex, shareIndex: mine.shareIndex, share, recipientHex: device.publicKeyHex, recipientWrapPublicKey: device.wrapPublicKey })
    return s.submit(guardianKeys[i]!, [{ relation: 'recovery_share', principalHex: device.publicKeyHex, sealedShare }], timeMs)
  }
  const rebuildFor = (s: ReturnType<typeof setup>) => (device: LogPrincipalIdentity) =>
    rebuildRecoveryKeyring({ logId: LOG, guardians: s.regs().guardians!, shares: s.regs().recoveryRequests.get(device.publicKeyHex)?.shares ?? {}, recipient: device })
  async function withGuardians(options: { readonly delayMs?: number; readonly threshold?: number } = {}) {
    const s = setup()
    const config = await createGuardians({
      logId: LOG, guardians: guardianKeys.map((g, i) => ({ publicKeyHex: g.publicKeyHex, wrapPublicKey: g.wrapPublicKey, label: `g${i}` })),
      threshold: options.threshold ?? 2, delayMs: options.delayMs ?? 5_000,
    })
    expect(s.submit(s.owner, [{ relation: 'guardians', guardians: config }]).ok).toBe(true)
    // The guardians recover the owner's account: a requesting device carries the issuer's sign-in for it
    const request = (device: LogPrincipalIdentity, timeMs = 1_000, accountId: string | null = 'acct:owner') =>
      s.submit(device, [{
        relation: 'recovery_request', wrapKeyHex: Buffer.from(device.wrapPublicKey).toString('hex'), label: 'new laptop',
        ...(accountId !== null ? { attestation: attest(s.issuer, device, accountId, timeMs) } : {}),
      }], timeMs)
    return { ...s, config, answer: answerFor(s), request, rebuild: rebuildFor(s) }
  }

  it('derives a keyring principal by the HKDF-SHA256 chain WebCrypto computes (as downstream keyrings do)', async () => {
    const secret = new Uint8Array(32).fill(5)
    const hkdf = async (ikm: Uint8Array, salt: Uint8Array, info: string, length: number) => {
      const key = await crypto.subtle.importKey('raw', Uint8Array.from(ikm), 'HKDF', false, ['deriveBits'])
      return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: Uint8Array.from(salt), info: new TextEncoder().encode(info) }, key, length * 8))
    }
    const seed = await hkdf(secret, Buffer.from(LOG, 'hex'), 'tendriller/keyring/v1', 32)
    const expected = createLogIdentity({
      signingSeed: await hkdf(seed, new Uint8Array(0), 'tendriller/keyring/v1/ML-DSA-65', 32),
      wrapSeed: await hkdf(seed, new Uint8Array(0), 'tendriller/keyring/v1/ML-KEM-768', 64),
    })
    const derived = deriveLogPrincipal(secret, 'tendriller/keyring/v1', { salt: Buffer.from(LOG, 'hex') })
    expect(derived.publicKeyHex).toBe(expected.publicKeyHex)
    expect(derived.wrapPublicKey).toEqual(expected.wrapPublicKey)
    expect(deriveLogPrincipal(secret, 'other').publicKeyHex).not.toBe(expected.publicKeyHex)
    expect(() => deriveLogPrincipal(new Uint8Array(16), 'x')).toThrow('PRINCIPAL_SECRET_INVALID')
  })

  it('sets a reader keyring bound to the setter\'s account; guardians hold nothing, and only they change the keyring', async () => {
    const s = await withGuardians()
    const g = s.regs().guardians!
    expect(g).toMatchObject({ threshold: 2, delayMs: 5_000, accountId: 'acct:owner', setAtMs: 1_000 })
    expect(g).not.toHaveProperty('role')
    expect(s.role(g.keyringHex)).toBe('reader')
    expect(s.regs().wrapKeys.get(g.keyringHex)).toBe(g.keyringWrapKeyHex)
    // A reader of the page: it holds a key group nothing cuts, not one a private cut limits to others
    expect(groupAdmits(s.genesis, s.regs(), G, g.keyringHex)).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'target_policy', target: KEYS, inherit: false }, grant(account('acct:other'), 'reader', KEYS)]).ok).toBe(true)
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
    expect(s.regs().recoveryRequests.get(device.publicKeyHex)).toMatchObject({ requestedAtMs: 1_000, label: 'new laptop', shares: {} })
    // A retry keeps the request (its delay does not restart)
    expect(s.request(device, 3_000).ok).toBe(true)
    expect(s.regs().recoveryRequests.get(device.publicKeyHex)!.requestedAtMs).toBe(1_000)
    // Before the delay, a guardian is refused; a non-guardian always
    expect(await s.answer(0, device, 5_999)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_DELAY' })
    const stranger = spare[1]!
    const someShare = s.regs().guardians!.guardians[0]!.sealedShare
    expect(s.submit(stranger, [{ relation: 'recovery_share', principalHex: device.publicKeyHex, sealedShare: someShare }], 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_NOT_GUARDIAN' })
    // A guardian's share stands alone in its fact
    expect(s.submit(guardianKeys[0]!, [{ relation: 'recovery_share', principalHex: device.publicKeyHex, sealedShare: someShare }, { relation: 'open_join' }], 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect((await s.answer(0, device, 6_000)).ok).toBe(true)
    // One share is below the threshold: the device cannot rebuild the keyring, and the log refuses a recover
    await expect(s.rebuild(device)).rejects.toThrow('RECOVERY_SHARES_BELOW_THRESHOLD')
    expect((await s.answer(1, device, 6_500)).ok).toBe(true)
    const keyring = await s.rebuild(device)
    expect(keyring.publicKeyHex).toBe(s.regs().guardians!.keyringHex)
    // Only the keyring recovers, and only a pending request
    expect(s.submit(device, [{ relation: 'recover', principalHex: device.publicKeyHex }], 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(keyring, [{ relation: 'recover', principalHex: stranger.publicKeyHex }], 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN' })
    expect(s.submit(keyring, admitAs(stranger.publicKeyHex, 'reader'), 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_KEYRING' })
    expect(s.submit(keyring, [{ relation: 'recover', principalHex: device.publicKeyHex }], 7_000).ok).toBe(true)
    // The device joins the account and holds what it holds: the creator's account owns the page
    expect(s.regs().accounts.get(device.publicKeyHex)).toBe('acct:owner')
    expect(s.role(device)).toBe('owner')
    expect(s.can(device, 'govern')).toBe(true)
    expect(s.regs().wrapKeys.get(device.publicKeyHex)).toBe(Buffer.from(device.wrapPublicKey).toString('hex'))
    expect(s.regs().recoveryRequests.size).toBe(0)
    // Used up: the keyring cannot recover it again
    expect(s.submit(keyring, [{ relation: 'recover', principalHex: device.publicKeyHex }], 8_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN' })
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
      const shares: Record<string, { encapsulatedKeyHex: string; ciphertextHex: string }> = {}
      for (const i of [0, 1]) {
        const mine = g.guardians.find(x => x.principalHex === guardianKeys[i]!.publicKeyHex)!
        const share = await openRecoveryShare({ logId: LOG, keyringHex: g.keyringHex, shareIndex: mine.shareIndex, sealed: mine.sealedShare, recipient: guardianKeys[i]! })
        shares[mine.principalHex] = await sealRecoveryShare({ logId: LOG, keyringHex: g.keyringHex, shareIndex: mine.shareIndex, share, recipientHex: device.publicKeyHex, recipientWrapPublicKey: device.wrapPublicKey })
      }
      return rebuildRecoveryKeyring({ logId: LOG, guardians: g, shares, recipient: device })
    })()
    expect(s.submit(offLog, [{ relation: 'recover', principalHex: device.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_BELOW_THRESHOLD' })
  })

  it('lets the account\'s devices, an admitter or the requester cancel; nothing answers a cancelled request', async () => {
    const s = await withGuardians({ delayMs: 0 })
    const device = spare[0]!, stranger = spare[1]!
    expect(s.request(device).ok).toBe(true)
    expect(s.submit(stranger, [{ relation: 'cancel_recovery', principalHex: device.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // A device of the owner's account (signed in) cancels
    const ownerLaptop = createLogIdentity()
    expect(s.join(ownerLaptop, 'acct:owner', 1_000, 1_000).ok).toBe(true)
    expect((await s.answer(0, device, 1_000)).ok).toBe(true)
    expect(s.submit(ownerLaptop, [{ relation: 'cancel_recovery', principalHex: device.publicKeyHex }]).ok).toBe(true)
    expect(await s.answer(1, device, 2_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN' })
    // A new request starts over, without the old shares
    expect(s.request(device, 3_000).ok).toBe(true)
    expect(s.regs().recoveryRequests.get(device.publicKeyHex)!.shares).toEqual({})
    expect(s.submit(device, [{ relation: 'cancel_recovery', principalHex: device.publicKeyHex }]).ok).toBe(true)
    expect(s.request(device, 4_000).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'cancel_recovery', principalHex: device.publicKeyHex }]).ok).toBe(true)
    // A removed device asks for nothing
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: stranger.publicKeyHex }]).ok).toBe(true)
    expect(s.request(stranger)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
  })

  it('retires the replaced keyring: its groups rotate, its requests go, and its secret recovers nothing', async () => {
    const s = await withGuardians({ delayMs: 0 })
    expect(s.submit(s.owner, [{ relation: 'group_epoch', group: G, epoch: 1, keyCommitment: 'c1', pseudonyms: [] }]).ok).toBe(true)
    const device = spare[0]!
    expect(s.request(device).ok).toBe(true)
    expect((await s.answer(0, device, 1_000)).ok).toBe(true)
    expect((await s.answer(1, device, 1_000)).ok).toBe(true)
    const oldKeyring = await s.rebuild(device)
    const replacement = await createGuardians({ logId: LOG, guardians: guardianKeys.slice(0, 2).map(g => ({ publicKeyHex: g.publicKeyHex, wrapPublicKey: g.wrapPublicKey })), threshold: 2, delayMs: 0 })
    expect(s.submit(s.owner, [{ relation: 'guardians', guardians: replacement }]).ok).toBe(true)
    expect(s.regs().revoked.has(oldKeyring.publicKeyHex)).toBe(true)
    expect(s.regs().staleGroups.has(G)).toBe(true)
    expect(s.regs().recoveryRequests.size).toBe(0)
    expect(s.submit(oldKeyring, [{ relation: 'recover', principalHex: device.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Clearing removes the keyring too
    const current = s.regs().guardians!.keyringHex
    expect(s.submit(s.owner, [{ relation: 'guardians', guardians: null }]).ok).toBe(true)
    expect(s.regs().guardians).toBe(null)
    expect(s.regs().revoked.has(current)).toBe(true)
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
    expect(s.submit(eve, [{ relation: 'recovery_request', wrapKeyHex, attestation: attest(eve, eve, 'acct:owner', 1_000) }])).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_ACCOUNT' })
    expect(s.submit(eve, [{ relation: 'recovery_request', wrapKeyHex, attestation: attest(s.issuer, eve, 'acct:owner', 1_000) }], 1_000_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_ACCOUNT' })
    expect(s.submit(eve, [{ relation: 'recovery_request', wrapKeyHex, attestation: attest(s.issuer, device, 'acct:owner', 1_000) }])).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_ACCOUNT' })
    expect([...s.regs().recoveryRequests.keys()]).toEqual([device.publicKeyHex])
    // A device the log knows as the account (its attested join) asks without carrying the sign-in again
    const laptop = createLogIdentity()
    expect(s.join(laptop, 'acct:owner', 1_000, 1_000).ok).toBe(true)
    expect(s.request(laptop, 1_000, null).ok).toBe(true)
  })

  it('without an account, refuses new requests when full instead of evicting, and never drops one holding a share', async () => {
    const s = setup()
    const owner = createLogIdentity()
    // An owner device with no account sets guardians: anyone may ask
    expect(s.submit(s.owner, admitAs(owner.publicKeyHex, 'owner')).ok).toBe(true)
    const config = await createGuardians({ logId: LOG, guardians: [{ publicKeyHex: guardianKeys[0]!.publicKeyHex, wrapPublicKey: guardianKeys[0]!.wrapPublicKey }], threshold: 1, delayMs: 0 })
    expect(s.submit(owner, [{ relation: 'guardians', guardians: config }]).ok).toBe(true)
    expect(s.regs().guardians!.accountId).toBe(undefined)
    expect(s.regs().guardians!.principalHex).toBe(owner.publicKeyHex)
    const ask = (d: LogPrincipalIdentity, t: number) => s.submit(d, [{ relation: 'recovery_request', wrapKeyHex: Buffer.from(d.wrapPublicKey).toString('hex') }], t)
    const real = spare[0]!
    expect(ask(real, 1_000).ok).toBe(true)
    expect(s.submit(guardianKeys[0]!, [{ relation: 'recovery_share', principalHex: real.publicKeyHex, sealedShare: config.guardians[0]!.sealedShare }], 1_000).ok).toBe(true)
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
    expect(s.regs().recoveryRequests.has(real.publicKeyHex)).toBe(true)
  })

  it('is governance: an admin sets no guardians, a key-only setter\'s grants move to the recovered key, and under a quorum it is a proposal\'s', async () => {
    const s = setup()
    const [admin, keyOnly] = [createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [...admitAs(admin.publicKeyHex, 'admin', 'acct:a'), ...admitAs(keyOnly.publicKeyHex, 'owner', undefined, [{ role: 'reader', target: KEYS }])]).ok).toBe(true)
    const make = () => createGuardians({ logId: LOG, guardians: [{ publicKeyHex: guardianKeys[0]!.publicKeyHex, wrapPublicKey: guardianKeys[0]!.wrapPublicKey }], threshold: 1, delayMs: 0 })
    expect(s.submit(admin, [{ relation: 'guardians', guardians: await make() }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // A key without an account sets them: the recovered key takes its grants
    expect(s.submit(keyOnly, [{ relation: 'guardians', guardians: await make() }]).ok).toBe(true)
    const device = spare[1]!
    expect(s.submit(device, [{ relation: 'recovery_request', wrapKeyHex: Buffer.from(device.wrapPublicKey).toString('hex') }]).ok).toBe(true)
    expect((await answerFor(s)(0, device, 1_000)).ok).toBe(true)
    const keyring = await rebuildFor(s)(device)
    expect(s.submit(keyring, [{ relation: 'recover', principalHex: device.publicKeyHex }]).ok).toBe(true)
    expect(s.regs().accounts.has(device.publicKeyHex)).toBe(false)
    expect([s.role(device), s.can(device, 'read', KEYS)]).toEqual(['owner', true])
    // Under a quorum, setting guardians is a proposal's
    const b = createLogIdentity()
    expect(s.submit(s.owner, [...admitAs(b.publicKeyHex, 'admin', 'acct:b'), { relation: 'quorum', quorum: { gated: ['govern'], threshold: 2, approvers: 'holders:admit' } }]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'guardians', guardians: await make() }])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
  })
})

describe('the decide capability', () => {
  it('lets holders of decide on the page decide derivations: members by role, keys and accounts by grant, any key through @anyone, never the banned', () => {
    // An invitation-only page: no sign-in decides by itself
    const s = setup({ grants: [] })
    const writer = createLogIdentity()
    const reader = createLogIdentity()
    const worker = createLogIdentity()
    const anon = createLogIdentity()
    expect(s.submit(s.owner, [...admitAs(writer.publicKeyHex, 'writer', 'acct:writer'), ...admitAs(reader.publicKeyHex, 'reader', 'acct:reader')]).ok).toBe(true)
    const decides = (who: LogPrincipalIdentity, opts?: Parameters<typeof canDecideDerivation>[3]) => canDecideDerivation(s.genesis, s.regs(), who.publicKeyHex, opts)
    expect([s.owner, writer, reader, worker, anon].map(d => decides(d))).toEqual([true, true, false, false, false])

    // A role that only decides: defining it is govern; a compute worker holds it
    const decider: AuthorityAssertion = { relation: 'role', name: 'decider', label: 'Decider', caps: ['decide'] }
    expect(s.submit(writer, [decider])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [decider]).ok).toBe(true)
    expect(s.submit(s.owner, admitAs(worker.publicKeyHex, 'decider')).ok).toBe(true)
    expect([decides(worker), s.can(worker, 'read'), s.can(worker, 'write')]).toEqual([true, false, false])
    // A ban overrides the grant
    expect(s.submit(s.owner, [{ relation: 'ban', subject: worker.publicKeyHex, banned: true }]).ok).toBe(true)
    expect(decides(worker)).toBe(false)

    // An open page: @anyone's writer grant decides for any key, whose first write joins as a writer
    expect(s.submit(s.owner, [grant(ANYONE, 'writer')]).ok).toBe(true)
    expect(decides(anon)).toBe(true)
    expect(guestStanding(s.genesis, s.regs(), { author: anon.publicKey, parts: [], target: { kind: 'log', logId: LOG } }, 'notes', 1_000)).toEqual({ account: null, joins: { caps: ['decide', 'read', 'write'] } })
    expect(s.submit(s.owner, [revokeGrant(ANYONE, 'writer')]).ok).toBe(true)
    expect(decides(anon)).toBe(false)

    // A signed-in guest decides through its account's grant, with the credential its fact carries
    const bot = createLogIdentity()
    const nowMs = 1_700_000_000_000
    const botBody = { logId: s.genesis.logId, deviceHex: bot.publicKeyHex, accountId: 'acct:bot', issuedAtMs: nowMs - 1_000, expiresAtMs: nowMs + 60_000 }
    const botFact = {
      author: bot.publicKey,
      target: { kind: 'log' as const, logId: s.genesis.logId },
      parts: [credentialPart(botBody.accountId, {
        issuerHex: s.issuer.publicKeyHex,
        issuedAtMs: botBody.issuedAtMs,
        expiresAtMs: botBody.expiresAtMs,
        signatureHex: signJoinAttestation(s.issuer.signingSeed, botBody),
      })],
    }
    expect(s.submit(s.owner, [grant(account('acct:bot'), 'decider')]).ok).toBe(true)
    expect(decides(bot, { fact: botFact, timeMs: nowMs })).toBe(true)
    expect(decides(bot, { fact: botFact, timeMs: botBody.expiresAtMs + 1 })).toBe(false)
    expect(decides(bot, { fact: { ...botFact, author: anon.publicKey }, timeMs: nowMs })).toBe(false)
    expect(decides(bot, { fact: { ...botFact, target: { kind: 'log', logId: 'e'.repeat(64) } }, timeMs: nowMs })).toBe(false)
    expect(decides(bot)).toBe(false)
    // Banning the account overrides its grant
    expect(s.submit(s.owner, [{ relation: 'ban', subject: 'account:acct:bot', banned: true }]).ok).toBe(true)
    expect(decides(bot, { fact: botFact, timeMs: nowMs })).toBe(false)
  })

  // A ban names a key the page may never have admitted: its subject still resolves, so a banned
  // guest key loses what @anyone holds
  it('bans a key that never joined: a banned guest writes nothing', () => {
    const s = setup({ grants: OPEN })
    const guest = createLogIdentity()
    const fact = { author: guest.publicKey, parts: [], target: { kind: 'log' as const, logId: LOG } }
    expect(guestStanding(s.genesis, s.regs(), fact, 'notes', 1_000)).toEqual({ account: null, joins: { caps: ['decide', 'read', 'write'] } })
    expect(s.submit(s.owner, [{ relation: 'ban', subject: guest.publicKeyHex, banned: true }]).ok).toBe(true)
    expect(guestStanding(s.genesis, s.regs(), fact, 'notes', 1_000)).toBeUndefined()
  })
})

describe('grants, cuts and seals', () => {
  it('refuses a change that leaves no one governing for good (the non-bricking probe)', () => {
    const s = setup()
    const own = revokeGrant(account('acct:owner'), 'owner')
    expect(s.submit(s.owner, [own])).toMatchObject({ ok: false, code: 'AUTHORITY_UNGOVERNABLE' })
    // An expiring owner grant does not keep the page governable
    expect(s.submit(s.owner, [grant(account('acct:co'), 'owner', PAGE, 1_000_000)]).ok).toBe(true)
    expect(s.submit(s.owner, [own])).toMatchObject({ ok: false, code: 'AUTHORITY_UNGOVERNABLE' })
    // A lasting one does
    expect(s.submit(s.owner, [grant(account('acct:co'), 'owner')]).ok).toBe(true)
    expect(s.regs().grants.get(grantKey(account('acct:co'), 'owner', PAGE))).not.toHaveProperty('untilMs')
    expect(s.submit(s.owner, [own]).ok).toBe(true)
    expect(s.can(s.owner, 'govern')).toBe(false)
  })

  it('protects the creator\'s owner grant: a co-owner may not touch it, the creator may', () => {
    const s = setup()
    const co = createLogIdentity()
    expect(s.submit(s.owner, [grant(account('acct:co'), 'owner')]).ok).toBe(true)
    expect(s.join(co, 'acct:co', 1_000, 1_000).ok).toBe(true)
    expect(s.can(co, 'govern')).toBe(true)
    expect(s.submit(co, [revokeGrant(account('acct:owner'), 'owner')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.can(s.owner, 'govern')).toBe(true)
    expect(s.submit(s.owner, [revokeGrant(account('acct:owner'), 'owner')]).ok).toBe(true)
    expect([s.can(s.owner, 'govern'), s.can(co, 'govern')]).toEqual([false, true])
  })

  it('lets an admin appoint an admin, never an owner, nor take an owner\'s grant away', () => {
    const s = setup()
    const [admin, writer] = [createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [...admitAs(admin.publicKeyHex, 'admin'), ...admitAs(writer.publicKeyHex, 'writer'), grant(account('acct:co'), 'owner')]).ok).toBe(true)
    expect(s.submit(admin, [grant(account('acct:ally'), 'admin')]).ok).toBe(true)
    expect(s.submit(admin, [grant(account('acct:ally'), 'owner')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(admin, [revokeGrant(account('acct:co'), 'owner')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // A writer holds no admit: it grants nothing
    expect(s.submit(writer, [grant(account('acct:ally'), 'reader')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // An unknown role is malformed
    expect(s.submit(s.owner, [grant(account('acct:ally'), 'nobody')])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
  })

  it('lets a courier carry a group\'s keys, and never write', () => {
    const s = setup()
    const [courier, writer] = [createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [...admitAs(courier.publicKeyHex, 'courier'), ...admitAs(writer.publicKeyHex, 'writer')]).ok).toBe(true)
    expect([s.can(courier, 'courier', KEYS), s.can(courier, 'read', KEYS), s.can(courier, 'write', 'topic:notes'), s.can(courier, 'write')]).toEqual([true, true, false, false])
    const epoch: AuthorityAssertion = { relation: 'group_epoch', group: G, epoch: 1, keyCommitment: 'c1', pseudonyms: [] }
    expect(s.submit(writer, [epoch])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(courier, [epoch]).ok).toBe(true)
    expect(s.regs().groups.get(G)?.currentEpoch).toBe(1)
  })

  it('gives anchor only to keys, accounts and named groups (AUTHORITY_ANCHOR_UNBOUNDED)', () => {
    const s = setup()
    expect(s.submit(s.owner, [grant(SIGNED_IN, 'admin')])).toMatchObject({ ok: false, code: 'AUTHORITY_ANCHOR_UNBOUNDED' })
    expect(s.submit(s.owner, [grant(ANYONE, 'owner')])).toMatchObject({ ok: false, code: 'AUTHORITY_ANCHOR_UNBOUNDED' })
    expect(s.submit(s.owner, [grant('org:github-org:acme', 'admin', 'domain:social')])).toMatchObject({ ok: false, code: 'AUTHORITY_ANCHOR_UNBOUNDED' })
    expect(s.submit(s.owner, [grant(account('acct:ally'), 'admin'), grant('grp:finality', 'admin')]).ok).toBe(true)
    // A role without anchor goes to anyone
    expect(s.submit(s.owner, [grant(ANYONE, 'courier')]).ok).toBe(true)
  })

  it('refuses a read-only grant below a cut in a public domain (AUTHORITY_READ_NOT_PRIVATE); a key group is private by nature', () => {
    const s = setup()
    const reader = createLogIdentity()
    expect(s.submit(s.owner, [
      ...admitAs(reader.publicKeyHex, 'reader'),
      { relation: 'target_policy', target: 'domain:social', inherit: false },
      { relation: 'target_policy', target: KEYS, inherit: false },
    ]).ok).toBe(true)
    expect(s.submit(s.owner, [grant(account('acct:ally'), 'reader', 'domain:social')])).toMatchObject({ ok: false, code: 'AUTHORITY_READ_NOT_PRIVATE' })
    // In a public domain the cut limits everything but read: the page's readers still read there
    expect([s.can(reader, 'read', 'domain:social'), s.can(reader, 'read', KEYS)]).toEqual([true, false])
    // A role with more than read is what a public cut is for; below a key group's cut, read is limited
    expect(s.submit(s.owner, [grant(account('acct:ally'), 'writer', 'domain:social')]).ok).toBe(true)
    expect(s.submit(s.owner, [grant(account('acct:ally'), 'reader', KEYS)]).ok).toBe(true)
  })

  it('seals grants on a target: nothing granted there changes after, and only a holder of seal and every frozen capability seals', () => {
    const s = setup()
    const admin = createLogIdentity()
    expect(s.submit(s.owner, [...admitAs(admin.publicKeyHex, 'admin'), grant(account('acct:ally'), 'reader', KEYS)]).ok).toBe(true)
    const seal: AuthorityAssertion = { relation: 'seal', action: 'grants', resource: KEYS }
    expect(s.submit(admin, [seal])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [{ relation: 'seal', action: 'grants', resource: 'keys:nope' }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(s.owner, [seal]).ok).toBe(true)
    expect(s.regs().isSealed('grants', KEYS)).toBe(true)
    expect(s.submit(s.owner, [grant(account('acct:other'), 'reader', KEYS)])).toMatchObject({ ok: false, code: 'AUTHORITY_SEALED' })
    expect(s.submit(s.owner, [revokeGrant(account('acct:ally'), 'reader', KEYS)])).toMatchObject({ ok: false, code: 'AUTHORITY_SEALED' })
    // Other targets stay open
    expect(s.submit(s.owner, [grant(account('acct:other'), 'reader')]).ok).toBe(true)
    expectReplayAgrees(s)
  })

  it('binds an authority rule set by its inline source: a malformed set is refused, and so is one under which no one governs', () => {
    const s = setup()
    const [admin, writer] = [createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [...admitAs(admin.publicKeyHex, 'admin'), ...admitAs(writer.publicKeyHex, 'writer')]).ok).toBe(true)
    const rules = (source: string): AuthorityAssertion => ({ relation: 'authority_rules', rules: programRef(new TextEncoder().encode(source)), source })
    // Writers of the page also courier the default key group
    const derivesMore = `${STANDARD_AUTHORITY_RULES}
      subject_cap(S, "courier", "keys:default", U) :- subject_cap(S, "write", "${PAGE}", U).`
    // Every role holds read at most: no one would govern
    const readOnly = `
      relation grant(Subject, Role, Target, Until) base;
      relation role_cap(Role, Cap) base;
      relation group_member(Group, Member, Until) base;
      relation subject_cap(Subject, Cap, Target, Until) derived ingress;
      relation group_closure(Member, Group, Until) derived ingress;
      subject_cap(Subject, "read", Target, Until) :- grant(Subject, Role, Target, Until), role_cap(Role, "read").
      group_closure(Member, Group, Until) :- group_member(Group, Member, Until).`
    expect(s.submit(admin, [rules(derivesMore)])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [{ relation: 'authority_rules', rules: programRef(new TextEncoder().encode(derivesMore)) }])).toMatchObject({ ok: false, code: 'PROGRAM_BODY_NOT_INLINE' })
    expect(s.submit(s.owner, [rules('this is not datalog')])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(s.owner, [rules(readOnly)])).toMatchObject({ ok: false, code: 'AUTHORITY_UNGOVERNABLE' })
    expect(s.can(writer, 'courier', 'keys:default')).toBe(false)
    expect(s.submit(s.owner, [rules(derivesMore)]).ok).toBe(true)
    // In force from the next authority time
    expect(s.submit(s.owner, [grant(account('acct:ally'), 'reader')], 2_000).ok).toBe(true)
    expect(s.can(writer, 'courier', 'keys:default')).toBe(true)
    expectReplayAgrees(s)
  })
  it('a rule set bound together with a grant in one fact: the grant holds, on the live registers and on a replay', () => {
    const s = setup({ grants: [] })
    const writer = createLogIdentity()
    // The rule set's governability probe runs before the grant applies: it must not leave the
    // registers' cached state as they stood then
    expect(s.submit(s.owner, [
      { relation: 'authority_rules', rules: STANDARD_AUTHORITY_RULES_REF },
      ...admitAs(writer.publicKeyHex, 'writer'),
    ]).ok).toBe(true)
    expect([s.member(writer), s.can(writer, 'write')]).toEqual([true, true])
    const replayed = replayAuthority(s.genesis, s.history)
    expect(capable(s.genesis, replayed.registers, writer.publicKeyHex, 'write')).toBe(true)
    expectReplayAgrees(s)
  })
})

describe('evaluation work', () => {
  it('admits one member with the same derivation work and lookups at 1,000 and 10,000 members', () => {
    const owner = createLogIdentity()
    const newcomer = createLogIdentity()
    const measure = (n: number) => {
      // A page of its own (the engine is kept per page), with n writers already in it
      const logId = n.toString(16).padStart(64, 'e')
      const genesis: AuthorityGenesis = {
        logId, creatorPublicKeyHex: owner.publicKeyHex, signers: genesisSigners(owner.publicKeyHex), creatorAccountId: 'acct:owner',
        authorityRules: STANDARD_AUTHORITY_RULES_REF, roles: STANDARD_ROLES_REF, grants: [], trustedIssuers: [], maxAttestationSkewMs: 300_000,
      }
      const regs = AuthorityRegisters.initial(genesis)
      for (let i = 0; i < n; i++) {
        const hex = (i + 1).toString(16).padStart(64, '0')
        const subject = deviceSubjectOf(hex)
        regs.devices.set(subject, hex)
        regs.grants.set(grantKey(subject, 'writer', PAGE), { subject, role: 'writer', target: PAGE })
      }
      const admitted = (regs: AuthorityRegisters, hex: string, at: number) =>
        applyAuthorityFact(genesis, regs, evaluationOf(genesis, regs), createAuthorityFact({ logId, author: owner, authorTimeMs: at, assertions: admitAs(hex, 'writer') }), at)
      // The registers were filled by hand: the first fact finds the writers' cohort new
      const first = admitted(regs, createLogIdentity().publicKeyHex, 999)
      if (!first.ok) throw new Error(`${first.code}: ${first.reason}`)
      evaluationOf(genesis, first.registers)
      resetAuthorityEvaluationCounters()
      resetAuthorityCounters()
      const res = admitted(first.registers, newcomer.publicKeyHex, 1_000)
      if (!res.ok) throw new Error(`${res.code}: ${res.reason}`)
      expect(capable(genesis, res.registers, newcomer.publicKeyHex, 'write')).toBe(true)
      return {
        evaluations: authorityEvaluationCounters.evaluations,
        lookups: authorityCounters.lookups,
        fuel: res.evaluation.totalFuel,
        baseTuples: authorityEvaluationCounters.baseTuples,
      }
    }
    const [small, large] = [measure(1_000), measure(10_000)]
    // One more writer is one more member of a cohort: nothing is derived anew, and the checks'
    // lookups are the same for both pages, measured once and pinned
    expect(small).toMatchObject({ evaluations: 1, lookups: 6, fuel: 0 })
    expect(large).toMatchObject({ evaluations: 1, lookups: 6, fuel: 0 })
    // The engine gets the page's cohorts, roles and groups and none of its members: the owners' and the writers' grants and the standard roles' 23 capabilities
    expect([small.baseTuples, large.baseTuples]).toEqual([25, 25])
  })

  it('replayAuthority folds mixed admissions, grants, revocations, binds, and rejected ungovernable facts identically to step-by-step applyAuthorityFact in O(A) base tuples', () => {
    const owner = createLogIdentity()
    const logId = 'c'.repeat(64)
    const genesis: AuthorityGenesis = {
      logId,
      creatorPublicKeyHex: owner.publicKeyHex, signers: genesisSigners(owner.publicKeyHex),
      creatorAccountId: 'owner',
      authorityRules: STANDARD_AUTHORITY_RULES_REF,
      roles: STANDARD_ROLES_REF,
      grants: [],
      trustedIssuers: [],
      maxAttestationSkewMs: 300_000,
    }
    const members = Array.from({ length: 40 }, () => createLogIdentity())
    const facts: { readonly fact: ReturnType<typeof createAuthorityFact>; readonly timeMs: number }[] = []
    let t = 1_000
    for (let i = 0; i < members.length; i++) {
      const m = members[i]!
      facts.push({
        timeMs: ++t,
        fact: createAuthorityFact({
          logId, author: owner, authorTimeMs: t,
          assertions: admitAs(m.publicKeyHex, i % 2 === 0 ? 'writer' : 'reader'),
        }),
      })
    }
    // Non-Datalog facts (`display_name`) must cost 0 Datalog evaluations
    const nonDatalogStart = facts.length
    for (let i = 0; i < 15; i++) {
      facts.push({
        timeMs: ++t,
        fact: createAuthorityFact({
          logId, author: members[i]!, authorTimeMs: t,
          assertions: [{ relation: 'display_name', displayName: `Peer ${i}` }],
        }),
      })
    }
    // Revoke a grant + add group membership + attempt a rejected self-revoke of creator's owner grant (ungovernable)
    facts.push({
      timeMs: ++t,
      fact: createAuthorityFact({
        logId, author: owner, authorTimeMs: t,
        assertions: [
          { relation: 'revoke_grant', subject: deviceSubjectOf(members[0]!.publicKeyHex), role: 'writer', target: PAGE },
          { relation: 'group_member', group: 'grp:core', member: deviceSubjectOf(members[1]!.publicKeyHex) },
        ],
      }),
    })
    facts.push({
      timeMs: ++t,
      fact: createAuthorityFact({
        logId, author: owner, authorTimeMs: t,
        assertions: [{ relation: 'revoke_grant', subject: 'acct:owner', role: 'owner', target: PAGE }],
      }),
    })

    // Fold via replayAuthority (incremental AuthorityFoldSession)
    resetAuthorityEvaluationCounters()
    const fast = replayAuthority(genesis, facts)
    const fastEvals = authorityEvaluationCounters.evaluations
    const fastTuples = authorityEvaluationCounters.baseTuples

    // Oracle: step-by-step standalone applyAuthorityFact
    let oracleRegs = AuthorityRegisters.initial(genesis)
    let oracleEval = evaluationOf(genesis, oracleRegs)
    let oracleRejected = 0
    for (const { fact, timeMs } of facts) {
      const res = applyAuthorityFact(genesis, oracleRegs, oracleEval, fact, timeMs)
      if (!res.ok) { oracleRejected++; continue }
      oracleRegs = res.registers
      oracleEval = res.evaluation
    }

    expect(fast.rejected).toBe(1)
    expect(fast.rejected).toBe(oracleRejected)
    expect(fast.registers.toRecord()).toEqual(oracleRegs.toRecord())
    expect(fast.registers.displayNames.size).toBe(15)
    expect(fast.evaluation.query('subject_cap')).toEqual(oracleEval.query('subject_cap'))
    expect(fast.evaluation.query('group_closure')).toEqual(oracleEval.query('group_closure'))
    // 15 display_name facts triggered 0 Datalog evaluations; baseTuples stayed linear O(A) (<< O(A^2))
    expect(fastEvals).toBeLessThanOrEqual(nonDatalogStart + 3)
    expect(fastTuples).toBeLessThan(200)
  })
})

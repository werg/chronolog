import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { PAGE, signMLDSA65Sync, type SignerChange } from '@chronolog/authority'
import * as Decides from './authority-decides.js'
import type { AuthorityCheck } from './authority-sources.js'
import { readSources, settleSources } from './source-rules.js'
import { circleId } from './circles.js'
import { CHANGES, changedRules, domainRules, type ChangeKind } from './authority-changes.js'
import { lawId, signLawRefutation, type Law } from './laws.js'
import {
  acceptMessage, admitAs, admitKeyringAs, applyAuthorityEntry, AuthorityRegisters, createAuthorityEntry, deviceSubjectOf, evaluationOf, inviteIdOf, signInviteRedeem, signJoinAttestation,
  AUTHORITY_DOMAIN, type AuthorityAssertion,
} from './datalog-authority.js'
import { anchorBinding } from './domain-records.js'
import { ANSWER_MS, nextCall, VOTING_PERIODS } from './periods.js'
import { notaryPolicy } from './log-anchors.js'
import { RECOVERY_COMMITMENTS } from './log-recovery.js'
import { createGuardians, openRecoveryShare, rebuildRecoveryKeyring, sealRecoveryShare } from './recovery-shares.js'
import { recoveryOf } from './authority-standing.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { buildLogGenesis, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import type { ShownWithKeys } from './log-session-types.js'
import { programRef } from './program-bodies.js'
import { REDUCER_SANDBOX_PROFILE, STANDARD_USES } from './program-registry.js'
import { STANDARD_AUTHORITY_RULES_REF } from '@chronolog/authority'

const T0 = 1_000_000
const LEDGER = '/'
const KEYS = 'a'.repeat(64)
const [owner, second, writer, stranger, phone, issuer, inviteKey, guardian, passkey] =
  Array.from({ length: 9 }, () => createLogIdentity()) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
const pid = (who: LogPrincipalIdentity) => deviceSubjectOf(who.publicKeyHex)
const PROGRAM = programRef(utf8('export default {}'))
const OTHER = programRef(utf8('export default { other: true }'))
const program = (module: string) => ({ module, exportName: 'default', imports: {}, builtins: {}, initialState: null })
const hex = 'c'.repeat(64)
const sampleLaw: Law = { checker: hex, asks: ['a', 'b'], shell: null, of: 'whole' }
const sampleLawId = lawId(sampleLaw)

/** Takes any root and any seat: what is asked here is what comes of them. */
const believes: AuthorityCheck = {
  source: v => ({ name: 'home', record: { rule: v, steps: [], roots: [] } }), seated: () => true, rules: { readSources, settleSources }, decides: Decides,
  lawProof: () => ({ ok: true, output: null }),
  take: ({ of, root, rows }, record) => ({ record, takes: [], ended: false, given: { of, root, by: { throughMs: T0, authorityMs: T0, step: { number: 0, hash: hex }, weight: 1 },
    rows: rows.map(({ path }) => (path[0] === 'seats' ? { path, found: 'record' as const, value: new Uint8Array(64), taken: null } : { path, found: 'value' as const, value: 0xffff_ffff, taken: null })) } }),
}
const goesBy: AuthorityAssertion = { relation: 'source', name: 'home', rule: { of: [hex, 'authority'] } }
const gives = (role: string) => (log: Log) => log.act(owner, [{ relation: 'grant', subject: 'from:home/staff', role, target: PAGE }])
const seat: ShownWithKeys = { rows: [{ of: 'home', root: new Uint8Array(32), word: null, rows: [{ path: ['seats', 1], taker: null }, { path: ['audience', 'staff', 'cohorts', '4'], taker: null }], proof: new Uint8Array() }], keys: [] }

/** A log with a ledger and a page: two people decide about the rules, and somebody writes. */
class Log {
  readonly genesis = buildLogGenesis({
    creator: owner, creatorAccountId: 'ann', createdAtMs: T0, trustedIssuers: [issuer.publicKeyHex],
    settings: { list: { readers: 'public' } },
    signers: { proofs: { [passkey.id]: 'passkey' } },
  }).genesis
  readonly rules = authorityGenesisOf(this.genesis)
  regs = AuthorityRegisters.initial(this.rules)
  time = T0

  constructor() {
    this.act(owner, [{ relation: 'bind', topics: ['ledger'], ...program(PROGRAM) }])
    this.act(owner, [...admitAs(second.publicKeyHex, null, 'ben'), { relation: 'grant', subject: 'acct:ben', role: 'owner', target: PAGE }])
    this.act(owner, admitAs(writer.publicKeyHex, 'writer'))
  }

  /** Applies a fact, which has to be accepted. */
  act(by: LogPrincipalIdentity, assertions: readonly AuthorityAssertion[], after = 1, shown?: ShownWithKeys): this {
    this.time += after
    const fact = createAuthorityEntry({ logId: this.genesis.logId, author: by, authorTimeMs: this.time, assertions, ...(shown === undefined ? {} : { shown }) })
    const result = applyAuthorityEntry(this.rules, this.regs, evaluationOf(this.rules, this.regs), fact.said, this.time, undefined, believes)
    if (!result.ok) throw new Error(`${assertions.map(a => a.relation).join()}: ${result.code}: ${result.reason}`)
    this.regs = result.registers
    return this
  }

  /** For what takes evidence from another log: the registers as the fold leaves them. */
  as(change: (regs: AuthorityRegisters) => void): this {
    this.regs = this.regs.clone()
    change(this.regs)
    return this
  }

  attest(device: LogPrincipalIdentity, accountId: string) {
    const claim = { issuedAtMs: this.time, expiresAtMs: this.time + 60_000 }
    return { issuerHex: issuer.publicKeyHex, ...claim, signatureHex: signJoinAttestation(issuer.signingSeed, { logId: this.genesis.logId, deviceHex: device.publicKeyHex, accountId, ...claim }) }
  }
}

/** What happens beforehand, and then the act itself, with who did it. */
type Act = (log: Log) => LogPrincipalIdentity | Promise<LogPrincipalIdentity>
const by = (who: LogPrincipalIdentity, ...assertions: AuthorityAssertion[]): Act => log => { log.act(who, assertions); return who }
const after = (before: (log: Log) => unknown, act: Act): { readonly before: (log: Log) => unknown; readonly act: Act } => ({ before, act })
type Case = Act | { readonly before: (log: Log) => unknown; readonly act: Act }

const invite = (role: string): AuthorityAssertion => ({ relation: 'invite', publicKeyHex: inviteKey.publicKeyHex, role, maxUses: 1, expiresAtMs: T0 + 100_000 })
const redeem: Act = log => {
  const inviteId = inviteIdOf(inviteKey.publicKeyHex)
  log.act(stranger, [{ relation: 'redeem', inviteId, signatureHex: signInviteRedeem(inviteKey.signingSeed, { logId: log.genesis.logId, inviteId, deviceHex: stranger.publicKeyHex }) }])
  return stranger
}
const asksToJoin = (log: Log) => log.act(owner, [{ relation: 'admission_mode', mode: 'approval' }])
  .act(stranger, [{ relation: 'join', accountId: 'carol', ...log.attest(stranger, 'carol') }])
const asks = (...changes: SignerChange[]): AuthorityAssertion => ({ relation: 'signers_ask', changes, step: { number: 0, hash: '0'.repeat(64) } })
const agrees: Act = log => by(passkey, { relation: 'signers_say', ask: [...log.regs.signersAsks.keys()][0]!, word: { yes: true }, step: { number: 0, hash: '0'.repeat(64) } })(log)
const byQuorum = (log: Log) => log.act(owner, [{ relation: 'quorum', quorum: { gated: ['govern'], need: 2, approvers: 'holders:govern' } }])
const proposal = { relation: 'propose' as const, nonce: 'a'.repeat(32), expiresAtMs: T0 + 100_000, assertions: [{ relation: 'default_role' as const, role: 'reader' }] }
const releases: AuthorityAssertion = { relation: 'release', branch: 'main', treeRoot: `cas:sha256-${hex}`, entry: 'index.html', files: { 'index.html': { hash: hex, size: 1, type: 'text/html' } } }

async function withGuardian(log: Log): Promise<Log> {
  const config = await createGuardians({ logId: log.genesis.logId, threshold: 1, delayMs: 0, guardians: [{ publicKeyHex: guardian.publicKeyHex, wrapPublicKey: guardian.wrapPublicKey, label: 'g' }] })
  return log.act(owner, [{ relation: 'guardians', guardians: config }])
}
const asksBack = async (log: Log) => (log.regs.guardians === null ? await withGuardian(log) : log).act(phone, [{
  relation: 'recovery_request', commitments: Array.from({ length: RECOVERY_COMMITMENTS }, () => '11'.repeat(32)), wrapKeyHex: bytesToHex(phone.wrapPublicKey), label: 'new', attestation: log.attest(phone, 'ann'),
}])
const share: Act = async log => {
  const g = log.regs.guardians!
  const mine = g.guardians[0]!
  const at = { logId: log.genesis.logId, keyringHex: g.keyringHex, shareIndex: mine.shareIndex }
  const opened = await openRecoveryShare({ ...at, sealed: mine.sealedShare, recipient: guardian })
  const sealedShare = await sealRecoveryShare({ ...at, share: opened, recipientHex: phone.publicKeyHex, recipientWrapPublicKey: phone.wrapPublicKey })
  log.act(guardian, [{ relation: 'recovery_share', principalHex: phone.id, sealedShare }])
  return guardian
}

/** For every relation, and each part of the settings, what waits and what holds at once. One without a case does not compile. */
const CASES: { readonly [K in ChangeKind]: { readonly waits?: Case; readonly atOnce?: Case } } = {
  bind: { waits: by(owner, { relation: 'bind', topics: ['points'], ...program(PROGRAM) }) },
  rebind: { waits: log => by(owner, { relation: 'rebind', topics: ['ledger'], ...program(PROGRAM), config: { fee: 1 }, from: { programHash: log.regs.bindings.get('ledger')!.programHash, revision: 0 } })(log) },
  registry_entry: {
    waits: by(owner, { relation: 'registry_entry', registry: 'interpreter', name: 'quickjs', ref: OTHER, profile: REDUCER_SANDBOX_PROFILE }),
    atOnce: by(owner, { relation: 'registry_entry', registry: 'interpreter', name: 'other-js', ref: OTHER, profile: REDUCER_SANDBOX_PROFILE }),
  },
  'settings.allows': {
    waits: after(log => log.act(owner, [{ relation: 'registry_entry', registry: 'interpreter', name: 'other-js', ref: OTHER, profile: REDUCER_SANDBOX_PROFILE }]),
      by(owner, { relation: 'settings', topic: LEDGER, allows: [...STANDARD_USES, 'other-js'].sort() })),
  },
  'settings.order': { waits: by(owner, { relation: 'settings', topic: LEDGER, order: { verifier: 'anchor-quorum', policy: notaryPolicy(owner.publicKeyHex) } }) },
  'settings.readers': { waits: by(owner, { relation: 'settings', topic: LEDGER, authorTime: 'sealed' }) },
  approval: {
    waits: after(log => log.act(owner, admitKeyringAs(passkey.id, 'admin', 'approval', false)), by(owner, { relation: 'approval', approval: { origin: 'https://home.example', on: ['topic:ledger'] } })),
    atOnce: after(log => log.act(owner, admitKeyringAs(passkey.id, 'admin', 'approval', false)), by(owner, { relation: 'approval', approval: { origin: 'https://home.example', on: ['branch:main'] } })),
  },
  issuers: { waits: by(owner, { relation: 'issuers', issuers: [] }) },
  history_retention: { waits: by(owner, { relation: 'history_retention', retention: { keep: 'auto', minAgeMs: 86_400_000 } }) },
  authority_rules: { waits: by(owner, { relation: 'authority_rules', rules: STANDARD_AUTHORITY_RULES_REF }) },
  seal: { waits: by(owner, { relation: 'seal', action: 'bind', resource: 'ledger' }), atOnce: by(owner, { relation: 'seal', action: 'release', resource: 'main' }) },
  quorum: { waits: by(owner, { relation: 'quorum', quorum: { gated: ['govern'], need: 2, approvers: 'holders:govern' } }) },
  guardians: { waits: withGuardianBy() },
  role: {
    waits: after(log => log.act(owner, [{ relation: 'role', name: 'helper', label: 'Helper', caps: ['read'] }]).act(owner, [{ relation: 'grant', subject: pid(writer), role: 'helper', target: PAGE }]),
      by(owner, { relation: 'role', name: 'helper', label: 'Helper', caps: ['read', 'bind'] })),
    atOnce: by(owner, { relation: 'role', name: 'helper', label: 'Helper', caps: ['read', 'bind'] }),
  },
  capability: { atOnce: by(owner, { relation: 'capability', name: 'escrow.arbiter', label: 'Arbiter', defaultRoles: ['writer'] }) },
  grant: {
    waits: by(owner, { relation: 'grant', subject: pid(writer), role: 'owner', target: PAGE }),
    atOnce: by(owner, { relation: 'grant', subject: 'acct:carol', role: 'writer', target: PAGE }),
  },
  revoke_grant: {
    waits: by(owner, { relation: 'revoke_grant', subject: 'acct:ben', role: 'owner', target: PAGE }),
    atOnce: by(owner, { relation: 'revoke_grant', subject: pid(writer), role: 'writer', target: PAGE }),
  },
  group_member: {
    waits: after(log => log.act(owner, [{ relation: 'grant', subject: 'grp:board', role: 'owner', target: PAGE }]), by(owner, { relation: 'group_member', group: 'grp:board', member: 'acct:carol' })),
    atOnce: by(owner, { relation: 'group_member', group: 'grp:choir', member: 'acct:carol' }),
  },
  target_policy: {
    waits: by(owner, { relation: 'target_policy', target: 'topic:ledger', inherit: false }),
    atOnce: by(owner, { relation: 'target_policy', target: 'topic:list', inherit: false }),
  },
  source: { waits: after(gives('owner'), by(owner, goesBy)), atOnce: after(gives('writer'), by(owner, goesBy)) },
  seated: {
    atOnce: after(log => gives('owner')(log.act(owner, [goesBy])), log => {
      log.act(stranger, [{ relation: 'seated', source: 'home', audience: 'staff', people: [{ deviceHex: stranger.id, seat: 1, cohort: 4, until: 0xffff_ffff, slots: new Uint8Array(1) }] }], 1, seat)
      return stranger
    }),
  },
  invite: { waits: by(owner, invite('owner')), atOnce: by(owner, invite('writer')) },
  approve_join: {
    waits: after(asksToJoin, by(owner, { relation: 'approve_join', principalHex: stranger.id, role: 'owner' })),
    atOnce: after(asksToJoin, by(owner, { relation: 'approve_join', principalHex: stranger.id, role: 'reader' })),
  },
  ban: {
    waits: by(owner, { relation: 'ban', subject: 'acct:ben', banned: true }),
    atOnce: by(owner, { relation: 'ban', subject: pid(writer), banned: true }),
  },
  revoke_device: {
    waits: by(owner, { relation: 'revoke_device', principalHex: second.id }),
    atOnce: by(second, { relation: 'revoke_device', principalHex: second.id }),
  },
  remove_person: {
    waits: by(owner, { relation: 'remove_person', accountId: 'ben' }),
    atOnce: after(log => log.act(stranger, [{ relation: 'join', accountId: 'carol', ...log.attest(stranger, 'carol') }]).act(owner, [{ relation: 'grant', subject: 'acct:carol', role: 'writer', target: PAGE }]),
      by(owner, { relation: 'remove_person', accountId: 'carol' })),
  },
  circle: { atOnce: by(second, { relation: 'circle', circle: circleId(second.id, 'a'.repeat(32)), keepers: [second.id], members: [], gone: [] }) },
  seat_secret: { atOnce: by(second, { relation: 'seat_secret', changingHex: hex, lastingHex: hex }) },
  new_seat: { atOnce: by(owner, { relation: 'new_seat', person: 'acct:ben' }) },
  refresh: { atOnce: after(log => { log.act(owner, [{ relation: 'grant', subject: 'acct:ben', role: 'writer', target: 'topic:list', untilMs: log.time + 10 }]); log.time += 20 }, by(owner, { relation: 'refresh', people: ['acct:ben'] })) },
  audience: { atOnce: by(owner, { relation: 'audience', name: 'editors', question: { caps: ['write'], target: PAGE } }) },
  signers_ask: { atOnce: by(owner, asks({ admit: second.id, lists: { closings: 1 } })) },
  signers_say: { atOnce: after(log => log.act(owner, [asks({ by: [], waitMs: 30 * 86_400_000 })]), agrees) },
  carry_out: { atOnce: after(log => log.act(owner, [{ relation: 'quorum', quorum: { gated: ['govern'], need: 2, approvers: 'holders:govern' } }]).act(owner, [proposal]), log => by(second, { relation: 'voice', proposalId: [...log.regs.proposals.keys()][0]!, says: 'yes' })(log)) },
  outcome: { atOnce: after(byQuorum, by(owner, proposal)) },
  revoke_keyring: {
    waits: after(keyringOf(second), by(owner, { relation: 'revoke_keyring', principalHex: phone.id, keeps: [] })),
    atOnce: after(keyringOf(second), by(second, { relation: 'revoke_keyring', principalHex: phone.id, keeps: [] })),
  },
  recover: {
    atOnce: after(async log => { await asksBack(log); await share(log) }, async log => {
      const keyring = await rebuildRecoveryKeyring({ logId: log.genesis.logId, recovery: recoveryOf(log.regs, phone.id)!, recipient: phone })
      log.act(keyring, [{ relation: 'recover', principalHex: phone.id }])
      return keyring
    }),
  },
  present: {
    atOnce: after(log => {
      const verifier = anchorBinding({ signers: { keys: [owner.id], present: { oneLiarIn: 10 } } })
      log.as(regs => regs.domainFinality.set(AUTHORITY_DOMAIN, [{ ...regs.domainFinality.get(AUTHORITY_DOMAIN)![0]!, verifier }]))
      log.time = nextCall(VOTING_PERIODS, log.time).callMs + ANSWER_MS
    }, log => by(owner, { relation: 'present', from: nextCall(VOTING_PERIODS, log.time).from, there: new Uint8Array(), numbers: new Uint8Array() })(log)),
  },
  stands: {
    atOnce: after(log => {
      const verifier = anchorBinding({ signers: { keys: [owner.id], present: { oneLiarIn: 10 } } })
      log.as(regs => regs.domainFinality.set(AUTHORITY_DOMAIN, [{ ...regs.domainFinality.get(AUTHORITY_DOMAIN)![0]!, verifier }]))
    }, log => by(owner, { relation: 'stands', from: nextCall(VOTING_PERIODS, log.time).from, number: 'ab'.repeat(32) })(log)),
  },
  redeem: { atOnce: after(log => log.act(owner, [invite('writer')]), redeem) },
  propose: { atOnce: after(byQuorum, by(owner, proposal)) },
  voice: { atOnce: after(log => byQuorum(log).act(owner, [proposal]), log => by(second, { relation: 'voice', proposalId: [...log.regs.proposals.keys()][0]!, says: 'yes' })(log)) },
  withdraw_proposal: { atOnce: after(log => byQuorum(log).act(owner, [proposal]), log => by(owner, { relation: 'withdraw_proposal', proposalId: [...log.regs.proposals.keys()][0]! })(log)) },
  admit: { atOnce: by(owner, { relation: 'admit', principalHex: stranger.id, accountId: 'carol' }) },
  responsible: { atOnce: by(owner, { relation: 'responsible', job: 'job-7', person: 'ben' }) },
  accept: { atOnce: log => by(owner, { relation: 'accept', job: 'job-7', keyHex: stranger.publicKeyHex, signatureHex: bytesToHex(signMLDSA65Sync(stranger.signingSeed, acceptMessage(log.genesis.logId, 'job-7', log.regs.accounts.get(owner.id)!, stranger.publicKeyHex))) })(log) },
  join: { atOnce: log => { log.act(stranger, [{ relation: 'join', accountId: 'ben', ...log.attest(stranger, 'ben') }]); return stranger } },
  open_join: { atOnce: after(log => log.act(owner, [{ relation: 'grant', subject: '@anyone', role: 'reader', target: PAGE }]), by(stranger, { relation: 'open_join' })) },
  revoke_invite: { atOnce: after(log => log.act(owner, [invite('owner')]), by(owner, { relation: 'revoke_invite', inviteId: inviteIdOf(inviteKey.publicKeyHex) })) },
  decline_join: { atOnce: after(asksToJoin, by(owner, { relation: 'decline_join', principalHex: stranger.id })) },
  admission_mode: { atOnce: by(owner, { relation: 'admission_mode', mode: 'approval' }) },
  approval_scope: { atOnce: by(owner, { relation: 'approval_scope', scope: 'every' }) },
  default_role: { atOnce: by(owner, { relation: 'default_role', role: 'owner' }) },
  'settings.limits': {
    waits: by(owner, { relation: 'settings', topic: LEDGER, limits: { fuel: 1000 } }),
    atOnce: by(owner, { relation: 'settings', topic: LEDGER, limits: { guests: { perKey: 1 } } }),
  },
  hosts: { atOnce: by(owner, { relation: 'hosts', hosts: [{ address: 'https://one.test/log', keeps: 'all', key: second.id }] }) },
  recovery_request: { atOnce: after(withGuardian, async log => { await asksBack(log); return phone }) },
  recovery_number: { atOnce: after(asksBack, by(guardian, { relation: 'recovery_number', deviceHex: phone.id, guardianHex: guardian.id, valueHex: hex })) },
  recovery_share: { atOnce: after(asksBack, share) },
  cancel_recovery: { atOnce: after(asksBack, by(owner, { relation: 'cancel_recovery', principalHex: phone.id })) },
  withdraw: {},
  hide: { atOnce: log => { log.as(regs => regs.hidden.set(`${LEDGER}:${hex}`, 1)); return owner } },
  release: { atOnce: by(owner, releases) },
  unrelease: { atOnce: after(log => log.act(owner, [releases]), by(owner, { relation: 'unrelease', branch: 'main' })) },
  route: { atOnce: by(owner, { relation: 'route', key: 'default', branch: 'main' }) },
  branch_policy: { atOnce: by(owner, { relation: 'branch_policy', branch: 'main', policy: { read: { mode: 'members' } } }) },
  display_name: { atOnce: by(writer, { relation: 'display_name', displayName: 'Wren' }) },
  wrap_key: { atOnce: by(writer, { relation: 'wrap_key', wrapKeyHex: bytesToHex(writer.wrapPublicKey) }) },
  member_wrap_key: { atOnce: by(owner, { relation: 'member_wrap_key', principalHex: writer.id, wrapKeyHex: bytesToHex(writer.wrapPublicKey) }) },
  group_epoch: { atOnce: by(owner, { relation: 'group_epoch', group: KEYS, epoch: hex, pseudonyms: [] }) },
  group_pseudonyms: { atOnce: after(log => log.act(owner, [{ relation: 'group_epoch', group: KEYS, epoch: hex, pseudonyms: [] }]), by(owner, { relation: 'group_pseudonyms', group: KEYS, epoch: hex, pseudonyms: [hex] })) },
  law_policy: { waits: by(owner, { relation: 'law_policy', policy: { liars: 0, checkers: [owner.publicKeyHex] } }) },
  law_commit: {
    atOnce: after(log => log.act(owner, [{ relation: 'law_policy', policy: { liars: 0, checkers: [owner.publicKeyHex] } }]),
      by(owner, { relation: 'law_commit', program: hex, law: hex, commitment: hex })),
  },
  law_show: { atOnce: by(owner, { relation: 'law_show', program: hex, law: sampleLawId, lawSpec: sampleLaw, by: 'proof', from: hex }) },
  law_convict: {
    atOnce: after(
      log => log.act(owner, [
        { relation: 'law_policy', policy: { liars: 0, checkers: [owner.publicKeyHex] } },
        { relation: 'law_show', program: hex, law: sampleLawId, lawSpec: sampleLaw, by: 'proof', from: hex },
      ]),
      log => {
        const refuted = signLawRefutation(log.genesis.logId, [owner], { law: sampleLawId, program: hex, proof: hex, reason: 'false' })
        return by(owner, { relation: 'law_convict', program: hex, law: sampleLawId, proof: hex, reason: 'false', refuters: refuted.refuters, signatures: refuted.signatures })(log)
      },
    ),
  },
}
function keyringOf(who: LogPrincipalIdentity) { return (log: Log) => log.act(who, [{ relation: 'admit', principalHex: phone.id, keyringScope: 'recovery' }]) }
function withGuardianBy(): Act { return async log => { await withGuardian(log); return owner } }

async function changedBy(c: Case): Promise<{ readonly changed: readonly string[]; readonly did: boolean }> {
  const log = new Log()
  if (typeof c !== 'function') await c.before(log)
  const was = log.regs
  const who = await (typeof c === 'function' ? c : c.act)(log)
  return { changed: changedRules(was, log.regs, LEDGER, who.id), did: was !== log.regs }
}

describe('what waits in a domain with a waiting time', () => {
  for (const relation of Object.keys(CHANGES) as ChangeKind[]) {
    it(relation, async () => {
      const row = CHANGES[relation]
      const { waits, atOnce } = CASES[relation]
      // Each answer the row gives has its case, and no other
      expect([waits !== undefined, atOnce !== undefined]).toEqual(['waits' in row || 'waitsIf' in row, 'waitsIf' in row || 'atOnce' in row || 'carriesOut' in row])
      if (waits !== undefined) {
        const { changed } = await changedBy(waits)
        expect(changed).not.toEqual([])
      }
      if (atOnce !== undefined) expect(await changedBy(atOnce)).toEqual({ changed: [], did: true })
    })
  }

  it("a governor's stolen key is stopped at once by the quorum, and the place of its account stays", async () => {
    for (const stop of [{ relation: 'ban', subject: 'acct:ben', banned: true }, { relation: 'revoke_device', principalHex: second.id }] as const) {
      const log = new Log()
      const was = log.regs
      log.act(owner, [stop])
      expect(changedRules(was, log.regs, LEDGER, owner.id)).toEqual([stop.relation === 'ban' ? 'silenced' : 'devices'])
      expect(changedRules(was, log.regs, LEDGER, owner.id, true)).toEqual([])
      expect(domainRules(log.regs, LEDGER).governors.map(g => g.subject)).toEqual(['acct:ann', 'acct:ben'])
      // The quorum gets no other rule past the waiting time
      await (CASES.rebind.waits as Act)(log)
      expect(changedRules(was, log.regs, LEDGER, owner.id, true)).toEqual(['programs'])
    }
  })

  it("a keyring of nobody's waits only where its scope has a say, and a reader's keyring never does", () => {
    const takesBack = (log: Log) => {
      const was = log.regs
      log.act(owner, [{ relation: 'revoke_keyring', principalHex: phone.id, keeps: [] }])
      return changedRules(was, log.regs, LEDGER, owner.id)
    }
    // The writer has no account, so a keyring of theirs is nobody's
    const nobodys = (role: string) => {
      const log = new Log().act(owner, [{ relation: 'grant', subject: 'keyring:recovery', role, target: PAGE }]).act(owner, [{ relation: 'grant', subject: pid(writer), role: 'owner', target: PAGE }])
      keyringOf(writer)(log)
      expect(log.regs.keyringOwners.get(phone.id)?.accountId).toBeUndefined()
      return log
    }
    expect([takesBack(nobodys('owner')), takesBack(nobodys('reader'))]).toEqual([['devices'], []])
    const carols = new Log().act(owner, [{ relation: 'role', name: 'host', label: 'Host', caps: ['admit', 'read', 'write'] }])
      .act(owner, [{ relation: 'admit', principalHex: stranger.id, accountId: 'carol' }, { relation: 'grant', subject: 'acct:carol', role: 'host', target: PAGE }])
    keyringOf(stranger)(carols)
    expect([carols.regs.keyringOwners.get(phone.id)?.accountId, takesBack(carols)]).toEqual(['carol', []])
  })

  /** Everybody signed in has `role` on the page; carol is in and named by nothing. */
  const everybody = (role: string): Log => {
    const log = new Log().act(owner, [{ relation: 'role', name: 'cook', label: 'Cook', caps: ['bind', 'read', 'write'] }]).act(owner, [{ relation: 'grant', subject: '@signed-in', role, target: PAGE }])
    return log.act(stranger, [{ relation: 'join', accountId: 'carol', ...log.attest(stranger, 'carol') }])
  }
  const harmless: { readonly [what: string]: { readonly before?: AuthorityAssertion; readonly act: AuthorityAssertion } } = {
    'a role that names somebody': { act: { relation: 'grant', subject: 'acct:carol', role: 'reader', target: PAGE } },
    'the last role taken from somebody': { before: { relation: 'grant', subject: 'acct:carol', role: 'reader', target: PAGE }, act: { relation: 'revoke_grant', subject: 'acct:carol', role: 'reader', target: PAGE } },
    'an invitation to read': { act: invite('reader') },
    'a role on a topic, which names nobody': { act: { relation: 'grant', subject: 'acct:carol', role: 'reader', target: 'topic:list' } },
    'a group, which names nobody': { before: { relation: 'grant', subject: 'grp:choir', role: 'reader', target: PAGE }, act: { relation: 'group_member', group: 'grp:choir', member: 'acct:carol' } },
    'a ban': { act: { relation: 'ban', subject: 'acct:carol', banned: true } },
    "somebody else's device": { act: { relation: 'revoke_device', principalHex: stranger.id } },
  }
  const changes = (log: Log, { before, act }: { readonly before?: AuthorityAssertion; readonly act: AuthorityAssertion }) => {
    if (before !== undefined) log.act(owner, [before])
    const was = log.regs
    log.act(owner, [act])
    return changedRules(was, log.regs, LEDGER, owner.id)
  }
  it('where everybody signed in may change the rules, whatever names somebody or no longer does waits; where they only write, nothing of it does', () => {
    expect(Object.fromEntries(Object.entries(harmless).map(([what, h]) => [what, [changes(everybody('cook'), h), changes(everybody('writer'), h)]]))).toEqual({
      'a role that names somebody': [['governors'], []],
      'the last role taken from somebody': [['governors'], []],
      'an invitation to read': [['invitations'], []],
      'a role on a topic, which names nobody': [[], []],
      'a group, which names nobody': [[], []],
      'a ban': [['silenced'], []],
      "somebody else's device": [['devices'], []],
    })
  })

  it('an accepted invitation carries out what waited: the account has the say of its role, on all its devices, and no other', () => {
    for (const role of ['reader', 'owner']) {
      const log = everybody('cook').act(owner, [invite(role)])
      const inviteId = inviteIdOf(inviteKey.publicKeyHex)
      expect(domainRules(log.regs, LEDGER).governors.find(g => g.subject === '@signed-in')?.except).toEqual(['acct:ann', 'acct:ben'])
      log.act(phone, [{ relation: 'join', accountId: 'dave', ...log.attest(phone, 'dave') },
        { relation: 'redeem', inviteId, signatureHex: signInviteRedeem(inviteKey.signingSeed, { logId: log.genesis.logId, inviteId, deviceHex: phone.publicKeyHex }) }])
      const { governors } = domainRules(log.regs, LEDGER)
      expect(governors.find(g => g.subject === '@signed-in')?.except).toEqual(['acct:ann', 'acct:ben', 'acct:dave'])
      expect(governors.some(g => g.subject === 'acct:dave')).toBe(role === 'owner')
    }
  })

  it('a log whose rows the programs of the domain get waits, and one for another domain does not', () => {
    const log = new Log(), of = (domain: string): AuthorityAssertion => ({ relation: 'source', name: 'bank', domain, rule: { of: [hex, 'app'] } })
    const changed = (a: AuthorityAssertion) => { const before = log.regs; log.act(owner, [a]); return changedRules(before, log.regs, LEDGER, owner.id) }
    expect([changed(of(LEDGER)), changed(of('list')), changed({ ...of(LEDGER), rule: null } as AuthorityAssertion)]).toEqual([['goesBy'], [], ['goesBy']])
    expect(() => log.act(owner, [of('list')])).toThrow('AUTHORITY_SOURCE')
    expect(() => log.act(owner, [of('nowhere')])).toThrow('AUTHORITY_UNKNOWN_DOMAIN')
    expect(() => log.act(owner, [of(AUTHORITY_DOMAIN)])).toThrow('AUTHORITY_UNKNOWN_DOMAIN')
    expect(() => log.act(writer, [of(LEDGER)])).toThrow('AUTHORITY_UNAUTHORIZED')
  })

  it('stands in the document, row for row', () => {
    const doc = readFileSync(new URL('../../../docs/AUTHORITY_MODEL.md', import.meta.url), 'utf8')
    const section = doc.slice(doc.indexOf('### 2.9 '), doc.indexOf('### 2.10 '))
    const rows = Object.entries(CHANGES).map(([relation, row]) => {
      if ('waits' in row) return `| \`${relation}\` | waits | ${row.waits} |`
      if ('waitsIf' in row) return `| \`${relation}\` | waits if | ${row.waitsIf}; otherwise ${row.otherwise} |`
      if ('atOnce' in row) return `| \`${relation}\` | at once | ${row.atOnce} |`
      if ('carriesOut' in row) return `| \`${relation}\` | at once | carries out ${row.carriesOut} |`
      return `| \`${relation}\` | refused | ${row.refused} |`
    })
    expect(section.split('\n').filter(l => /^\| `/u.test(l))).toEqual(rows)
  })
})

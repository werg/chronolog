/** A log's authority without a log: facts one after the other, a minute apart, and what became of them. */
import { expect } from 'vitest'
import { agreesOf, PAGE, STANDARD_ROLES_REF, signMLDSA65Sync, type Enough, type Held, type Who } from '@chronolog/authority'
import { RIGHTS_REF } from '@chronolog/authority/rights'
import { bytesToHex, principalOf } from '@chronolog/canonical'
import { memberChanging, memberCommitment, memberLasting } from '@chronolog/crypto'
import { encodeKernelCbor, type LogEntry } from '@chronolog/kernel'
import * as Decides from './authority-decides.js'
import { RegisterRows, rowsOf } from './authority-rows.js'
import type { AuthorityCheck } from './authority-sources.js'
import { speaksFor } from './authority-voters.js'
import { AuthorityRegisters } from './authority-registers.js'
import { acceptMessage, signJoinAttestation } from './authority-credentials.js'
import { applyAuthorityEntry, createAuthorityEntry, replayAuthority } from './authority-fold.js'
import { authorityStateOf, type AuthorityState } from './authority-rights.js'
import { deviceSubjectOf } from './authority-values.js'
import type { AuthorityAssertion, AuthorityGenesis, KeyLimit } from './authority-statements.js'
import { genesisSigners } from './authority-signers.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { agree, type RuleParams } from './log-session-rules.js'
import type { ShownWithKeys } from './log-session-types.js'
import { shownCheck } from './shown-check.js'
import { QUICKJS_INTERPRETER_REF } from './program-registry.js'

export const MIN = 60_000, HOUR = 60 * MIN, START = 1_000_000 * MIN
export const LOG = 'd'.repeat(64)
export const grant = (subject: string, role: string, target: string = PAGE, untilMs?: number): AuthorityAssertion => ({ relation: 'grant', subject, role, target, ...(untilMs !== undefined ? { untilMs } : {}) })
export const revoke = (subject: string, role: string, target: string = PAGE): AuthorityAssertion => ({ relation: 'revoke_grant', subject, role, target })
export const member = (group: string, who: string, untilMs?: number): AuthorityAssertion => ({ relation: 'group_member', group, member: who, ...(untilMs !== undefined ? { untilMs } : {}) })
/** The secret of a person that stays when the other is made anew. */
export const STAYS = new Uint8Array(32).fill(99)
export const changing = (n: number): Uint8Array => memberChanging(new Uint8Array(32).fill(n))
/** What a join says, and a seat's first secret; `next` for every later one. */
export const secretOf = (n: number, stays = STAYS): AuthorityAssertion => ({ relation: 'seat_secret', changingHex: bytesToHex(changing(n)), lastingHex: bytesToHex(memberLasting(stays)) })
export const nextOf = (n: number): AuthorityAssertion => ({ relation: 'seat_secret', changingHex: bytesToHex(changing(n)), lastingHex: null })
export const commitmentTo = (n: number, stays = STAYS): string => bytesToHex(memberCommitment(changing(n), memberLasting(stays)))
export const pid = (who: LogPrincipalIdentity): string => deviceSubjectOf(who.publicKeyHex)
/** Let in to work for somebody, with what it may do. */
export const lend = (key: LogPrincipalIdentity, person: string, ...grants: [role: string, target?: string, untilMs?: number | undefined][]): AuthorityAssertion[] =>
  [{ relation: 'admit', principalHex: key.id, worksFor: person, page: 'choir.example' }, ...grants.map(([role, target, until]) => grant(pid(key), role, target, until))]
export const accept = (key: LogPrincipalIdentity, job: string, person: string): AuthorityAssertion =>
  ({ relation: 'accept', job, keyHex: key.publicKeyHex, signatureHex: bytesToHex(signMLDSA65Sync(key.signingSeed, acceptMessage(LOG, job, person, key.publicKeyHex))) })
export const responsible = (job: string, person?: string): AuthorityAssertion => ({ relation: 'responsible', job, ...(person !== undefined ? { person } : {}) })
export const only = (list: AuthorityAssertion): AuthorityAssertion[] => [list]
/** So many of these people have to agree before anybody uses `may` on the log: a rule at `/`. */
export const quorumRule = (need: number, { of = ['has:govern'], may = ['govern'], ...more }: { readonly of?: readonly Who[]; readonly may?: readonly Held[] } & Partial<Omit<Enough, 'of' | 'need'>> = {}): RuleParams =>
  ({ at: '/', may, ways: [agree({ of, need, ...more })] })
/** For whom a key speaks where several decide together who governs the log: its person, or itself. Null: for nobody, or nobody has to agree. */
export const speaksAs = (state: AuthorityState, keyOrId: string): string | null =>
  [...state.regs.rules.values()].filter(rule => rule.at === '/' && rule.may.includes('govern')).flatMap(rule => agreesOf(rule).flatMap(enough => speaksFor(state, rule, enough, principalOf(keyOrId), [], state.regs.timeMs) ?? []))[0] ?? null

/** All the code that a fold of the rules can ask for, as a service has it. */
export const wholeCheck: AuthorityCheck = { ...shownCheck(() => null), decides: Decides }

/** Rows that were kept up are those that would be made of everything. */
export function expectSameRows(genesis: AuthorityGenesis, regs: AuthorityRegisters): void {
  const all = (rows: RegisterRows) => ({
    who: new Map([...rows.who].map(([k, v]) => [k, v.text])), rules: new Map([...rows.rules].map(([k, v]) => [k, v.text])), topics: new Map([...rows.topics].map(([k, v]) => [k, v.text])),
    lists: new Map(rows.lists), held: new Map(rows.held),
  })
  const [kept, made] = [all(rowsOf(genesis, regs)), all(new RegisterRows(genesis, regs, regs.timeMs))]
  for (const table of ['who', 'rules', 'topics', 'lists', 'held'] as const) expect(kept[table], table).toEqual(made[table])
}

/** `check`: for a page that goes by another log. `service`: who counts the days of a change of who signs. */
export function page(overrides?: Partial<AuthorityGenesis>, check: AuthorityCheck = wholeCheck, service?: LogPrincipalIdentity) {
  const [issuer, owner] = [createLogIdentity(), createLogIdentity()]
  const genesis: AuthorityGenesis = {
    logId: LOG, creator: owner.id, signers: genesisSigners(owner.publicKeyHex, service?.publicKeyHex), creatorAccountId: 'owner', rights: RIGHTS_REF, roles: STANDARD_ROLES_REF, interpreter: QUICKJS_INTERPRETER_REF,
    grants: [], trustedIssuers: [issuer.publicKeyHex], maxAttestationSkewMs: 300_000, ...overrides,
  }
  let regs = AuthorityRegisters.initial(genesis)
  let now = START
  const history: { entry: LogEntry; timeMs: number }[] = []
  const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[], at = (now += MIN), shown?: ShownWithKeys) => {
    now = Math.max(now, at)
    const entry = createAuthorityEntry({ logId: LOG, author, authorTimeMs: at, assertions, ...(shown === undefined ? {} : { shown }) }).said
    const res = applyAuthorityEntry(genesis, regs, entry, at, check)
    if (res.ok) { regs = res.registers; history.push({ entry, timeMs: at }); expectSameRows(genesis, regs) }
    return res
  }
  const ok = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[], at?: number): number => {
    const res = submit(author, assertions, at)
    expect(res.ok ? '' : `${res.code}: ${res.reason}`).toBe('')
    return now
  }
  const join = (device: LogPrincipalIdentity, accountId: string, rest: AuthorityAssertion[] = [], groups?: readonly string[], limit?: KeyLimit, inviteId?: string) => {
    const at = now + MIN
    const body = { logId: LOG, deviceHex: device.publicKeyHex, accountId, issuedAtMs: at, expiresAtMs: at + HOUR, ...(groups !== undefined ? { groups } : {}), ...(limit !== undefined ? { limit } : {}), ...(inviteId !== undefined ? { inviteId } : {}) }
    return submit(device, [{ relation: 'join', accountId, issuerHex: issuer.publicKeyHex, issuedAtMs: at, expiresAtMs: at + HOUR, ...(groups !== undefined ? { groups } : {}), ...(limit !== undefined ? { limit } : {}), ...(inviteId !== undefined ? { inviteId } : {}), signatureHex: signJoinAttestation(issuer.signingSeed, body) }, ...rest])
  }
  const state = (r = regs) => authorityStateOf(genesis, r)
  const seat = (who: string) => regs.seats.get(who)
  /** Another course of the same page: from here, or with other registers. */
  const fork = (other = regs) => {
    let [mine, time] = [other, now]
    const facts = [...history]
    return {
      genesis, check, history: facts, regs: () => mine, now: () => time,
      submit: (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
        const entry = createAuthorityEntry({ logId: LOG, author, authorTimeMs: time += MIN, assertions }).said, res = applyAuthorityEntry(genesis, mine, entry, time, check)
        if (res.ok) { mine = res.registers; facts.push({ entry, timeMs: time }) }
        return res
      },
    }
  }
  return { genesis, owner, issuer, check, submit, ok, join, history, state, seat, fork, regs: () => regs, now: () => now }
}
export type Page = ReturnType<typeof page>

/** Replaying the facts, by the engine that is kept from one to the next, gives the same registers. */
export function expectReplay(p: Pick<Page, 'genesis' | 'history' | 'regs'> & Partial<Pick<Page, 'check'>>): void {
  const replayed = replayAuthority(p.genesis, p.history, p.check)
  expect(replayed.rejected).toBe(0)
  expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(p.regs().toRecord()))
}

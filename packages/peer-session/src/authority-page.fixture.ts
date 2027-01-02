/** A log's authority without a log: facts one after the other, a minute apart, and what became of them. */
import { expect } from 'vitest'
import {
  accountSubject, ACCOUNTS, agreesOf, PAGE, placeOfTarget, roleMay, STANDARD_WORDS, STANDARD_WORDS_REF, type Enough, type Held, type Place, type Power, type RowId, type Who,
} from '@chronolog/authority'
import { RIGHTS_REF } from '@chronolog/authority/rights'
import { bytesToHex, principalOf } from '@chronolog/canonical'
import { memberChanging, memberCommitment, memberLasting } from '@chronolog/crypto'
import { encodeKernelCbor, type LogEntry } from '@chronolog/kernel'
import * as Decides from './authority-decides.js'
import { RegisterRows, rowsOf } from './authority-rows.js'
import type { AuthorityCheck } from './authority-sources.js'
import { speaksFor } from './authority-voters.js'
import { AuthorityRegisters } from './authority-registers.js'
import { agentKeyOf, signJoinAttestation } from './authority-credentials.js'
import { applyAuthorityEntry, createAuthorityEntry, replayAuthority } from './authority-fold.js'
import { authorityStateOf, capsOf, type AuthorityState } from './authority-rights.js'
import { deviceSubjectOf, SIGN_INS } from './authority-values.js'
import type { AgentSignIn, AuthorityAssertion, AuthorityGenesis } from './authority-statements.js'
import { genesisSigners } from './authority-signers.js'
import type { LogApplicationSession } from './log-application.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { agree, type RuleParams } from './log-session-rules.js'
import type { ShownWithKeys } from './log-session-types.js'
import { shownCheck } from './shown-check.js'
import { QUICKJS_INTERPRETER_REF } from './program-registry.js'

export const MIN = 60_000, HOUR = 60 * MIN, START = 1_000_000 * MIN
export const LOG = 'd'.repeat(64)
/** An id that no row has. */
export const NO_ROW: RowId = 'f'.repeat(64)

// What somebody is given goes by a role here and by a target (`page`, `topic:chat`, `keys:default`), as tests say it

/** The place of a target. Everything below the page that is a topic is `*`. */
const placeFor = (target: string): Place => (target === 'topic:/' || target === 'topic:/*' ? '*' : placeOfTarget(target))
const roleAt = (who: Who, role: string, target: string): Power => ({ who, may: [roleMay(role)], at: placeFor(target) })
/** Give somebody a role. What they had stays: two of the same may stand side by side (`powerId` and `instead` put one in the place of another). */
export const grant = (subject: string, role: string, target: string = PAGE, until?: number): AuthorityAssertion => ({ relation: 'power', ...roleAt(subject, role, target), ...(until !== undefined ? { until } : {}) })
/** What a log begins with (`powers`), by role. */
export const openTo = (subject: string, role: string, target: string = PAGE): Power => roleAt(subject, role, target)
/** What ends all that `grant` gave somebody. Nobody knows the ids before, so a page puts them in as it is said, and where there are registers, `ending` does. */
export interface Taken { readonly relation: 'take'; readonly subject: string; readonly role: string; readonly target: string }
export const revoke = (subject: string, role: string, target: string = PAGE): Taken => ({ relation: 'take', subject, role, target })
/** The powers by which somebody has a role there by their name, or all there is where that is `owner`. */
const idsOf = (regs: Pick<AuthorityRegisters, 'powersOf'>, { subject, role, target }: Omit<Taken, 'relation'>): readonly RowId[] =>
  regs.powersOf(subject).filter(({ at, may }) => at === placeFor(target) && (may.includes(roleMay(role)) || (role === 'owner' && may.includes('*')))).map(({ id }) => id)
export function powerId(regs: Pick<AuthorityRegisters, 'powersOf'>, subject: string, role: string, target: string = PAGE): RowId {
  const [id, ...more] = idsOf(regs, { subject, role, target })
  if (id === undefined || more.length > 0) throw new Error(`${subject} has ${role} on ${target} by ${id === undefined ? 'no power' : 'several'}`)
  return id
}
/** The same as `revoke` in statements of a log. One that nobody has ends a row that isn't there, which is refused. */
export const ending = (regs: Pick<AuthorityRegisters, 'powersOf'>, subject: string, role: string, target: string = PAGE): AuthorityAssertion[] => {
  const ids = idsOf(regs, { subject, role, target })
  return (ids.length === 0 ? [NO_ROW] : ids).map(id => ({ relation: 'end', id }))
}
/** What somebody, or a set, was given at a place by their name. */
export const given = (regs: Pick<AuthorityRegisters, 'powersOf'>, who: Who, at: Place = '/'): readonly string[] => regs.powersOf(who).filter(power => power.at === at).flatMap(({ may }) => may).sort()
/** The words that somebody has by powers, sorted. `device` for oneself isn't among them: every confirmed key of a person has that by nobody's leave. */
export const powerWords = (state: AuthorityState, who: Who, target: string, at: number): readonly string[] => capsOf(state, who, target, at).filter(word => word !== 'device')
/** The id of an invitation: that of its row, which the log has by the key that signs for it. */
export function inviteOf(regs: Pick<AuthorityRegisters, 'invites'>, publicKeyHex: string): RowId {
  const found = [...regs.invites].find(([, invite]) => invite.publicKeyHex === publicKeyHex)
  if (found === undefined) throw new Error('there is no such invitation')
  return found[0]
}
/** The same for an open page: ends what somebody was given by their name with just these words, there. One that they don't have is refused. */
export async function endGiven(app: Pick<LogApplicationSession, 'powers' | 'end'>, { who, may, at }: Pick<Power, 'who' | 'may' | 'at'>): Promise<void> {
  const ids = app.powers({ who }).filter(power => power.from === undefined && power.at === at && String(power.may) === String(may)).map(({ id }) => id)
  for (const id of ids.length === 0 ? [NO_ROW] : ids) await app.end(id)
}
/** What whoever signs in has on an open page. */
export const givenToAccounts = (app: Pick<LogApplicationSession, 'powers'>): readonly string[] => app.powers({ who: ACCOUNTS, at: '/' }).flatMap(({ may }) => may)
/** What a page can be told: statements, and what takes back a role. */
export type Told = AuthorityAssertion | Taken
export const saying = (regs: Pick<AuthorityRegisters, 'powersOf'>, told: readonly Told[]): AuthorityAssertion[] => told.flatMap(a => (a.relation === 'take' ? ending(regs, a.subject, a.role, a.target) : [a]))

export const member = (group: string, who: string, until?: number): AuthorityAssertion => ({ relation: 'group_member', at: '/', group, member: who, ...(until !== undefined ? { until } : {}) })
/** Let a key in at `/`, as a device of an account if one is named, and give that account, or the key, a role on the page and others elsewhere. */
export function admitAs(key: string, role: string | null, accountId?: string, also: readonly { readonly role: string; readonly target: string }[] = []): AuthorityAssertion[] {
  const who = accountId !== undefined ? accountSubject(accountId) : deviceSubjectOf(key)
  return [{ relation: 'admit', key: principalOf(key), at: '/', ...(accountId !== undefined ? { as: { account: accountId } } : {}) }, ...(role !== null ? [grant(who, role)] : []), ...also.map(a => grant(who, a.role, a.target))]
}
/** The same for a keyring, which acts for no account. */
export const admitKeyringAs = (key: string, role: string | null, keyring: string, hostHeld?: false): AuthorityAssertion[] =>
  [{ relation: 'admit', key: principalOf(key), at: '/', as: { keyring, ...(hostHeld === false ? { hostHeld } : {}) } }, ...(role !== null ? [grant(deviceSubjectOf(key), role)] : [])]

/** The secret of a person that stays when the other is made anew. */
export const STAYS = new Uint8Array(32).fill(99)
export const changing = (n: number): Uint8Array => memberChanging(new Uint8Array(32).fill(n))
/** What a join says, and a seat's first secret; `next` for every later one. */
export const secretOf = (n: number, stays = STAYS): AuthorityAssertion => ({ relation: 'seat_secret', changingHex: bytesToHex(changing(n)), lastingHex: bytesToHex(memberLasting(stays)) })
export const nextOf = (n: number): AuthorityAssertion => ({ relation: 'seat_secret', changingHex: bytesToHex(changing(n)), lastingHex: null })
export const commitmentTo = (n: number, stays = STAYS): string => bytesToHex(memberCommitment(changing(n), memberLasting(stays)))
export const pid = (who: LogPrincipalIdentity): string => deviceSubjectOf(who.publicKeyHex)
/** The account of an agent that has this key first. */
export const agentOf = (key: Pick<LogPrincipalIdentity, 'id'>): string => `agent:${key.id.slice(0, 16)}`
/** Begin an agent, or say who answers for it. */
export const agent = (id: string, person: string | null, at: Place = '/'): AuthorityAssertion => ({ relation: 'agent', id, person, at })
/** Another key for an agent, which signs for it; null: none. */
export const rekey = (id: string, person: string, key: LogPrincipalIdentity | null, log = LOG): AuthorityAssertion => ({ relation: 'rekey', id, key: key === null ? null : agentKeyOf(key, log, id, person) })
/** Lend what the author has, now and later, or so much of it. */
export const loan = (who: Who, may: readonly string[] = ['*'], target: string = PAGE, more: Partial<Omit<Power, 'who' | 'may' | 'at'>> = {}): AuthorityAssertion => ({ relation: 'power', who, may: [...may].sort(), at: placeFor(target), from: 'me', ...more })
/** What a role that every log has stands for. A loan names words. */
export const wordsIn = (role: string): readonly string[] => STANDARD_WORDS.find(({ name }) => name === role)!.may
/** An agent of the author (`agentOf`) with its key, and what they lend it: the words of these roles. */
export const lend = (key: LogPrincipalIdentity, person: string, ...roles: [role: string, target?: string, until?: number | undefined][]): AuthorityAssertion[] => {
  const id = agentOf(key)
  return [agent(id, person), rekey(id, person, key), ...roles.map(([role, target, until]) => loan(accountSubject(id), wordsIn(role), target, until === undefined ? {} : { until }))]
}
export const only = <A extends Told>(one: A): A[] => [one]
/** Those who govern together in these tests: a group by hand, to put people into (`member(GOVERNORS, who)`). */
export const GOVERNORS = 'grp:governors'
/** So many of these people have to agree before anybody uses `may` on the log: a rule at `/`. */
export const quorumRule = (need: number, { of = GOVERNORS, may = ['govern'], ...more }: { readonly of?: Who; readonly may?: readonly Held[] } & Partial<Omit<Enough, 'of' | 'need'>> = {}): RuleParams =>
  ({ at: '/', may, ways: [agree({ of, need, ...more })] })
/** For whom a key speaks where several decide together who governs the log: its person, or itself. Null: for nobody, or nobody has to agree. */
export const speaksAs = (state: AuthorityState, keyOrId: string): string | null =>
  [...state.regs.rules.values()].filter(rule => rule.at === '/' && rule.may.includes('govern')).flatMap(rule => agreesOf(rule).flatMap(enough => speaksFor(state, rule, enough, principalOf(keyOrId), [], state.regs.timeMs) ?? []))[0] ?? null

/** All the code that a fold of the rules can ask for, as a service has it. */
export const wholeCheck: AuthorityCheck = { ...shownCheck(() => null), decides: Decides }

/** Rows that were kept up are those that would be made of everything. */
export function expectSameRows(genesis: AuthorityGenesis, regs: AuthorityRegisters): void {
  const all = (rows: RegisterRows) => ({
    who: new Map([...rows.who].map(([k, v]) => [k, v.text])), powers: new Map([...rows.powers].map(([k, v]) => [k, v.text])), rules: new Map([...rows.rules].map(([k, v]) => [k, v.text])), topics: new Map([...rows.topics].map(([k, v]) => [k, v.text])),
    lists: new Map(rows.lists), held: new Map(rows.held),
  })
  const [kept, made] = [all(rowsOf(genesis, regs)), all(new RegisterRows(genesis, regs, regs.timeMs))]
  for (const table of ['who', 'powers', 'rules', 'topics', 'lists', 'held'] as const) expect(kept[table], table).toEqual(made[table])
}

/** The agent that a sign-in makes: its account, where it is let in, the page that it is for, and what its person lends it. */
export type SignedAgent = AgentSignIn & { readonly id: string; readonly at?: Place }
/**
 * `powers`: what the page gives from its start, beside what its creator has and its sign-in service (`vouch`). `check`: for a page that goes by another log. `service`: who counts
 * the days of a change of who signs.
 */
export function page(overrides: Partial<AuthorityGenesis> = {}, check: AuthorityCheck = wholeCheck, service?: LogPrincipalIdentity) {
  const [issuer, owner] = [createLogIdentity(), createLogIdentity()]
  const begun = {
    logId: LOG, creator: owner.id, signers: genesisSigners(owner.publicKeyHex, service?.publicKeyHex), creatorAccountId: 'owner', rights: RIGHTS_REF, words: STANDARD_WORDS_REF, interpreter: QUICKJS_INTERPRETER_REF,
    maxAttestationSkewMs: 300_000, groups: SIGN_INS, ...overrides,
  }
  const founder = begun.creatorAccountId === undefined ? deviceSubjectOf(begun.creator) : accountSubject(begun.creatorAccountId)
  const genesis: AuthorityGenesis = { ...begun, powers: [{ who: founder, may: ['*'], at: '/' }, { who: pid(issuer), may: ['vouch'], at: '/' }, ...overrides.powers ?? []] }
  let regs = AuthorityRegisters.initial(genesis)
  let now = START
  const history: { entry: LogEntry; timeMs: number }[] = []
  /** `by`: the powers that the entry goes by, and no others of its author's. */
  const submit = (author: LogPrincipalIdentity, told: readonly Told[], at = (now += MIN), shown?: ShownWithKeys, by?: readonly RowId[]) => {
    now = Math.max(now, at)
    const entry = createAuthorityEntry({ logId: LOG, author, authorTimeMs: at, assertions: saying(regs, told), ...(shown === undefined ? {} : { shown }), ...(by === undefined ? {} : { powers: by }) }).said
    const res = applyAuthorityEntry(genesis, regs, entry, at, check)
    if (res.ok) { regs = res.registers; history.push({ entry, timeMs: at }); expectSameRows(genesis, regs) }
    return res
  }
  const ok = (author: LogPrincipalIdentity, told: readonly Told[], at?: number): number => {
    const res = submit(author, told, at)
    expect(res.ok ? '' : `${res.code}: ${res.reason}`).toBe('')
    return now
  }
  const join = (device: LogPrincipalIdentity, accountId: string, rest: readonly Told[] = [], groups?: readonly string[], makes?: SignedAgent, inviteId?: string) => {
    const at = now + MIN, { id, at: place, ...agentSays } = makes ?? { id: undefined, at: undefined }
    const body = {
      logId: LOG, deviceHex: device.publicKeyHex, accountId, issuedAtMs: at, expiresAtMs: at + HOUR, ...(groups !== undefined ? { groups } : {}),
      ...(makes !== undefined ? { agent: agentSays as AgentSignIn } : {}), ...(inviteId !== undefined ? { inviteId } : {}),
    }
    const { logId: _, deviceHex: __, ...attested } = body
    return submit(device, [
      { relation: 'join', attestation: { ...attested, issuerHex: issuer.publicKeyHex, signatureHex: signJoinAttestation(issuer.signingSeed, body) } },
      ...(id === undefined ? [] : [{ relation: 'agent', id, person: accountId, at: place ?? '/', ...(makes?.page === undefined ? {} : { page: makes.page }) } as const, rekey(id, accountId, device)]), ...rest,
    ])
  }
  const state = (r = regs) => authorityStateOf(genesis, r)
  const seat = (who: string) => regs.seats.get(who)
  /** Another course of the same page: from here, or with other registers. */
  const fork = (other = regs) => {
    let [mine, time] = [other, now]
    const facts = [...history]
    return {
      genesis, check, history: facts, regs: () => mine, now: () => time,
      submit: (author: LogPrincipalIdentity, told: readonly Told[]) => {
        const entry = createAuthorityEntry({ logId: LOG, author, authorTimeMs: time += MIN, assertions: saying(mine, told) }).said, res = applyAuthorityEntry(genesis, mine, entry, time, check)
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

/** Who may do what, and by which rules: powers, roles, rules, invitations, audiences, and what is proposed. One of the four judges of what an entry of the authority says (`authority-fold.ts`). */
import {
  accountSubject, fromOf, isAtOrBelow, MAX_AUDIENCES, MAX_RULES_AT, nameAt, PAGE, placeOfNamed, powerProblem, roleMay, rowIdOf, sealed, wayTo, wordsProblem, type EndRow, type Made, type Place,
  type Power, type RowId, type Rule, type RuleRow,
} from '@chronolog/authority'
import { AUTHORITY_DOMAIN, type PrincipalId } from '@chronolog/canonical'
import { isWord } from '@chronolog/protocol'
import { asksFor, proposed, type Acting } from './authority-acting.js'
import { placeOfDomain, settingsAt, targetOf } from './authority-acts.js'
import { approverKey, isJoined } from './authority-asked.js'
import {
  admissionOf, founderPower, latest, MAX_PROPOSAL_TTL_MS, MAX_PROPOSALS, MAX_PROPOSALS_BELOW, MAX_PROPOSALS_PER_ACCOUNT, oldestFirst, proposalIdOf, reject, ruleInFull, sameValue,
  wrongRule, type AuthorityRegisters, type AuthorityRejected, type AuthorityRejection, type ProposalRegister,
} from './authority-registers.js'
import type { Said } from './authority-relations.js'
import { actsAs } from './authority-rights.js'
import { workerOf } from './authority-members.js'
import { SETTING_NAMES } from './authority-values.js'

/** Why somebody can't do what somebody else may: because of what they have, or what they have it by. */
const NOT_THEIRS: ReadonlySet<AuthorityRejection> = new Set(['AUTHORITY_UNAUTHORIZED', 'AUTHORITY_LENT', 'AUTHORITY_TIED', 'AUTHORITY_LAWS_DROPPED', 'AUTHORITY_ONLY_DROPPED'])

const MAX_GUEST_PROPOSALS = 16, MAX_PROPOSALS_PER_GUEST = 2

/**
 * Drop lapsed proposals, then open `proposal`. Each place has room of its own for those of the people who count there, and some more for those of others.
 * All places below one have room together too. Who has the most of them loses their oldest: so nobody keeps anybody else from proposing. An agent, or a device that a loan made, has its
 * room with the person for whom it works: else whoever makes more of them would have more. What such a one proposed goes before what its person did.
 */
function queueProposal(regs: Pick<AuthorityRegisters, 'proposals' | 'settings' | 'accounts' | 'agents' | 'deputies'>, id: string, proposal: ProposalRegister, nowMs: number): void {
  const { proposals, settings } = regs
  const personOf = (p: ProposalRegister): string | undefined => workerOf(regs, p.proposer)?.person ?? undefined
  const of = (p: ProposalRegister): string => { const person = personOf(p); return person === undefined ? p.proposerKey : accountSubject(person) }
  const workersFirst = (some: readonly (readonly [string, ProposalRegister])[]): string[] => {
    const others = some.filter(([k]) => k !== id)
    return [...others.filter(([, p]) => personOf(p) !== undefined), ...others.filter(([, p]) => personOf(p) === undefined)].map(([k]) => k)
  }
  for (const [k, p] of proposals) if (lapsesMs(p) < nowMs) proposals.delete(k)
  proposals.set(id, proposal)
  const atMost = (most: number, each: number, among: (p: ProposalRegister) => boolean): void => {
    // What has passed is of those who decided, and gives way to nothing
    const open = () => latest(id, oldestFirst(proposals, p => p.proposedAtMs)).filter(([, p]) => p.passed === undefined && among(p))
    const mine = open().filter(([, p]) => of(p) === of(proposal))
    for (const k of workersFirst(mine).slice(0, Math.max(0, mine.length - each))) proposals.delete(k)
    for (let all = open(); all.length > most; all = open()) {
      const counts = new Map<string, number>()
      for (const [, p] of all) counts.set(of(p), (counts.get(of(p)) ?? 0) + 1)
      const top = Math.max(...counts.values()), whose = of(all.find(([, p]) => counts.get(of(p)) === top)![1])
      proposals.delete(workersFirst(all.filter(([, p]) => of(p) === whose))[0] ?? id)
    }
  }
  const guest = proposal.guest === true
  atMost(guest ? MAX_GUEST_PROPOSALS : MAX_PROPOSALS, guest ? MAX_PROPOSALS_PER_GUEST : MAX_PROPOSALS_PER_ACCOUNT, p => p.at === proposal.at && (p.guest === true) === guest)
  for (const above of wayTo(proposal.at).slice(0, -1)) atMost(settings.get(settingsAt(above))?.limits?.proposals ?? MAX_PROPOSALS_BELOW, Infinity, p => p.at !== above && isAtOrBelow(p.at, above))
}
/** After this nobody can go on with a proposal. */
const lapsesMs = (p: ProposalRegister): number => (p.passed === undefined ? p.expiresAtMs : p.passed.dueMs + MAX_PROPOSAL_TTL_MS)

/** What was made by a power or a key, by what these made again, and so on (`end` with `madeBy`): the keys of their rows in the registers. */
export interface MadeSince {
  readonly powers: ReadonlySet<RowId>
  readonly rules: ReadonlySet<RowId>
  readonly invites: ReadonlySet<RowId>
  /** By `groupMemberKey` and by `admissionKey`. */
  readonly members: ReadonlySet<string>
  /** What fills groups, by their names (`fills`). */
  readonly fills: ReadonlySet<string>
  readonly admissions: ReadonlySet<string>
  /** Keys of any kind, those of a loan (`deputies`) too. */
  readonly devices: ReadonlySet<PrincipalId>
  /** Agents, by account, and those whose next person was asked by what goes (`AgentRegister.offer`). */
  readonly agents: ReadonlySet<string>
  readonly offers: ReadonlySet<string>
}
/** A row that somebody made: its key among those of its kind, and the name by which others were made in turn. */
interface MadeRow { readonly into: keyof MadeSince; readonly key: string; readonly atMs: number; readonly makes: string | null }
/** The rows of the registers by the key that made each and by the powers and invitations that it did so by: read once, however many hands and questions there are. */
const MAKERS = new WeakMap<AuthorityRegisters, ReadonlyMap<string, readonly MadeRow[]>>()
function makersOf(regs: AuthorityRegisters): ReadonlyMap<string, readonly MadeRow[]> {
  const known = MAKERS.get(regs)
  if (known !== undefined) return known
  const index = new Map<string, MadeRow[]>()
  const put = (into: keyof MadeSince, rows: Iterable<readonly [string, { readonly made: Made }]>, makes: (key: string) => string | null = () => null): void => {
    for (const [key, { made }] of rows) {
      const row: MadeRow = { into, key, atMs: made.atMs, makes: makes(key) }
      for (const by of new Set<string>([made.key, ...made.by])) { const others = index.get(by); if (others === undefined) index.set(by, [row]); else others.push(row) }
    }
  }
  put('powers', regs.powers, id => id)
  put('rules', regs.rules)
  // Who comes by an invitation signs for it themselves, and what it gives them names it (`Acting.giveGuest`)
  put('invites', regs.invites, id => id)
  put('members', regs.groupMembers)
  put('fills', regs.fills)
  put('admissions', regs.admissions)
  put('devices', regs.devices, key => key)
  put('devices', regs.deputies, key => key)
  put('agents', regs.agents, account => regs.agents.get(account)!.key)
  put('offers', [...regs.agents].flatMap(([account, { offer }]) => (offer === undefined ? [] : [[account, offer] as const])))
  MAKERS.set(regs, index)
  return index
}
/**
 * All that came about since a time by a power or a key, by whoever had it from there. Programs and settings aren't undone, and stand in their `made` for whoever wants a list.
 */
export function madeSince(regs: AuthorityRegisters, { madeBy, since }: Extract<EndRow, { readonly madeBy: unknown }>): MadeSince {
  const out = { powers: new Set<RowId>(), rules: new Set<RowId>(), invites: new Set<RowId>(), members: new Set<string>(), fills: new Set<string>(), admissions: new Set<string>(), devices: new Set<PrincipalId>(), agents: new Set<string>(), offers: new Set<string>() }
  // Powers, invitations and keys by which something was made that goes: an id of one is never that of another
  const index = makersOf(regs), makers: string[] = [madeBy]
  for (const maker of makers) for (const { into, key, atMs, makes } of index.get(maker) ?? []) {
    const found = out[into] as Set<string>
    // (the key that it began with was there before)
    if (atMs < since || found.has(key) || (into === 'devices' && key === madeBy)) continue
    found.add(key)
    if (makes !== null) makers.push(makes)
  }
  return out
}
/** End all of that (`madeSince`), as far as its author governs the places where it stands. Only what they could end by itself is judged then, so this looks at nothing but where. */
function endMade(act: Acting, a: Extract<EndRow, { readonly madeBy: unknown }>): AuthorityRejected | null {
  const { next, regs } = act, made = madeSince(regs, a), known = new Map<Place, boolean>(), own = act.ownerOf(act.author)
  // Also where the author may only once the rules agree: a decision ends what was stolen as it ends anything else
  const governs = (at: Place): boolean => { let is = known.get(at); if (is === undefined) known.set(at, is = act.need('govern', targetOf(at) ?? PAGE, 'ending what was made') === null); return is }
  /** Whether a key is a device or a loan's device of the author's own person: it goes wherever it was let in. */
  const mine = (key: PrincipalId): boolean => own !== undefined && (regs.accounts.get(key) === own || regs.deputies.get(key)?.account === own)
  let ended = 0
  const did = (is: boolean): void => { if (is) ended += 1 }
  const first = founderPower(act.genesis)
  for (const id of made.powers) { const row = next.powers.get(id); if (row !== undefined && id !== first && governs(row.at)) did(act.endPower(id)) }
  for (const id of made.rules) {
    const row = next.rules.get(id)
    // One that holds fast is for who decides above it: it stays, and is ended by its id
    if (row !== undefined && !sealed(row) && row.fixed !== true && governs(row.at)) did(act.endRule(id))
  }
  for (const id of made.invites) if (next.invites.get(id)?.gives.every(power => governs(power.at)) === true) did(next.invites.delete(id))
  for (const key of made.members) {
    const row = next.groupMembers.get(key)
    if (row !== undefined && governs(placeOfNamed(fromOf(row.group)?.source ?? row.group).at)) did(next.groupMembers.delete(key))
  }
  // (and then nobody is in it until somebody puts them there)
  for (const group of made.fills) if (governs(placeOfNamed(group).at)) did(next.fills.delete(group))
  // An agent is where it was let in, and goes where its author governs all of that. So does the question who is to answer for it: a yes to that would still hand it over
  const governsAgent = (account: string): boolean => { const places = act.admittedAt(accountSubject(account)); return (places.length === 0 ? ['/'] : places).every(governs) }
  for (const account of made.offers) {
    const agent = next.agents.get(account)
    if (agent?.offer === undefined || !governsAgent(account)) continue
    const { offer: _, ...rest } = agent
    did(true)
    next.agents.set(account, rest)
  }
  for (const account of made.agents) {
    const agent = next.agents.get(account)
    if (agent === undefined || !governsAgent(account)) continue
    if (agent.key !== null && !next.revoked.has(agent.key)) act.removeDevice(agent.key)
    act.takeAll(accountSubject(account))
    did(next.agents.delete(account))
  }
  for (const key of made.admissions) if (governs(admissionOf(key).at)) did(next.admissions.delete(key))
  for (const key of made.devices) if (key !== act.author && !next.revoked.has(key) && (mine(key) || governs(regs.powers.get(regs.deputies.get(key)?.loan ?? '')?.at ?? '/'))) { act.removeDevice(key); did(true) }
  return ended > 0 ? null : reject('AUTHORITY_ROW_UNKNOWN', 'nothing that was made by this since then stands at a place that its author governs')
}

/** Where a part of a domain's settings is sealed, its topic says itself what holds there, so nothing above reaches it. */
function hold(act: Acting, rule: Rule): void {
  if (rule.ways.length > 0 || rule.to !== undefined || rule.at === '/') return
  for (const part of SETTING_NAMES) if (rule.may.includes(part)) for (const domain of [...act.next.domainFinality.keys()]) if (domain !== AUTHORITY_DOMAIN && isAtOrBelow(placeOfDomain(domain), rule.at)) act.decides().holdSettings(act.next, part, domain, act.nowMs + 1, { decided: act.entry.id })
}

/** What the founder began with is theirs until they end it or put something else in its place: no rule and no agreement takes it from them. */
function onlyFounders(act: Acting, id: RowId): AuthorityRejected | null {
  const row = id === founderPower(act.genesis) ? act.next.powers.get(id) : undefined
  return row === undefined || row.who === act.me || row.who === act.holderOf(act.me) ? null : reject('AUTHORITY_FOUNDER', 'only the founder of the log ends the power that they began with')
}

/** The statements that are judged here. */
export type PowersSaid =
  | 'power' | 'words' | 'rule' | 'end' | 'invite' | 'audience' | 'propose' | 'voice' | 'carry_out' | 'withdraw_proposal'

/** Who may do what, and by which rules: powers, roles, rules, invitations, audiences, and what is proposed: why `a` can't be, null once it is done, and undefined for a statement of another judge. */
export function judgePowers(act: Acting, a: Said, index: number): AuthorityRejected | null | undefined {
  const { next, declared, entry, nowMs, decided, author, made, genesis, regs, check, me, before } = act, ownRow = (): RowId => rowIdOf(decided?.proposal ?? entry.id, index)
  switch (a.relation) {
    case 'power': {
      const { relation: _, instead, ...said } = a, power = act.inFull(said)
      if ('code' in power) return power
      const old = instead === undefined ? undefined : next.powers.get(instead)
      if (instead !== undefined) {
        if (old === undefined) return reject('AUTHORITY_ROW_UNKNOWN', `there is no power ${instead} whose place this could take`)
        if (act.hangsOn(power, instead)) return reject('AUTHORITY_LOOP', 'this would hang on the power in whose place it is put: nobody would have anything by it')
        const founders = onlyFounders(act, instead)
        if (founders !== null) return founders
        act.endPower(instead)
      }
      return act.givePower(power, ownRow(), old === undefined ? {} : { instead: old })
    }
    case 'words': {
      const refused = act.takes(a, 'saying what a role stands for')
      if (refused !== null) return refused
      const { at, may } = a, name = nameAt(a.name, at), audience = declared.has(name) ? declared.get(name) : next.words.has(name) ? undefined : next.audiences.get(name)
      if (may === null) {
        if (!next.words.has(name)) return reject('AUTHORITY_MALFORMED', `there is no role ${name}`)
        // (a power that is over names it still, and could be given anew in its place)
        if ([...next.powers.values()].some(power => power.may.includes(roleMay(name))) || [...next.invites.values()].some(invite => invite.gives.some(power => power.may.includes(roleMay(name))))) {
          return reject('AUTHORITY_MALFORMED', `powers or invitations still name ${name}: end them first`)
        }
        next.words.delete(name)
        break
      }
      const problem = wordsProblem({ at, name: a.name, may })
      if (problem !== null) return reject('AUTHORITY_MALFORMED', problem)
      if (audience !== undefined) return reject('AUTHORITY_MALFORMED', `${name} is an audience of this log`)
      next.words.set(name, { may, made })
      break
    }
    case 'rule': {
      const { relation: _, instead, ...rule } = a, problem = wrongRule(rule)
      if (problem !== null) return reject('AUTHORITY_MALFORMED', problem)
      if (instead !== undefined && !act.endRule(instead)) return reject('AUTHORITY_RULE_UNKNOWN', `there is no rule ${instead}`)
      if ((next.ruleAt.get(rule.at)?.length ?? 0) >= MAX_RULES_AT) return reject('AUTHORITY_MALFORMED', `${rule.at} has ${MAX_RULES_AT} rules: end one, or put this in the place of one`)
      const row: RuleRow = { ...ruleInFull(next, rule), id: ownRow(), made }
      next.setRule(row)
      hold(act, row)
      break
    }
    case 'end': {
      if ('madeBy' in a) return endMade(act, a)
      if (act.endRule(a.id)) break
      const founders = onlyFounders(act, a.id)
      if (founders !== null) return founders
      if (!act.endPower(a.id) && !next.invites.delete(a.id)) return reject('AUTHORITY_ROW_UNKNOWN', `there is no power, rule or invitation ${a.id}`)
      break
    }
    case 'invite': {
      if (a.until <= nowMs) return reject('AUTHORITY_MALFORMED', 'this invitation is over already')
      if ([...next.invites.values()].some(invite => invite.publicKeyHex === a.publicKeyHex)) return reject('AUTHORITY_MALFORMED', 'this invite key is already used')
      const gives: Power[] = []
      for (const said of a.gives) {
        const problem = powerProblem(said, 'gives'), power = problem === null ? act.inFull(said) : reject('AUTHORITY_MALFORMED', problem)
        if ('code' in power) return power
        gives.push(power)
      }
      next.invites.set(ownRow(), { publicKeyHex: a.publicKeyHex, gives, people: a.people, until: a.until, made, uses: 0, redeemers: [], waiting: [], ...(a.accountDigest !== undefined ? { accountDigest: a.accountDigest } : {}) })
      break
    }
    case 'propose': {
      if (actsAs(before, me) === null || !isJoined(regs, author)) return reject('AUTHORITY_UNAUTHORIZED', 'whoever was let in proposes something')
      if (a.expiresAtMs <= nowMs || a.expiresAtMs > nowMs + MAX_PROPOSAL_TTL_MS) return reject('AUTHORITY_MALFORMED', `a proposal lapses after now and within ${MAX_PROPOSAL_TTL_MS} ms`)
      const id = proposalIdOf(genesis.logId, a.nonce, a.assertions)
      if (next.proposals.has(id)) return reject('AUTHORITY_MALFORMED', 'this proposal is already pending')
      /** The proposal as it opens where `key` does what it says, or why it can't. */
      const opened = (key: PrincipalId): AuthorityRejected | { readonly ok: true; readonly p: ProposalRegister } => {
        const tried = act.judgeProposed(genesis, regs, key, a.assertions, { proposal: id, met: [], ...(a.at === undefined ? {} : { from: a.at }) }, entry, nowMs, check)
        if (!tried.ok) return reject(tried.code, `what is proposed: ${tried.reason}`)
        if (tried.asks.length === 0) return reject('AUTHORITY_NOTHING_ASKED', 'this takes nobody else: do it')
        const ballots = a.fallback === true ? act.decides().fallbackBallots(before, id, a.assertions, author) : act.decides().ballotsOf(before, id, tried.asks, author)
        if ('code' in ballots) return reject(ballots.code, ballots.reason)
        // Those who stand by take the place of the people of one rule, and of no other
        const other = a.fallback === true ? tried.asks.filter(rule => rule !== ballots[0]!.rule) : []
        if (other.length > 0) return asksFor(regs, other, a.assertions)
        return { ok: true, p: proposed(genesis, regs, author, ballots, { assertions: a.assertions, nonce: a.nonce, expiresAtMs: a.expiresAtMs, ...(a.fallback === true ? { fallback: true } : {}) }, nowMs, check) }
      }
      // Anybody who is let in may propose. If they may not do it themselves, somebody has to be able to who has a voice in it: it is done in the name of one who said yes (`doersOf`)
      let opens = opened(author)
      if (!opens.ok && NOT_THEIRS.has(opens.code)) for (const key of act.decides().doersOf(before, { proposer: author, assertions: a.assertions })) {
        const as = key === author ? opens : opened(key)
        if (as.ok && act.decides().voiceRefused(before, as.p, key, nowMs) === null) { opens = as; break }
      }
      if (!opens.ok) return opens
      const { p } = opens
      if (a.fallback === true && p.guest === true) return reject('AUTHORITY_UNAUTHORIZED', 'only those who stand by take the place of the others')
      queueProposal(next, id, p, nowMs)
      break
    }
    case 'voice': {
      const p = next.proposals.get(a.proposalId), who = approverKey(regs, author)
      if (p === undefined) return reject('AUTHORITY_PROPOSAL_UNKNOWN', 'no such pending proposal')
      if (actsAs(before, me) === null || !isJoined(regs, author)) return reject('AUTHORITY_UNAUTHORIZED', 'only somebody of this log has a voice')
      if (nowMs > lapsesMs(p)) return reject('AUTHORITY_PROPOSAL_EXPIRED', 'the proposal lapsed')
      if (a.says === 'stop') {
        if (p.passed === undefined) return reject('AUTHORITY_PROPOSAL_WAITS', 'nothing is decided yet that could be stopped: say no')
        const stops = act.decides().stopsOf(before, p, author, nowMs)
        if ('code' in stops) return reject(stops.code, stops.reason)
        for (const [key, { atMs }] of [...next.stops]) if (nowMs > atMs + act.decides().STOPS_MS) next.stops.delete(key)
        for (const { key, who } of stops) next.stops.set(key, { who: [...new Set([...next.stops.get(key)?.who ?? [], who])].sort(), atMs: nowMs })
        next.proposals.delete(a.proposalId)
        break
      }
      const refused = act.decides().counted(before, p, nowMs) === null ? { code: 'AUTHORITY_PROPOSAL_EXPIRED' as const, reason: 'no voice on it counts any more' } : act.decides().voiceRefused(before, p, author, nowMs)
      if (refused !== null) return reject(refused.code, refused.reason)
      const said = Object.hasOwn(p.voices, who) ? p.voices[who] : undefined
      const also = said !== undefined && sameValue(said.says, a.says) ? said.by.filter(d => d !== author).slice(-7) : []
      next.proposals.set(a.proposalId, { ...p, voices: { ...p.voices, [who]: { by: [...also, author], says: a.says } } })
      break
    }
    case 'carry_out': {
      const p = next.proposals.get(a.proposalId)
      if (p === undefined) return reject('AUTHORITY_PROPOSAL_UNKNOWN', 'no such pending proposal')
      if (actsAs(before, me) === null || !isJoined(regs, author)) return reject('AUTHORITY_UNAUTHORIZED', 'whoever was let in goes on with a proposal')
      if (nowMs > lapsesMs(p)) return reject('AUTHORITY_PROPOSAL_EXPIRED', 'the proposal lapsed')
      if (entry.shown.length === 0) break
      const says = act.decides().readOutcome(genesis.logId, regs, p, entry.shown, nowMs, check!)
      if ('code' in says) return reject(says.code, says.reason)
      const now = act.decides().withOutcome(p, says, nowMs)
      if (now === null) next.proposals.delete(a.proposalId); else next.proposals.set(a.proposalId, now)
      break
    }
    case 'withdraw_proposal': {
      const p = next.proposals.get(a.proposalId)
      if (p === undefined) return reject('AUTHORITY_PROPOSAL_UNKNOWN', 'no such pending proposal')
      if (!isJoined(regs, author) || approverKey(regs, author) !== p.proposerKey) return reject('AUTHORITY_UNAUTHORIZED', 'only its proposer withdraws a proposal')
      if (p.passed !== undefined) return reject('AUTHORITY_UNAUTHORIZED', 'it has passed, and is of those who decided it: whoever said yes can say something else until it is carried out')
      next.proposals.delete(a.proposalId)
      break
    }
    case 'audience': {
      const refused = act.takes(a, 'declaring an audience')
      if (refused !== null) return refused
      const name = nameAt(a.name, a.at)
      if (next.words.has(name)) return reject('AUTHORITY_MALFORMED', `${name} is a role, which asks for itself`)
      if (a.may === null) {
        if ((declared.has(name) ? declared.get(name) : next.audiences.get(name)) === undefined) return reject('AUTHORITY_MALFORMED', `no audience ${name}`)
        declared.set(name, undefined)
        break
      }
      const bare = a.may.find(may => !isWord(may))
      if (bare !== undefined) return reject('AUTHORITY_MALFORMED', `an audience asks for words, and ${bare} is none`)
      declared.set(name, { may: a.may, at: a.at })
      const names = new Set([...next.audiences.keys()].filter(other => !next.words.has(other)))
      for (const [other, question] of declared) { if (question === undefined) names.delete(other); else names.add(other) }
      if (names.size > MAX_AUDIENCES) return reject('AUTHORITY_MALFORMED', `a log declares at most ${MAX_AUDIENCES} audiences`)
      break
    }
    default: return void (a.relation satisfies Exclude<Said['relation'], PowersSaid>)
  }
  return null
}

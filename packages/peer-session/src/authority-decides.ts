/**
 * How what takes the agreement of several is decided (docs/POWERS.md §5): one ballot for each rule that asks for it, who may vote in it, when enough agree,
 * how long it waits then, who stops it meanwhile, and what came of voices that stand in a domain of their own. Which rules something asks for says the
 * rights module, and the fold does what was decided (`datalog-authority.ts`): here voices are counted and nothing is judged. With it comes what changes the
 * settings of topics (`authority-settings.ts`). Few pages have any of it, so it loads with the first such rule or setting (`AuthorityCheck.decides`).
 * The counting itself is `decide` of `@chronolog/authority`.
 */
import { accountSubject, agreesOf, closesMs, decide, decidingOf, MAX_VOICES, readDecidingRule, startMinute, type Enough, type RowId, type Rule, type RuleRow, type Says } from '@chronolog/authority'
import { bytesToHex, equalBytes, hexToBytes, principalOf, sameStep, sha256Sync, type PrincipalId } from '@chronolog/canonical'
import { encodeKernelCbor, type LogEntry, type ShownRows } from '@chronolog/kernel'
import { fallbackOf, inPlaces, takenBy } from './authority-acts.js'
import { registerRowChanges, registerRowPath } from './authority-index.js'
import { writeStatement } from './authority-relations.js'
import type { AuthorityCheck } from './authority-sources.js'
import { authorsOwn, bodyOf, means, speaksFor, votersOf, metByUse } from './authority-voters.js'
import { equal } from './domain-records.js'
import { decisionTopic, outcomePath, voteOf, votesTopics } from './votes-binding.js'
import {
  assertionOf, mayAgree, MAX_BALLOTS, MAX_PROPOSAL_TTL_MS, memberIndex, voterName,
  type AuthorityAssertion, type AuthorityGenesis, type AuthorityRegisters, type AuthorityRejected, type ProposalBallot, type ProposalRegister,
} from './datalog-authority.js'

export { beginDomain, changeSettings, holdSettings } from './authority-settings.js'

export type Refusal = Pick<AuthorityRejected, 'code' | 'reason'>
const refuse = (code: AuthorityRejected['code'], reason: string): Refusal => ({ code, reason })
/** How many of the log's signers it takes now (`need: 'signers'`). */
const signersNeed = ({ signers }: Pick<AuthorityRegisters, 'signers'>): number => signers.need ?? 1

/** Whether an `agree` is for all that is said: it has each statement by its name or its act, and of settings every part. */
function isFor({ acts }: Enough, said: readonly AuthorityAssertion[], regs: AuthorityRegisters): boolean {
  if (acts === undefined) return true
  const names = (act: string): boolean => acts.includes(act) || acts.includes(act.split(':', 1)[0]!)
  return said.every(a => {
    if (acts.includes(a.relation)) return true
    const taken = takenBy(a, regs) ?? []
    return taken.length > 0 && taken.every(({ acts: of }) => of.length > 0 && (a.relation === 'settings' ? of.every(names) : of.some(names)))
  })
}

// Met by one entry

/**
 * Of these rules, which are met by who signed this one entry (`together`): who wrote it and who signs along, none of them on a sign-in service's word alone.
 * People count once whichever of their keys signs, and a key that the rule names itself (`pid:`) counts as that key: so a rule can ask for two keys of one owner,
 * and no other key of theirs stands in for it. Which page asked (`from`) says whoever wrote the entry, so that has to be one of those who count: anybody else could write any page there.
 */
export function metByEntry(regs: AuthorityRegisters, asks: readonly RowId[], entry: Pick<LogEntry, 'by' | 'says' | 'along'> & Partial<Pick<LogEntry, 'id' | 'shown' | 'approved' | 'askedFrom'>>): readonly RowId[] {
  const keys = [...new Set([entry.by, ...(entry.along ?? []).map(id => principalOf(bytesToHex(id)))])].filter(key => mayAgree(regs, key)), said = entry.says.flatMap(s => assertionOf(s) ?? [])
  return asks.filter(id => {
    const rule = regs.rules.get(id)
    // Where one of whoever has a word is enough, whoever uses the word has met it
    return rule !== undefined && (metByUse(regs, rule, principalOf(entry.by), regs.timeMs) || agreesOf(rule).some(enough => {
      if (enough.together !== true || (enough.from !== undefined && !(entry.approved === true && entry.askedFrom === enough.from)) || !isFor(enough, said, regs)) return false
      const by = principalOf(entry.by), none = enough.notAuthor === true ? authorsOwn(regs, by) : undefined, agreed = new Map<string, Says>()
      const as = (key: PrincipalId) => speaksFor(regs, rule, enough, key, said, regs.timeMs)
      if (enough.from !== undefined && !(keys.includes(by) && as(by) !== null)) return false
      for (const key of keys) {
        const who = as(key)
        if (who !== null && none?.has(who) !== true) agreed.set(enough.of.includes(`pid:${key}`) ? `pid:${key}` : who, 'yes')
      }
      const deciding = decidingOf(enough, signersNeed(regs)), people = typeof deciding.need === 'number' ? 0 : votersOf(regs, rule, enough, regs.timeMs, by).length
      return decide(deciding, { people, openedMs: 0, nowMs: 0, voices: agreed }) === 'passed'
    }))
  })
}

// Opening ballots

/** Why nobody can vote below the topic that an `agree` names, or null. A program with no `rule` in its config counts by rules of its own. */
function votesProblem(regs: AuthorityRegisters, enough: Enough): string | null {
  const votes = enough.votes!, [each, voices] = votesTopics(votes), bound = regs.bindingOf(each), config = bound?.config as { readonly instanceCommands?: unknown; readonly rule?: unknown } | null | undefined
  if (bound === undefined) return `no program counts the voices below ${votes}: bind one to ${each} (\`votesBinding\`)`
  // Each vote has topics of its own, which its commands make
  const makes: unknown = config?.instanceCommands
  if (!Array.isArray(makes) || makes.length === 0) return `the program that counts the voices below ${votes} makes no topics: its config names \`instanceCommands\``
  // Nothing says since when somebody is an agent's person, so none could be told from one that came after the ballot was opened
  if (enough.each === 'agent') return 'agents are counted by the head only where the voices stand in the authority'
  if (config?.rule === undefined) return null
  if (!bound.topics.includes(voices) || !makes.includes('voice') || !makes.includes('count')) return `the standard program is bound to ${each} and ${voices} together (\`votesBinding\`)`
  return equal(readDecidingRule(config.rule), decidingOf(enough, signersNeed(regs))) ? null : `the program below ${votes} counts by another rule than this one`
}

/** The ballot for a rule by these ways, or why there can be none. */
function opened(regs: AuthorityRegisters, id: string, rule: RuleRow, ways: readonly Enough[], by: PrincipalId): ProposalBallot | Refusal {
  let why = ways.length === 0 ? 'nobody can agree to it' : 'it takes their signatures in the entry itself'
  const rolls = ways.map((enough): readonly string[] | number => {
    if (enough.together === true) return []
    const people = votersOf(regs, rule, enough, regs.timeMs, by), elsewhere = enough.votes !== undefined, problem = elsewhere ? votesProblem(regs, enough) : null
    if (problem !== null) why = problem
    else if (people.length === 0) why = 'nobody whom it names is here'
    else if (!elsewhere && people.length > MAX_VOICES) why = `more than ${MAX_VOICES} people decide with their voices in a domain of its own (\`votes\`)`
    else return elsewhere ? people.length : people
    return elsewhere ? 0 : []
  })
  if (!rolls.some(isOpen)) return refuse('AUTHORITY_RULE_ASKS', `rule ${rule.id} at ${rule.at}: ${why}`)
  return { rule: rule.id, at: rule.at, rolls, ...(rolls.some(roll => typeof roll === 'number' && roll > 0) ? { vote: voteOf(id, rule.id) } : {}) }
}
/** Whether anybody can vote by this way. */
const isOpen = (roll: readonly string[] | number): boolean => (typeof roll === 'number' ? roll : roll.length) > 0

/** The ballots for these rules, with everybody who may vote in them from now on, or why there can be none. */
/** A key of each who counts by a rule of the log, in an order that every member has: as one of them a proposal is judged whose maker can't do it themselves. */
export function standIns(regs: AuthorityRegisters): readonly PrincipalId[] {
  const who = new Set([...regs.rules.values()].flatMap(rule => agreesOf(rule).flatMap(enough => votersOf(regs, rule, enough, regs.timeMs))))
  return [...who].sort().flatMap(body => {
    const keys = (body.startsWith('pid:') ? [body] : [...memberIndex(regs).devices.get(body)?.keys() ?? []]).map(subject => principalOf(subject.slice(4))).filter(key => bodyOf(regs, key) === body)
    return keys.sort().slice(0, 1)
  })
}
export function ballotsOf(_genesis: AuthorityGenesis, regs: AuthorityRegisters, id: string, asks: readonly RowId[], by: PrincipalId): readonly ProposalBallot[] | Refusal {
  const out: ProposalBallot[] = []
  for (const ask of inPlaces(regs.rules, asks)) {
    const rule = regs.rules.get(ask), ballot = rule === undefined ? refuse('AUTHORITY_RULE_UNKNOWN', `no rule ${ask}`) : opened(regs, id, rule, agreesOf(rule), by)
    if ('code' in ballot) return ballot
    out.push(ballot)
  }
  return out.length > MAX_BALLOTS ? refuse('AUTHORITY_MALFORMED', `it takes ${out.length} decisions, and ${MAX_BALLOTS} is the most for one proposal`) : out
}

/**
 * An open proposal with a ballot for each of `asks`: those it has stay as they are, and a rule that came in later gets one with everybody who may vote now. Voices
 * that were given before count in it if they are theirs.
 */
export function alsoAsked(genesis: AuthorityGenesis, regs: AuthorityRegisters, id: string, p: ProposalRegister, asks: readonly RowId[]): ProposalRegister | Refusal {
  const more = ballotsOf(genesis, regs, id, asks.filter(ask => !p.ballots.some(({ rule }) => rule === ask)), p.proposer)
  if ('code' in more) return more
  if (more.length === 0) return p
  const all = new Map([...p.ballots, ...more].map(ballot => [ballot.rule, ballot])), { passed: _, ...open } = p
  if (all.size > MAX_BALLOTS) return refuse('AUTHORITY_MALFORMED', `it takes ${all.size} decisions, and ${MAX_BALLOTS} is the most for one proposal`)
  return { ...open, ballots: inPlaces(regs.rules, all.keys()).map(rule => all.get(rule)!) }
}

// Those who stand by

/** What they propose in place of a rule (`fallbackOf`), as a rule by itself. */
export function fallbackRule(row: RuleRow): Rule {
  const made = fallbackOf(row)
  if (made === null) throw new Error(`nobody stands by for the rule ${row.id}`)
  const { relation: _r, instead: _i, ...rule } = made
  return rule
}
/** How enough agree to a proposal by a rule: as it says, or, where those who stand by propose, as it would with them in the place of its people (`fallbackOf`), and by no other way. */
function agreesFor({ fallback }: Pick<ProposalRegister, 'fallback'>, rule: RuleRow): readonly Enough[] {
  const ways = agreesOf(rule), instead = fallback === true ? fallbackOf(rule) : null
  // What they propose is a rule, whatever the people whose place they take decide about
  return instead === null ? ways : agreesOf(instead).map((enough, i) => { const { acts: _, ...rest } = enough; return ways[i]!.fallback === undefined ? { ...enough, of: [] } : rest })
}
/** The ballot of those who stand by. They can do one thing: take the place of the people of that rule. */
export function fallbackBallots(regs: AuthorityRegisters, id: string, assertions: readonly AuthorityAssertion[], by: PrincipalId): readonly ProposalBallot[] | Refusal {
  const [a, ...more] = assertions, rule = a?.relation === 'rule' && a.instead !== undefined ? regs.rules.get(a.instead) : undefined, only = rule === undefined ? null : fallbackOf(rule)
  if (rule === undefined || only === null || more.length > 0 || !equal(writeStatement(a!), writeStatement(only))) return refuse('AUTHORITY_MALFORMED', 'those who stand by can only put themselves in the place of the people of the rule')
  const ballot = opened(regs, id, rule, agreesFor({ fallback: true }, rule), by)
  return 'code' in ballot ? ballot : [ballot]
}

// Counting

/** Since when a ballot takes voices: since it was proposed, or since its rule came in. */
export const openedAt = (p: Pick<ProposalRegister, 'proposedAtMs'>, rule: Pick<RuleRow, 'madeMs'>): number => Math.max(p.proposedAtMs, rule.madeMs)
/** The voices that count for one way of a ballot now: of those who were on its roll and still count by the rule, one each. */
function voicesIn(genesis: AuthorityGenesis, regs: AuthorityRegisters, p: ProposalRegister, rule: RuleRow, enough: Enough, roll: readonly string[], nowMs: number): ReadonlyMap<string, Says> {
  const on = new Set(roll), own = new Map<string, Says>(), lent = new Map<string, Says[]>()
  for (const [who, { by, says }] of Object.entries(p.voices)) {
    const as = by.map(key => speaksFor(regs, rule, enough, key, p.assertions, nowMs)).find(name => name !== null && on.has(name))
    if (as === undefined || as === null) continue
    if (as === who) own.set(as, says)
    else lent.set(as, [...lent.get(as) ?? [], says])
  }
  // Agents speak for somebody who says nothing themselves, and say nothing where they don't say the same
  for (const [person, [first, ...others]] of lent) if (!own.has(person) && others.every(says => equal(says, first))) own.set(person, first!)
  if (![...own.values()].some(says => typeof says === 'object')) return own
  // Somebody has a name at each place, and whoever hands their voice on may say any of them
  const names = new Map(p.ballots.flatMap(({ at, rolls }) => rolls.flatMap(people => (typeof people === 'number' ? [] : people.map(who => [voterName(genesis.logId, at, who), who] as const)))))
  return new Map([...own].map(([who, says]) => [who, typeof says === 'object' ? { for: names.get(says.for) ?? '' } : says]))
}

/** Whether this way of a ballot has passed, can't any more, or is still open. */
function stands(genesis: AuthorityGenesis, regs: AuthorityRegisters, p: ProposalRegister, ballot: ProposalBallot, rule: RuleRow, enough: Enough, way: number, nowMs: number): 'passed' | 'refused' | 'open' {
  const roll = ballot.rolls[way]
  if (roll === undefined || !isOpen(roll) || !isFor(enough, p.assertions, regs)) return 'refused'
  // What comes of voices elsewhere is shown (`readOutcome`)
  if (typeof roll === 'number') return ballot.passed?.way === way ? 'passed' : 'open'
  return decide(decidingOf(enough, signersNeed(regs)), { people: roll.length, openedMs: openedAt(p, rule), nowMs, voices: voicesIn(genesis, regs, p, rule, enough, roll, nowMs) })
}

/**
 * Count every ballot anew: after a voice, and after whatever changes who counts. One in which enough agree has passed since then, and if they are enough no more
 * it has not: so its wait begins again. Null: refused, since one of its ballots can't pass any more.
 */
export function counted(genesis: AuthorityGenesis, regs: AuthorityRegisters, p: ProposalRegister, nowMs: number): ProposalRegister | null {
  const ballots: ProposalBallot[] = []
  for (const ballot of p.ballots) {
    const rule = regs.rules.get(ballot.rule)
    if (rule === undefined) return null
    const ways = agreesFor(p, rule), stand = ways.map((enough, way) => stands(genesis, regs, p, ballot, rule, enough, way, nowMs)), { passed: was, ...open } = ballot
    // By the way that lets it be done first
    const passed = stand.flatMap((s, way) => (s === 'passed' ? [way === was?.way ? was : { way, atMs: nowMs }] : []))
      .reduce<NonNullable<ProposalBallot['passed']> | undefined>((a, b) => (a === undefined || b.atMs + (ways[b.way]!.waitMs ?? 0) < a.atMs + (ways[a.way]!.waitMs ?? 0) ? b : a), undefined)
    if (passed === undefined && !stand.includes('open')) return null
    ballots.push(passed === was ? ballot : passed === undefined ? open : { ...open, passed })
  }
  if (ballots.every((ballot, i) => ballot === p.ballots[i])) return p
  const { passed: _, ...open } = p
  return { ...open, ballots }
}

/** When anybody may do what was decided: after the longest wait of its ballots. Those who stand by wait as long as a vote can take beside, so the people of the rule can always act before. Null: some ballot hasn't passed. */
export function dueMs(regs: AuthorityRegisters, p: ProposalRegister): number | null {
  let due = 0
  for (const { rule: id, passed } of p.ballots) {
    const rule = regs.rules.get(id), enough = rule === undefined || passed === undefined ? undefined : agreesFor(p, rule)[passed.way]
    if (enough === undefined) return null
    due = Math.max(due, passed!.atMs + (enough.waitMs ?? 0) + (p.fallback === true ? MAX_PROPOSAL_TTL_MS : 0))
  }
  return due
}

// Who speaks

/** Whether somebody was here when a ballot was opened. One who came in the same minute can't be told from one who came after it. */
const wasHere = (regs: AuthorityRegisters, who: string, openedMs: number): boolean => {
  const seat = regs.seats.get(who)
  // What works for somebody has no seat: only a rule that names it gives it a voice, and to come to one takes that rule
  return seat === undefined ? regs.worksFor.has(who) : seat.since < startMinute(openedMs)
}
/** For whom a key speaks in one way of a ballot, by the name that the roll has or would have: itself, or its person. Null: for nobody who counts. */
export function voterIn(regs: AuthorityRegisters, p: ProposalRegister, { rule: id, rolls }: ProposalBallot, way: number, key: PrincipalId): string | null {
  const rule = regs.rules.get(id), enough = rule === undefined ? undefined : agreesFor(p, rule)[way], roll = rolls[way]
  if (rule === undefined || enough === undefined || roll === undefined || !isOpen(roll) || !isFor(enough, p.assertions, regs)) return null
  const who = speaksFor(regs, rule, enough, key, p.assertions, regs.timeMs)
  if (who === null) return null
  if (typeof roll !== 'number') return roll.includes(who) ? who : null
  return wasHere(regs, who, openedAt(p, rule)) && !(enough.notAuthor === true && authorsOwn(regs, p.proposer).has(who)) ? who : null
}
/** Whether a key counts in none of the ballots (`ProposalRegister.guest`). */
export const isGuest = (_genesis: AuthorityGenesis, regs: AuthorityRegisters, p: ProposalRegister, key: PrincipalId): boolean =>
  !p.ballots.some(ballot => ballot.rolls.some((_, way) => voterIn(regs, p, ballot, way, key) !== null))

/** Why the word of a key can't be taken into the authority now, or null. */
export function voiceRefused(_genesis: AuthorityGenesis, regs: AuthorityRegisters, p: ProposalRegister, key: PrincipalId, nowMs: number): Refusal | null {
  let counts = false
  for (const ballot of p.ballots) for (const [way, roll] of ballot.rolls.entries()) {
    if (typeof roll === 'number' || voterIn(regs, p, ballot, way, key) === null) continue
    const rule = regs.rules.get(ballot.rule)!, closes = closesMs(decidingOf(agreesFor(p, rule)[way]!, signersNeed(regs)), openedAt(p, rule))
    // A word is one for all ballots: where one is over, it stays what it was
    if (closes !== null && nowMs >= closes) return refuse('AUTHORITY_PROPOSAL_EXPIRED', 'the vote is over: no voice on it counts any more')
    counts = true
  }
  if (counts) return null
  const elsewhere = p.ballots.find(({ vote }) => vote !== undefined)
  return refuse('AUTHORITY_UNAUTHORIZED', elsewhere === undefined ? 'only who counts in one of its ballots has a voice' : `the voices by the rule ${elsewhere.rule} stand in the domain that it names`)
}

// Stopping

/** How long it is remembered who stopped something: longer than the longest wait and life of a proposal. */
export const STOPS_MS = 150 * 86_400_000
/** What was stopped, by the rule that decided it and what it says, whoever proposes it again and when (`AuthorityRegisters.stops`). */
export const stopKey = (rule: RowId, assertions: readonly AuthorityAssertion[]): string => `${rule}/${bytesToHex(sha256Sync(encodeKernelCbor(assertions.map(writeStatement))))}`

/** Whether what is proposed takes somebody out, or their voice by this rule, and not that of all. */
function takesOut(regs: AuthorityRegisters, assertions: ProposalRegister['assertions'], who: string, nowMs: number): boolean {
  const keys = (who.startsWith('pid:') ? [who] : [...memberIndex(regs).devices.get(who)?.keys() ?? []]).map(subject => principalOf(subject.slice(4))).filter(key => bodyOf(regs, key) === who)
  const gone = new Set(assertions.flatMap(a => (a.relation === 'revoke_device' || a.relation === 'revoke_keyring' ? [principalOf(a.principalHex)] : a.relation === 'ban' && a.banned && a.subject.startsWith('pid:') ? [principalOf(a.subject.slice(4))] : [])))
  const named = (subject: string): boolean => subject === who || keys.some(key => subject === `pid:${key}`)
  return (keys.length > 0 && keys.every(key => gone.has(key))) || assertions.some(a => {
    switch (a.relation) {
      case 'remove_person': return a.accountId !== undefined && who === accountSubject(a.accountId)
      case 'ban': return a.banned && a.subject === who
      case 'revoke_grant': return named(a.subject)
      case 'group_member': return a.remove === true && named(a.member)
      case 'rule': {
        const old = a.instead === undefined ? undefined : regs.rules.get(a.instead), now = agreesOf(a)
        return old !== undefined && now.length > 0 && agreesOf(old).some(({ of }) => means(regs, old, of, who, nowMs)) && !now.some(({ of }) => means(regs, a, of, who, nowMs))
      }
      default: return false
    }
  })
}
/**
 * As whom a key stops what was decided and waits, under each rule that lets them, by `stopKey`; or why it can't. Nobody stops what takes them out or takes
 * their voice, and nobody stops the same twice: so no one holds up the others for ever.
 */
export function stopsOf(regs: AuthorityRegisters, p: ProposalRegister, key: PrincipalId, nowMs: number): readonly { readonly key: string; readonly who: string }[] | Refusal {
  const out: { readonly key: string; readonly who: string }[] = []
  let why = 'no rule that decided it lets them stop it'
  for (const { rule: id, passed } of p.ballots) {
    const rule = regs.rules.get(id), stop = rule === undefined || passed === undefined ? undefined : agreesOf(rule)[passed.way]?.stop
    const who = stop === undefined ? null : speaksFor(regs, rule!, { of: stop, need: 1 }, key, p.assertions, nowMs)
    if (who === null) continue
    const at = stopKey(id, p.assertions), before = regs.stops.get(at)
    if (takesOut(regs, p.assertions, who, nowMs)) why = 'nobody stops what takes them out'
    else if (before !== undefined && nowMs <= before.atMs + STOPS_MS && before.who.includes(who)) why = 'they stopped the same before'
    else out.push({ key: at, who })
  }
  return out.length > 0 ? out : refuse('AUTHORITY_UNAUTHORIZED', why)
}

// Carrying it out

/** The registers that say how the log is set up, and what its programs are. Where one of them is another than when something passed, that waits anew. */
const SET_UP: ReadonlySet<string> = new Set([
  'bindings', 'settings', 'domainFinality', 'domainPrivacy', 'domainUses', 'registry', 'historyRetention', 'rules', 'signersRule', 'lawPolicy', 'grants', 'groupMembers', 'roleDefs', 'guardians', 'issuers',
  'sources', 'domainSources', 'banned', 'invites', 'capabilities', 'defaultRole', 'hosts', 'routes', 'releases',
])
/** What stands in `before` where `after`, with the proposal carried out, is different, in one digest with the rules that decided it (`ProposalRegister.passed`). */
export function basisOf(before: AuthorityRegisters, after: AuthorityRegisters, rules: readonly RowId[]): string {
  // From the later state to the earlier one: so each row has the earlier value
  const rows = registerRowChanges(after, before).filter(row => SET_UP.has(row.field)).map(row => [registerRowPath(row), row.value ?? null] as const).sort(([a], [b]) => (a < b ? -1 : 1))
  return bytesToHex(sha256Sync(encodeKernelCbor([[...rules].sort(), rows])))
}

// Voices in a domain of their own

/** What came of one way of a ballot (`Ballot.rolls`), by the root that says so. */
interface Outcome { readonly ballot: number; readonly way: number; readonly passed: boolean; readonly root: string; readonly throughMs: number }
/**
 * What an entry shows of the outcome of one ballot: the row, under a root of the votes' domain that the log's signers signed. `passed: false`: it
 * was refused, or it says something else than before, and then neither counts. An entry shows the outcome of one.
 */
export function readOutcome(logId: string, regs: AuthorityRegisters, p: ProposalRegister, shown: readonly ShownRows[], nowMs: number, check: AuthorityCheck): Refusal | Outcome {
  const [part, ...more] = shown
  if (!p.ballots.some(({ vote }) => vote !== undefined)) return refuse('AUTHORITY_MALFORMED', 'the voices on it stand in the authority')
  if (part === undefined) return refuse('AUTHORITY_PROPOSAL_WAITS', 'its voices stand in another domain: show their outcome')
  const ballot = more.length > 0 || part.rows.length !== 1 ? -1 : p.ballots.findIndex(b => wayOf(regs, b, part.rows[0]!.path) !== undefined)
  if (ballot < 0) return refuse('AUTHORITY_MALFORMED', 'it shows the row of the outcome of a ballot and nothing else')
  const { passed, vote } = p.ballots[ballot]!, { votes, way } = wayOf(regs, p.ballots[ballot]!, part.rows[0]!.path)!, domain = regs.domainOf(decisionTopic(votes, vote!))
  if (!Array.isArray(part.of) || !equalBytes(part.of[0] as Uint8Array, hexToBytes(logId)) || part.of[1] !== domain) return refuse('AUTHORITY_MALFORMED', `an outcome is a row of ${domain} in this log`)
  const taken = check.take(part, undefined, nowMs)
  if ('refused' in taken) return refuse('AUTHORITY_SOURCE', `${domain}: ${taken.refused}`)
  const { by, rows: [row, ...others] } = taken.given
  if (row === undefined || others.length > 0 || taken.takes.length > 0 || !equal(row.path, outcomePath(votes, vote!))) return refuse('AUTHORITY_MALFORMED', 'it shows the row of the outcome of a ballot and nothing else')
  // Whoever signed before the last step may be the one it put out
  if (by === null || !sameStep(by.step, regs.signers.step)) return refuse('AUTHORITY_SOURCE', `${domain}: who signs has changed since this root`)
  const says = row.found === 'value' && (row.value === 'passed' || row.value === 'refused') ? row.value : row.found === false ? null : undefined
  if (says === undefined) return refuse('AUTHORITY_MALFORMED', 'an outcome is `passed` or `refused`')
  const said = { ballot, way, passed: says === 'passed', root: bytesToHex(taken.given.root), throughMs: by.throughMs }
  if (passed?.way !== way) return says === null ? refuse('AUTHORITY_PROPOSAL_WAITS', 'it is not decided yet') : said
  // It passed under one root. Under another it did not, though that has as much or more
  if (says === 'refused' || (says === null && by.throughMs >= passed.throughMs!)) return said
  return refuse('AUTHORITY_PROPOSAL_WAITS', 'nothing new: it has passed, and waits')
}
/** The way of a ballot whose outcome stands at `path`. */
function wayOf(regs: AuthorityRegisters, { rule: id, rolls, vote }: ProposalBallot, path: readonly unknown[]): { readonly votes: string; readonly way: number } | undefined {
  const rule = regs.rules.get(id)
  if (rule === undefined || vote === undefined) return undefined
  // (one that came out otherwise counts nobody any more: `withOutcome`)
  return agreesOf(rule).flatMap(({ votes }, way) => (votes !== undefined && typeof rolls[way] === 'number' && isOpen(rolls[way]) && equal(path, outcomePath(votes, vote)) ? [{ votes, way }] : []))[0]
}
/** A proposal once an outcome of one of its ballots was shown. That way is over where it didn't pass; null: the ballot had no other. */
export function withOutcome(p: ProposalRegister, { ballot: at, way, passed, root, throughMs }: Outcome, nowMs: number): ProposalRegister | null {
  const ballot = p.ballots[at]!, { passed: was, ...open } = ballot, { passed: _, ...rest } = p, rolls = ballot.rolls.map((roll, n) => (n === way ? 0 : roll))
  const now: ProposalBallot = passed ? { ...open, passed: { way, atMs: nowMs, root, throughMs } } : { ...open, rolls, ...(was === undefined || was.way === way ? {} : { passed: was }) }
  return now.rolls.some(isOpen) ? { ...rest, ballots: p.ballots.map((other, n) => (n === at ? now : other)) } : null
}

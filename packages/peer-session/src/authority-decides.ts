/**
 * How what takes the agreement of several is decided (docs/POWERS.md §5): one ballot for each rule that asks for it, who may vote in it, when enough agree,
 * how long it waits then, who stops it meanwhile, and what came of voices that stand in a domain of their own. Which rules something asks for says the
 * rights module, and the fold does what was decided (`authority-fold.ts`): here voices are counted and nothing is judged. With it comes what changes the
 * settings of topics (`authority-settings.ts`). Few pages have any of it, so it loads with the first such rule or setting (`AuthorityCheck.decides`).
 * How a ballot stands says `authority-counts.ts`.
 */
import { accountSubject, agreesOf, closesMs, decide, decidingOf, fromOf, isAtOrBelow, MAX_VOICES, nameAt, placeOfNamed, readDecidingRule, setOf, startMinute, type Enough, type Place, type RowId, type Rule, type RuleRow, type Says } from '@chronolog/authority'
import { bytesToHex, equalBytes, hexToBytes, principalOf, sameStep, sha256Sync, type PrincipalId } from '@chronolog/canonical'
import { encodeKernelCbor, type LogEntry, type ShownRows } from '@chronolog/kernel'
import { fallbackOf, inPlaces } from './authority-acts.js'
import { agreesFor, isFor, isOpen, openedAt, signersNeed, standOf } from './authority-counts.js'
import { registerRowChanges, registerRowPath } from './authority-index.js'
import { writeStatement } from './authority-relations.js'
import { subjectsOf, type AuthorityState } from './authority-rights.js'
import type { AuthorityCheck } from './authority-sources.js'
import { bodyOf, speaksFor, votersOf } from './authority-voters.js'
import { equal } from './domain-records.js'
import { decisionTopic, outcomePath, voteOf, votesTopics } from './votes-binding.js'
import { assertionOf } from './authority-fold.js'
import { isJoined, mayAgree } from './authority-asked.js'
import { MAX_BALLOTS, MAX_PROPOSAL_TTL_MS, memberIndex, ruleInFull, type AuthorityRegisters, type AuthorityRejected, type ProposalBallot, type ProposalRegister } from './authority-registers.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { madeSince } from './judge-powers.js'

export { openedAt } from './authority-counts.js'
export { beginDomain, changeSettings, holdSettings } from './authority-settings.js'

export type Refusal = Pick<AuthorityRejected, 'code' | 'reason'>
const refuse = (code: AuthorityRejected['code'], reason: string): Refusal => ({ code, reason })

// Met by one entry

/**
 * Of these rules, which are met by who signed this one entry (`together`): who wrote it and who signs along, none of them on a sign-in service's word alone.
 * People count once whichever of their keys signs. No other key of theirs stands in for one that the rule names itself (`pid:`); in a group a device stands for its person. So two
 * keys of one owner take two rules. Which page asked (`from`) says whoever wrote the entry, so that has to be one of those who count: anybody else could write any page there.
 */
export function metByEntry(state: AuthorityState, asks: readonly RowId[], entry: Pick<LogEntry, 'by' | 'says' | 'along'> & Partial<Pick<LogEntry, 'id' | 'shown' | 'approved' | 'askedFrom'>>): readonly RowId[] {
  const { regs } = state, by = principalOf(entry.by)
  const keys = [...new Set([by, ...(entry.along ?? []).map(id => principalOf(bytesToHex(id)))])].filter(key => mayAgree(regs, key)), said = entry.says.flatMap(s => assertionOf(s) ?? [])
  return asks.filter(id => {
    const rule = regs.rules.get(id)
    return rule !== undefined && agreesOf(rule).some(enough => {
      if (enough.together !== true || (enough.from !== undefined && !(entry.approved === true && entry.askedFrom === enough.from)) || !isFor(enough, said, regs)) return false
      const people = votersOf(state, rule, enough, regs.timeMs, by), agreed = new Map<string, Says>()
      const as = (key: PrincipalId) => speaksFor(state, rule, enough, key, said, regs.timeMs)
      if (enough.from !== undefined && !(keys.includes(by) && as(by) !== null)) return false
      for (const key of keys) {
        const who = as(key)
        if (who !== null && people.includes(who)) agreed.set(who, 'yes')
      }
      return decide(decidingOf(enough, signersNeed(regs)), { people: people.length, openedMs: 0, nowMs: 0, voices: agreed }) === 'passed'
    })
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
function opened(state: AuthorityState, id: string, rule: RuleRow, ways: readonly Enough[], by: PrincipalId): ProposalBallot | Refusal {
  const { regs } = state
  let why = ways.length === 0 ? 'nobody can agree to it' : 'it takes their signatures in the entry itself'
  const rolls = ways.map((enough): readonly string[] | number => {
    if (enough.together === true) return []
    const people = votersOf(state, rule, enough, regs.timeMs, by), elsewhere = enough.votes !== undefined, problem = elsewhere ? votesProblem(regs, enough) : null
    if (problem !== null) why = problem
    else if (people.length === 0) why = 'nobody whom it names is here'
    else if (!elsewhere && people.length > MAX_VOICES) why = `more than ${MAX_VOICES} people decide with their voices in a domain of its own (\`votes\`)`
    else return elsewhere ? people.length : people
    return elsewhere ? 0 : []
  })
  if (!rolls.some(isOpen)) return refuse('AUTHORITY_RULE_ASKS', `rule ${rule.id} at ${rule.at}: ${why}`)
  return { rule: rule.id, at: rule.at, rolls, ...(rolls.some(roll => typeof roll === 'number' && roll > 0) ? { vote: voteOf(id, rule.id) } : {}) }
}
/** The ballots for these rules, with everybody who may vote in them from now on, or why there can be none. */
export function ballotsOf(state: AuthorityState, id: string, asks: readonly RowId[], by: PrincipalId): readonly ProposalBallot[] | Refusal {
  const out: ProposalBallot[] = [], { regs } = state
  for (const ask of inPlaces(regs.rules, asks)) {
    const rule = regs.rules.get(ask), ballot = rule === undefined ? refuse('AUTHORITY_RULE_UNKNOWN', `no rule ${ask}`) : opened(state, id, rule, agreesOf(rule), by)
    if ('code' in ballot) return ballot
    out.push(ballot)
  }
  return out.length > MAX_BALLOTS ? refuse('AUTHORITY_MALFORMED', `it takes ${out.length} decisions, and ${MAX_BALLOTS} is the most for one proposal`) : out
}

/**
 * An open proposal with a ballot for each of `asks`: those it has stay as they are, and a rule that came in later gets one with everybody who may vote now. Voices
 * that were given before count in it if they are theirs.
 */
export function alsoAsked(state: AuthorityState, id: string, p: ProposalRegister, asks: readonly RowId[]): ProposalRegister | Refusal {
  const more = ballotsOf(state, id, asks.filter(ask => !p.ballots.some(({ rule }) => rule === ask)), p.proposer)
  if ('code' in more) return more
  if (more.length === 0) return p
  const all = new Map([...p.ballots, ...more].map(ballot => [ballot.rule, ballot])), { passed: _, ...open } = p
  if (all.size > MAX_BALLOTS) return refuse('AUTHORITY_MALFORMED', `it takes ${all.size} decisions, and ${MAX_BALLOTS} is the most for one proposal`)
  return { ...open, ballots: inPlaces(state.regs.rules, all.keys()).map(rule => all.get(rule)!) }
}

// Those who stand by

/** What they propose in place of a rule (`fallbackOf`), as a rule by itself. */
export function fallbackRule(row: RuleRow): Rule {
  const made = fallbackOf(row)
  if (made === null) throw new Error(`nobody stands by for the rule ${row.id}`)
  const { relation: _r, instead: _i, ...rule } = made
  return rule
}
/** The ballot of those who stand by. They can do one thing: take the place of the people of that rule. */
export function fallbackBallots(state: AuthorityState, id: string, assertions: readonly AuthorityAssertion[], by: PrincipalId): readonly ProposalBallot[] | Refusal {
  const [a, ...more] = assertions, { regs } = state, rule = a?.relation === 'rule' && a.instead !== undefined ? regs.rules.get(a.instead) : undefined, only = rule === undefined ? null : fallbackOf(rule)
  if (rule === undefined || only === null || more.length > 0 || !equal(writeStatement(a!), writeStatement(only))) return refuse('AUTHORITY_MALFORMED', 'those who stand by can only put themselves in the place of the people of the rule')
  const ballot = opened(state, id, rule, agreesFor({ fallback: true }, rule), by)
  return 'code' in ballot ? ballot : [ballot]
}

// Counting

/**
 * Count every ballot anew: after a voice, and after whatever changes who counts. One in which enough agree has passed since then, and if they are enough no more
 * it has not: so its wait begins again. Null: refused, since one of its ballots can't pass any more.
 */
export function counted(state: AuthorityState, p: ProposalRegister, nowMs: number): ProposalRegister | null {
  const ballots: ProposalBallot[] = []
  for (const ballot of p.ballots) {
    const rule = state.regs.rules.get(ballot.rule)
    if (rule === undefined) return null
    const ways = agreesFor(p, rule), stand = standOf(state, p, ballot, nowMs), { passed: was, ...open } = ballot
    // By the way that lets it be done first
    const passed = stand.flatMap(({ is, way }) => (is === 'passed' ? [way === was?.way ? was : { way, atMs: nowMs }] : []))
      .reduce<NonNullable<ProposalBallot['passed']> | undefined>((a, b) => (a === undefined || b.atMs + (ways[b.way]!.waitMs ?? 0) < a.atMs + (ways[a.way]!.waitMs ?? 0) ? b : a), undefined)
    if (passed === undefined && !stand.some(({ is }) => is === 'open')) return null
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
  return seat !== undefined && seat.since < startMinute(openedMs)
}
/** For whom a key speaks in one way of a ballot, by the name that the roll has or would have: itself, or its person. Null: for nobody who counts. */
export function voterIn(state: AuthorityState, p: ProposalRegister, { rule: id, rolls }: ProposalBallot, way: number, key: PrincipalId): string | null {
  const { regs } = state, rule = regs.rules.get(id), enough = rule === undefined ? undefined : agreesFor(p, rule)[way], roll = rolls[way]
  if (rule === undefined || enough === undefined || roll === undefined || !isOpen(roll) || !isFor(enough, p.assertions, regs)) return null
  const who = speaksFor(state, rule, enough, key, p.assertions, regs.timeMs)
  if (who === null) return null
  if (typeof roll !== 'number') return roll.includes(who) ? who : null
  return wasHere(regs, who, openedAt(p, rule)) && (enough.notAuthor !== true || votersOf(state, rule, enough, regs.timeMs, p.proposer).includes(who)) ? who : null
}
/** Whether a key counts in none of the ballots (`ProposalRegister.guest`). */
export const isGuest = (state: AuthorityState, p: ProposalRegister, key: PrincipalId): boolean =>
  !p.ballots.some(ballot => ballot.rolls.some((_, way) => voterIn(state, p, ballot, way, key) !== null))

/** Why the word of a key can't be taken into the authority now, or null. */
export function voiceRefused(state: AuthorityState, p: ProposalRegister, key: PrincipalId, nowMs: number): Refusal | null {
  const { regs } = state
  let counts = false
  for (const ballot of p.ballots) for (const [way, roll] of ballot.rolls.entries()) {
    if (typeof roll === 'number' || voterIn(state, p, ballot, way, key) === null) continue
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

/**
 * Whether what is proposed takes somebody out, or their voice by a rule at `place`, and not that of all. What they have or are in at other places than there and above gives them no
 * voice by it: that one of those goes along keeps nobody from stopping the rest.
 */
function takesOut(state: AuthorityState, assertions: ProposalRegister['assertions'], place: Place, who: string, nowMs: number): boolean {
  const { regs } = state, keys = (who.startsWith('pid:') ? [who] : [...memberIndex(regs).devices.get(who)?.keys() ?? []]).map(subject => principalOf(subject.slice(4))).filter(key => bodyOf(regs, key) === who)
  const gone = new Set(assertions.flatMap(a => (a.relation === 'revoke_device' || a.relation === 'revoke_keyring' ? [principalOf(a.principalHex)] : a.relation === 'ban' && a.banned && a.subject.startsWith('pid:') ? [principalOf(a.subject.slice(4))] : [])))
  const named = (subject: string): boolean => subject === who || keys.some(key => subject === `pid:${key}`)
  const counts = (at: Place): boolean => isAtOrBelow(place, at)
  const loses = (id: RowId): boolean => { const power = regs.powers.get(id); return power !== undefined && counts(power.at) && named(power.who) }
  return (keys.length > 0 && keys.every(key => gone.has(key))) || assertions.some(a => {
    switch (a.relation) {
      case 'remove_person': {
        if (!counts(a.at)) return false
        if ('account' in a.who) return who === accountSubject(a.who.account)
        const [source, seat] = a.who.seat
        return [...regs.groupMembers.values()].some(m => m.seen?.seat === seat && fromOf(m.group)?.source === source && named(m.member))
      }
      case 'ban': return a.banned && a.subject === who
      case 'end': {
        if ('id' in a) return loses(a.id)
        const made = madeSince(regs, a)
        return [...made.powers].some(loses) || (keys.length > 0 && keys.every(key => gone.has(key) || made.devices.has(key)))
          || [...made.members].some(key => { const m = regs.groupMembers.get(key); return m !== undefined && counts(placeOfNamed(fromOf(m.group)?.source ?? m.group).at) && named(m.member) })
      }
      // Another power in the place of theirs that isn't for them
      case 'power': return a.instead !== undefined && loses(a.instead) && !named(a.who)
      case 'group': {
        const group = nameAt(a.group, a.at), was = regs.fills.get(group)
        return was !== undefined && counts(a.at) && setOf(was.filled) !== setOf(a.filled) && subjectsOf(state, who, nowMs).includes(group)
      }
      case 'group_member': return a.remove === true && counts(a.at) && named(a.member)
      case 'rule': {
        const old = a.instead === undefined ? undefined : regs.rules.get(a.instead), votes = (rule: Rule & { readonly id?: RowId }) => agreesOf(rule).some(enough => votersOf(state, rule, enough, nowMs).includes(who))
        return old !== undefined && agreesOf(a).length > 0 && votes(old) && !votes(ruleInFull(regs, a))
      }
      default: return false
    }
  })
}
/**
 * As whom a key stops what was decided and waits, under each rule that lets them, by `stopKey`; or why it can't. Nobody stops what takes them out or takes
 * their voice, and nobody stops the same twice: so no one holds up the others for ever.
 */
export function stopsOf(state: AuthorityState, p: ProposalRegister, key: PrincipalId, nowMs: number): readonly { readonly key: string; readonly who: string }[] | Refusal {
  const out: { readonly key: string; readonly who: string }[] = [], { regs } = state
  let why = 'no rule that decided it lets them stop it'
  for (const { rule: id, passed } of p.ballots) {
    const rule = regs.rules.get(id), stop = rule === undefined || passed === undefined ? undefined : agreesOf(rule)[passed.way]?.stop
    const who = stop === undefined ? null : speaksFor(state, rule!, { of: stop, need: 1 }, key, p.assertions, nowMs)
    if (who === null) continue
    const at = stopKey(id, p.assertions), before = regs.stops.get(at)
    if (takesOut(state, p.assertions, rule!.at, who, nowMs)) why = 'nobody stops what takes them out'
    else if (before !== undefined && nowMs <= before.atMs + STOPS_MS && before.who.includes(who)) why = 'they stopped the same before'
    else out.push({ key: at, who })
  }
  return out.length > 0 ? out : refuse('AUTHORITY_UNAUTHORIZED', why)
}

// Carrying it out

/** A key of each who counts by a rule of the log: the one with the lowest id whose yes would count. */
function keysThatCount(state: AuthorityState): readonly PrincipalId[] {
  const { regs } = state
  const who = new Set([...regs.rules.values()].flatMap(rule => agreesOf(rule).flatMap(enough => votersOf(state, rule, enough, regs.timeMs))))
  return [...who].flatMap(body => {
    const keys = (body.startsWith('pid:') ? [body] : [...memberIndex(regs).devices.get(body)?.keys() ?? []]).map(subject => principalOf(subject.slice(4)))
    return keys.filter(key => bodyOf(regs, key) === body && mayAgree(regs, key)).sort().slice(0, 1)
  })
}
/** The keys that said yes to a proposal and still count in it. */
export const agreedTo = (state: AuthorityState, p: ProposalRegister): readonly PrincipalId[] =>
  Object.values(p.voices).flatMap(({ by, says }) => (says === 'yes' ? by.filter(key => mayAgree(state.regs, key) && !isGuest(state, p, key)) : []))
/**
 * Whether a statement is about whoever says it without naming them: a keyring is its enroller's, as a device is that comes in by a loan, guardians recover who set them, what is
 * lent is its lender's, and what an agent lent goes or stays by who signs for its new key.
 */
const ofItsSayer = (a: AuthorityAssertion): boolean =>
  (a.relation === 'admit' && a.as !== undefined && !('account' in a.as)) || (a.relation === 'guardians' && a.guardians !== null) || (a.relation === 'power' && a.from !== undefined) || a.relation === 'rekey'
/**
 * In whose name a proposal can be carried out, in the order in which that is tried: the first who may do all that it says does it. That is its proposer, and after them, by
 * their ids, those who said yes: nobody's rights are used for what they didn't agree to. While it is being opened nobody has said anything, so then it is those who count by some rule,
 * and whoever opens it looks whether they have a voice in it. Letting somebody in is the same act whoever does it, so there the proposer comes last: the log says the same of it,
 * whoever proposed it. What speaks of its sayer stays the proposer's: else a voter would get a keyring that somebody else holds, or lend what is theirs.
 */
export function doersOf(state: AuthorityState, p: ProposalRegister | Pick<ProposalRegister, 'proposer' | 'assertions'>): readonly PrincipalId[] {
  const proposer = isJoined(state.regs, p.proposer) ? [p.proposer] : []
  if (p.assertions.some(ofItsSayer)) return proposer
  const others = [...'voices' in p ? agreedTo(state, p) : keysThatCount(state)].sort()
  return [...new Set(p.assertions.every(a => a.relation === 'answer_join' && a.yes) ? [...others, ...proposer] : [...proposer, ...others])]
}

/** The registers that say how the log is set up, and what its programs are. Where one of them is another than when something passed, that waits anew. */
const SET_UP: ReadonlySet<string> = new Set([
  'bindings', 'settings', 'domainFinality', 'domainPrivacy', 'domainUses', 'registry', 'historyRetention', 'rules', 'signersRule', 'lawPolicy', 'powers', 'words', 'groupMembers', 'fills', 'guardians',
  'sources', 'domainSources', 'banned', 'invites', 'hosts', 'routes', 'releases',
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

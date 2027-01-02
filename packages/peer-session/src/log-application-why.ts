/**
 * Why somebody can do something in a log or can't, and what would change that (docs/AUTHORITY_MODEL.md §2.6). Every answer has ids, a sentence, and calls that can be made as they stand: each was tried
 * as the log judges it. It loads with the first question, and changes nothing.
 */
import {
  ACTS, isPlace, isRuntimeCapability, isSomebody, NEVER, NOT_HELD, PAGE, PAGE_WORDS, sealed, wayTo, type Condition, type Place, type PowerRow, type RowId, type Who,
} from '@chronolog/authority'
import { principalOf } from '@chronolog/canonical'
import { lacksIn } from '@chronolog/kernel'
import { COMMAND_WORD, PROGRAM_WORD, placeOf, type DeclaredWord } from '@chronolog/protocol'
import { heldAs, placeAt, targetOf } from './authority-acts.js'
import { confirmersOf, isJoined } from './authority-asked.js'
import { REFUSALS } from './authority-refusals.js'
import { givesWord, withheldFrom, type AuthorityRegisters } from './authority-registers.js'
import { actsAs, bossOf, can, holdersOf, mayTake, narrowedIn, rulesFor, subjectsOf, viaOf, wordsKnown, type AuthorityState } from './authority-rights.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { deviceSubjectOf } from './authority-values.js'
import { at as said, Trials } from './authority-trials.js'
import { subjectOf } from './asked-right.js'
import type { GivenPower, LentPower } from './log-application-rights.js'
import type { LogRules } from './log-application-rules.js'
import type { WhoDecides } from './log-session-rules.js'
import type { LogSession } from './log-session.js'
import { SessionError } from './operation-error.js'

/** One line of powers by which somebody has a word, from the one that was given to the one that names them. */
export interface WhyLine {
  readonly links: readonly { readonly id: RowId; readonly who: Who; readonly at: Place; readonly lender?: Who; readonly until?: number }[]
  /** The group or set by which they have it, where no power names them. */
  readonly through?: Who
  /** Null: without an end. */
  readonly until: number | null
  /** The power that ends first. */
  readonly endsBy?: RowId
  readonly tied: boolean
  readonly laws: readonly string[]
  readonly only: readonly Condition[]
}
/** What is missing. One kind, and always the one that has to be mended first. */
export type Missing =
  /** They are out, and have nothing here whatever they were given. `never`: a key that hasn't come in. */
  | { readonly kind: 'out'; readonly how: 'banned' | 'removed' | 'never' }
  /** Their person has it, and only a sign-in says that the device is theirs. */
  | { readonly kind: 'unconfirmed' }
  /** An agent without a key, or for which nobody answers. */
  | { readonly kind: 'rests'; readonly why: 'key' | 'person' }
  | { readonly kind: 'sealed'; readonly id: RowId; readonly at: Place }
  /** A power gives it to them, and a rule asks for more. */
  | { readonly kind: 'rule'; readonly rules: WhoDecides['rules'] }
  /** They have it under these conditions alone, of each line by which they do, and whoever asked reads not all of them. */
  | { readonly kind: 'narrowed'; readonly only: readonly (readonly Condition[])[] }
  /** The program that declares the word says so. */
  | { readonly kind: 'notLent'; readonly lend: 'never' | 'once' }
  | { readonly kind: 'over'; readonly id: RowId; readonly until: number }
  | { readonly kind: 'word' }
  /** A refusal that isn't about a word, or not about that alone: `text` says what to do. */
  | { readonly kind: 'refused'; readonly code: string }

interface FixWith {
  readonly give: GivenPower
  readonly lend: LentPower
  readonly propose: readonly AuthorityAssertion[]
  readonly endRule: RowId
  readonly rekey: string
  readonly confirmDevice: string
  readonly ban: string
  readonly agent: { readonly id: string; readonly person: string }
}
/**
 * A call that changes it: `app[do](with, ...more)`, on a device of somebody in `by`. `asks`: the rules by which others have to agree to it then, for which `app.decided` is there.
 * `needs`: what only whoever calls can add.
 */
export type Fix = { readonly [K in keyof FixWith]: { readonly do: K; readonly with: FixWith[K]; readonly more?: readonly unknown[]; readonly needs?: string; readonly by: readonly Who[]; readonly asks: readonly RowId[] } }[keyof FixWith]

/** The answer of `app.why`. */
export interface Why {
  readonly can: boolean
  /** Null for a refusal that is about no word. */
  readonly word: string | null
  readonly at: Place | null
  readonly who: Who
  /** Until when they have it. Null: without an end, or not at all. */
  readonly until: number | null
  /** By which powers, in the order in which they are used. None where a rule alone lets them. */
  readonly by: readonly WhyLine[]
  readonly missing?: Missing
  /** What would change that, the least first. None: nobody here can, as things are. */
  readonly fixes: readonly Fix[]
  /** The same in a sentence or two. */
  readonly text: string
}
/** One of whom `app.whoCan` names. */
export interface WhoCan {
  /** Somebody, or a set that nobody lists (`@anyone`). */
  readonly who: Who
  readonly until: number | null
  readonly line: readonly RowId[]
  /** The rules by which others have to agree each time. None: they do it alone. */
  readonly asks: readonly RowId[]
}
/** Where and about whom `app.why` is asked. */
export interface AskingWhy {
  /** A topic by its name, `/` for the whole log (the default), or any place. */
  readonly at?: string
  /** A key or its id, `acct:…`, an agent, or a set. By default this device. */
  readonly who?: Who
  /** The kinds of conditions that whoever asks reads (`Power.only`). */
  readonly reads?: readonly string[]
}

/** What it takes of the session. */
export interface WhyDesk { readonly session: Pick<LogSession, 'authority' | 'needOf' | 'nowMs'>; readonly rules: Pick<LogRules, 'told_'>; readonly me: string }

/** What is asked: a word as it was said, and the word and the acts that the log judges it by. */
interface Asked { readonly held: string; readonly word: string; readonly acts: readonly string[]; readonly target: string; readonly place: Place; readonly who: Who; readonly reads: readonly string[] }

const ending = (until: number): number | null => (until >= NEVER ? null : until)
const isText = (v: unknown): v is string => typeof v === 'string'

// ---- what is asked ----

/** The target of a place, however it is named. */
function targetNamed(at: string): string {
  const target = at === PAGE ? PAGE : isPlace(at) && !/^(?:topic|branch|keys):/u.test(at) ? targetOf(at) : placeOf(at, undefined)
  if (target === null) throw new SessionError('capability:place', `capability:place: ${JSON.stringify(at)} is no place`)
  return target
}
/** How many signs have to change until one word is the other. */
function apart(a: string, b: string): number {
  let row = Array.from({ length: b.length + 1 }, (_, i) => i)
  for (let i = 1; i <= a.length; i++) row = row.reduce<number[]>((next, up, j) => [...next, j === 0 ? i : Math.min(up + 1, next[j - 1]! + 1, row[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1))], [])
  return row.at(-1)!
}
/** A word that the log doesn't know is a slip of whoever asks, and no answer. */
function assertKnown(regs: AuthorityRegisters, word: string): void {
  const act = word.replace(/^(registry|words):.*$/u, '$1'), all = [...wordsKnown(regs)]
  if (isRuntimeCapability(word) || COMMAND_WORD.test(word) || (ACTS as readonly string[]).includes(act) || (PROGRAM_WORD.test(word) && all.includes(word))) return
  const near = [...['read', 'write', 'introduce', 'admit', 'bind', 'govern', 'moderate', 'decide', 'courier', 'anchor'], ...ACTS, ...all].map(known => [apart(word, known), known] as const)
    .filter(([far, known]) => far <= Math.max(1, Math.floor(known.length / 3))).sort(([a], [b]) => a - b).slice(0, 3).map(([, known]) => `\`${known}\``)
  throw new SessionError('capability:unknown', `capability:unknown: ${JSON.stringify(word)} is no word of this log${near.length > 0 ? `. Is ${near.join(' or ')} meant?` : ', and no program here declares it'}`)
}
function askedAbout(held: string, target: string, who: Who, reads: readonly string[]): Asked {
  const place = placeAt(target), { word, acts } = COMMAND_WORD.test(held) ? { word: 'write', acts: [] } : heldAs(held, place)
  return { held, word, acts, target, place, who, reads }
}
/** What a command needs besides `write`, as its topic's program says. Null: nothing, or that can't be told here. */
const needOf = (desk: WhyDesk, held: string, target: string): Promise<string | null> =>
  (COMMAND_WORD.test(held) && target.startsWith('topic:') ? desk.session.needOf(target.slice('topic:'.length), held.slice('do:'.length)).catch(() => null) : Promise.resolve(null))

/** What an error or an outcome says of itself. */
function refusalIn(about: unknown): { readonly code: string; readonly reason: string; readonly lacks?: { readonly word: string; readonly at: string; readonly who?: string }; readonly rules: readonly RowId[]; readonly together: boolean; readonly assertions: readonly AuthorityAssertion[] } | null {
  if (about === null || typeof about !== 'object') return null
  const { code, rejectionCode, reason, message, lacks, rules, together, assertions } = about as Readonly<Record<string, unknown>>
  const all = [rejectionCode, code, reason, message].filter(isText), lacking = lacks as { readonly word?: unknown; readonly at?: unknown; readonly who?: unknown } | undefined
  const found = isText(lacking?.word) && isText(lacking.at) ? { word: lacking.word, at: lacking.at, ...(isText(lacking.who) ? { who: lacking.who } : {}) } : all.flatMap(text => lacksIn(text) ?? [])[0]
  if (all.length === 0 && found === undefined) return null
  return {
    code: (all[0] ?? '').split(':')[0]!, reason: isText(reason) ? reason : isText(message) ? message : '', ...(found === undefined ? {} : { lacks: found }),
    rules: Array.isArray(rules) ? rules.filter(isText) : [], together: together === true, assertions: Array.isArray(assertions) ? assertions as readonly AuthorityAssertion[] : [],
  }
}

// ---- what they have ----

/** Whether they can do it by themselves. A key has to be in for that, whatever it was given. */
function has(state: AuthorityState, { word, acts, target, who, reads }: Asked, nowMs: number): boolean {
  if (who.startsWith('pid:') && !isJoined(state.regs, who.slice('pid:'.length))) return false
  if (acts.length === 0) {
    if (!can(state, who, word, target, nowMs, reads)) return false
    // (for a program's own word others were asked as it was given: nobody is asked again as it is used)
    if (PROGRAM_WORD.test(word) || rulesFor(state, { word, target, acts }).length === 0) return true
  }
  // Having the word isn't doing it alone where a rule asks others. `mayTake` reads no conditions, so with `reads` only what it asks counts
  const { until, asks } = mayTake(state, who, { word, target, acts }, nowMs, [])
  return asks.length === 0 && ((acts.length === 0 && reads.length > 0) || (until !== NOT_HELD && nowMs <= until))
}
function linesOf({ state, regs, nowMs }: Trials, { word, target, who, reads }: Asked): readonly WhyLine[] {
  const own = actsAs(state, who)
  return viaOf(state, who, word, target, nowMs, reads).map(({ id, links, until, tied, laws, only }) => {
    const rows = links.flatMap(link => regs.powers.get(link) ?? []), named = regs.powers.get(id)?.who, ends = rows.find(row => row.until !== undefined && row.until === until)
    return {
      links: rows.map(({ id, who, at, lender, until }) => ({ id, who, at, ...(lender === undefined ? {} : { lender }), ...(until === undefined ? {} : { until }) })),
      ...(named === undefined || named === who || named === own ? {} : { through: named }), until: ending(until), ...(ends === undefined ? {} : { endsBy: ends.id }), tied, laws, only,
    }
  })
}
/** The powers that name them, or a set that they are in, and give this word there, whatever keeps it from them: an end, a condition, a rule. */
function rowsFor({ state, regs, nowMs }: Trials, { word, place, who }: Asked): readonly PowerRow[] {
  const way = wayTo(place)
  return [...new Set([who, ...subjectsOf(state, who, nowMs)])].flatMap(name => regs.powersOf(name)).filter(p => way.includes(p.at) && givesWord(regs.words, { may: p.may, ...(p.except === undefined ? {} : { except: p.except }) }, word))
}
/** How far the program that declares a word lets it be lent. */
const lendOf = (regs: AuthorityRegisters, word: string): DeclaredWord['lend'] => {
  const all = [...regs.bindings.values()].flatMap(({ words }) => (words !== undefined && Object.hasOwn(words, word) ? [words[word]!.lend] : []))
  return all.includes('never') ? 'never' : all.includes('once') ? 'once' : undefined
}

/** The first thing that keeps them from it. */
async function missingIn(desk: WhyDesk, trials: Trials, asked: Asked): Promise<Missing> {
  const { state, regs, nowMs } = trials, { who, word, acts, target } = asked, key = who.startsWith('pid:') ? principalOf(who.slice('pid:'.length)) : undefined, own = actsAs(state, who)
  if (own === null) return { kind: 'out', how: regs.banned.has(who) || (key !== undefined && regs.banned.has(`acct:${regs.accounts.get(key) ?? ''}`)) ? 'banned' : 'removed' }
  if (key !== undefined && !isJoined(regs, key)) return { kind: 'out', how: 'never' }
  if (own !== who && withheldFrom(regs, who)?.has(word) === true && can(state, own, word, target, nowMs)) return { kind: 'unconfirmed' }
  const boss = bossOf(state, who)
  if (boss !== undefined) {
    if (boss === null || actsAs(state, `acct:${boss}`) === null) return { kind: 'rests', why: 'person' }
    if (regs.agents.get(own.slice('acct:'.length))?.key === null) return { kind: 'rests', why: 'key' }
  }
  const seal = rulesFor(state, { word, target, acts }).find(sealed)
  if (seal !== undefined) return { kind: 'sealed', id: seal.id, at: seal.at }
  const { asks } = mayTake(state, who, { word, target, acts }, nowMs, []), rows = rowsFor(trials, asked), live = rows.filter(p => p.until === undefined || nowMs <= p.until)
  const narrowed = viaOf(state, who, word, target, nowMs, narrowedIn(regs)).map(({ only }) => only).filter(only => only.length > 0)
  const lend = lendOf(regs, word), given = live.some(p => p.only === undefined && p.from === undefined && (lend !== 'never' || p.may.includes(word)))
  if (asks.length > 0 || (narrowed.length === 0 && given)) {
    const rules = rulesFor(state, { word, target, acts }).filter(({ id }) => asks.length === 0 || asks.includes(id))
    if (rules.length > 0) return { kind: 'rule', rules: await desk.rules.told_(rules) }
  }
  if (narrowed.length > 0) return { kind: 'narrowed', only: narrowed }
  if (lend !== undefined && live.some(p => p.from !== undefined || (lend === 'never' && (p.may.includes('*') || trials.isAgent(p.who))))) return { kind: 'notLent', lend }
  // One that ran out itself, or a loan of theirs that hangs on one that did
  const over = rows.flatMap(p => [p, ...(p.from === undefined || p.from === 'me' ? [] : [regs.powerNamed(p.from) ?? p])]).filter(p => p.until !== undefined && p.until < nowMs).sort((a, b) => b.until! - a.until!)[0]
  return over === undefined ? { kind: 'word' } : { kind: 'over', id: over.id, until: over.until! }
}

// ---- what would change that ----

function fixesFor(trials: Trials, asked: Asked, missing: Missing): readonly Fix[] {
  const { state, regs, nowMs } = trials, { who, word, place, target } = asked, own = actsAs(state, who) ?? who, good = (after: AuthorityState): boolean => has(after, asked, nowMs)
  const boss = bossOf(state, who), person = boss == null ? [] : [`acct:${boss}`]
  const ended = (id: RowId): readonly Fix[] =>
    trials.able([{ relation: 'end', id }], trials.people([], ['govern', targetOf(regs.rules.get(id)?.at ?? '/') ?? PAGE], ['govern', PAGE]), good).map(able => ({ do: 'endRule', with: id, ...able }))
  const gifts = (): readonly Fix[] => {
    if (PAGE_WORDS.has(word) && place !== '/') return []
    if (word === 'device' || word.startsWith('act:')) return []
    const to = own, may = [word], people = trials.people(person, [word, target], ['admit', target], ['govern', target])
    const give = (): readonly Fix[] => trials.able([{ relation: 'power', who: to, may, at: place }], people, good).map(able => ({ do: 'give', with: { who: to, may, at: place }, ...able }))
    const lend = (): readonly Fix[] => (isSomebody(to) || to.startsWith('grp:')
      ? trials.able([{ relation: 'power', who: to, may, at: place, from: 'me' }], people, good).map(able => ({ do: 'lend', with: { to, may, at: place }, ...able })) : [])
    for (const way of boss === undefined ? [give, lend] : [lend, give]) { const fixes = way(); if (fixes.length > 0) return fixes }
    return []
  }
  switch (missing.kind) {
    case 'out': {
      if (missing.how !== 'banned') return missing.how === 'never' ? gifts() : []
      return [who, ...(who.startsWith('pid:') ? [`acct:${regs.accounts.get(principalOf(who.slice('pid:'.length))) ?? ''}`] : [])].filter(subject => regs.banned.has(subject))
        .flatMap(subject => trials.able([{ relation: 'ban', subject, banned: false }], trials.people([], ['moderate', PAGE], ['admit', PAGE])).map((able): Fix => ({ do: 'ban', with: subject, more: [false], ...able })))
    }
    case 'unconfirmed': {
      const key = principalOf(who.slice('pid:'.length)), by = confirmersOf(trials.genesis, regs, state, key, nowMs)
      return by === null ? [] : [{ do: 'confirmDevice', with: key, by: [...by.devices, ...by.keys, ...by.others].map(deviceSubjectOf), asks: [] }]
    }
    case 'rests': {
      const id = own.slice('acct:'.length)
      if (missing.why === 'key') return [{ do: 'rekey', with: id, needs: 'the agent\'s new key as the second argument: `agentKeyOf(identity, logId, id, person)`, made where that key is', by: person, asks: [] }]
      const some = trials.people([], ['admit', PAGE]).filter(p => p.startsWith('acct:') && !trials.isAgent(p))
      return some.flatMap(p => trials.able([{ relation: 'agent', id, person: p.slice('acct:'.length), at: '/' }], [p]).map((able): Fix => (
        { do: 'agent', with: { id, person: p.slice('acct:'.length) }, needs: '`key`, which the agent\'s key signed for that person (`agentKeyOf`)', ...able }))).slice(0, 1)
    }
    case 'sealed': return ended(missing.id)
    case 'rule': return [...gifts(), ...missing.rules.flatMap(({ id }) => ended(id))]
    case 'refused': return []
    default: return gifts()
  }
}

// ---- in words ----

const CAN: { readonly [K in keyof FixWith]: string } = {
  give: 'can give it', lend: 'can lend it', propose: 'can propose it', endRule: 'can end that rule', rekey: 'can give it a key', confirmDevice: 'can confirm it', ban: 'can lift the ban', agent: 'can answer for it',
}
function inWords(trials: Trials, { held, word, place, who }: Asked, missing: Missing | null, until: number | null, fixes: readonly Fix[]): string {
  const name = trials.name(who), what = `\`${held}\` ${said(place)}`, day = (ms: number): string => new Date(ms).toISOString()
  const first = missing === null ? `${name} can do ${what}${until === null ? '' : ` until ${day(until)}`}.` : ((): string => {
    switch (missing.kind) {
      case 'out': return missing.how === 'never' ? `${name} hasn't come in to this log.` : `${name} ${missing.how === 'banned' ? 'is banned' : 'was removed'}, and has nothing here.`
      case 'unconfirmed': return `${name} has ${what}, but only a sign-in says that this device is theirs: another device, a passkey or a recovery code of theirs has to say it too.`
      case 'rests': return missing.why === 'key' ? `${name} has no key, and rests until it gets one.` : `Nobody answers for ${name}, so it rests.`
      case 'sealed': return `\`${held}\` is sealed by a rule ${said(missing.at)}.`
      case 'rule': return `A power gives ${name} ${what}, and a rule asks for more: ${trials.asked(missing.rules.map(({ id }) => id))}.`
      case 'narrowed': return `${name} has ${what} only under conditions (${missing.only.map(line => line.map(saidOf).join(' and ')).join(', or ')}), so it counts only where the program reads these.`
      case 'notLent': return `The program that declares \`${word}\` says that it is ${missing.lend === 'never' ? 'never lent, and no part of `*`: it is given by its name' : 'lent once and no further'}.`
      case 'over': return `${name} had ${what} until ${day(missing.until)}.`
      case 'word': return `${name} has no ${what}.`
      case 'refused': return refusedText(missing.code)
    }
  })()
  const how = fixes.slice(0, 2).map(({ do: call, by, asks }) => `${trials.names(by)} ${CAN[call]}${asks.length > 0 ? ` if others agree (${trials.asked(asks)})` : ''}.`)
  return [first, ...how, ...(missing !== null && missing.kind !== 'refused' && fixes.length === 0 ? ['As things are nobody here can change that in one step.'] : [])].join(' ')
}
const saidOf = (c: Condition): string => ('n' in c ? `${c.n} uses${c.per === undefined ? '' : ` in ${c.per} ms`}${c.each === undefined ? '' : ` for each ${c.each}`}` : `${c.of}: ${c.any.join(', ')}`)
const refusedText = (code: string): string => (Object.hasOwn(REFUSALS, code) ? REFUSALS[code as keyof typeof REFUSALS] : `The log refused it (${code}).`)

// ---- the calls ----

/** `LogApplicationSession.why`. */
export async function why(desk: WhyDesk, about: unknown, { at = '/', who = desk.me, reads = [] }: AskingWhy = {}): Promise<Why> {
  const trials = await Trials.of(desk.session.authority!.latest(), desk.session.nowMs())
  if (typeof about === 'string') {
    assertKnown(trials.regs, about)
    return whyOf(desk, trials, askedAbout(about, targetNamed(at), subjectOf(who), reads))
  }
  const refusal = refusalIn(about), me = subjectOf(who)
  if (refusal === null) throw new SessionError('why:about', 'why:about: ask with a word, or with an error or an outcome of this log')
  const { code, lacks, rules, together, assertions, reason } = refusal
  if (code === 'AUTHORITY_RULE_ASKS') {
    const fixes: readonly Fix[] = assertions.length === 0 ? [] : [{ do: 'propose', with: assertions, by: [me], asks: rules }]
    const known = await desk.rules.told_(rules.flatMap(id => trials.regs.rules.get(id) ?? []))
    return {
      can: false, word: null, at: null, who: me, until: null, by: [], missing: { kind: 'rule', rules: known }, fixes,
      text: `Others have to agree to this: ${trials.asked(rules)}. ${together ? 'They can sign it with you, in an approval window: `app.decided` with `approved`.' : 'Make the same call through `app.decided`, which asks them.'}`,
    }
  }
  if (lacks !== undefined) {
    const found = await whyOf(desk, trials, askedAbout(lacks.word, lacks.at, subjectOf(lacks.who ?? who), reads))
    // What is refused for how they have it says so itself, and so does what they have by now or for less long
    if (!HOW.has(code) && (!found.can || !Object.hasOwn(REFUSALS, code))) return found
    return { ...found, can: false, missing: { kind: 'refused', code }, fixes: [], text: `${refusedText(code)} (${reason})` }
  }
  return { can: false, word: null, at: null, who: me, until: null, by: [], missing: { kind: 'refused', code }, fixes: [], text: `${refusedText(code)}${reason === '' ? '' : ` (${reason})`}` }
}
/** Refusals of somebody who has the word, for the way they have it. */
const HOW: ReadonlySet<string> = new Set(['AUTHORITY_LENT', 'AUTHORITY_TIED', 'AUTHORITY_LAWS_DROPPED', 'AUTHORITY_ONLY_DROPPED'])

async function whyOf(desk: WhyDesk, trials: Trials, asked: Asked): Promise<Why> {
  const can = has(trials.state, asked, trials.nowMs), by = linesOf(trials, asked)
  if (can) {
    // A command may need a word of its own besides `write`
    const need = await needOf(desk, asked.held, asked.target)
    if (need !== null) return whyOf(desk, trials, askedAbout(need, asked.target, asked.who, asked.reads))
    const until = by.length === 0 || by.some(line => line.until === null) ? null : Math.max(...by.map(line => line.until!))
    return { can, word: asked.held, at: asked.place, who: asked.who, until, by, fixes: [], text: inWords(trials, asked, null, until, []) }
  }
  const missing = await missingIn(desk, trials, asked), fixes = fixesFor(trials, asked, missing)
  return { can, word: asked.held, at: asked.place, who: asked.who, until: null, by, missing, fixes, text: inWords(trials, asked, missing, null, fixes) }
}

/** `LogApplicationSession.whoCan`. */
export async function whoCan(desk: WhyDesk, held: string, { at = '/' }: Pick<AskingWhy, 'at'> = {}): Promise<readonly WhoCan[]> {
  const trials = await Trials.of(desk.session.authority!.latest(), desk.session.nowMs()), { state, regs, nowMs } = trials, target = targetNamed(at)
  assertKnown(regs, held)
  const need = await needOf(desk, held, target), one = (who: Who): readonly Asked[] => [held, ...(need === null ? [] : [need])].map(word => askedAbout(word, target, who, []))
  const { word, place, acts } = one('/')[0]!, out: WhoCan[] = [], all = new Set([...holdersOf(state, word, target, nowMs), ...[...regs.powers.values()].filter(p => p.only === undefined && wayTo(place).includes(p.at)).map(p => p.who)])
  for (const who of all) {
    const asked = one(who)
    if (asked.every(a => has(state, a, nowMs))) {
      const lines = asked.map(a => linesOf(trials, a)), ends = lines.flatMap(([line]) => (line === undefined ? [] : [line.until ?? NEVER]))
      out.push({ who, until: ending(Math.min(NEVER, ...ends)), line: lines.at(-1)?.[0]?.links.map(({ id }) => id) ?? [], asks: [] })
      continue
    }
    const { until, asks } = mayTake(state, who, { word, target, acts }, nowMs, [])
    if (asks.length > 0 && need === null) out.push({ who, until: until === NOT_HELD ? null : ending(until), line: linesOf(trials, asked[0]!)[0]?.links.map(({ id }) => id) ?? [], asks })
  }
  return out.sort((a, b) => a.asks.length - b.asks.length || (a.who < b.who ? -1 : 1))
}

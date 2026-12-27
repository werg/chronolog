/**
 * How a proposal is decided: the standard rule (docs/AUTHORITY_MODEL.md §2.9). A log's authority counts by it, and so does the program
 * `chronolog/votes`, which is bundled from this file. So there is one way of counting, wherever the voices stand.
 *
 * It is a part of the protocol. Every device and service comes to the state of a log by it, so a release that counts differently, whatever
 * the reason, needs a new protocol number. Whoever wants another way of counting binds a program of their own to the domain of the voices.
 *
 * No imports: the program is made of this text.
 */

/** So many, or a part of all: `[2, 3]`. */
export type Part = number | readonly [n: number, d: number]

export interface DecidingRule {
  /** How many have to say yes: a number, or more than this part. */
  readonly need: Part
  /** Of whom that part is taken: of all who may vote, or with `voices` of those who said yes or no. */
  readonly of?: 'voices'
  /** At least so many, or this part of all, have to say something, if only that they abstain. */
  readonly least?: Part
  /** How long voices come in: then it is decided, and not before. Without it a proposal has passed as soon as enough say yes. */
  readonly voteMs?: number
}
export interface DecidingRules extends DecidingRule {
  /** Other rules for some kinds of change, by the names of their relations, and of the settings of a topic by their parts (`bind`, `settings.order`). */
  readonly kinds?: Readonly<Record<string, DecidingRule>>
}
/** What somebody says of a proposal. `for`: this other voter's word counts for them too, whichever it is. */
export type Says = 'yes' | 'no' | 'abstain' | { readonly for: string }

export interface Asked {
  /** What the proposal does. Each kind's rule has to be met. */
  readonly kinds: readonly string[]
  /** How many could vote when it was made. */
  readonly people: number
  readonly openedMs: number
  readonly nowMs: number
  /** One each, by a name that says nothing about the voter: no rule asks whose it is. */
  readonly voices: ReadonlyMap<string, Says>
}

/** The longest that voices can come in: a proposal then has some days left in which somebody carries on with it. */
export const MAX_VOTE_MS = 21 * 86_400_000
/** So many people decide in a log's authority itself. More have a domain for their voices. */
export const MAX_VOICES = 64

/** Voices in a domain of their own stand in topics by the first digits of the voter's name, so that each stays small. */
export const voiceShard = (voter: string, people: number): string => voter.slice(0, people > 4096 ? 2 : 1)

const rulesOf = (rules: DecidingRules, kinds: readonly string[]): readonly DecidingRule[] =>
  [...new Set(kinds.map(kind => (rules.kinds !== undefined && Object.hasOwn(rules.kinds, kind) ? rules.kinds[kind]! : rules)))]

/** Up to when voices count (exclusive); null: until it has passed. */
export function closesMs(rules: DecidingRules, kinds: readonly string[], openedMs: number): number | null {
  const long = Math.max(0, ...rulesOf(rules, kinds).map(r => r.voteMs ?? 0))
  return long === 0 ? null : openedMs + long
}

/** How many say what, each who named another by that one's word. Those who only name each other say nothing. */
export function tally(voices: ReadonlyMap<string, Says>): { readonly yes: number; readonly no: number; readonly abstain: number } {
  const out = { yes: 0, no: 0, abstain: 0 }, words = new Map<string, 'yes' | 'no' | 'abstain' | null>()
  for (const name of voices.keys()) {
    const path: string[] = []
    let at = name, word: 'yes' | 'no' | 'abstain' | null
    for (;;) {
      if (words.has(at)) { word = words.get(at)!; break }
      words.set(at, null)
      path.push(at)
      const says = voices.get(at)
      if (typeof says !== 'object') { word = says ?? null; break }
      at = says.for
    }
    for (const p of path) words.set(p, word)
    if (word !== null) out[word]++
  }
  return out
}

/** Whether a proposal has passed, was refused, or is still open. */
export function decide(rules: DecidingRules, { kinds, people, openedMs, nowMs, voices }: Asked): 'passed' | 'refused' | 'open' {
  const closes = closesMs(rules, kinds, openedMs)
  if (closes !== null && nowMs < closes) return 'open'
  const { yes, no, abstain } = tally(voices), took = yes + no + abstain
  const met = ({ need, of, least = 0 }: DecidingRule): boolean =>
    (typeof need === 'number' ? yes >= need : yes * need[1] > (of === 'voices' ? yes + no : people) * need[0]) &&
    (typeof least === 'number' ? took >= least : took * least[1] >= people * least[0])
  return rulesOf(rules, kinds).every(met) ? 'passed' : closes === null ? 'open' : 'refused'
}

/** With fewer people than this some kind of change could never pass, if `people` may vote. */
export function fewest(rules: DecidingRules, people: number): number {
  return Math.max(...[rules, ...Object.values(rules.kinds ?? {})].map(({ need, of, least = 0 }) => Math.max(
    typeof need === 'number' ? need : of === 'voices' ? 1 : Math.floor(people * need[0] / need[1]) + 1,
    typeof least === 'number' ? least : Math.ceil(people * least[0] / least[1]))))
}

const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 1 && (v as number) <= 1_000_000
const readPart = (v: unknown): Part | null => {
  if (isCount(v)) return v
  const [n, d, ...more] = Array.isArray(v) ? v as unknown[] : []
  return isCount(n) && isCount(d) && d <= 1000 && n < d && more.length === 0 ? [n, d] : null
}

/** One rule in the only form it has, or null. */
function readRule(v: Readonly<Record<string, unknown>>): DecidingRule | null {
  const need = readPart(v['need']), least = v['least'] === undefined ? undefined : readPart(v['least']), { of, voteMs } = v
  if (need === null || least === null || (of !== undefined && (of !== 'voices' || typeof need === 'number'))) return null
  if (voteMs !== undefined && (!isCount(Number(voteMs) / 60_000) || typeof voteMs !== 'number' || voteMs > MAX_VOTE_MS)) return null
  // Without an end the first to speak would decide
  if ((of !== undefined || least !== undefined) && voteMs === undefined) return null
  return { need, ...(of === undefined ? {} : { of: 'voices' }), ...(least === undefined ? {} : { least }), ...(voteMs === undefined ? {} : { voteMs: voteMs }) }
}

const RULE = ['need', 'of', 'least', 'voteMs']
const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> => v !== null && typeof v === 'object' && !Array.isArray(v)
/** Rules from outside in the only form they have, or null. `voteMs` are whole minutes. */
export function readRules(v: unknown): DecidingRules | null {
  if (!isRecord(v) || Object.keys(v).some(k => k !== 'kinds' && !RULE.includes(k))) return null
  const rule = readRule(v), kinds: Record<string, DecidingRule> = {}
  if (rule === null) return null
  if (v['kinds'] === undefined) return rule
  if (!isRecord(v['kinds'])) return null
  const names = Object.keys(v['kinds']).sort()
  if (names.length === 0 || names.length > 32) return null
  for (const name of names) {
    const given = v['kinds'][name], one = isRecord(given) && Object.keys(given).every(k => RULE.includes(k)) ? readRule(given) : null
    if (one === null || !/^(?:(?!settings$)[a-z_]{1,64}|settings\.(?:order|readers|limits|allows))$/u.test(name)) return null
    kinds[name] = one
  }
  return { ...rule, kinds }
}

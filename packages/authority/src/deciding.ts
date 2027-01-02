/**
 * Whether enough agree (docs/POWERS.md §5). A log's authority counts by it, and so does the program `chronolog/votes`, which is bundled
 * from this file. So there is one way of counting, wherever the voices stand. Whose voices they are, and for what, say the rules (`rule.ts`).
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
/** What somebody says of a proposal. `for`: this other voter's word counts for them too, whichever it is. */
export type Says = 'yes' | 'no' | 'abstain' | { readonly for: string }

export interface Asked {
  /** How many could vote when the ballot was opened. */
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

/** Up to when voices count (exclusive); null: until it has passed. */
export const closesMs = ({ voteMs }: DecidingRule, openedMs: number): number | null => (voteMs === undefined ? null : openedMs + voteMs)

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

/** Whether a ballot has passed, was refused, or is still open. */
export function decide(rule: DecidingRule, { people, openedMs, nowMs, voices }: Asked): 'passed' | 'refused' | 'open' {
  const { need, of, least = 0 } = rule, closes = closesMs(rule, openedMs)
  if (closes !== null && nowMs < closes) return 'open'
  const { yes, no, abstain } = tally(voices), took = yes + no + abstain
  const met = (typeof need === 'number' ? yes >= need : yes * need[1] > (of === 'voices' ? yes + no : people) * need[0]) &&
    (typeof least === 'number' ? took >= least : took * least[1] >= people * least[0])
  return met ? 'passed' : closes === null ? 'open' : 'refused'
}

/** With fewer people than this nothing could ever pass, if `people` may vote. */
export const fewest = ({ need, of, least = 0 }: DecidingRule, people: number): number => Math.max(
  typeof need === 'number' ? need : of === 'voices' ? 1 : Math.floor(people * need[0] / need[1]) + 1,
  typeof least === 'number' ? least : Math.ceil(people * least[0] / least[1]))

const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 1 && (v as number) <= 1_000_000
const readPart = (v: unknown): Part | null => {
  if (isCount(v)) return v
  const [n, d, ...more] = Array.isArray(v) ? v as unknown[] : []
  return isCount(n) && isCount(d) && d <= 1000 && n < d && more.length === 0 ? [n, d] : null
}

const RULE = ['need', 'of', 'least', 'voteMs']
/** A rule from outside in the only form it has, or null. `voteMs` are whole minutes. */
export function readDecidingRule(v: unknown): DecidingRule | null {
  if (v === null || typeof v !== 'object' || Array.isArray(v) || Object.keys(v).some(k => !RULE.includes(k))) return null
  const given = v as Readonly<Record<string, unknown>>, need = readPart(given['need']), least = given['least'] === undefined ? undefined : readPart(given['least']), { of, voteMs } = given
  if (need === null || least === null || (of !== undefined && (of !== 'voices' || typeof need === 'number'))) return null
  if (voteMs !== undefined && (!isCount(Number(voteMs) / 60_000) || typeof voteMs !== 'number' || voteMs > MAX_VOTE_MS)) return null
  // Without an end the first to speak would decide
  if ((of !== undefined || least !== undefined) && voteMs === undefined) return null
  return { need, ...(of === undefined ? {} : { of: 'voices' }), ...(least === undefined ? {} : { least }), ...(voteMs === undefined ? {} : { voteMs }) }
}

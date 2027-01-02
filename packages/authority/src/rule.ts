/**
 * How something must be done at a place: the `rule` row (docs/POWERS.md §2.3, §5). This is its form and nothing of its meaning: which rules an act
 * is asked for says the rights module (`rights.ts`), and whether enough agree says `deciding.ts`.
 */
import { bytesToHex, concatBytes, isTopicName, sha256Sync, utf8, type PrincipalId } from '@chronolog/canonical'
import { isLogWord, PROGRAM_WORD } from '@chronolog/protocol'
import { MAX_VOTE_MS, type DecidingRule, type Part } from './deciding.js'
import { subjectKind, type SubjectKind } from './model.js'
import { isPlace, type Place } from './place.js'
import type { Made } from './power.js'

/** The id of a row, as hex: of what made it (`rowIdOf`) and its place in that. */
export type RowId = string
/**
 * `source`: the entry that says it; of a row that is proposed the proposal, so that voters know by its id what they decide about; of one of the genesis
 * the log, whose rules are numbered from 0 on. `index`: of a statement in its entry, or `MORE_ROWS` and up.
 */
export function rowIdOf(source: string, index: number): RowId {
  const at = new Uint8Array(4)
  new DataView(at.buffer).setUint32(0, index)
  return bytesToHex(sha256Sync(concatBytes(utf8('chronolog/row/v1\0'), utf8(source), at)))
}

/**
 * From here on are numbered the powers of the genesis, and those that an entry makes by other statements than `power` (`redeem`, `answer_join`, an agent's sign-in), one
 * after the other over the whole entry. So none of these meets the index of a statement or of a rule of the genesis.
 */
export const MORE_ROWS = 0x1_0000
/**
 * What ends. A power, a rule or an invitation by its id. Or all that was made by a power or a key (one that was stolen) at or after `since`, in the log's time, and
 * what was made by that in turn, at the places that the author governs. An id and a key are both 32 bytes of a hash: the log looks for a row first.
 */
export type EndRow = { readonly id: RowId } | { readonly madeBy: RowId | PrincipalId; readonly since: number }

/** What changes how a log or a place is set up, and isn't a word. Of `registry` and `words` one name can be meant alone: `registry:<name>`. */
export const ACTS = Object.freeze([
  'settings.order', 'settings.readers', 'settings.limits', 'settings.allows',
  'registry', 'words', 'groups', 'audiences', 'rebind', 'release', 'withdraw', 'route', 'retention', 'laws', 'sources', 'guardians', 'agents', 'hosts', 'signers', 'renew',
] as const)
export type Act = (typeof ACTS)[number]
/** Coming in by oneself: what `named` and an approval of newcomers hold back. */
export const ENTERS = 'enter'
/** What a rule holds back: a word of the runtime, one of a program, `*` for every word but `enter`, or an act. */
export type Held = string
const NAMED_ACT = /^(?:registry|words):[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$/u
export const isHeld = (v: unknown): v is Held => typeof v === 'string' && (v === '*' || isLogWord(v) || PROGRAM_WORD.test(v) || (ACTS as readonly string[]).includes(v) || NAMED_ACT.test(v))

/**
 * Whoever is counted or meant. In a power any subject (`subjectKind`). A rule counts those that `isWho` takes: `@signers` and whoever was given a word there
 * (`has:<word>`) too, and none of `@joined`, `@unnamed`, `@owner` and `link:<id>`.
 */
export type Who = string
export const SIGNERS = '@signers'
/** Sets of a power that no rule counts. It may hold back giving to them (`Rule.to`). */
const UNCOUNTED: ReadonlySet<SubjectKind | null> = new Set([null, 'joined', 'unnamed', 'owner', 'link'])
/** Nobody is given `enter` as a right, so nobody counts by it. */
const isCountedWord = (word: string): boolean => word !== ENTERS && (isLogWord(word) || PROGRAM_WORD.test(word))
export const isWho = (v: unknown): v is Who => typeof v === 'string' && (v === SIGNERS || !UNCOUNTED.has(subjectKind(v)) || (v.startsWith('has:') && isCountedWord(v.slice(4))))

/** More than this part, of all who count or of those who said yes or no. */
export interface Share { readonly part: readonly [n: number, d: number]; readonly of: 'all' | 'voices' }
export const VOICE_KINDS = Object.freeze(['code', 'device', 'passkey'] as const)
/** Enough of them (docs/POWERS.md §5). */
export interface Enough {
  readonly of: readonly Who[]
  /** So many at least, or more than a part. `signers`: as many as it takes of the log's signers to make a step, and only with `of: ['@signers']`. */
  readonly need: number | Share | 'signers'
  /** So many, or this part of all, have to say something at least, if only that they abstain. */
  readonly least?: Part
  /** Agents count by the head. Without it somebody and their agents are one voice, but for an agent that `of` names. */
  readonly each?: 'agent'
  /** For these statements and acts alone. Without it for all. */
  readonly acts?: readonly string[]
  readonly keys?: readonly (typeof VOICE_KINDS)[number][]
  /** The author and their agents count as none. */
  readonly notAuthor?: true
  /** Met by the signatures in one entry. */
  readonly together?: true
  /** The page that may ask for it, with `together`: no other gets a window that counts here. */
  readonly from?: string
  readonly voteMs?: number
  readonly waitMs?: number
  /** Who may stop it while it waits. */
  readonly stop?: readonly Who[]
  /** The topic where the voices stand, if not in the authority. */
  readonly votes?: string
  /** Who takes the place of `of` if too few are left: in a rule about `govern` at `/`. */
  readonly fallback?: readonly Who[]
}
/**
 * One of them has to be met. `here`: a power given at the rule's place or below. `above`: `govern` given strictly above it. `named`: whoever comes in was
 * given `read` by name.
 */
export type Way = 'here' | 'above' | 'named' | { readonly agree: Enough }
export interface Rule {
  readonly at: Place
  readonly may: readonly Held[]
  /** It holds back giving these words to them, and not having them. Any subject that a power can name, any organization (`org:*`), or whoever takes an invitation (`@invite`). */
  readonly to?: Who
  /** None: sealed. */
  readonly ways: readonly Way[]
  /** Nobody at the place or below changes it. */
  readonly fixed?: true
}
/** A rule as the log has it. */
export interface RuleRow extends Rule {
  readonly id: RowId
  readonly made: Made
}

export const sealed = (r: Pick<Rule, 'ways'>): boolean => r.ways.length === 0
/** Whether a place with this rule governs itself. */
export const governsItself = (r: Pick<Rule, 'may' | 'to'>): boolean => r.to === undefined && (r.may.includes('govern') || r.may.includes('*'))
export const agreesOf = (r: Pick<Rule, 'ways'>): readonly Enough[] => r.ways.flatMap(w => (typeof w === 'object' ? [w.agree] : []))
/** An `agree` as `decide` counts it. `signers`: how many that takes now. */
export const decidingOf = ({ need, least, voteMs }: Enough, signers: number): DecidingRule => ({
  need: need === 'signers' ? signers : typeof need === 'number' ? need : need.part,
  ...(typeof need === 'object' && need.of === 'voices' ? { of: 'voices' } : {}),
  ...(least === undefined ? {} : { least }), ...(voteMs === undefined ? {} : { voteMs }),
})

export const MAX_HELD = 64, MAX_WAYS = 8, MAX_OF = 64, MAX_WAIT_MS = 90 * 86_400_000
/** So many rules can stand at one place. */
export const MAX_RULES_AT = 16

type Fields = Readonly<Record<string, unknown>>
const isFields = (v: unknown): v is Fields => v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Uint8Array)
const only = (v: Fields, names: readonly string[]): boolean => Object.keys(v).every(k => names.includes(k) && v[k] !== undefined)
const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 1 && (v as number) <= 1_000_000
const isPart = (v: unknown): v is readonly [number, number] => Array.isArray(v) && v.length === 2 && isCount(v[0]) && isCount(v[1]) && v[1] <= 1000 && v[0] < v[1]
const isMinutes = (v: unknown, most: number): boolean => typeof v === 'number' && v <= most && isCount(v / 60_000)
/** In ascending order, each once. */
const isSet = <T extends string>(v: unknown, is: (v: unknown) => v is T, most: number): v is readonly T[] =>
  Array.isArray(v) && v.length >= 1 && v.length <= most && (v as unknown[]).every((x, i, all) => is(x) && (i === 0 || (all[i - 1] as string) < x))
const isVoiceKind = (v: unknown): v is (typeof VOICE_KINDS)[number] => (VOICE_KINDS as readonly unknown[]).includes(v)
const isActName = (v: unknown): v is string => typeof v === 'string' && (/^[a-z][a-z_]{0,63}$/u.test(v) || (ACTS as readonly string[]).includes(v) || NAMED_ACT.test(v))
const isOrigin = (v: unknown): v is string => {
  if (typeof v !== 'string' || v.length > 256) return false
  try { return new URL(v).origin === v } catch { return false }
}

const ENOUGH = ['of', 'need', 'least', 'each', 'acts', 'keys', 'notAuthor', 'together', 'from', 'voteMs', 'waitMs', 'stop', 'votes', 'fallback']
/** Why something is no `agree`, or null. */
export function enoughProblem(v: unknown): string | null {
  if (!isFields(v) || !only(v, ENOUGH)) return `it has \`of\`, \`need\` and nothing but ${ENOUGH.slice(2).join(', ')}`
  const { of, need, least, each, acts, keys, notAuthor, together, from, voteMs, waitMs, stop, votes, fallback } = v
  if (!isSet(of, isWho, MAX_OF)) return `\`of\` names 1 to ${MAX_OF}, in ascending order`
  const share = isFields(need) ? need : null
  if (share !== null ? !(only(share, ['part', 'of']) && isPart(share['part']) && (share['of'] === 'all' || share['of'] === 'voices')) : need === 'signers' ? of.join() !== SIGNERS : !isCount(need)) {
    return '`need` is a number, `{ part: [n, d], of: \'all\' | \'voices\' }`, or `signers` of `@signers`'
  }
  if (least !== undefined && !isCount(least) && !isPart(least)) return '`least` is a number or a part'
  if (each !== undefined && each !== 'agent') return '`each` is `agent`'
  if (acts !== undefined && !isSet(acts, isActName, MAX_HELD)) return '`acts` names statements and acts, in ascending order'
  if (keys !== undefined && !isSet(keys, isVoiceKind, VOICE_KINDS.length)) return `\`keys\` are of ${VOICE_KINDS.join(', ')}`
  if ((notAuthor !== undefined && notAuthor !== true) || (together !== undefined && together !== true)) return '`notAuthor` and `together` are true or left out'
  if (from !== undefined && !(isOrigin(from) && together === true)) return '`from` is the origin of a page, and goes with `together`'
  if (voteMs !== undefined && !isMinutes(voteMs, MAX_VOTE_MS)) return '`voteMs` is in whole minutes, 21 days at most'
  if (waitMs !== undefined && !isMinutes(waitMs, MAX_WAIT_MS)) return '`waitMs` is in whole minutes, 90 days at most'
  if (together === true && [voteMs, waitMs, votes, stop, fallback, least].some(x => x !== undefined)) return 'what is met by one entry has no vote and no wait'
  if ((share?.['of'] === 'voices' || least !== undefined) && voteMs === undefined) return 'without `voteMs` the first to speak would decide'
  if (stop !== undefined && !(isSet(stop, isWho, MAX_OF) && waitMs !== undefined)) return '`stop` names who may stop it while it waits (`waitMs`)'
  if (votes !== undefined && !(typeof votes === 'string' && isTopicName(votes) && !votes.includes('*') && waitMs !== undefined)) return '`votes` is a topic, and goes with `waitMs`: whoever follows the log has to see the outcome before it holds'
  if (fallback !== undefined && !isSet(fallback, isWho, MAX_OF)) return `\`fallback\` names 1 to ${MAX_OF}, in ascending order`
  return null
}

/** Why something is no rule, or null. What it may say where, and by whom, is judged as it is written. */
export function ruleProblem(v: unknown): string | null {
  if (!isFields(v) || !only(v, ['at', 'may', 'to', 'ways', 'fixed'])) return 'a rule has `at`, `may`, `ways`, and maybe `to` and `fixed`'
  const { at, may, to, ways, fixed } = v
  if (!isPlace(at)) return '`at` is `/`, a topic, `<topic>/*`, `keys <group>` or `branch <name>`'
  if (!isSet(may, isHeld, MAX_HELD)) return `\`may\` names 1 to ${MAX_HELD} words and acts, in ascending order`
  if (to !== undefined && to !== 'org:*' && to !== '@invite' && subjectKind(to) === null) return '`to` is somebody, a group, `org:*` or `@invite`'
  if (fixed !== undefined && fixed !== true) return '`fixed` is true or left out'
  if (!Array.isArray(ways) || ways.length > MAX_WAYS) return `\`ways\` are ${MAX_WAYS} at most`
  const plain = new Set<string>()
  for (const way of ways as unknown[]) {
    if (isFields(way) && only(way, ['agree'])) {
      const problem = enoughProblem(way['agree'])
      if (problem !== null) return problem
      if ((way['agree'] as Fields)['fallback'] !== undefined && !(at === '/' && may.includes('govern'))) return '`fallback` is for a rule about `govern` at `/`'
      continue
    }
    if ((way !== 'here' && way !== 'above' && way !== 'named') || plain.has(way)) return 'a way is `here`, `above`, `named` or `{ agree }`, each word once'
    plain.add(way)
  }
  if (at === '/' && plain.has('above')) return 'nothing is above `/`'
  if (plain.has('named') && may.some(w => w !== ENTERS)) return '`named` is a way to come in (`enter`)'
  return null
}
/** A rule from outside in the only form it has, or null. */
export const readRule = (v: unknown): Rule | null => (ruleProblem(v) === null ? v as Rule : null)

/**
 * Who signs for a log, as rows of the authority's state (docs/AUTHORITY_MODEL.md §2.11). A log has one chain of
 * steps, and only a step changes who signs:
 *
 *     signers                          `Signers`: the last step, whose keys make the next one, who counts the days
 *     signerLists/<purpose>            `SignerList`
 *     signerSteps/<number>             `StepRecord`
 *     signersAsks/<ask>                `SignersAsk`: what somebody asked for and is not in force
 *     signersBefore/<number>           `SignersBefore`: what a step changed, while the log can still go back over it
 *
 * Purposes:
 *
 *     roots       the roots of the log's state, and with them the views it exports. The first list is the creator's key alone
 *     closings    what closes a time
 *     list        Home's list of its owners' keys, any one of them signs. It says nothing of roots or closings:
 *                 a recovery key kept with the account signs here, so that whoever lost all devices is known to other pages at once
 *
 * `closings:<domain>` where a domain's record names signers of its own.
 *
 * Every yes and every no is a fact of its own, and the one that is still missing makes the step. Whoever loses a
 * right in the authority stays a signer until a step takes them off: else one admin would decide who has more
 * than half. The fold judges no votes, since those are not in the authority's log. No row changes by time alone.
 * A key stands here by its id, 64 hex digits; whoever signs sends the key itself along.
 *
 * A log belongs to one owner, or to a group (`need`): then so many of its `devices` make a step at once, and nothing else does. That says who
 * governs, not who orders: an ordering committee may be other people, and change by a rule of its own.
 *
 * One chain means one owner, or one group, for all lists of a log. Where others are to decide who signs for a part, that part is a log of its own.
 */
import { blake3Key, blake3Keyed, blake3Sync, bytesToHex, encodeCanonicalCbor, hexToBytes, sameStep, sha256Sync, NO_STEP, utf8, type StepName, type CborValue } from '@chronolog/canonical'
import { NEVER } from './model.js'
import { NO_END } from './seats.js'

export type SignersQuorum = number | 'majority' | 'all' | 'any'
export type ProofKind = 'passkey' | 'code'

/** One key of a list. */
export interface Signer {
  /** What it counts for, 1 unless the log weighs its signers. */
  readonly weight: number
  /** The end of its right in minutes, `NO_END` for none. */
  readonly until: number
  /** The number of the step that let it in, 0 for the first list. */
  readonly since: number
}

/** What the log says of a list. */
export interface ListSettings {
  readonly quorum: SignersQuorum
  /** With how many left nothing final becomes open again; null: the usual, 1 of 2 and else the quorum. */
  readonly least: number | null
  /** The weight of signers that may lie. */
  readonly liars: number
  /** How far ahead of a closing a signer may jump (ms); null where the log says nothing of it. */
  readonly spanMs: number | null
  /** What an entry gets on equal votes. */
  readonly tie: 'in' | 'out'
}

export interface SignerList {
  /** The settlement rules the list goes by. */
  readonly rules: string
  readonly settings: ListSettings
  readonly signers: Readonly<Record<string, Signer>>
  /** What the settings come to for these signers: the weight a signature of the list takes, … */
  readonly need: number
  readonly least: number
  readonly liars: number
  /** … and what all of them count for together. */
  readonly total: number
}

/** The owner's keys behind a step: the passkey, the recovery code, more than half of the devices. In a group there is only `half`: as many of its devices as it needs. */
export interface OwnerKeys {
  readonly passkey: boolean
  readonly code: boolean
  readonly half: boolean
}

/**
 * People who can stand in for the recovery code: with as much weight as `threshold` they are it, and no third proof
 * beside it, or whoever has the paper and the helpers had two keys. They sign, each with their own key, so everybody sees who did, nobody
 * holds the code afterwards, and one who is replaced by a step counts no more.
 */
export interface Helpers {
  readonly weights: Readonly<Record<string, number>>
  readonly threshold: number
}

export interface Signers {
  /** The last step, and the keys behind it, by which it stands against another step after the same list (`goesOver`). */
  readonly step: StepName & { readonly keys: OwnerKeys }
  /** An owner's steps without both proofs that a stronger one after the same list can still take the place of (`goesOver`), and until when (ms). One that a sign-in alone made (`Vouched`): for good. */
  readonly former: readonly { readonly number: number; readonly untilMs: number }[]
  /**
   * The devices that make "more than half", each counted once whatever they sign, with the number of the step that let it in. A key that is on a list and not
   * here is a service. It votes on results, but is no part of an owner's half: else a stolen laptop and the service were that.
   */
  readonly devices: Readonly<Record<string, number>>
  /** The passkeys and recovery codes that count: those the log's start or a step named. One that a device merely enrols counts for nothing here, or a stolen laptop would enrol its own. */
  readonly proofs: Readonly<Record<string, ProofKind>>
  readonly helpers: Helpers | null
  /**
   * Who counts the days of what waits: services, or somebody of a group that has no proofs. At least half of them have to say that they are over (`counters`): so one that
   * lies alone, or is gone, decides nothing among three. Empty: nobody does, and one key alone changes nothing.
   */
  readonly by: readonly string[]
  /** How long a change by one key alone waits, and how long a device still goes over to a stronger one (ms). */
  readonly waitMs: number
  /**
   * Null: one owner. Else a group has the log, and this many of `devices` make a step at once: there are no proofs, no helpers and no days. It is more
   * than two thirds of them, so two steps after the same list have keys that signed both, and one who is silent holds nobody up.
   */
  readonly need: number | null
  /** Keys that handed on their place (`handsOn`), each with the one that stands there now. Whoever removes the former removes that one: a stolen key handed it on. */
  readonly handed: Readonly<Record<string, string>>
}

export type SignerChange =
  /** Off the devices and every list. */
  | { readonly remove: readonly string[] }
  /** One more device, with its weight on each list named. A keyring goes on Home's `list` only and is no device. */
  | { readonly admit: string; readonly lists: Readonly<Record<string, number>>; readonly until?: number }
  /** New proofs. They end all there were, and the helpers. */
  | { readonly proofs: Readonly<Record<string, ProofKind>>; readonly helpers: Helpers | null }
  /** Another service in place of one, on all its lists and for the days (`with` null: none). */
  | { readonly service: string; readonly with: string | null }
  | { readonly by: readonly string[]; readonly waitMs: number }
  /** Makes a group of the owner, another number of the group, or one owner of it (null). */
  | { readonly need: number | null }
  | { readonly list: string; readonly settings: ListSettings }
  /**
   * Who orders these domains from now on: the whole new finality of each, in canonical bytes (hex). One step so
   * replaces several lost members of a committee, makes one of a single orderer, or takes a stolen key out
   * of all its domains. A key that orders is in no list, only here; a new one never ordered here and never was a device.
   */
  | { readonly orders: Readonly<Record<string, string>> }
  | { readonly goesOn: EndsNamed }
  /** These confirm nobody's account any more (ids of `issuers` in the authority): a stolen one lets in people who aren't there. A step only takes them off. */
  | { readonly distrust: readonly string[] }

/**
 * Where domains go on whose voters are too few by now: for each the time T up to which exactly these votes decide (their ids, one of a voter,
 * ascending), each with its voter's votes before it. From T + 1 on those decide who vote after the step. Of a domain that isn't named its voters
 * close the time up to the step themselves. No votes: nothing was ever closed there.
 */
export type EndsNamed = Readonly<Record<string, readonly [atMs: number, votes: readonly string[]]>>

export type SignersWord =
  | { readonly yes: true }
  | { readonly no: true }
  /**
   * The word of one who counts the days, signed at their end: they had this from `from` to `to`, nobody
   * stopped it, and after this list it is the only one they sign.
   */
  | { readonly from: number; readonly to: number }

/** Something asked for, after the list in force: a step ends all that waits. Without a key behind it, it is a proposal. */
export interface SignersAsk {
  /** The number of the step it goes on from: the last one, or one before it, where it is to take the place of what came after. */
  readonly after: number
  readonly changes: readonly SignerChange[]
  readonly author: string
  readonly at: number
  /** Who said yes, and who said no. Nobody takes a yes back: else whoever has a copy of the passkey ends what its owner asked for. */
  readonly yes: readonly string[]
  /** The facts that said yes after the one that asked, or that the days are over, in their order: those that show a reader what made the step. */
  readonly words: readonly string[]
  readonly no: readonly string[]
  /** Since when one of the owner's keys stands behind it, or a sign-in where they have none at hand (ms); from then on the days count. */
  readonly since: number | null
  /** Who of `Signers.by` said that they are over. */
  readonly over: readonly string[]
}

/** What a step was made of. With these a reader who sees one list goes from step to step by the hashes of the others. */
export interface StepRecord {
  readonly hash: string
  /** The fact that asked for it, those that said yes, the one that made it last, and when it came into force (ms). Not in the hash: the same changes after the same list are one step, whoever asked and signed. */
  readonly ask: string
  readonly words: readonly string[]
  readonly at: number
  /** What had made the step that this one went back over, where only a sign-in stood behind that (`Vouched`): whoever is shown this step sees by it why one act was enough. */
  readonly over?: Pick<StepRecord, 'ask' | 'words'>
  /** The hash of the changes. */
  readonly changes: string
  /** The hash of each list after it, and of `Signers` without its step (`''`). */
  readonly lists: Readonly<Record<string, string>>
}

/** What a step changed, as it was before: with it a log goes back over that step. */
export interface SignersBefore {
  /** The step itself, and when it was made. */
  readonly made: { readonly hash: string; readonly keys: OwnerKeys; readonly at: number }
  readonly signers: Signers
  readonly lists: Readonly<Record<string, SignerList>>
}

export interface SignersState {
  signers: Signers
  readonly lists: Map<string, SignerList>
  readonly steps: Map<string, StepRecord>
  readonly asks: Map<string, SignersAsk>
  /** By the number of each step since the oldest in `Signers.former`. */
  readonly before: Map<string, SignersBefore>
}

const DAY = 24 * 60 * 60 * 1000
export const USUAL_WAIT_MS = 7 * DAY
export const USUAL_LIST: ListSettings = { quorum: 'majority', least: null, liars: 0, spanMs: null, tie: 'in' }
/** Above so many signers a log always needs its full number. */
export const MAX_WITHOUT = 16
/** The most keys a list or the devices have, and changes one ask has. */
export const MAX_SIGNERS = 256
export const MAX_SIGNER_CHANGES = 16
export const MAX_HELPERS = 16
export const MAX_COUNTERS = 8
/** How many of those named have to say that the days are over: at least half. One: that one. Two: either. Three: two. */
export const counters = (by: readonly string[]): number => Math.ceil(by.length / 2)
/** The most votes that a step names for one domain: one of a voter. */
export const MAX_NAMED_VOTES = MAX_SIGNERS
/** The most one key of a list counts for: sums of a whole list are exact in every language. */
export const MAX_WEIGHT = 0xffff_ffff
/**
 * How many steps without both proofs there are at most while the first of them can be gone back over. A further one is refused, and none of
 * the former gives way: else a thief made so many that nobody could go back to the owner's list.
 */
export const MAX_FORMER = 4
/** The most steps of any kind that can be gone back over at a time: each keeps what was before it. */
export const MAX_BEFORE = 64

/**
 * Who has a word where a device stands on its person's sign-in alone, as the log knows them. An owner who set up neither passkey nor code and lost their last device has
 * nothing else to show: after the days such a device is let in. A service that lies about a sign-in can do that too, so what is older stands above it for good.
 */
export interface Vouched {
  /** The keys that stop it while it waits: every confirmed device of its person and of whoever else may let people in. */
  readonly stops: ReadonlySet<string>
  /** Those of them that are somebody else's. One of these has to count the days too, if there is any: whoever vouches for a sign-in is as a rule who counts. */
  readonly counts: ReadonlySet<string>
  /** That person's own devices among them. The same step may put these out: lost ones, that didn't say no in all the days. */
  readonly own: ReadonlySet<string>
}
/**
 * `Vouched` for somebody who only reads a step, and sees none of whom the log knows: that nobody stopped it they believe as of every step. That the days were counted they see, and
 * that a sign-in alone stands behind it says `Signers.former`. Null: these changes are no takeover (`takesOver`).
 */
export function vouchedInSteps(changes: readonly SignerChange[], author: string): Vouched | null {
  const own = new Set(changes.flatMap(c => ('remove' in c ? c.remove : [])))
  return takesOver(changes, author, own) ? { stops: NO_ONE, counts: NO_ONE, own } : null
}

/** Whether nothing but a sign-in, or somebody whom none of the lists has, stands behind a step: no reader goes by it until a key from before says yes (`saySigners`). */
export const standsAlone = ({ former }: Pick<Signers, 'former'>, number: number): boolean => former.some(f => f.number === number && f.untilMs === NEVER)

const NO_KEYS: OwnerKeys = { passkey: false, code: false, half: false }

const howMany = ({ passkey, code, half }: OwnerKeys): number => Number(passkey) + Number(code) + Number(half)

/**
 * From when a change may be carried out, or null if it can't be, or not yet. What the owner's keys can
 * do is said in these four functions and nowhere else.
 *
 * Any two act at once. One alone waits, since it may be stolen, and the days are for `by` to count: a
 * date of its author's own may be false, and an ask that was kept back is one nobody could stop. `over`: how many of them say that the days have passed.
 * In a group enough of them act at once.
 */
export function signerChange(keys: OwnerKeys, at: number, over: number, { by, need }: Pick<Signers, 'by' | 'need'>): number | null {
  if (need !== null) return keys.half ? at : null
  const n = howMany(keys)
  if (n >= 2) return at
  return n === 1 && by.length > 0 && over >= counters(by) ? at : null
}

/** Whether these changes let in `author`, and at most put out devices of the same person (`own`) and give the owner proofs, in this order. No more is done by a sign-in alone. */
export function takesOver(changes: readonly SignerChange[], author: string, own: ReadonlySet<string>): boolean {
  const [next] = changes.slice(1), rest = changes.slice(next !== undefined && 'remove' in next && next.remove.every(key => own.has(key)) ? 2 : 1)
  return asksForItself(changes.slice(0, 1), author) && (rest.length === 0 || (rest.length === 1 && 'proofs' in rest[0]!))
}

const NO_ONE: ReadonlySet<string> = new Set()

/** Whether nothing but a sign-in stands behind what waits: its days run, and none of the owner's keys said yes. */
const bySignIn = (ask: Pick<SignersAsk, 'since'>, keys: OwnerKeys): boolean => ask.since !== null && howMany(keys) === 0

/** Whether those who said no stop what waits: with any of the keys, and one of the devices. In a group once too few are left for a yes. */
export const mayStop = (by: OwnerKeys & { readonly count: number }, { devices, need }: Pick<Signers, 'devices' | 'need'>): boolean =>
  need === null ? by.count > 0 && howMany(by) > 0 : Object.keys(devices).length - by.count < need

/**
 * Of two steps after the same list, whether a device that has held `held` for `heldMs` goes over to `other`: to the one with more
 * keys, and to passkey and code rather than one of them with votes. Between equals the one that was made first stays, and after the days
 * that one key alone waits nobody goes back. They are those of the list `before` both: a step that sets another number could
 * otherwise make itself one that nobody goes back over.
 *
 * In a group no step has more behind it than another, so there the first one stays.
 */
export function goesOver(held: OwnerKeys, heldMs: number, other: OwnerKeys, before: Pick<Signers, 'waitMs'>): boolean {
  const strength = (keys: OwnerKeys): number => 2 * howMany(keys) + Number(bothProofs(keys))
  return heldMs < before.waitMs && strength(other) > strength(held)
}

const bothProofs = ({ passkey, code }: OwnerKeys): boolean => passkey && code

/**
 * Whether a step may make a list weaker: a shorter wait, and in a ledger higher limits. Never while a former step can be gone back
 * over, whoever asks: with two keys a thief names proofs of their own, and has both in the next step.
 */
export const mayWeaken = (keys: OwnerKeys, waited: boolean, former: number, { need }: Pick<Signers, 'need'>): boolean => former === 0 && (waited || bothProofs(keys) || need !== null)

/** Whether a key has a word in who signs. */
const hasWord = (key: string, { devices, proofs, helpers }: Pick<Signers, 'devices' | 'proofs' | 'helpers'>): boolean => key in devices || key in proofs || (helpers !== null && key in helpers.weights)

/** The keys behind what `who` say, by the devices, proofs and helpers that stand now. */
export function keysOf(who: Iterable<string>, { devices, proofs, helpers, need }: Pick<Signers, 'devices' | 'proofs' | 'helpers' | 'need'>): OwnerKeys & { readonly count: number } {
  const kinds = new Set<ProofKind>()
  let count = 0, weight = 0
  for (const key of who) {
    if (key in devices) count++
    else if (proofs[key] !== undefined) kinds.add(proofs[key])
    else weight += helpers?.weights[key] ?? 0
  }
  return { passkey: kinds.has('passkey'), code: kinds.has('code') || (helpers !== null && weight >= helpers.threshold), half: need === null ? 2 * count > Object.keys(devices).length : count >= need, count }
}

const weightOf = (signers: Readonly<Record<string, Signer>>, only: (s: Signer) => boolean = () => true): number =>
  Object.values(signers).reduce((w, s) => w + (only(s) ? s.weight : 0), 0)

/** A list as its settings and signers make it, or why it can't stand. */
export function signerList(rules: string, settings: ListSettings, signers: Readonly<Record<string, Signer>>): SignerList | string {
  const n = Object.keys(signers).length, total = weightOf(signers), { quorum } = settings
  if (n > MAX_SIGNERS) return `a list has at most ${MAX_SIGNERS} signers`
  if (weightOf(signers, s => s.weight > MAX_WEIGHT) > 0) return `one signer counts for at most ${MAX_WEIGHT}`
  const need = total === 0 || quorum === 'any' ? 1 : quorum === 'all' ? total : quorum === 'majority' ? Math.floor(total / 2) + 1 : Math.min(quorum, total)
  if (total > 0 && weightOf(signers, s => s.until === NO_END) < need) return 'as many signers as it takes have no end'
  if (settings.least !== null && n > MAX_WITHOUT && settings.least < need) return `with more than ${MAX_WITHOUT} signers it takes the full number`
  const least = Math.min(settings.least ?? (n === 2 ? 1 : need), need)
  return { rules, settings, signers, need, least, liars: Math.max(0, Math.min(settings.liars, Math.floor((total - 1) / 3), need - 1)), total }
}

/** What a step sets, and its hash covers. */
export type SignersNow = Omit<Signers, 'step' | 'former'>

/** The state a log begins with. */
export function firstSigners(first: SignersNow, lists: Iterable<readonly [string, SignerList]>, into: Pick<SignersState, 'lists'>): Signers {
  for (const [purpose, list] of lists) into.lists.set(purpose, list)
  return { step: { ...NO_STEP, keys: NO_KEYS }, former: [], ...first }
}

/** A row as canonical CBOR has it: objects are maps by name. */
const plain = (v: unknown): CborValue => typeof v === 'number' ? BigInt(v) : Array.isArray(v) ? v.map(plain)
  : v !== null && typeof v === 'object' ? new Map(Object.entries(v).map(([k, x]) => [k, plain(x)])) : v as CborValue
const hashed = (use: string, value: unknown): string => bytesToHex(sha256Sync(encodeCanonicalCbor([`chronolog/${use}/v1`, plain(value)])))

const MEMBER = /* @__PURE__ */ blake3Key(/* @__PURE__ */ blake3Sync(/* @__PURE__ */ utf8('chronolog/signer-list/v1/member')))
const INNER = /* @__PURE__ */ blake3Key(/* @__PURE__ */ blake3Sync(/* @__PURE__ */ utf8('chronolog/signer-list/v1/inner')))

/** One signer in the tree of a list: id, then weight, end and step in eight bytes each, little-endian, and eight zeros. */
export function memberDigest(id: string, { weight, until, since }: Signer): Uint8Array {
  const block = new Uint8Array(64), view = new DataView(block.buffer)
  block.set(hexToBytes(id))
  for (const [i, n] of [weight, until, since].entries()) view.setBigUint64(32 + 8 * i, BigInt(n), true)
  return blake3Keyed(MEMBER, block)
}
/**
 * The root over places `from` to `to` of a list in the order of ids, where the left half has the largest power of two below their number. `known` gives a
 * place's digest or that of a whole part, or null to go into it. So a list of thousands is shown by its hash and those signers it is about.
 */
export function membersRoot(from: number, to: number, known: (from: number, to: number) => Uint8Array | null): Uint8Array {
  const digest = known(from, to)
  if (digest !== null) return digest
  let left = 1
  while (left * 2 < to - from) left *= 2
  const pair = new Uint8Array(64)
  pair.set(membersRoot(from, from + left, known))
  pair.set(membersRoot(from + left, to, known), 32)
  return blake3Keyed(INNER, pair)
}
const NOBODY = new Uint8Array(32)
export type ListHead = Omit<SignerList, 'signers'> & { readonly count: number }
/** What a step's hash has of a list: its settings, what they come to, how many are on it and the root over them. */
export const listHeadHash = ({ rules, settings, need, least, liars, total, count }: ListHead, root: Uint8Array): string =>
  hashed('signer-list', { rules, settings, need, least, liars, total, count, root: bytesToHex(root) })
export function signerListHash(list: SignerList): string {
  const members = Object.entries(list.signers).sort(([a], [b]) => (a < b ? -1 : 1)), count = members.length
  return listHeadHash({ ...list, count }, count === 0 ? NOBODY : membersRoot(0, count, (from, to) => to - from === 1 ? memberDigest(...members[from]!) : null))
}
export const signerChangesHash = (changes: readonly SignerChange[]): string => hashed('signer-changes', changes)
export const signersNowHash = (now: SignersNow): string => hashed('signers', now)
export const stepHash = (log: string, number: number, before: string, { changes, lists }: Pick<StepRecord, 'changes' | 'lists'>): string => hashed('signers-step', { log, number, before, changes, lists })
/** What a log's genesis has of the lists it begins with (`StepRecord.lists`), so that somebody who sees nothing else of it can go on from them. */
export const firstListsHash = (lists: StepRecord['lists']): string => hashed('signers-start', lists)
/** The hash of each list and of who signs, as steps and the genesis have them. */
export const listHashes = (now: SignersNow, lists: Iterable<readonly [string, SignerList]>): StepRecord['lists'] =>
  ({ '': signersNowHash(now), ...Object.fromEntries([...lists].map(([purpose, list]) => [purpose, signerListHash(list)])) })

/** Those who count the days as they stand in the log: each once, in order. */
const counting = (by: readonly string[]): readonly string[] => [...new Set(by)].sort()

/** What is wrong with who stands where, or null. */
export function signersProblem({ devices, proofs, helpers, by, need }: SignersNow, lists: ReadonlyMap<string, SignerList>): string | null {
  const proven = Object.keys(proofs), n = Object.keys(devices).length
  if (n > MAX_SIGNERS) return `a log has at most ${MAX_SIGNERS} devices that sign`
  if (proven.some(key => key in devices)) return 'one key is not two: a proof is no device'
  if (proven.some(key => [...lists].some(([purpose, l]) => purpose !== 'list' && key in l.signers))) return 'a proof signs nothing but the list of keys'
  if (helpers !== null) {
    const all = Object.values(helpers.weights)
    if (all.length > MAX_HELPERS || helpers.threshold > all.reduce((a, b) => a + b, 0)) return `up to ${MAX_HELPERS} helpers who can reach the threshold`
    if (Object.keys(helpers.weights).some(key => key in devices || key in proofs || by.includes(key))) return 'a helper is somebody else'
  }
  if (by.some(key => key in proofs || ((proven.length > 0 || helpers !== null) && key in devices))) return "whoever counts the days is none of the owner's own keys"
  if (need !== null) {
    if (proven.length > 0 || helpers !== null || by.length > 0) return 'a group has no proofs and no helpers, and nobody counts days for it'
    if (need > n || 3 * need <= 2 * n) return `more than two thirds of a group make a step: ${Math.floor((2 * n) / 3) + 1} of ${n}, or more`
  }
  return null
}

/**
 * What the log knows a key as now; null: nothing, or it was removed, or a loan made it somebody's device, or it is the key of an agent that nobody answers for. The key of
 * any other agent is a 'device'. 'held': a keyring that the service has too. 'again': somebody has one of `beside` too, by a device of theirs or by an agent that they
 * answer for. Asked only about a group, where each person counts once.
 */
export type KeyKind = (key: string, beside?: readonly string[]) => 'device' | 'again' | 'keyring' | 'held' | 'orders' | null

/** The lists after `changes` that `author` asked for, or why there are none. `own`: who may be named among those removed without being a signer (`Vouched.own`). */
function changed(state: SignersState, author: string, changes: readonly SignerChange[], kindOf: KeyKind, own: ReadonlySet<string> = NO_ONE): { readonly signers: SignersNow; readonly lists: Map<string, SignerList> } | string {
  let { devices, proofs, helpers, by, waitMs, need, handed } = state.signers
  const since = state.signers.step.number + 1
  const drafts = new Map([...state.lists].map(([purpose, l]) => [purpose, { settings: l.settings, signers: { ...l.signers } }]))
  const leaves = (key: string): boolean => {
    let was = key in devices
    devices = Object.fromEntries(Object.entries(devices).filter(([k]) => k !== key))
    for (const d of drafts.values()) if (key in d.signers) { was = true; delete d.signers[key] }
    handed = Object.fromEntries(Object.entries(handed).filter(([, now]) => now !== key))
    return was
  }
  /** Who stands where this key once stood. */
  const stands = (key: string): string => handed[key] ?? key
  for (const c of changes) {
    if ('remove' in c) {
      for (const key of c.remove) if (!leaves(stands(key)) && !own.has(key)) return 'only a signer is removed'
    } else if ('admit' in c) {
      if (c.admit in devices) return 'this device stands already'
      if (c.admit in handed) return HANDED
      const kind = kindOf(c.admit), keyring = kind === 'keyring' || kind === 'held'
      if (kind !== 'device' && !keyring) return 'only a device of this log is let in'
      if (keyring && Object.keys(c.lists).some(purpose => purpose !== 'list')) return 'a keyring signs nothing but the list of keys'
      if (!keyring) devices = { ...devices, [c.admit]: since }
      for (const [purpose, weight] of Object.entries(c.lists)) {
        const d = drafts.get(purpose)
        if (d === undefined) return `no list ${purpose}`
        d.signers[c.admit] = { weight, until: c.until ?? NO_END, since }
      }
    } else if ('proofs' in c) {
      // With it the service would be one of the owner's three keys, and it counts the days itself
      if (Object.keys(c.proofs).some(key => kindOf(key) === 'held')) return 'the service has this key too, so it proves nothing'
      ;({ proofs, helpers } = c)
    } else if ('service' in c) {
      const key = stands(c.service), had = [...drafts.values()].flatMap(d => { const s = d.signers[key]; return s === undefined ? [] : [[d, s] as const] })
      if (key in devices || (c.with !== null && kindOf(c.with) !== null)) return 'a service is no device, and orders nothing'
      if (!by.includes(key) && had.length === 0) return 'this service does nothing here'
      if (c.with === key) return 'it stands there already'
      if (c.with !== null && c.with in handed) return HANDED
      leaves(key)
      if (c.with !== null) for (const [d, s] of had) d.signers[c.with] = { ...s, since }
      by = counting(by.flatMap(k => (k !== key ? [k] : c.with === null ? [] : [c.with])))
    } else if ('waitMs' in c) {
      waitMs = c.waitMs
      by = counting(c.by)
    } else if ('need' in c) {
      // Roots and views take what a step takes, unless somebody set another number
      for (const purpose of ['roots', 'list']) {
        const d = drafts.get(purpose)
        if (d?.settings.quorum === (need ?? 'any')) d.settings = { ...d.settings, quorum: c.need ?? 'any' }
      }
      ({ need } = c)
    } else if ('list' in c) {
      const d = drafts.get(c.list)
      if (d === undefined) return `no list ${c.list}`
      d.settings = c.settings
    }
  }
  const lists = new Map<string, SignerList>()
  for (const [purpose, d] of drafts) {
    const had = state.lists.get(purpose)!, list = signerList(had.rules, d.settings, d.signers)
    if (typeof list === 'string') return list
    if (Object.keys(d.signers).length === 0 && Object.keys(had.signers).length > 0) return `nobody would sign ${purpose}`
    lists.set(purpose, list)
  }
  const all = Object.keys(devices)
  if (need !== null && all.some((key, i) => kindOf(key, all.slice(0, i)) === 'again')) return 'each of a group is there with one device'
  if (handsOn(author, changes, state)) {
    const [out, comes] = changes as readonly [SignerChange, SignerChange?], next = 'service' in out ? out.with! : (comes as { readonly admit: string }).admit
    handed = { ...Object.fromEntries(Object.entries(state.signers.handed).map(([key, now]) => [key, now === author ? next : now])), [author]: next }
  }
  const signers = { devices, proofs, helpers, by, waitMs, need, handed }
  return signersProblem(signers, lists) ?? { signers, lists }
}

const HANDED = 'this key handed on its place, and stands nowhere again'

export interface SignersRefusal { readonly code: 'SIGNERS_UNAUTHORIZED' | 'SIGNERS_ASK_UNKNOWN' | 'SIGNERS_STEP_TAKEN' | 'SIGNERS_WAITS' | 'SIGNERS_FULL' | 'SIGNERS_INVALID'; readonly reason: string }
/**
/**
 * What a fact did: it waits, it ended the ask, it is the late yes to a step that had none (`saySigners`), or it made the step, which may name who orders from now on, and where domains
 * go on. `gone`: the steps it took the place of (none, as a rule). What stands on one of them, such as a vote, a batch or a view, counts no more.
 */
export type SignersOutcome = 'waits' | 'stopped' | 'confirmed' | { readonly step: StepName; readonly orders: Readonly<Record<string, string>>; readonly goesOn: EndsNamed; readonly distrust: readonly string[]; readonly gone: readonly StepName[] }

const refuse = (code: SignersRefusal['code'], reason: string): SignersRefusal => ({ code, reason })
const NO_WORD = refuse('SIGNERS_UNAUTHORIZED', "only the owner's proofs, their helpers and the devices that stand decide who signs")

/** Whether these changes only let `author` in. A device that signs nothing yet may ask for that; the caller says which device may. */
export const asksForItself = (changes: readonly SignerChange[], author: string): boolean => changes.length === 1 && 'admit' in changes[0]! && changes[0].admit === author

/**
 * Whether these changes only put another key in the place of `author`'s own, with just what that one has. Then one yes of any other of the
 * owner's devices or proofs makes the step at once: `author` hands on what it has, and gains nothing. So a service that lost its votes goes on
 * under a new key without waiting for days that it would have to count itself. In a group only a service can: a place of one
 * person there would be another's with the yes of that other alone.
 */
export function handsOn(author: string, changes: readonly SignerChange[], { signers: { devices, need, handed }, lists }: Pick<SignersState, 'signers' | 'lists'>): boolean {
  const [out, comes, ...more] = changes
  if (out === undefined || more.length > 0 || Object.keys(handed).length >= MAX_SIGNERS) return false
  if ('service' in out) return comes === undefined && out.service === author && out.with !== null
  if (!('remove' in out) || comes === undefined || !('admit' in comes) || !(author in devices) || need !== null || out.remove.length !== 1 || out.remove[0] !== author) return false
  const had = [...lists].flatMap(([purpose, l]) => { const s = l.signers[author]; return s === undefined ? [] : [[purpose, s] as const] })
  return Object.keys(comes.lists).length === had.length && had.every(([purpose, s]) => comes.lists[purpose] === s.weight && s.until === (comes.until ?? NO_END))
}

/** How far something asked for is: the step it goes on from, the owner's keys behind it, and from when it holds if nobody stops it (null: more keys have to say yes). */
export function askNow({ signers, before }: Pick<SignersState, 'signers' | 'before'>, ask: SignersAsk): { readonly step: StepName; readonly keys: OwnerKeys; readonly dueMs: number | null } {
  const last = ask.after === signers.step.number, by = last ? signers : before.get(String(ask.after + 1))!.signers, { count: _count, ...keys } = keysOf(ask.yes, by)
  const waits = last && by.need === null && by.by.length > 0 && howMany(keys) <= 1 && ask.since !== null
  return { step: { number: by.step.number, hash: by.step.hash }, keys, dueMs: waits ? ask.since + by.waitMs : null }
}

/**
 * `device` let in where the devices that stand sign, each list with as much weight as it gives one of them; a keyring signs only what the log
 * exports. What somebody asks for when a device of the owner comes along.
 */
export function letsIn({ signers, lists }: Pick<SignersState, 'signers' | 'lists'>, device: string, keyring = false): SignerChange {
  const weight = (l: SignerList): number => Math.max(0, ...Object.keys(signers.devices).map(d => l.signers[d]?.weight ?? 0))
  return { admit: device, lists: Object.fromEntries([...lists].flatMap(([purpose, l]) => (weight(l) === 0 || (keyring && purpose !== 'list') ? [] : [[purpose, weight(l)] as const]))) }
}


/**
 * `author` asks for changes with the fact `id`, which is its own yes too. `vouched`: `author` stands on the owner's sign-in alone, who has neither proofs nor
 * helpers. Whoever was on a list before a step that a sign-in alone made goes back over it with this one act, if it leaves all as it was (`restores`); `older`: who else can.
 */
export function askSigners(log: string, state: SignersState, id: string, author: string, changes: readonly SignerChange[], named: StepName, at: number, kindOf: KeyKind, vouched: Vouched | null = null, older: ReadonlySet<string> = NO_ONE): SignersOutcome | SignersRefusal {
  const was = state.before.get(String(named.number + 1))?.signers, back = was !== undefined && standsAlone(state.signers, named.number + 1) && restores(changes, was) && (hasWord(author, was) || older.has(author))
  return under(state, author, named, at, back, s => {
    const { proofs, helpers, need } = s.signers
    const signsIn = vouched !== null && need === null && helpers === null && Object.keys(proofs).length === 0 && !hasWord(author, s.signers) && takesOver(changes, author, vouched.own) && kindOf(author) === 'device'
    if (!hasWord(author, s.signers) && !back && !signsIn && !(asksForItself(changes, author) && kindOf(author) === 'device') && !handsOn(author, changes, s)) return NO_WORD
    const problem = changed(s, author, changes, kindOf, vouched?.own), after = s.signers.step.number
    if (typeof problem === 'string') return refuse('SIGNERS_INVALID', problem)
    // Of each author one proposal
    for (const [old, a] of s.asks) if (a.author === author && (a.since === null || (a.after === after && bySignIn(a, keysOf(a.yes, s.signers))))) s.asks.delete(old)
    s.asks.set(id, { after, changes, author, at, yes: [], words: [], no: [], since: signsIn ? at : null, over: [] })
    return say(log, s, id, id, author, { yes: true }, at, kindOf, vouched, back)
  })
}

/** Whether these changes leave everything as it is with `now`. */
const restores = (changes: readonly SignerChange[], now: Signers): boolean => {
  const [change, ...more] = changes
  return change !== undefined && more.length === 0 && 'waitMs' in change && change.waitMs === now.waitMs && counting(change.by).join() === counting(now.by).join()
}

/**
 * `author` says a word to the ask `id`, with the fact `fact`. `state` is the caller's own copy: on a refusal it is thrown away.
 *
 * A yes may also come late, to a step that nothing but a sign-in stands behind (`standsAlone`): from then on it is a step like any other. It has the same hash, since that doesn't cover who said yes.
 * `confirms`: whether `author` may; left out, everybody may who was on a list before the step and after it.
 */
export function saySigners(log: string, state: SignersState, id: string, fact: string, author: string, word: SignersWord, named: StepName, at: number, kindOf: KeyKind, vouched: Vouched | null = null, confirms?: boolean): SignersOutcome | SignersRefusal {
  const number = named.number + 1, name = String(number), was = state.before.get(name), made = state.steps.get(name)
  if ('yes' in word && was !== undefined && made?.ask === id && sameStep(was.signers.step, named) && standsAlone(state.signers, number)) {
    const listed = hasWord(author, was.signers) && hasWord(author, state.before.get(String(number + 1))?.signers ?? state.signers)
    if (confirms ?? listed) {
      // Somebody whom no list has shows a reader nothing
      if (listed) state.steps.set(name, { ...made, words: [...made.words, fact] })
      const confirmed = (signers: Signers): Signers => ({ ...signers, former: signers.former.filter(f => f.number !== number) })
      state.signers = confirmed(state.signers)
      // Whoever goes back over a later step comes to it as it is now
      for (const [n, b] of state.before) if (Number(n) > number) state.before.set(n, { ...b, signers: confirmed(b.signers) })
      return 'confirmed'
    }
  }
  return under(state, author, named, at, false, s => say(log, s, id, fact, author, word, at, kindOf, vouched))
}

/**
 * Does what a fact says under the step it names: whoever says a word knows the list it is about. That is the last step, or one from which
 * the log can still go another way. There it all happens beside the log's own steps, by the lists and keys as they were, until what is asked for goes over them.
 */
function under(state: SignersState, author: string, named: StepName, at: number, back: boolean, run: (state: SignersState) => SignersOutcome | SignersRefusal): SignersOutcome | SignersRefusal {
  if (sameStep(named, state.signers.step)) return run(state)
  const was = state.before.get(String(named.number + 1)), until = state.signers.former.find(f => f.number === named.number + 1)?.untilMs
  if (was === undefined || until === undefined || at < was.made.at || at >= until || !sameStep(was.signers.step, named)) {
    return hasWord(author, state.signers) || back ? refuse('SIGNERS_STEP_TAKEN', 'another step is in force') : NO_WORD
  }
  const past = wentBack(state, named.number), out = run(past)
  if (typeof out === 'object' && 'code' in out) return out
  if (typeof out === 'object') {
    // Held for as long as it was in force when this one came
    const { hash, keys } = past.signers.step
    if (hash === was.made.hash) return refuse('SIGNERS_STEP_TAKEN', 'this very step was made')
    if (!back && !goesOver(was.made.keys, at - was.made.at, keys, was.signers)) return refuse('SIGNERS_STEP_TAKEN', 'the step in force has more behind it')
    const gone = Array.from({ length: state.signers.step.number - named.number }, (_, i) => ({ number: named.number + 1 + i, hash: (state.before.get(String(named.number + 1 + i))?.made ?? state.steps.get(String(named.number + 1 + i))!).hash }))
    const over = state.steps.get(String(named.number + 1)), next = past.steps.get(String(past.signers.step.number))
    if (back && over !== undefined && next !== undefined) past.steps.set(String(past.signers.step.number), { ...next, over: { ask: over.ask, words: over.words } })
    become(state.lists, past.lists)
    become(state.steps, past.steps)
    become(state.before, past.before)
    state.signers = past.signers
    state.asks.clear()
    return { ...out, gone }
  }
  for (const [id, ask] of state.asks) if (ask.after === named.number && !past.asks.has(id)) state.asks.delete(id)
  for (const [id, ask] of past.asks) state.asks.set(id, ask)
  return out
}

/** A copy of the state as it was after the step `number`, with what is asked for since then. */
function wentBack(state: SignersState, number: number): SignersState {
  const out: SignersState = { signers: state.signers, lists: new Map(state.lists), steps: new Map(state.steps), asks: new Map([...state.asks].filter(([, a]) => a.after === number)), before: new Map(state.before) }
  for (const n of [...out.before.keys()].map(Number).filter(n => n > number).sort((a, b) => b - a)) {
    const was = out.before.get(String(n))!
    out.signers = was.signers
    for (const [purpose, list] of Object.entries(was.lists)) out.lists.set(purpose, list)
    out.before.delete(String(n))
  }
  for (let n = state.signers.step.number; n > number; n--) out.steps.delete(String(n))
  return out
}

/** Makes `map` the same as `other`, and touches only what differs. */
function become<T>(map: Map<string, T>, other: ReadonlyMap<string, T>): void {
  for (const key of [...map.keys()]) if (!other.has(key)) map.delete(key)
  for (const [key, value] of other) if (map.get(key) !== value) map.set(key, value)
}

function say(log: string, state: SignersState, id: string, fact: string, author: string, word: SignersWord, at: number, kindOf: KeyKind, vouched: Vouched | null = null, back = false): SignersOutcome | SignersRefusal {
  const { signers } = state, number = signers.step.number + 1, ask = state.asks.get(id), counts = 'to' in word
  const signsIn = vouched !== null && ask !== undefined && bySignIn(ask, keysOf(ask.yes, signers)), stops = signsIn && 'no' in word && vouched.stops.has(author)
  if (counts && !signers.by.includes(author) && !(signsIn && vouched.counts.has(author))) return refuse('SIGNERS_UNAUTHORIZED', 'only whoever the log names counts the days')
  // Whoever asked for themselves has said so, and it is no yes of an owner's key
  if (!counts && fact !== id && !hasWord(author, signers) && !stops) return NO_WORD
  if (ask?.after !== signers.step.number) return refuse('SIGNERS_ASK_UNKNOWN', 'nothing with this id waits')
  const no = 'no' in word ? [...new Set([...ask.no, author])].sort() : ask.no
  if (stops || mayStop(keysOf(no, signers), signers)) {
    state.asks.delete(id)
    return 'stopped'
  }
  // Said once is said
  if ('yes' in word ? ask.yes.includes(author) : counts && ask.over.includes(author)) return 'waits'
  const yes = 'yes' in word ? [...ask.yes, author].sort() : ask.yes, words = 'no' in word || fact === id || (counts && !signers.by.includes(author)) ? ask.words : [...ask.words, fact]
  const { count, ...keys } = keysOf(yes, signers), alone = signsIn && howMany(keys) === 0
  const over = counts ? [...ask.over, author].sort() : ask.over
  const now: SignersAsk = { ...ask, yes, words, no, over, since: howMany(keys) === 0 && !alone ? null : ask.since ?? at }
  if (counts && (now.since === null || word.from < now.since || word.to > at || word.to - word.from < signers.waitMs)) return refuse('SIGNERS_UNAUTHORIZED', 'the days begin with the first key and are over')
  const follows = handsOn(ask.author, ask.changes, state) && yes.some(key => key !== ask.author && (key in signers.devices || key in signers.proofs))
  const counted = over.filter(key => signers.by.includes(key)).length
  const days = signers.by.length > 0 ? counted >= counters(signers.by) : vouched !== null && vouched.counts.size > 0
  const enough = back || follows || (alone ? days && (vouched.counts.size === 0 || over.some(key => vouched.counts.has(key))) : signerChange(keys, at, counted, signers) !== null)
  if (!enough) {
    // One waits under each key. Whoever could stop the others puts theirs in their place, in one act: else somebody with the same passkey got in between
    if ('yes' in word) for (const [other, a] of state.asks) {
      if (other === id || a.since === null || a.after !== ask.after) continue
      const theirs = keysOf(a.yes, signers)
      if (mayStop({ ...keys, count }, signers)) state.asks.delete(other)
      else if ((keys.passkey && theirs.passkey) || (keys.code && theirs.code)) return refuse('SIGNERS_WAITS', 'something else waits under this key: a device with one of the keys stops it')
    }
    state.asks.set(id, now)
    return 'waits'
  }
  const former = signers.former.filter(f => at < f.untilMs)
  const final = bothProofs(keys) || signers.need !== null
  if (!final && former.length >= MAX_FORMER) return refuse('SIGNERS_FULL', `after ${MAX_FORMER} steps the next takes passkey and code, until the first cannot be gone back over`)
  const passing = former.find(f => f.untilMs !== NEVER)
  if (passing !== undefined && number - passing.number >= MAX_BEFORE) return refuse('SIGNERS_FULL', `at most ${MAX_BEFORE} steps while the first of them can be gone back over`)
  const after = changed(state, ask.author, ask.changes, kindOf, vouched?.own)
  if (typeof after === 'string') return refuse('SIGNERS_INVALID', after)
  if (after.signers.waitMs < signers.waitMs && !mayWeaken(keys, counts, former.length, signers)) {
    return refuse('SIGNERS_INVALID', 'a shorter wait takes passkey and code, or a change that waited, and no former step that can be gone back over')
  }
  const record = { ask: id, words, at, changes: signerChangesHash(ask.changes), lists: listHashes(after.signers, after.lists) }
  const step = { number, hash: stepHash(log, number, signers.step.hash, record) }
  const lists: Record<string, SignerList> = {}
  for (const [purpose, list] of after.lists) {
    const had = state.lists.get(purpose)!
    if (signerListHash(list) === signerListHash(had)) continue
    lists[purpose] = had
    state.lists.set(purpose, list)
  }
  state.steps.set(String(number), { hash: step.hash, ...record })
  const open = final ? former : [...former, { number, untilMs: alone || (back && !hasWord(author, signers)) ? NEVER : at + signers.waitMs }]
  state.before.set(String(number), { made: { hash: step.hash, keys, at }, signers, lists })
  // Whoever goes back over a step takes what came later along. Of a step that a sign-in made that is ever more, so what later ones changed stands with it once they can't be gone back over
  const from = open.find(f => f.untilMs !== NEVER)?.number ?? number + 1
  for (const n of [...state.before.keys()].map(Number).sort((a, b) => a - b)) {
    if (n >= from || open.some(f => f.number === n)) continue
    const under = open.findLast(f => f.number < n), was = state.before.get(String(n))!
    state.before.delete(String(n))
    if (under === undefined) continue
    const first = state.before.get(String(under.number))!
    state.before.set(String(under.number), { ...first, lists: { ...was.lists, ...first.lists } })
  }
  state.signers = { step: { ...step, keys }, former: open, ...after.signers }
  // Whoever could stop what still waits may be another one now
  state.asks.clear()
  return { step, ...namedIn(ask.changes), gone: [] }
}

/** Who orders, where domains go on, and who confirms nobody any more, by these changes. */
export const namedIn = (changes: readonly SignerChange[]): { readonly orders: Readonly<Record<string, string>>; readonly goesOn: EndsNamed; readonly distrust: readonly string[] } =>
  ({ orders: changes.find(c => 'orders' in c)?.orders ?? {}, goesOn: changes.find(c => 'goesOn' in c)?.goesOn ?? {}, distrust: changes.flatMap(c => ('distrust' in c ? c.distrust : [])) })

// What comes in a fact

const KEY = /^[0-9a-f]{64}$/u
export const isSignerKey = (v: unknown): v is string => typeof v === 'string' && KEY.test(v)
const isCount = (v: unknown, least = 0): v is number => Number.isSafeInteger(v) && (v as number) >= least
const isCount0 = (v: unknown): v is number => isCount(v)
const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Uint8Array) && !(v instanceof Map)
const has = (v: Record<string, unknown>, ...names: readonly string[]): boolean => Object.keys(v).length === names.length && names.every(n => n in v)
const every = (v: unknown, name: (k: string) => boolean, value: (x: unknown) => boolean, most: number): boolean =>
  isRecord(v) && Object.keys(v).length <= most && Object.entries(v).every(([k, x]) => name(k) && value(x))
const isName = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= 256

export function isListSettings(v: unknown): v is ListSettings {
  return isRecord(v) && has(v, 'quorum', 'least', 'liars', 'spanMs', 'tie') && (['majority', 'all', 'any'].includes(v['quorum'] as string) || isCount(v['quorum'], 1))
    && (v['least'] === null || isCount(v['least'], 1)) && isCount(v['liars']) && (v['spanMs'] === null || isCount(v['spanMs'])) && (v['tie'] === 'in' || v['tie'] === 'out')
}

/** Whether a list from anywhere is one: what follows from its signers and settings is what it says. */
export function isSignerList(v: unknown): v is SignerList {
  if (!isRecord(v) || !has(v, 'rules', 'settings', 'signers', 'need', 'least', 'liars', 'total') || !isName(v['rules']) || !isListSettings(v['settings'])
    || !every(v['signers'], isSignerKey, s => isRecord(s) && has(s, 'weight', 'until', 'since') && isCount(s['weight'], 1) && isCount(s['until'], 1) && isCount(s['since']), MAX_SIGNERS)) return false
  const made = signerList(v['rules'], v['settings'], v['signers'] as SignerList['signers'])
  return typeof made !== 'string' && made.need === v['need'] && made.least === v['least'] && made.liars === v['liars'] && made.total === v['total']
}
/** The same for who signs beside the lists. */
export const isSignersNow = (v: unknown): v is SignersNow => isRecord(v) && has(v, 'devices', 'proofs', 'helpers', 'by', 'waitMs', 'need', 'handed') && every(v['devices'], isSignerKey, isCount0, MAX_SIGNERS)
  && every(v['handed'], isSignerKey, isSignerKey, MAX_SIGNERS)  && isSignerChange({ proofs: v['proofs'], helpers: v['helpers'] }) && isSignerChange({ by: v['by'], waitMs: v['waitMs'] }) && isSignerChange({ need: v['need'] })

const isHelpers = (v: unknown): boolean => isRecord(v) && has(v, 'weights', 'threshold') && every(v['weights'], isSignerKey, w => isCount(w, 1) && w <= 0xffff, MAX_HELPERS) && isCount(v['threshold'], 1)

const isEnd = (v: unknown): boolean => Array.isArray(v) && v.length === 2 && isCount(v[0]) && Array.isArray(v[1]) && v[1].length <= MAX_NAMED_VOTES && v[1].every((id, i, all) => isSignerKey(id) && (i === 0 || (all[i - 1] as string) < id))

function isSignerChange(v: unknown): v is SignerChange {
  if (!isRecord(v)) return false
  if ('remove' in v) return has(v, 'remove') && Array.isArray(v['remove']) && v['remove'].length > 0 && v['remove'].length <= MAX_SIGNERS && v['remove'].every(isSignerKey)
  if ('admit' in v) return (has(v, 'admit', 'lists') || (has(v, 'admit', 'lists', 'until') && isCount(v['until'], 1))) && isSignerKey(v['admit']) && every(v['lists'], isName, w => isCount(w, 1), 64)
  if ('proofs' in v) return has(v, 'proofs', 'helpers') && every(v['proofs'], isSignerKey, k => k === 'passkey' || k === 'code', 16) && (v['helpers'] === null || isHelpers(v['helpers']))
  if ('service' in v) return has(v, 'service', 'with') && isSignerKey(v['service']) && (v['with'] === null || isSignerKey(v['with'])) && v['with'] !== v['service']
  if ('waitMs' in v) return has(v, 'by', 'waitMs') && Array.isArray(v['by']) && v['by'].length <= MAX_COUNTERS && v['by'].every((k, i, all) => isSignerKey(k) && (i === 0 || (all[i - 1] as string) < k)) && isCount(v['waitMs']) && v['waitMs'] <= 366 * DAY
  if ('need' in v) return has(v, 'need') && (v['need'] === null || isCount(v['need'], 1))
  if ('list' in v) return has(v, 'list', 'settings') && isName(v['list']) && isListSettings(v['settings'])
  if ('distrust' in v) return has(v, 'distrust') && Array.isArray(v['distrust']) && v['distrust'].length > 0 && v['distrust'].length <= 8 && v['distrust'].every(isSignerKey)
  if ('goesOn' in v) return has(v, 'goesOn') && every(v['goesOn'], isName, isEnd, 256)
  return has(v, 'orders') && every(v['orders'], isName, x => typeof x === 'string' && /^(?:[0-9a-f]{2})+$/u.test(x), 256)
}

export const areSignerChanges = (v: unknown): v is readonly SignerChange[] =>
  Array.isArray(v) && v.length > 0 && v.length <= MAX_SIGNER_CHANGES && v.every(isSignerChange) && v.filter(c => 'orders' in c).length <= 1 && v.filter(c => 'goesOn' in c).length <= 1

export function isSignersWord(v: unknown): v is SignersWord {
  if (!isRecord(v)) return false
  return (has(v, 'yes') && v['yes'] === true) || (has(v, 'no') && v['no'] === true) || (has(v, 'from', 'to') && isCount(v['from']) && isCount(v['to'], v['from']))
}

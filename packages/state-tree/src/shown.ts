/**
 * What an entry shows of another log (docs/SHOWN.md): whose word its root is, what a domain keeps of a source it goes by, and what stands at the rows.
 *
 *     the source's last step the reader has seen  →  the steps since  →  votes under the last one  →  the root  →  the rows
 *
 * All of it follows from the entry and the source's record, and from nothing that only this device has: everybody comes to the same.
 */
import { firstListsHash, goesOver, isListSettings, isSignerKey, isSignerList, isSignersNow, listHeadHash, MAX_WEIGHT, memberDigest, membersRoot, signerListHash, signersNowHash, standsAlone, stepHash, type OwnerKeys, type Signer, type SignerList, type SignersNow } from '@chronolog/authority/signers'
import { blake3Key, blake3Keyed, blake3Sync, bytesToHex, equalBytes, hexToBytes, HostFaultError, NO_STEP, sameStep, utf8, type Blake3Key, type Path, type StepName } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor, headValues, isPath, isSelfSource, isZkShownProof, keysBeside, onceMark, outboxPurposeContext, readHeadAndSeal, readShown, saltOnceMark, sealValues, shownGenesisValue, type EntryPart, type EarlyWord, type Given, type GivenZk, type HeldRoot, type KeyOf, type OnceMark, readVote, type SeatOpened, type ShownMay, type ShownPart, type ShownRows, type SourceOf, type WholeKey, type ZkShownProof } from '@chronolog/kernel'
import { check, checkAll, type Answer } from './check.js'
import { extractPrivatePathSalt } from './witness.js'
import { checkRoot, opened, PathError, removedBy, rootsList, walkSteps, yesOf, type LogSigners, type ShownEntry, type ShownStep } from './signers.js'

// What a domain keeps of a source

/** What a domain says of a source it goes by, by whoever may bind there. */
export interface SourceRule {
  readonly of: readonly [log: string, domain: string]
  /** Where the paths that count begin. */
  readonly at: readonly Path[]
  /** Beside what the source's own list takes: more than this part of all it counts, or with `who` more than this part of those. */
  readonly need: readonly [n: number, d: number] | null
  /** Null; or the ids of those who have to be among the signers: one of them, or as many as `need` says. */
  readonly who: readonly string[] | null
  /** How much weight a sample of the votes may be wrong about; null: every vote that counts is shown. There are no samples yet. */
  readonly sample: null
  /** How much older than the newest root an answer may be (ms). */
  readonly old: number | null
  /** How old the newest root may be against an entry's date (ms). */
  readonly age: number | null
  /** What happens when a stronger step takes the place of one that was seen here. */
  readonly stronger: 'follow' | 'stop'
  /** The step to go on from; null: the source's genesis. */
  readonly from: StepName | null
}
/** Why a source counts for nothing until a rule names the step to go on from: two roots for one time, or a step that took the place of one that was seen. */
export type SourceEnd = { readonly split: readonly [string, string] } | { readonly step: StepName }
/** A step of a source as it was seen here. */
export interface SeenStep extends StepName {
  /** The keys behind it, when it was made, and how long one with more behind it can take its place: 0 if none can. Null where the record begins: nobody goes back over that. */
  readonly made: { readonly keys: OwnerKeys; readonly at: number; readonly waitMs: number } | null
}
export interface SourceRecord {
  readonly rule: SourceRule
  /** The steps it went through here, the last one last. */
  readonly steps: readonly SeenStep[]
  /** The newest first. */
  readonly roots: readonly HeldRoot[]
  readonly ended: SourceEnd | null
}
export const MAX_HELD_ROOTS = 16
/** So much later than the entry that shows it may a root be: clocks differ. */
export const MAX_AHEAD_MS = 60_000
/** A record keeps so many steps, so that a word under one of them still counts while the source goes on. */
export const MAX_HELD_STEPS = 16

/**
 * The step for `from` by which a new rule for that same log goes on where the `record` of the old one stopped (null: nothing stopped it, or that log is at its beginning).
 * `setSource` names it in the rule it writes, so whoever decides about that rule sees which step it takes for true.
 */
export function goesOnFrom(record: unknown, of: readonly [logId: string, domain: string]): SourceRule['from'] {
  if (!isRecord(record) || record.ended == null) return null
  const { rule, ended, steps } = record as unknown as SourceRecord, last = ended !== null && 'step' in ended ? ended.step : steps.at(-1)!
  return last.number === 0 || rule.of[0] !== of[0] || rule.of[1] !== of[1] ? null : { number: last.number, hash: last.hash }
}
export const firstRecord = (rule: SourceRule): SourceRecord => ({ rule, steps: [{ ...rule.from ?? NO_STEP, made: null }], roots: [], ended: null })

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array)
const isMs = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0

/** What a log's authority says of a source: its name and its rule, with every hash as bytes. */
export const sourceValue = (name: string, { of: [log, domain], who, from, ...rule }: SourceRule): Readonly<Record<string, unknown>> =>
  ({ name, ...rule, of: [hexToBytes(log), domain], who: who === null ? null : who.map(hexToBytes), from: from === null ? null : { number: from.number, hash: hexToBytes(from.hash) } })

/** The same read back, if it can be a rule. A name alone: that source is gone. */
export function readSourceRule(v: unknown): { readonly name: string; readonly rule: SourceRule | null } | null {
  if (isRecord(v) && Object.keys(v).join() === 'name') return typeof v['name'] === 'string' && SOURCE_NAME.test(v['name']) ? { name: v['name'], rule: null } : null
  if (!isRecord(v) || Object.keys(v).sort().join() !== 'age,at,from,name,need,of,old,sample,stronger,who') return null
  const { name, of, at, who, need, sample, old, age, stronger, from } = v
  if (typeof name !== 'string' || !SOURCE_NAME.test(name) || !Array.isArray(of) || of.length !== 2 || !isHash(of[0]) || typeof of[1] !== 'string' || of[1].length === 0) return null
  if (!Array.isArray(at) || at.length === 0 || at.length > 64 || !at.every(isPath)) return null
  if (who !== null && !(Array.isArray(who) && who.length > 0 && who.length <= 256 && who.every(isHash))) return null
  if (need !== null && !(Array.isArray(need) && need.length === 2 && need.every(n => isMs(n) && n < 2 ** 20) && need[0] < need[1])) return null
  if (from !== null && !(isRecord(from) && Object.keys(from).length === 2 && isMs(from['number']) && isHash(from['hash']))) return null
  if (sample !== null || ![old, age].every(ms => ms === null || isMs(ms)) || (stronger !== 'follow' && stronger !== 'stop')) return null
  const ids = who === null ? null : (who as readonly Uint8Array[]).map(bytesToHex), step = from as { number: number; hash: Uint8Array } | null
  if (ids !== null && new Set(ids).size !== ids.length) return null
  return { name, rule: { of: [bytesToHex(of[0]), of[1]], at, need: need as SourceRule['need'], who: ids, sample, old: old as number | null, age: age as number | null, stronger, from: step === null ? null : { number: step.number, hash: bytesToHex(step.hash) } } }
}
const isHash = (v: unknown): v is Uint8Array => v instanceof Uint8Array && v.length === 32
/** Part of a topic's name. */
const SOURCE_NAME = /^[A-Za-z0-9._-]{1,64}$/u

// Whose word a root is

export type ShownErrorCode = 'shown:form' | 'shown:kind' | 'shown:word' | 'shown:proof' | 'shown:source' | 'shown:path' | 'shown:step' | 'shown:few' | 'shown:early' | 'shown:old' | 'shown:ended' | 'shown:root' | 'shown:taken'
/** Why an entry that shows this is refused. */
export class ShownError extends Error {
  constructor(readonly code: ShownErrorCode, readonly reason: string) { super(`${code}: ${reason}`); this.name = 'ShownError' }
}
/** A key that isn't here: nobody can judge the entry yet, and nobody refuses it. */
export class ShownKeyMissing extends Error {
  constructor(readonly by: Uint8Array) { super(`SHOWN_KEY_MISSING: ${bytesToHex(by)}`) }
}

/** A word that was checked, apart from any record. */
export interface Word {
  /** The step it starts from and all after it, one by one. Begins with `NO_STEP` only if that is the genesis of this log. */
  readonly through: readonly SeenStep[]
  /** For each of these: null if two of the owner's keys made it, or a group, and else whose yes did. */
  readonly madeBy: readonly (readonly string[] | null)[]
  readonly root: string
  readonly throughMs: number
  readonly authorityMs: number
  /** Who signed. */
  readonly by: readonly string[]
  /** So much is shown at least to have signed, by those `by`; what the list takes; and what all on it count for. */
  readonly weight: number
  readonly need: number
  readonly total: number
  /** It is one key's word, and stands for nothing unless its reader takes that (`takeWord`). */
  readonly early?: EarlyWord
}

/** An entry shown in parts, as it stands in a word. */
export const shownValues = ({ head, parts, seal, sealing }: ShownEntry): readonly unknown[] =>
  [headValues(head), parts.map(p => [p.part, p.salt, p.place, p.way]), sealValues({ ...seal, signatures: seal.signatures.slice(0, 1) }), sealing ?? null]
const stepValues = ({ ask, words, kinds }: ShownStep): readonly unknown[] => [shownValues(ask), words.map(shownValues), Object.keys(kinds).sort().map(key => [key, kinds[key]])]

/** Where a word starts: after a step, by what its hash was made of, or at the genesis, by its part `start`. */
export type WordStart = { readonly number: number; readonly before: string; readonly changes: string } | { readonly genesis: ShownPart }

/** A list with those of its signers that `ids` names, all of them if it is null, and the digests that lead from them to its root. */
export function listValues(list: SignerList, ids: ReadonlySet<string> | null): readonly unknown[] {
  const { rules, settings, need, least, liars, total } = list, all = Object.entries(list.signers).sort(([a], [b]) => (a < b ? -1 : 1))
  const shown = all.flatMap(([id, signer], i) => ids === null || ids.has(id) ? [{ i, id, signer }] : []), beside: Uint8Array[] = []
  const digest = (from: number, to: number): Uint8Array => membersRoot(from, to, (a, b) => b - a === 1 ? memberDigest(...all[a]!) : null)
  if (all.length > 0) membersRoot(0, all.length, (from, to) => {
    if (shown.some(({ i }) => i >= from && i < to)) return to - from === 1 ? NONE : null
    beside.push(digest(from, to))
    return NONE
  })
  return [rules, settings, need, least, liars, total, all.length, shown.map(({ i, id, signer: { weight, until, since } }) => [i, hexToBytes(id), weight, until, since]), beside]
}
const NONE = new Uint8Array(32)

/** An early word in place of the votes: one key's vote on its own log's authority, and the seats that show what this key may do there. */
export interface EarlyVote { readonly vote: ShownEntry; readonly opens: readonly SeatOpened[] }
const openValues = ({ device, seat, cohort, until, slots }: SeatOpened): readonly unknown[] => [device, seat, cohort, until, slots]

/** The word for a root. With `steps` it shows whole lists, since the rule by which one follows from another looks at everybody; else those who signed, on the list that counts. */
export function wordValues(start: WordStart, { signers, lists }: Pick<LogSigners, 'signers' | 'lists'>, domain: string, steps: readonly ShownStep[], votes: readonly ShownEntry[] | EarlyVote): readonly unknown[] {
  const early = 'vote' in votes, { step: _step, former: _former, ...now } = signers, counts = rootsList(lists, domain), whole = steps.length > 0, by = new Set(early ? [] : votes.map(v => bytesToHex(v.head.by)))
  const from = [whole || early ? now : signersNowHash(now), [...lists].sort(([a], [b]) => (a < b ? -1 : 1)).map(([purpose, list]) => [purpose, whole ? listValues(list, null) : purpose === counts ? listValues(list, by) : signerListHash(list)])]
  return [
    'genesis' in start ? ['genesis', ...from, [start.genesis.part, start.genesis.salt, start.genesis.place, start.genesis.way]] : ['step', ...from, start.number, start.before, start.changes],
    steps.map(stepValues), early ? ['early', shownValues(votes.vote), votes.opens.map(openValues)] : ['votes', ...votes.map(shownValues)],
  ]
}

/** Compact word for a sibling domain of the same log (`of: ['self', domain]`): votes only, no genesis or step walk. */
export const selfWordValues = (votes: readonly ShownEntry[]): readonly unknown[] => ['votes', ...votes.map(shownValues)]

const no = (reason: string) => new ShownError('shown:word', reason)
const listOf = (v: unknown, size: number, what: string): readonly unknown[] => { if (!Array.isArray(v) || v.length !== size) throw no(what); return v as unknown[] }
const bytesOf = (v: unknown, size: number): v is Uint8Array => v instanceof Uint8Array && v.length === size

function partOf(v: unknown): ShownPart {
  const [part, salt, place, way] = listOf(v, 4, 'a shown part has its salt, its place and its way')
  if (!Array.isArray(part) || typeof part[0] !== 'string' || !bytesOf(salt, 32) || !isMs(place) || !Array.isArray(way) || !way.every(d => bytesOf(d, 32))) throw no('a shown part is wrong')
  return { part: part as unknown as EntryPart, salt, place, way }
}
function shownOf(v: unknown): ShownEntry {
  const [head, parts, seal, sealing] = listOf(v, 4, 'an entry in parts has its head, the parts, its seal and its sealing')
  if (!Array.isArray(parts) || parts.length === 0 || parts.length > 4 || !(sealing === null || bytesOf(sealing, 32))) throw no('an entry in parts is wrong')
  let read: ReturnType<typeof readHeadAndSeal>
  try { read = readHeadAndSeal(head, seal) } catch { throw no('its head or its seal is wrong') }
  // Only its author's word is asked for
  if (read.seal.signatures.length !== 1) throw no('an entry in parts has its author\'s signature alone')
  return { ...read, parts: parts.map(partOf), ...(sealing === null ? {} : { sealing }) }
}
/** A vote shows the step it stands under and its root, an early one also whom it puts out, and nothing else that would have to be judged. */
function voteOf(v: unknown, early = false): ShownEntry {
  const vote = shownOf(v)
  const names = early && vote.parts.some(p => p.part[0] === 'out') ? ['under', 'root', 'out'] : ['under', 'root']
  if (vote.parts.length !== names.length || !names.every(name => vote.parts.some(p => p.part[0] === name))) throw no('a vote shows its step and its root')
  return vote
}
function stepOf(v: unknown): ShownStep {
  const [ask, words, kinds] = listOf(v, 3, 'a step has who asked, the words and the kinds')
  if (!Array.isArray(words) || !Array.isArray(kinds) || kinds.length > 256) throw no('a step is wrong')
  const known: [string, 'device' | 'keyring'][] = kinds.map(kind => {
    const [key, as] = listOf(kind, 2, 'a kind has its key')
    if (!isSignerKey(key) || (as !== 'device' && as !== 'keyring')) throw no('a kind is wrong')
    return [key, as]
  })
  return { ask: shownOf(ask), words: words.map(shownOf), kinds: Object.fromEntries(known) }
}

/** At most as many as may sign, and the one who says it. */
const MAX_OPENS = 257, MAX_SLOTS_SHOWN = 1024
function openOf(v: unknown): SeatOpened {
  const [device, seat, cohort, until, slots] = listOf(v, 5, 'an opened seat has its device, its number, a cohort, its end and its slots')
  if (!bytesOf(device, 32) || !isMs(seat) || !isMs(cohort) || !isMs(until) || !(slots instanceof Uint8Array) || slots.length > MAX_SLOTS_SHOWN) throw no('an opened seat is wrong')
  return { device, seat, cohort, until, slots }
}
/** What one key says of its log's authority: a state by the rights of the same time, under the step that was the last one then. */
function earlyOf({ log, signers }: LogSigners, domain: string, values: readonly unknown[], root: Uint8Array, key: KeyOf): Pick<Word, 'root' | 'throughMs' | 'authorityMs'> & { readonly early: EarlyWord } {
  const [, shown, opens] = listOf(values, 3, 'an early word has its vote and seats')
  if (domain !== 'authority' || signers.devices === NOBODY.devices) throw no('only of an authority, and with those who sign there')
  if (!Array.isArray(opens) || opens.length > MAX_OPENS) throw no('an early word has its vote and seats')
  const vote = voteOf(shown, true), said = readVote(vote.head, opened(vote, log, key).parts), of = said?.root ?? null
  if (vote.head.domain !== `votes/${domain}` || said === null || of === null || of.through === null || of.authority !== of.through) throw no('it says no state of the authority')
  if (!sameStep(said.under, signers.step)) throw no('it stands under another step')
  if (!equalBytes(of.root, root)) throw no('it is for another root')
  const out = said.out === undefined ? {} : { out: { devices: said.out.devices.map(bytesToHex), place: said.out.place === null ? null : bytesToHex(said.out.place) } }
  return { root: bytesToHex(root), throughMs: of.through, authorityMs: of.authority, early: { ...out, by: bytesToHex(vote.head.by), devices: Object.keys(signers.devices).sort(), proofs: Object.keys(signers.proofs).sort(), opens: opens.map(openOf) } }
}

/** A list as it is shown, with only those signers that are, and its hash. */
function listOfValues(v: unknown): { readonly list: SignerList; readonly hash: string; readonly whole: boolean } {
  const [rules, settings, need, least, liars, total, count, members, beside] = listOf(v, 9, 'a list has its settings, what they come to, and signers')
  if (typeof rules !== 'string' || !isListSettings(settings) || ![need, least, liars, total, count].every(isMs) || !Array.isArray(members) || !Array.isArray(beside) || members.length > 256) throw no('a list is wrong')
  const head = { rules, settings, need: need as number, least: least as number, liars: liars as number, total: total as number, count: count as number }
  const shown = new Map<number, [string, Signer]>(), signers: Record<string, Signer> = {}
  let last = -1, id = ''
  for (const member of members as unknown[]) {
    const [i, key, weight, until, since] = listOf(member, 5, 'a signer has its place, its id, weight, end and step')
    if (!isMs(i) || i <= last || i >= head.count || !bytesOf(key, 32) || ![weight, until, since].every(isMs) || (weight as number) > MAX_WEIGHT || bytesToHex(key) <= id) throw no('a signer is wrong')
    last = i
    id = bytesToHex(key)
    signers[id] = { weight: weight as number, until: until as number, since: since as number }
    shown.set(i, [id, signers[id]!])
  }
  let at = 0
  const root = head.count === 0 ? NONE : membersRoot(0, head.count, (from, to) => {
    if ([...shown.keys()].some(i => i >= from && i < to)) return to - from === 1 ? memberDigest(...shown.get(from)!) : null
    const digest: unknown = beside[at++]
    if (!bytesOf(digest, 32)) throw no('the way to a list\'s root is not shown')
    return digest
  })
  if (at !== beside.length) throw no('digests that lead nowhere')
  const { count: _, ...rest } = head
  return { list: { ...rest, signers }, hash: listHeadHash(head, root), whole: shown.size === head.count }
}

/** Who signs at the step that a word starts from. */
function startOf([log, domain]: SourceOf, v: unknown, walks: boolean): LogSigners {
  if (!Array.isArray(v) || v.length < 4) throw no('it starts from a step or the genesis')
  const [kind, now, lists, ...link] = v as unknown[]
  if (!Array.isArray(lists) || lists.length > 1024) throw no('its start is wrong')
  const shown = new Map<string, SignerList>(), hashes: Record<string, string> = {}
  if (isSignerKey(now) ? walks : !isSignersNow(now)) throw no('who signs there is wrong')
  hashes[''] = isSignerKey(now) ? now : signersNowHash(now as SignersNow)
  for (const item of lists as unknown[]) {
    const [purpose, value] = listOf(item, 2, 'a list has its purpose')
    if (typeof purpose !== 'string' || purpose === '' || Object.hasOwn(hashes, purpose)) throw no('a list has its purpose')
    if (isSignerKey(value)) {
      if (walks) throw no('a step takes the whole lists before it')
      hashes[purpose] = value
      continue
    }
    const { list, hash, whole } = listOfValues(value)
    if (walks && !(whole && isSignerList(list))) throw no('a step takes the whole lists before it')
    hashes[purpose] = hash
    shown.set(purpose, list)
  }
  const counts = rootsList({ has: purpose => Object.hasOwn(hashes, purpose) }, domain)
  if (!shown.has(counts)) throw no(`it does not show the list ${counts}`)
  let step: StepName
  if (kind === 'genesis') {
    // The log's id covers it, so nobody else could have begun this log
    const begun = shownGenesisValue(log, partOf(listOf(link, 1, 'the genesis is shown by one part')[0]), 'start')
    if (!bytesOf(begun, 32) || bytesToHex(begun) !== firstListsHash(hashes)) throw no('the log did not begin with these signers')
    step = NO_STEP
  } else if (kind === 'step') {
    const [number, before, changes] = listOf(link, 3, 'a step goes by its number, the one before it and its changes')
    if (!isMs(number) || number === 0 || !isSignerKey(before) || !isSignerKey(changes)) throw no('a step goes by its number, the one before it and its changes')
    step = { number, hash: stepHash(bytesToHex(log), number, before, { changes, lists: hashes }) }
  } else throw new ShownError('shown:kind', 'this version knows no such start')
  const all: SignersNow = isSignerKey(now) ? NOBODY : now as SignersNow
  return { log: bytesToHex(log), signers: { step: { ...step, keys: { passkey: false, code: false, half: false } }, former: [], ...all }, lists: shown, before: new Map() }
}
const NOBODY: SignersNow = { devices: {}, proofs: {}, helpers: null, by: [], waitMs: 0, need: null, handed: {} }

/** Whose word `root` is, from the entry alone: what a device found out about these bytes once, holds for good. */
export function readWord([log, domain]: SourceOf, root: Uint8Array, word: unknown, keyOf: KeyOf): Word {
  const [start, steps, votes] = listOf(word, 3, 'it has where it starts, the steps and the votes')
  if (!Array.isArray(steps) || !Array.isArray(votes)) throw no('it has where it starts, the steps and the votes')
  if (votes[0] !== 'votes' && votes[0] !== 'early') throw new ShownError('shown:kind', 'this version reads votes shown one by one')
  const from = startOf([log, domain], start, steps.length > 0), key: KeyOf = by => { const known = keyOf(by); if (known === null) throw new ShownKeyMissing(by as Uint8Array); return known }
  const through: SeenStep[] = [{ ...plainStep(from.signers.step), made: null }], madeBy: (readonly string[] | null)[] = [null]
  try {
    let last = from
    /** Whom steps put out that nothing but a sign-in stands behind, as long as there are any. */
    let lost: readonly string[] | null = null
    for (const step of steps as unknown[]) {
      const read = stepOf(step), { signers: before } = last
      last = walkSteps(last, [read], key, undefined, true)
      const { signers: { step: { number, hash, keys } } } = last
      // One that a sign-in alone made counts for nothing, so it is only shown with what goes back over it
      if (number === before.step.number && standsAlone(before, number)) { through.pop(); madeBy.pop() }
      else if (number !== before.step.number + 1) throw no('its steps do not follow one another')
      // Nor does any step take the place of one that got its yes late
      const firm = before.need !== null || (keys.passkey && keys.code) || !(keys.passkey || keys.code || keys.half)
      through.push({ number, hash, made: { keys, at: (read.words.at(-1) ?? read.ask).head.at!, waitMs: firm ? 0 : before.waitMs } })
      madeBy.push(before.need !== null || Object.values(keys).filter(Boolean).length > 1 ? null : yesOf(read))
      lost = last.signers.former.some(f => standsAlone(last.signers, f.number)) ? [...lost ?? [], ...standsAlone(last.signers, number) ? removedBy(read) : []] : null
    }
    if (votes[0] === 'early') {
      const said = earlyOf(last, domain, votes, root, key), signIn = lost === null ? {} : { signIn: { lost, step: plainStep(last.signers.step) } }
      return { through, madeBy, by: [], weight: 0, need: 0, total: 0, ...said, early: { ...said.early, ...signIn } }
    }
    walkSteps(last, [], key)
    const { root: signed, signedBy, asOf } = checkRoot(last, domain, votes.slice(1).map(v => voteOf(v)), key)
    if (!equalBytes(signed, root)) throw no('its votes are for another root')
    return { through, madeBy, root: bytesToHex(root), ...asOf, by: Object.keys(signedBy.keys), weight: signedBy.weight, need: signedBy.need, total: signedBy.all }
  } catch (error) {
    if (error instanceof PathError) throw no(error.message)
    throw error
  }
}
const plainStep = ({ number, hash }: StepName): StepName => ({ number, hash })

/**
 * Verify a sibling-domain compact word (`['votes', ...voteEntries]`) directly against the log's own
 * signers (`docs/CROSS_DOMAIN.md §2.1`), avoiding foreign genesis/step walks and `source/<name>` state.
 */
export function readSelfWord(signers: LogSigners, domain: string, root: Uint8Array, word: unknown, keyOf: KeyOf): HeldRoot {
  if (!Array.isArray(word) || word.length < 2 || word[0] !== 'votes') throw new ShownError('shown:kind', 'sibling domain shown requires compact votes word')
  const key: KeyOf = by => { const known = keyOf(by); if (known === null) throw new ShownKeyMissing(by as Uint8Array); return known }
  try {
    const { root: signed, signedBy, asOf } = checkRoot(signers, domain, word.slice(1).map(v => voteOf(v)), key)
    if (!equalBytes(signed, root)) throw no('its votes are for another root')
    return { root: bytesToHex(root), ...asOf, step: plainStep(signers.signers.step), weight: signedBy.weight }
  } catch (error) {
    if (error instanceof PathError) throw no(error.message)
    throw error
  }
}

/** Whether a word is enough for a rule. That it is enough for the source's own list, `checkRoot` has seen. */
function assertEnough({ by, weight, total }: Word, { who, need }: Pick<SourceRule, 'who' | 'need'>): void {
  const [signed, of] = who === null ? [weight, total] : [who.filter(id => by.includes(id)).length, who.length], [n, d] = need ?? [0, 1]
  if (BigInt(signed) * BigInt(d) <= BigInt(n) * BigInt(of)) throw new ShownError('shown:few', `${signed} of ${of} signed, and it takes more than ${n}/${d}`)
}

/**
 * The steps a record has after a word that goes through these, and those that fell away: a step after one that is held takes the place of what came after that one here,
 * where the source's own rule lets it. So nobody has to show the one that fell. `fresh`: so many are new here. Null: the word leads to no step that could follow those here.
 */
function goOn(held: readonly SeenStep[], through: readonly SeenStep[]): { readonly steps: readonly SeenStep[]; readonly fell: readonly SeenStep[]; readonly fresh: number } | null {
  const met = through.findLastIndex(step => held.some(h => sameStep(h, step))), at = held.findIndex(h => met >= 0 && sameStep(h, through[met]!))
  if (at < 0) return null
  const [next, over] = [through[met + 1], held[at + 1]]
  if (next === undefined) return { steps: held, fell: [], fresh: 0 }
  if (over !== undefined) {
    if (over.made === null || next.made === null || next.made.at < over.made.at || !goesOver(over.made.keys, next.made.at - over.made.at, next.made.keys, over.made)) return null
  }
  return { steps: [...held.slice(0, at + 1), ...through.slice(met + 1)].slice(-MAX_HELD_STEPS), fell: held.slice(at + 1), fresh: through.length - met - 1 }
}

/** Whether this root is of a time at which the next step was made: whoever signed it so was asked no more. */
function overtaken(steps: readonly SeenStep[], { step, throughMs }: Pick<HeldRoot, 'step' | 'throughMs'>): boolean {
  const at = steps.findIndex(s => sameStep(s, step)), made = at < 0 ? undefined : steps[at + 1]?.made
  return made !== undefined && made !== null && throughMs >= made.at
}

/**
 * What a word makes of a record, and the root it was brought for. The record is the same object if nothing changed. `at`: the entry's date.
 * A signer that was taken off the list lies as it likes, of any time: so a root counts under the last step alone, and one that is held goes if it is of a time after it.
 * `barred`: devices that one of the owner's proofs put out. What they sign counts for nothing, nor does a step that took their yes, until one that two of the owner's keys made (`settled`).
 */
export function takeWord(record: SourceRecord, word: Word, at: number | null = null, barred: readonly string[] = []): { readonly record: SourceRecord; readonly held: HeldRoot; readonly settled: boolean } {
  const { rule, ended } = record, on = goOn(record.steps, word.through), step = plainStep(word.through.at(-1)!)
  // Of two roots for one time one signer lied. The next step says who signs from then on
  if (ended !== null && !('split' in ended && on !== null && !sameStep(on.steps.at(-1)!, record.steps.at(-1)!))) throw new ShownError('shown:ended', 'this source counts for nothing until a rule names the step to go on from')
  if (word.early === undefined) assertEnough(word, rule)
  const fresh = on === null || on.fresh === 0 ? [] : word.madeBy.slice(-on.fresh), settled = fresh.includes(null), out = (id: string) => !settled && barred.includes(id)
  if (word.by.some(out)) throw new ShownError('shown:word', 'one of those who signed was put out there')
  if (on === null || fresh.some(by => by?.some(out) === true)) throw new ShownError('shown:step', 'it leads to no step that could follow those seen here')
  const { root, throughMs, authorityMs, weight } = word, held: HeldRoot = { root, throughMs, authorityMs, step, weight }
  if (at !== null && throughMs > at + MAX_AHEAD_MS) throw new ShownError('shown:early', 'it is of a time that has not come')
  if (!sameStep(on.steps.at(-1)!, step)) throw new ShownError('shown:step', 'who signs there has changed since')
  if (word.early !== undefined) {
    // It adds no root to the record: the next one of enough signers comes after it, whatever it said
    if (on.fell.length > 0) throw new ShownError('shown:step', 'who signs there has changed')
    if (throughMs <= (record.roots[0]?.throughMs ?? 0)) throw new ShownError('shown:old', 'enough signers said a newer one')
    // The record goes no such step: a service that lies about a sign-in could make one up
    if (word.early.signIn !== undefined) return { record, held, settled: false }
    return { record: on.steps === record.steps ? record : { ...record, steps: on.steps, ended: null, roots: ended !== null ? [] : record.roots.filter(r => !overtaken(on.steps, r)) }, held, settled }
  }
  if (on.fell.length > 0 && rule.stronger === 'stop') return { record: { ...record, ended: { step } }, held, settled }
  const roots = ended !== null ? [] : record.roots.filter(r => !on.fell.some(gone => sameStep(gone, r.step)) && (on.steps === record.steps || !overtaken(on.steps, r)))
  const other = roots.find(r => r.throughMs === throughMs && r.authorityMs === authorityMs && sameStep(r.step, step) && r.root !== root)
  if (other !== undefined) return { record: { ...record, steps: on.steps, ended: { split: [other.root, root] } }, held, settled }
  const newest = Math.max(throughMs, ...roots.map(r => r.throughMs)), stands = (r: HeldRoot) => rule.old === null || r.throughMs >= newest - rule.old
  if (!stands(held)) throw new ShownError('shown:old', 'a newer root was seen here')
  const has = roots.some(r => r.root === root && r.throughMs === throughMs && r.authorityMs === authorityMs)
  if (has && on.steps === record.steps) return { record, held, settled }
  const next = (has ? roots : [...roots, held]).filter(stands).sort((a, b) => b.throughMs - a.throughMs || b.authorityMs - a.authorityMs || (a.root < b.root ? -1 : 1)).slice(0, MAX_HELD_ROOTS)
  return { record: { ...record, steps: on.steps, roots: next, ended: null }, held, settled }
}

/** The root that a record holds, or why it doesn't. */
export function heldRoot({ roots, ended }: SourceRecord, root: Uint8Array): HeldRoot {
  if (ended !== null) throw new ShownError('shown:ended', 'this source counts for nothing until a rule names the step to go on from')
  const hex = bytesToHex(root), held = roots.find(r => r.root === hex)
  if (held === undefined) throw new ShownError('shown:root', 'the source\'s record does not hold this root')
  return held
}

const begins = (path: Path, start: Path): boolean => path.length >= start.length && start.every((step, i) => step instanceof Uint8Array ? path[i] instanceof Uint8Array && equalBytes(path[i], step) : path[i] === step)

/** The paths that a proof of these rows is for. Of a row that is taken it also says until when it can be: at its member `ends`, or that it has none. */
export const pathsOf = (rows: ShownRows['rows']): Path[] => rows.flatMap(({ path, taker }) => (taker === null ? [path] : [path, [...path, 'ends']]))

/**
 * What came of every entry stands in a list of its own, and each of its items is a state of its own (docs/STATE_TREE.md §1). So a path into it leads through
 * the roots of both, and nowhere else does a value count as one.
 */
export const HISTORY: Path = ['history', 'list']
export const inHistory = (path: Path): boolean => path.length > HISTORY.length && HISTORY.every((step, i) => path[i] === step)

/**
 * What stands at `paths`, and the witness under `root` itself. With a path into the history `proof` is a CBOR list: that witness, the one of the list, and one for each item that
 * is looked into. So what a proof is of, its first byte doesn't say.
 */
function answersAt(root: Uint8Array, paths: readonly Path[], proof: Uint8Array): { readonly answers: readonly Answer[]; readonly under: Uint8Array } {
  const into = paths.flatMap((path, i) => inHistory(path) ? [i] : [])
  if (into.length === 0) return { answers: checkAll(root, paths, proof), under: proof }
  const proofs = decodeKernelCbor(proof), bad = (why: string) => new Error(`a proof of what came of an entry: ${why}`)
  if (!Array.isArray(proofs) || !proofs.every(p => p instanceof Uint8Array) || !equalBytes(encodeKernelCbor(proofs), proof)) throw bad('no list of proofs')
  let used = 0
  const next = (): Uint8Array => { const one = proofs[used++]; if (one === undefined) throw bad('one is missing'); return one }
  const rootAt = (answer: Answer): Uint8Array | null => {
    if (answer.found === false) return null
    if (answer.found !== 'value' || !(answer.value instanceof Uint8Array) || answer.value.length !== 32) throw bad('no root stands there')
    return answer.value
  }
  const answers = [...checkAll(root, paths.map(path => inHistory(path) ? HISTORY : path), next())], list = rootAt(answers[into[0]!]!), items = new Map<string, number[]>()
  if (list !== null) for (const [n, item] of checkAll(list, into.map(i => [paths[i]![2]!]), next()).entries()) {
    const i = into[n]!, name = `${typeof paths[i]![2]} ${String(paths[i]![2])}`
    answers[i] = item
    if (item.found !== false && paths[i]!.length > 3) items.set(name, [...items.get(name) ?? [], i])
  }
  for (const rows of items.values()) for (const [n, answer] of checkAll(rootAt(answers[rows[0]!]!)!, rows.map(i => paths[i]!.slice(3)), next()).entries()) answers[rows[n]!] = answer
  if (used < proofs.length) throw bad('one too many')
  return { answers, under: proofs[0]! }
}

/** Thrown when a ZK proof verifier WASM module has not been lazily loaded yet. */
export class ShownZkPending extends Error {
  constructor(readonly verifier: string) {
    super(`SHOWN_ZK_PENDING:${verifier}`)
    this.name = 'ShownZkPending'
  }
}

const ZK_KEY_CACHE = new Map<string, Blake3Key>()
function zkTreeKey(use: string): Blake3Key {
  let k = ZK_KEY_CACHE.get(use)
  if (k === undefined) ZK_KEY_CACHE.set(use, k = blake3Key(blake3Sync(utf8(`chronolog/state-tree/v1/${use}`))))
  return k
}
function zkTopDigest(innerRoot: Uint8Array, kind: 1 | 2, count: number): Uint8Array {
  const block = new Uint8Array(64)
  block.set(innerRoot, 0)
  block[32] = kind // 1 = Kind::Map, 2 = Kind::List
  const view = new DataView(block.buffer)
  view.setUint32(33, count >>> 0, true)
  view.setUint32(37, Math.floor(count / 2 ** 32), true)
  return blake3Keyed(zkTreeKey('top'), block)
}
function zkBlindDigest(salt: Uint8Array, contentDigest: Uint8Array): Uint8Array {
  const block = new Uint8Array(64)
  block.set(salt, 0)
  block.set(contentDigest, 32)
  return blake3Keyed(zkTreeKey('blind'), block)
}
function zkListPair(left: Uint8Array, right: Uint8Array): Uint8Array {
  const block = new Uint8Array(64)
  block.set(left, 0)
  block.set(right, 32)
  return blake3Keyed(zkTreeKey('list-inner'), block)
}
function decodeZkStmt(statement: Uint8Array): Omit<GivenZk, 'verifier' | 'anchorPath' | 'taken'> & { readonly isPrivate: boolean } {
  if (statement.length !== 179) throw new ShownError('shown:form', 'invalid zk statement length')
  const code = statement[0]!, depth = statement[1]!, priv = statement[2]!
  const shape = code === 0 ? 'seat'
    : code === 1 ? 'message'
    : code === 2 ? 'total'
    : code === 3 ? 'lasting'
    : code === 4 ? 'map_message'
    : code === 5 ? 'balance'
    : null
  const maxDepth = code === 0 || code === 3 ? 32 : code === 1 || code === 2 ? 48 : code === 4 ? 52 : 55
  if (shape === null || depth < 1 || depth > maxDepth || (priv !== 0 && priv !== 1)) throw new ShownError('shown:form', 'invalid zk statement header')
  if ((shape === 'map_message' || shape === 'balance') && priv !== 1) throw new ShownError('shown:form', 'padded map zk shape must be private')
  const view = new DataView(statement.buffer, statement.byteOffset, statement.byteLength)
  let least = 0n
  for (let i = 11; i >= 0; i--) least = (least << 8n) | BigInt(statement[127 + i]!)
  return {
    shape,
    depth,
    isPrivate: priv === 1,
    listRoot: statement.slice(3, 35),
    mark: statement.slice(35, 67),
    scope: statement.slice(67, 99),
    cohortsMask: view.getBigUint64(99, true),
    forbiddenCohortsMask: view.getBigUint64(107, true),
    validAtMinute: view.getUint32(115, true),
    secretBeforeMinute: view.getUint32(119, true),
    memberSinceMaxMinute: view.getUint32(123, true),
    least,
    msgKind: view.getUint32(139, true),
    to: view.getUint32(143, true),
    purpose: statement.slice(147, 179),
  }
}

/** Maximum lag (ms) allowed between a time-checked ZK statement's `validAtMinute` and an entry's timestamp `at`. */
const MAX_ZK_VALID_AT_LAG_MS = 10 * 60_000

/** Verify a `proof: ['zk', ...]` shown part: binds `statement.listRoot` to signed `root`, runs the pinned STARK verifier, and derives nullifier `once` mark. */
function readZkShown(
  shown: ShownRows,
  zkProof: ZkShownProof,
  held: HeldRoot | null,
  source: SourceOf | null,
  at: number | null,
  may: ShownMay,
): { readonly given: Given; readonly takes: readonly OnceMark[] } {
  const [, verifier, statement, stark, anchorPath, anchorWitness, anchorSalt] = zkProof
  if (shown.rows.length > 1) throw new ShownError('shown:form', 'zk shown carries at most one taker row')
  const taker = shown.rows[0]?.taker ?? null
  if (taker !== null && source === null) throw new ShownError('shown:source', 'only a row of a named log can be taken')
  const { isPrivate, ...decoded } = decodeZkStmt(statement)
  // Only what has a mark can be taken: without one nobody could tell that it was before
  if (taker !== null && (decoded.shape === 'total' || decoded.shape === 'balance' || decoded.mark.every(b => b === 0))) throw new ShownError('shown:form', 'a proof without a mark takes nothing')
  const isTimeCheckedShape = decoded.shape === 'seat' || decoded.shape === 'lasting' || decoded.shape === 'message' || decoded.shape === 'map_message'
  if (isTimeCheckedShape && at !== null && decoded.validAtMinute * 60_000 + MAX_ZK_VALID_AT_LAG_MS < at) {
    throw new ShownError('shown:old', 'zk statement validAtMinute is older than the entry timestamp')
  }
  const isMapShape = decoded.shape === 'map_message' || decoded.shape === 'balance'

  // 1. Cryptographically bind `statement.listRoot` to the signed state `root` via `anchorWitness`.
  let anchor: Answer
  try { anchor = check(shown.root, anchorPath, anchorWitness) } catch (error) {
    if (error instanceof HostFaultError) throw error
    throw new ShownError('shown:proof', error instanceof Error ? error.message : 'invalid zk anchor witness')
  }
  if (isMapShape) {
    if (anchor.found !== 'map' || anchor.count < 1) throw new ShownError('shown:proof', 'zk map anchor path is not a non-empty map')
    const top = zkTopDigest(decoded.listRoot, 1, anchor.count)
    const expected = anchorSalt === null ? top : zkBlindDigest(anchorSalt, top)
    if (!equalBytes(anchor.digest, expected)) throw new ShownError('shown:proof', 'zk map root does not match signed root')
    // Dual-blind nullifier unity (`docs/PROOFS_BY_DESIGN.md §3.3`): a taken `Shape::MapMessage`
    // over `out/<receiver>` MUST bind its context (`scope`) to `(taker, [log, domain], anchorPath)`
    // so its `mark` collides identically with any open `shown` consumption of the same row.
    if (decoded.shape === 'map_message' && taker !== null && source !== null && anchorPath[0] === 'out') {
      const expectedContext = outboxPurposeContext(taker, { log: source[0], domain: source[1], map: anchorPath })
      if (!equalBytes(decoded.scope, expectedContext)) {
        throw new ShownError('shown:proof', 'zk map_message scope does not match canonical outbox taker context')
      }
    }
  } else {
    if (anchor.found !== 'list' || anchor.count < 1) throw new ShownError('shown:proof', 'zk anchor path is not a non-empty list')
    if (anchor.count === 1 && decoded.depth === 1) {
      let elem: Answer
      try { elem = check(shown.root, [...anchorPath, 0], anchorWitness) } catch (error) {
        if (error instanceof HostFaultError) throw error
        throw new ShownError('shown:proof', 'zk 1-element list witness missing item 0')
      }
      if (elem.found === false) throw new ShownError('shown:proof', 'zk 1-element list item missing')
      const expectedLifted = zkListPair(elem.digest, new Uint8Array(32))
      if (!equalBytes(decoded.listRoot, expectedLifted)) throw new ShownError('shown:proof', 'zk listRoot does not match 1-element list')
    } else {
      const top = zkTopDigest(decoded.listRoot, 2, anchor.count)
      const expected = anchorSalt === null ? top : zkBlindDigest(anchorSalt, top)
      if (!equalBytes(anchor.digest, expected)) throw new ShownError('shown:proof', 'zk listRoot does not match signed root')
    }
  }
  void isPrivate

  // 2. Verify STARK via the domain's pinned proof registry verifier.
  if (may.verifyZk === undefined) throw new ShownError('shown:kind', `zk verifier ${verifier} unavailable`)
  const verdict = may.verifyZk(verifier, statement, stark)
  if (verdict === 'unlisted') throw new ShownError('shown:kind', `zk verifier ${verifier} not listed in domain proof registry`)
  if (verdict === 'not-loaded') throw new ShownZkPending(verifier)
  if (verdict !== true) throw new ShownError('shown:proof', `zk stark proof failed for ${verifier}`)

  // 3. Emit nullifier `once` mark if `taker` is set (raw STARK bytes are never stored in state!).
  const takes: OnceMark[] = taker !== null && source !== null
    ? [{ place: `${bytesToHex(source[0])}/${source[1]}`, mark: decoded.mark, ends: null }]
    : []
  const zk: GivenZk = { verifier, anchorPath, ...decoded, taken: taker }
  const given: Given = {
    of: shown.of,
    root: shown.root,
    by: held === null ? null : { throughMs: held.throughMs, authorityMs: held.authorityMs, step: held.step, weight: held.weight },
    rows: [],
    zk,
  }
  return { given, takes }
}

/** What stands at the rows under their root, until when those that are taken can be, and the witness under the root itself, which has the salts of a private state. */
export function readRows({ of, root, rows, proof }: ShownRows, held: HeldRoot | null): { readonly given: Given; readonly ends: readonly unknown[]; readonly under: Uint8Array } {
  if (isZkShownProof(proof)) throw new ShownError('shown:form', 'zk proof must be checked through takeShown')
  let answers: readonly Answer[] = [], under = proof
  try { if (rows.length > 0) ({ answers, under } = answersAt(root, pathsOf(rows), proof)) } catch (error) {
    if (error instanceof HostFaultError) throw error
    throw new ShownError('shown:proof', error instanceof Error ? error.message : 'it is no proof')
  }
  if (rows.length === 0 && proof.length > 0) throw new ShownError('shown:form', 'a proof of nothing')
  const at = answers.values(), ends: unknown[] = []
  const given: Given = {
    of, root, by: held === null ? null : { throughMs: held.throughMs, authorityMs: held.authorityMs, step: held.step, weight: held.weight },
    rows: rows.map(({ path, taker }) => {
      const answer = at.next().value!, until = taker === null ? null : at.next().value!
      if (taker !== null && answer.found === false) throw new ShownError('shown:path', 'nothing stands where something is to be taken')
      if (until !== null) ends.push(until.found === 'value' ? until.value : until.found === false ? null : undefined)
      return { path, found: answer.found, value: answer.found === false ? null : answer.found === 'value' ? answer.value : answer.found === 'record' ? answer.bytes : answer.count, taken: taker }
    }),
  }
  return { given, ends, under }
}

/** Whether a source's rule lets an entry dated `at` go by these rows. */
export function fitsRule({ rule, roots }: SourceRecord, rows: ShownRows['rows'], at: number | null): void {
  if (!rows.every(({ path }) => rule.at.some(start => begins(path, start)))) throw new ShownError('shown:path', 'this source does not count for that path')
  if (rule.age !== null && at !== null && at - (roots[0]?.throughMs ?? 0) > rule.age) throw new ShownError('shown:old', 'the newest root of this source is too old')
}

export interface ShownTaken {
  readonly given: Given
  /** What the source's record is after it; null where there is none. */
  readonly record: SourceRecord | null
  /** The rows it takes. Whether somebody took one before, the reader's own state says. */
  readonly takes: readonly OnceMark[]
  /** It brought a step that two of the owner's keys made: nobody is barred any more (`takeWord`). */
  readonly settled?: true
}

/** The marks of the rows that are taken. `at`: the entry's date; a row that says until when it can be taken can't be later. */
function takenRows([log, domain]: SourceOf, { given: { rows }, ends: said, under }: ReturnType<typeof readRows>, at: number | null): OnceMark[] {
  // Every way to show one row has to give one mark. So this goes by the witness under the root, whatever else the part shows
  const isPrivateWitness = under[0] === 1
  return rows.filter(r => r.taken !== null).map(({ path, taken }, i) => {
    const ends = said[i]
    if (ends !== null && !isMs(ends)) throw new ShownError('shown:path', 'this row does not say until when it can be taken')
    if (ends !== null && at !== null && at > ends) throw new ShownError('shown:old', 'this row could only be taken earlier')
    // Dual-blind nullifier unity (`docs/PROOFS_BY_DESIGN.md §3.3`): a private `out/<receiver>/<id>`
    // row uses `BLAKE3_KEYED(K_TAG, rowSalt || outboxPurposeContext(...))` under `ends: null`
    // (`ever/...`) so open delivery and hidden ZK `Shape::MapMessage` share one exact `once` mark.
    if (isPrivateWitness && path.length === 3 && path[0] === 'out') {
      const rowSalt = extractPrivatePathSalt(under, path)
      if (rowSalt === null) throw new ShownError('shown:proof', 'private outbox row witness missing blind salt')
      const context = outboxPurposeContext(taken!, { log, domain, map: path.slice(0, -1) })
      return { place: `${bytesToHex(log)}/${domain}`, mark: saltOnceMark(rowSalt, context), ends: null }
    }
    return { place: `${bytesToHex(log)}/${domain}`, mark: onceMark(taken!, { log, domain, map: path.slice(0, -1), key: path.at(-1)! }), ends }
  })
}

const isEarly = (word: unknown): boolean => Array.isArray(word) && word.length === 3 && word.slice(0, 3).every(Array.isArray) && (word[2] as unknown[])[0] === 'early'
const notHere = () => new ShownError('shown:kind', 'one key\'s word counts only where people come in by the source')
const NOTHING_ELSE: ShownMay = { early: false, barred: [] }

/**
 * One shown part, checked against the record of its source (null: it names none). `word`: how a device looks up what it found out before (`readWord`).
 * Throws a `ShownError` if the entry is to be refused. A record that has `ended` by it is to be kept, and nothing else goes by the entry.
 */
export function takeShown(
  shown: ShownRows,
  record: SourceRecord | null,
  at: number | null,
  word: (of: SourceOf, root: Uint8Array, word: unknown) => Word,
  may: ShownMay = NOTHING_ELSE,
  selfWord?: (signers: LogSigners, domain: string, root: Uint8Array, word: unknown) => HeldRoot,
): ShownTaken {
  const { of, root } = shown
  if (of === null) {
    if (isZkShownProof(shown.proof)) {
      const { given, takes } = readZkShown(shown, shown.proof, null, null, at, may)
      return { given, record: null, takes }
    }
    // Without a source nobody could tell whether it was taken before
    if (shown.rows.some(r => r.taker !== null)) throw new ShownError('shown:source', 'only a row of a named log can be taken')
    return { given: readRows(shown, null).given, record: null, takes: [] }
  }
  if (isSelfSource(of)) {
    const [, domain] = of
    const ctx = may.selfSigners
    if (ctx == null || selfWord === undefined) throw new ShownError('shown:source', 'sibling domain shown requires same-log signer context')
    const held = selfWord(ctx.signers as LogSigners, domain, root, shown.word)
    if (at !== null && held.throughMs > at + MAX_AHEAD_MS) throw new ShownError('shown:early', 'this root is of a time to come')
    if (isZkShownProof(shown.proof)) {
      const { given, takes } = readZkShown(shown, shown.proof, held, [ctx.log, domain], at, may)
      return { given, record: null, takes }
    }
    const read = readRows(shown, held)
    return { given: read.given, record: null, takes: takenRows([ctx.log, domain], read, at) }
  }
  if (typeof of !== 'string') {
    if (isEarly(shown.word)) throw notHere()
    const said = word(of, root, shown.word)
    if (said.through[0]!.number !== 0) throw new ShownError('shown:step', 'a log that introduces itself starts at its genesis')
    const { throughMs, authorityMs, weight } = said
    const held: HeldRoot = { root: said.root, throughMs, authorityMs, step: plainStep(said.through.at(-1)!), weight }
    if (isZkShownProof(shown.proof)) {
      const { given, takes } = readZkShown(shown, shown.proof, held, of, at, may)
      return { given, record: null, takes }
    }
    const read = readRows(shown, held)
    return { given: read.given, record: null, takes: takenRows(of, read, at) }
  }
  if (record === null) throw new ShownError('shown:source', `this domain has no source ${of}`)
  const { rule } = record
  const source: SourceOf = [hexToBytes(rule.of[0]), rule.of[1]]
  if (!may.early && isEarly(shown.word)) throw notHere()
  const said = shown.word === null ? null : word(source, root, shown.word)
  const { record: next, held, settled } = said === null ? { record, held: heldRoot(record, root), settled: false } : takeWord(record, said, at, may.barred)
  if (isZkShownProof(shown.proof)) {
    if (next.ended === null) fitsRule(next, [{ path: shown.proof[4], taker: null }], at)
    const { given, takes } = readZkShown(shown, shown.proof, held, source, at, may)
    return { given, record: next, takes: next.ended === null ? takes : [], ...(may.early && settled ? { settled } : {}) }
  }
  if (next.ended === null) fitsRule(next, shown.rows, at)
  const read = readRows(shown, held)
  return { given: said?.early === undefined ? read.given : { ...read.given, early: said.early }, record: next, takes: next.ended === null ? takenRows(source, read, at) : [], ...(may.early && settled ? { settled } : {}) }
}

/**
 * The same check for a program that was handed `bytes`: CBOR of the part and the whole keys it needs, so that it depends on nothing a device happens to have.
 * `at`: the date to go by, or null. `rust/core/shown` has it for programs in Rust.
 */
export function checkShown(bytes: Uint8Array, record: SourceRecord | null, at: number | null = null): ShownTaken {
  let value: unknown
  // A map's numbered keys read like text, so bytes that read well can still be others than those that were signed
  try { value = decodeKernelCbor(bytes); if (!equalBytes(encodeKernelCbor(value), bytes)) throw new Error('not in canonical form') } catch { throw new ShownError('shown:form', 'no canonical bytes') }
  if (!Array.isArray(value) || value.length !== 2 || !Array.isArray(value[0]) || !Array.isArray(value[1])) throw new ShownError('shown:form', 'a part and its keys')
  const shown = readShown(value[0] as unknown as EntryPart), keyOf = keysBeside(value[1] as WholeKey[])
  if (shown === null) throw new ShownError('shown:form', 'this is no shown part')
  try {
    return takeShown(shown, record, at, (of, root, word) => readWord(of, root, word, keyOf))
  } catch (error) {
    if (error instanceof ShownKeyMissing) throw no('a key is missing')
    throw error
  }
}

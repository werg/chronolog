/**
 * What a log says at a path, for somebody who has neither the log nor a connection: a Worker, a program, another log (docs/STATE_TREE.md §9).
 *
 * The answer never comes alone. With it stand the signers one believes in taking it, and as of when it is: a signature shows that these keys
 * said it, and nothing more. A single key can say what it likes.
 *
 * The way there, all of it from whoever answers:
 *
 *     the log's first signers  →  its steps, each with the entries that made it  →  votes under the last one  →  their root  →  the path
 *
 * The first signers, the domain and the path come from whoever asks.
 */
import {
  areSignerChanges, askSigners, isSignersWord, MAX_SIGNERS, saySigners, type SignerChange, type SignerList, type Signers, type SignersBefore, type SignersState, type SignersWord,
} from '@chronolog/authority/signers'
import { bytesToHex, compareBytes, hexToBytes, sameStep, type StepName } from '@chronolog/canonical'
import { verifyMLDSA65Sync } from '@chronolog/crypto'
import { copiesRootBy, copyBySealing, entriesMessage, entryId, keysBeside, readVote, shownPartRoot, type EntryHead, type EntryPart, type EntrySeal, type KeyOf, type ShownPart, type WholeKey } from '@chronolog/kernel'
import { type Answer, check } from './check.js'
import type { Path } from './value.js'

/** Some parts of an entry with its author's signature, without the others. */
export interface ShownEntry {
  /** Its author by the key's id alone: the keys stand beside all that is shown, each once (`PathEvidence.keys`). */
  readonly head: EntryHead
  readonly parts: readonly ShownPart[]
  /** Only the author's signature is asked for. */
  readonly seal: EntrySeal
  /** In a private domain the digest of what it was sealed into (`copyBySealing`): the author signs that too. */
  readonly sealing?: Uint8Array
}

/** What made one step: who asked, and the words that were said, in their order. */
export interface ShownStep {
  readonly ask: ShownEntry
  readonly words: readonly ShownEntry[]
  /**
   * What the log knew each admitted key as, by its id. Nobody has to believe it. A wrong one puts the key on other lists, so the step gets another hash, and no
   * vote stands under that. The same goes for all else that the log looks at and this can't: whether a key was removed before, or orders. Enough
   * signers of exactly this list signed a root under this step, and honest ones do that only under a step that their log has taken.
   */
  readonly kinds: Readonly<Record<string, 'device' | 'keyring'>>
}

/** Who signs for a log after one of its steps: from its genesis, or from a check before (`PathAnswer.signers`), so that a long chain is walked once. */
export interface LogSigners {
  /** The log's id, 64 hex digits. */
  readonly log: string
  readonly signers: Signers
  readonly lists: ReadonlyMap<string, SignerList>
  /** What the last steps changed: a step can still take the place of one of them (`goesOver`). */
  readonly before: ReadonlyMap<string, SignersBefore>
}

export interface PathQuestion {
  readonly from: LogSigners
  readonly domain: string
  /** From the top of the domain's state, so the topic comes first. */
  readonly path: Path
  /** What an earlier answer rested on. One that doesn't go through this step, or is older, is refused: else somebody with enough old keys leads back to before a removal. */
  readonly seen?: { readonly step: StepName; readonly throughMs: number }
}

export interface PathEvidence {
  readonly steps: readonly ShownStep[]
  /** One of each signer, all with the same root, with the parts `under` and `root`. */
  readonly votes: readonly ShownEntry[]
  /** The whole keys of those who signed the steps and votes, each once, in any order. */
  readonly keys: readonly WholeKey[]
  readonly proof: Uint8Array
}

export interface PathAnswer {
  /** What stands there; `{ found: false }`: nothing does. */
  readonly answer: Answer
  /** Whom one believes with it. */
  readonly signedBy: {
    readonly keys: Readonly<Record<string, number>>
    /** What they count for together, what it takes, and what all on the list come to. */
    readonly weight: number
    readonly need: number
    readonly all: number
  }
  /** The state has everything dated up to `throughMs`, by the rights as of `authorityMs`. What came later may have changed it. */
  readonly asOf: { readonly throughMs: number; readonly authorityMs: number }
  /** The step of the log that says who signs. There can be a later or a stronger one that whoever answered keeps quiet about. */
  readonly step: StepName
  /** To start from the next time. */
  readonly signers: LogSigners
}

export type PathErrorCode = 'PATH_ENTRY' | 'PATH_STEP' | 'PATH_VOTE' | 'PATH_TOO_FEW' | 'PATH_OLDER'
/** Why nothing follows from what was handed over. A wrong proof is a `WitnessError`. */
export class PathError extends Error {
  constructor(readonly code: PathErrorCode, reason: string) {
    super(`${code}: ${reason}`)
    this.name = 'PathError'
  }
}

/** The entry's id and its author, both in hex, and its parts, if its author signed them in this log. */
function opened({ head, parts, seal, sealing }: ShownEntry, log: string, keyOf: KeyOf): { readonly id: string; readonly author: string; readonly parts: readonly EntryPart[] } {
  const no = (reason: string) => new PathError('PATH_ENTRY', reason)
  if (bytesToHex(head.log) !== log) throw no('it is from another log')
  const key = keyOf(head.by)
  if (key === null) throw no('its author\'s key is not there')
  const roots = parts.map(p => shownPartRoot(p, p.part[0])), root = roots[0]
  if (root === undefined || root === null || !roots.every(r => r !== null && compareBytes(r, root) === 0)) throw no('its parts do not belong together')
  const id = entryId(head, root), { count, index, path } = seal.together ?? { count: 1, index: 0, path: [] }
  const signed = copiesRootBy(sealing === undefined ? id : copyBySealing(id, sealing), index, count, path), signature = seal.signatures[0]
  if (signed === null || signature === undefined || !verifyMLDSA65Sync(key, entriesMessage(count, signed), signature)) throw no('its author did not sign it')
  return { id: bytesToHex(id), author: bytesToHex(head.by), parts: parts.map(p => p.part) }
}

type Said = { readonly step: StepName } & ({ readonly changes: readonly SignerChange[] } | { readonly ask: string; readonly word: SignersWord })

const digestHex = (v: unknown): string | null => (v instanceof Uint8Array && v.length === 32 ? bytesToHex(v) : null)
/** The fields of a map that has exactly these. */
const fieldsOf = (v: unknown, names: readonly string[]): Readonly<Record<string, unknown>> | null =>
  (typeof v === 'object' && v !== null && !Array.isArray(v) && Object.keys(v).length === names.length && names.every(n => Object.hasOwn(v, n)) ? v as Record<string, unknown> : null)

/** What an entry of the authority says about who signs: `["say/0", "signers_ask", { changes, step }]` or `["say/0", "signers_say", { ask, step, word }]`. Each stands alone in its entry. */
function readSaid(parts: readonly EntryPart[]): Said | null {
  const [name, relation, value, ...more] = parts[0] ?? []
  if (parts.length !== 1 || name !== 'say/0' || more.length > 0) return null
  const said = fieldsOf(value, relation === 'signers_ask' ? ['changes', 'step'] : ['ask', 'step', 'word']), at = fieldsOf(said?.['step'], ['number', 'hash'])
  const number = at?.['number'], hash = digestHex(at?.['hash'])
  if (said === null || hash === null || !Number.isSafeInteger(number)) return null
  const step = { number: number as number, hash }, ask = digestHex(said['ask'])
  if (relation === 'signers_ask') return areSignerChanges(said['changes']) ? { step, changes: said['changes'] } : null
  return relation === 'signers_say' && ask !== null && isSignersWord(said['word']) ? { step, ask, word: said['word'] } : null
}

/** Who signs after one more step, by the log's own rule. */
function after({ log, signers, lists, before }: LogSigners, { ask, words, kinds }: ShownStep, keyOf: KeyOf): LogSigners {
  const no = (reason: string) => new PathError('PATH_STEP', `step ${signers.step.number + 1}: ${reason}`)
  if (words.length > 2 * MAX_SIGNERS) throw no('too many words')
  const state: SignersState = { signers, lists: new Map(lists), ended: new Map(), steps: new Map(), asks: new Map(), before: new Map(before) }
  let asked = '', admitted: ReadonlySet<string> = new Set()
  const kindOf = (key: string) => (admitted.has(key) && Object.hasOwn(kinds, key) ? kinds[key]! : null)
  for (const [i, shown] of [ask, ...words].entries()) {
    if (state.signers !== signers) throw no('it was made before the last word')
    const { id, author, parts } = opened(shown, log, keyOf), said = readSaid(parts), { at, domain } = shown.head
    // Elsewhere an app decides what its people sign
    if (domain !== 'authority') throw no('it was not said in the authority')
    if (said === null || at === null || 'changes' in said !== (i === 0)) throw no('first somebody asks, then the others answer')
    let out
    if ('changes' in said) {
      asked = id
      admitted = new Set(said.changes.flatMap(c => ('admit' in c ? [c.admit] : [])))
      out = askSigners(log, state, id, author, said.changes, said.step, at, kindOf)
    } else {
      if (said.ask !== asked) throw no('a word is about something else')
      out = saySigners(log, state, asked, id, author, said.word, said.step, at, kindOf)
    }
    if (typeof out === 'object' && 'code' in out) throw no(`${out.code}, ${out.reason}`)
    if (out === 'stopped') throw no('it was stopped')
  }
  if (state.signers === signers) throw no('these words do not make it')
  return { log, signers: state.signers, lists: state.lists, before: state.before }
}

/**
 * Who signs for a log after `steps`, each checked by the log's own rule: from its genesis, or from what was checked before. For whoever needs the
 * lists and has no path yet, such as a new device. `keyOf`: the keys of who signed (`keysBeside`). `through`: a step it already knows; a chain that doesn't go through that one is refused.
 * By itself this doesn't show that the log took these steps (`ShownStep.kinds`): enough of the last list's signers have to have signed a root under it.
 */
export function walkSteps(from: LogSigners, steps: readonly ShownStep[], keyOf: KeyOf, through?: StepName): LogSigners {
  let signers = from, met = through === undefined || sameStep(from.signers.step, through)
  for (const step of steps) {
    signers = after(signers, step, keyOf)
    met ||= sameStep(signers.signers.step, through!)
  }
  if (!met) throw new PathError('PATH_OLDER', 'it does not go through the step that was seen before')
  return signers
}

/** Who signs the roots of `domain`: a list of its own where the log has one. */
export const rootsList = (lists: { has(purpose: string): boolean }, domain: string): string => lists.has(`roots:${domain}`) ? `roots:${domain}` : 'roots'

/** What enough of a log's signers signed of a domain. */
export interface RootAnswer extends Omit<PathAnswer, 'answer' | 'signers'> {
  /** The root of its state (docs/STATE_TREE.md §2). */
  readonly root: Uint8Array
  /** The hash of what signers with enough weight say they made of that state, or null: that some name none, or another, takes nothing from the root. */
  readonly picture: Uint8Array | null
}

/** The root that `votes` stand for, by who signs for the log now. `seenMs`: how new one was that was seen before. Throws if they aren't enough, or one is wrong. */
export function checkRoot({ log, signers: { step }, lists }: LogSigners, domain: string, votes: readonly ShownEntry[], keyOf: KeyOf, seenMs = Number.NEGATIVE_INFINITY): RootAnswer {
  const list = lists.get(rootsList(lists, domain))
  if (list === undefined) throw new PathError('PATH_TOO_FEW', 'nobody signs roots here')
  const no = (reason: string) => new PathError('PATH_VOTE', reason)
  const keys: Record<string, number> = {}
  const pictures = new Map<string, number>()
  let agreed: { readonly through: number; readonly authority: number; readonly root: Uint8Array } | undefined
  for (const vote of votes) {
    const by = bytesToHex(vote.head.by), signer = Object.hasOwn(list.signers, by) ? list.signers[by]! : null
    // Before its signature, which takes the time
    if (signer === null) throw no('it is by somebody who is not on the list')
    if (Object.hasOwn(keys, by)) throw no('two are by the same signer')
    if (vote.head.domain !== `votes/${domain}`) throw no('it is about another domain')
    const said = readVote(vote.head, opened(vote, log, keyOf).parts), root = said?.root
    if (said === null || root === undefined || root === null || root.through === null) throw no('it has to show the step it stands under and a root up to a time')
    if (!sameStep(said.under, step)) throw no('it stands under another step')
    if (vote.head.at === null || Math.max(vote.head.at, root.through) >= signer.until * 60_000) throw no('its signer\'s right had ended')
    if (agreed !== undefined && (root.through !== agreed.through || root.authority !== agreed.authority || compareBytes(root.root, agreed.root) !== 0)) throw no('they do not agree on one root')
    agreed = root
    keys[by] = signer.weight
    if (root.picture !== undefined) { const hash = bytesToHex(root.picture); pictures.set(hash, (pictures.get(hash) ?? 0) + signer.weight) }
  }
  const sum = (weights: readonly number[]): number => weights.reduce((a, b) => a + b, 0), weight = sum(Object.values(keys))
  if (agreed === undefined || weight < list.need) throw new PathError('PATH_TOO_FEW', `signed with weight ${weight}, and it takes ${list.need}`)
  if (agreed.through < seenMs) throw new PathError('PATH_OLDER', 'an answer before was newer')
  const picture = [...pictures].find(([, by]) => by >= list.need)?.[0]
  return {
    root: agreed.root, picture: picture === undefined ? null : hexToBytes(picture),
    signedBy: { keys, weight, need: list.need, all: list.total },
    asOf: { throughMs: agreed.through, authorityMs: agreed.authority },
    step: { number: step.number, hash: step.hash },
  }
}

/** Checks all of it and gives the answer with whom it rests on. Throws if anything is wrong or missing. */
export function checkPath({ from, domain, path, seen }: PathQuestion, { steps, votes, keys, proof }: PathEvidence): PathAnswer {
  const keyOf = keysBeside(keys), signers = walkSteps(from, steps, keyOf, seen?.step), { root, picture: _, ...rest } = checkRoot(signers, domain, votes, keyOf, seen?.throughMs)
  return { answer: check(root, path, proof), ...rest, signers }
}

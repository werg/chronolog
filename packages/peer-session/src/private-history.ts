/**
 * What a private topic became, for somebody outside of its log (docs/PRIVATE_STATE.md): from its first commitment to its last by the proofs alone. The log's signers are asked for one thing only,
 * which of two such histories is the log's own. That the rules were kept at each step they needn't be believed for.
 */
import {
  addNote, base64ToBytes, bytesToHex, concatBytes, decodeUtf8, hexToBytes, NO_NOTES, type NoteTree, PRIVATE_STATE_FORMAT, principalOf, privateStateArgs, privateStatePurpose, type Sha256Hex, sha256Sync, utf8,
} from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { verifyWasiProcessSealedProof, type WasiProcessSealedProof } from '../../materializer/src/wasi-process-proof.js'
import { type KeptLaw, readKeptCode } from './kept-code.js'
import { number, type RunToRead, runToRead } from './run-axioms.js'
import { PRIVATE_HISTORY_REF } from './sealed-programs.generated.js'

/** What `wasiProcessProofBundle` makes. */
export interface SealedBundle { readonly certificate: WasiProcessSealedProof; readonly blobs: Readonly<Record<string, string>> }
/** The fields that a sealed proof opens, which holds. */
export interface SealedVerdict { readonly opened: Readonly<Record<string, Uint8Array>> }
export type VerifySealed<P> = (proof: P, wants: { readonly purpose: string; readonly image?: string }) => Promise<SealedVerdict>

/** The topic's config, as far as proofs go by it. */
export interface PrivateRules {
  readonly program: string
  readonly image?: string
  readonly code?: string
  readonly axioms?: JsonValue
  readonly laws?: readonly KeptLaw[]
  readonly keeper?: { readonly program: string; readonly image?: string }
}
export type PrivateStep<P> =
  | { readonly does: 'advance' | 'spend'; readonly author: string; readonly says?: JsonValue; readonly proof: P }
  /** Notes that somebody with the right to do so put in. Nothing proves what they are worth. */
  | { readonly does: 'add'; readonly author: string; readonly notes: readonly string[] }
/** One commitment, or notes. */
export type PrivateNow = { readonly head: string } | { readonly notes: number; readonly root: string }

const sha256: Sha256Hex = bytes => bytesToHex(sha256Sync(bytes))
const HASH = /^[0-9a-f]{64}$/u, ENDED = '{"exitCode":0,"outcome":"exit"}'
const no: (code: string, at?: number) => never = (code, at) => { throw new Error(`PRIVATE_HISTORY_${code}${at === undefined ? '' : `: step ${at}`}`) }

/** Checks the receipt with the pinned verifier. */
export const verifySealedBundle: VerifySealed<SealedBundle> = async ({ certificate, blobs }, { purpose, image }) => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  for (const blob of Object.values(blobs)) await putBlobDag(cas, base64ToBytes(blob), 'public')
  const { opened } = await verifyWasiProcessSealedProof(cas, certificate, { purpose: hexToBytes(purpose), ...(image === undefined ? {} : { trustedJetImages: new Set([image]) }) })
  return { opened }
}

const strings = (value: JsonValue | undefined): readonly string[] | null => (Array.isArray(value) && value.every(v => typeof v === 'string') ? value : null)

/**
 * Goes from `from` through `steps`, and gives what the topic holds then, and what each step said in public. The caller compares that with what the log shows (`app.showBinding`,
 * a shown row), and the rules with those that the log binds. `unproven`: how many notes came in by a right alone. Throws at the first thing that no proof shows.
 */
export async function checkPrivateHistory<P>(of: {
  readonly log: string
  readonly topic: string
  readonly rules: PrivateRules
  readonly from: { readonly head: string } | { readonly notes: readonly string[] }
  readonly steps: readonly PrivateStep<P>[]
  /** For each law of the rules, that the hidden program was proved to keep it. */
  readonly kept?: readonly P[]
}, verify: VerifySealed<P>): Promise<{ readonly now: PrivateNow; readonly says: readonly JsonValue[]; readonly unproven: number }> {
  const { rules } = of, purpose = sha256(utf8(privateStatePurpose(of.log, of.topic))), laws = rules.laws ?? []
  const checked = (proof: P, image?: string) => verify(proof, { purpose, ...(image === undefined ? {} : { image }) })
  if ((rules.code === undefined) !== (rules.axioms === undefined) || (laws.length > 0 && (rules.code === undefined || rules.keeper === undefined))) no('RULES')
  for (const [i, law] of laws.entries()) {
    readKeptCode((await checked(of.kept?.[i] ?? no('LAW'), rules.keeper!.image)).opened, { law, of: rules.code! })
  }

  let head = 'head' in of.from ? of.from.head : null, tree: NoteTree = NO_NOTES, root = '', unproven = 0
  const roots = new Set<string>(), marks = new Set<string>(), says: JsonValue[] = []
  const put = (notes: readonly string[], at?: number) => {
    for (const note of notes) {
      const next = (HASH.test(note) ? addNote(sha256, tree, note) : null) ?? no('NOTES', at)
      tree = next.tree
      roots.add(root = next.root)
    }
  }
  if ('notes' in of.from) put(of.from.notes)
  for (const [at, step] of of.steps.entries()) {
    if (step.does === 'add') {
      if (head !== null) no('NOTES', at)
      put(step.notes, at)
      unproven += step.notes.length
      continue
    }
    const { opened } = await checked(step.proof, rules.image), is = (field: string, value: string) => opened[field] !== undefined && decodeUtf8(opened[field]) === value
    if (!is('module', JSON.stringify(rules.program))) no('PROGRAM', at)
    if (!is('args', JSON.stringify(privateStateArgs(principalOf(step.author), canonicalJson(step.says ?? null), rules.axioms === undefined ? undefined : canonicalJson(rules.axioms))))) no('WORDS', at)
    if (!is('outcome', ENDED) || opened.stdout === undefined) no('REFUSED', at)
    const said = JSON.parse(decodeUtf8(opened.stdout)) as Readonly<Record<string, JsonValue>>
    if (said.format !== PRIVATE_STATE_FORMAT) no('PROGRAM', at)
    if (rules.code !== undefined && said.code !== rules.code) no('CODE', at)
    if (step.does === 'advance') {
      if (head === null || said.was !== head || typeof said.is !== 'string' || !HASH.test(said.is)) no('BROKEN', at)
      head = said.is
    } else {
      const spent = strings(said.marks), made = strings(said.notes)
      if (head !== null || typeof said.root !== 'string' || !roots.has(said.root) || spent === null || made === null || new Set(spent).size !== spent.length || new Set(made).size !== made.length) no('BROKEN', at)
      if (spent.some(mark => !HASH.test(mark) || marks.has(mark))) no('SPENT', at)
      for (const mark of spent) marks.add(mark)
      put(made, at)
    }
    says.push(said.says ?? null)
  }
  return { now: head === null ? { notes: tree.count, root } : { head }, says, unproven }
}

/**
 * What one proof of a whole history goes by (`private-history`, docs/PRIVATE_STATE.md): the rules of a topic with one commitment, and the commitment that it began with. `own`: the
 * image of that program's translation, if its proofs are made with it. `laws` aren't among them: that the program keeps them is proved once, by `kept-code`.
 */
export interface FoldedRules extends Pick<PrivateRules, 'program' | 'image' | 'code' | 'axioms'> { readonly log: string; readonly topic: string; readonly from: string; readonly own?: string }

export const privateHistoryArgs = ({ log, topic, from, program, image, code, axioms, own }: FoldedRules): readonly string[] => ['private-history', canonicalJson({
  from, program, purpose: sha256(utf8(privateStatePurpose(log, topic))),
  ...(image === undefined ? {} : { image }), ...(code === undefined ? {} : { code }), ...(axioms === undefined ? {} : { axioms }), ...(own === undefined ? {} : { own }),
})]
/** What `private-history` has to see of each run, the earlier history's too. Its proof shows none of it. */
export const PRIVATE_HISTORY_READS = ['args', 'module', 'outcome', 'stdout'] as const
/** The input of `private-history`: the history that is proved already, if there is one, and the steps after it. Their proofs become a part of its own. */
export const privateHistoryInput = (of: { readonly earlier?: RunToRead; readonly steps: readonly RunToRead[] }): Uint8Array =>
  concatBytes(number(of.earlier === undefined ? 0 : 1), ...(of.earlier === undefined ? [] : [runToRead(of.earlier)]), number(of.steps.length), ...of.steps.map(runToRead))

/** Who took each step with which public words, and what it said to everybody: as `private-history` counts it on, step by step. */
export const privateHistoryWords = (steps: readonly { readonly author: string; readonly says?: JsonValue; readonly said?: JsonValue }[], axioms?: JsonValue): string =>
  bytesToHex(steps.reduce<Uint8Array>((before, { author, says, said }) => sha256Sync(concatBytes(
    before, sha256Sync(utf8(JSON.stringify(privateStateArgs(principalOf(author), canonicalJson(says ?? null), axioms === undefined ? undefined : canonicalJson(axioms))))), sha256Sync(utf8(canonicalJson(said ?? null))),
  )), new Uint8Array(32)))

/**
 * To which commitment a history leads, after how many steps, by the one proof whose opened fields these are. Whoever asks has verified it, for the topic's purpose or one of their own.
 * Throws if it is about other rules.
 */
export function readPrivateHistory(opened: SealedVerdict['opened'], rules: FoldedRules): { readonly now: string; readonly steps: number; readonly words: string } {
  const is = (field: string, value: string) => opened[field] !== undefined && decodeUtf8(opened[field]) === value, module = JSON.stringify(PRIVATE_HISTORY_REF)
  if (!is('module', module)) no('PROGRAM')
  if (!is('args', JSON.stringify(privateHistoryArgs(rules)))) no('RULES')
  if (!is('outcome', ENDED) || opened.stdout === undefined) no('REFUSED')
  const { format, by, now, steps, words } = JSON.parse(decodeUtf8(opened.stdout)) as { readonly format: string; readonly by: string | null; readonly now: string; readonly steps: number; readonly words: string }
  // The parts before were proved by programs that it names, and it can't tell which one is right
  if (format !== 'chronolog-private-history/v1' || (by !== null && by !== PRIVATE_HISTORY_REF)) no('PROGRAM')
  return { now, steps, words }
}

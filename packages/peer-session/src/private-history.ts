/**
 * What a private topic became, for somebody outside of its log (docs/PRIVATE_STATE.md): from its first commitment to its last by the proofs alone. The log's signers are asked for one thing only,
 * which of two such histories is the log's own. That the rules were kept at each step they needn't be believed for.
 */
import {
  addNote, base64ToBytes, bytesToHex, decodeUtf8, hexToBytes, NO_NOTES, type NoteTree, PRIVATE_STATE_FORMAT, principalOf, privateStateArgs, privateStatePurpose, type Sha256Hex, sha256Sync, utf8,
} from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { verifyWasiProcessSealedProof, type WasiProcessSealedProof } from '../../materializer/src/wasi-process-proof.js'
import { type KeptLaw, readKeptCode } from './kept-code.js'

/** What `wasiProcessProofBundle` makes. */
export interface SealedBundle { readonly certificate: WasiProcessSealedProof; readonly blobs: Readonly<Record<string, string>> }
/** A sealed proof that holds: its journal, and the fields that it opens. */
export interface SealedVerdict { readonly journal: string; readonly opened: Readonly<Record<string, Uint8Array>> }
export type VerifySealed<P> = (proof: P, wants: { readonly purpose: string; readonly image?: string }) => Promise<SealedVerdict>

/** The topic's config, as far as proofs go by it. */
export interface PrivateRules {
  readonly program: string
  readonly image?: string
  readonly code?: string
  readonly axioms?: JsonValue
  readonly laws?: readonly (KeptLaw & { readonly image?: string })[]
  readonly keeper?: { readonly program: string; readonly image?: string }
}
export type PrivateStep<P> =
  | { readonly does: 'advance' | 'spend'; readonly author: string; readonly says?: JsonValue; readonly proof: P; readonly run?: P }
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
  return { journal: decodeUtf8(base64ToBytes(blobs[certificate.journalRef]!)), opened: opened }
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
  readonly kept?: readonly { readonly proof: P; readonly run: P }[]
}, verify: VerifySealed<P>): Promise<{ readonly now: PrivateNow; readonly says: readonly JsonValue[]; readonly unproven: number }> {
  const { rules } = of, purpose = sha256(utf8(privateStatePurpose(of.log, of.topic))), laws = rules.laws ?? []
  const checked = (proof: P, image?: string) => verify(proof, { purpose, ...(image === undefined ? {} : { image }) })
  if ((rules.code === undefined) !== (rules.axioms === undefined) || (laws.length > 0 && (rules.code === undefined || rules.keeper === undefined))) no('RULES')
  for (const [i, law] of laws.entries()) {
    const kept = of.kept?.[i] ?? no('LAW'), said = await checked(kept.proof, rules.keeper!.image), run = await checked(kept.run, law.image)
    readKeptCode(said.opened, { law, journal: run.journal, of: rules.code! })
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
    const { journal: _, opened } = await checked(step.proof, rules.image), is = (field: string, value: string) => opened[field] !== undefined && decodeUtf8(opened[field]) === value
    if (!is('module', JSON.stringify(rules.program))) no('PROGRAM', at)
    if (!is('args', JSON.stringify(privateStateArgs(principalOf(step.author), canonicalJson(step.says ?? null), rules.axioms === undefined ? undefined : canonicalJson(rules.axioms))))) no('WORDS', at)
    if (!is('outcome', ENDED) || opened.stdout === undefined) no('REFUSED', at)
    const said = JSON.parse(decodeUtf8(opened.stdout)) as Readonly<Record<string, JsonValue>>
    if (said.format !== PRIVATE_STATE_FORMAT) no('PROGRAM', at)
    if (rules.code !== undefined) {
      if (said.code !== rules.code) no('CODE', at)
      if (step.run === undefined || sha256(utf8((await checked(step.run)).journal)) !== said.run) no('RUN', at)
    }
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

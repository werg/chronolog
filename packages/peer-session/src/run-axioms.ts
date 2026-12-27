/**
 * Axioms that hold of a run whose program nobody sees (docs/HIDDEN_CODE.md). The hidden program's run is proved sealed, and opens nothing. `run-axioms` is public: it reads
 * that run in a sealed run of its own and checks its proof, so one proof is left, which opens the axioms and says that they hold.
 */
import { bytesToHex, commitState, concatBytes, decodeUtf8, hexToBytes, privateStateArgs, principalOf, type Sha256Hex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { RUN_AXIOMS_REF } from './sealed-programs.generated.js'

/**
 * Begins with `input` or `output` (what the program read and printed, in JSON), or with another field of a run that is opened to `run-axioms`: `args`, `reads`, `effects` … In a
 * topic also `words`, the command's public words, and `author`. It goes on with names, numbers of places, or `'*'` for all there are.
 */
export type RunPath = readonly [string, ...(string | number)[]]
/** One that isn't about anything that is there does not hold. Amounts are whole numbers, or whole numbers written in a text. */
export type RunAxiom =
  | readonly ['same', RunPath, RunPath]
  /** Each value is one of these. */
  | readonly ['in', RunPath, readonly JsonValue[]]
  /** Each is no less and no more than these. Null: no limit. */
  | readonly ['between', RunPath, number | string | null, number | string | null]
  /** All at the first paths together, against all at the others. */
  | readonly ['sum', readonly RunPath[], '=' | '<=', readonly RunPath[]]
  /** Each is an object with no other names. */
  | readonly ['names', RunPath, readonly string[]]
  /** Two objects are the same but for what stands under these names. */
  | readonly ['changes', RunPath, RunPath, readonly string[]]

/** All that a run is given besides its input. */
const CODE = ['args', 'context', 'environment', 'limits', 'module', 'programs', 'reads'] as const
const FIELDS = ['args', 'context', 'effects', 'environment', 'fuel', 'input', 'limits', 'module', 'outcome', 'programs', 'reads', 'stderr', 'stdout']
/** What `run-axioms` has to see of a run in a topic. Its proof shows none of it. */
export const RUN_AXIOMS_READS = [...CODE, 'input', 'outcome', 'stdout'] as const

/** 4 bytes, little-endian, and a value with its length before it: as the sealed programs read them. */
export const number = (n: number): Uint8Array => { const out = new Uint8Array(4); new DataView(out.buffer).setUint32(0, n, true); return out }
export const value = (bytes: Uint8Array): Uint8Array => concatBytes(number(bytes.length), bytes)
const sha256: Sha256Hex = bytes => bytesToHex(sha256Sync(bytes))
const fromBase64 = (text: string): Uint8Array => Uint8Array.from(atob(text), c => c.charCodeAt(0))

export interface RunToRead {
  readonly journal: string
  /** Those of `RUN_AXIOMS_READS`, or what the axioms are about and `outcome`, by `openWasiProcessFields`. */
  readonly openings: readonly { readonly field: string; readonly key: string; readonly valueBase64: string }[]
  /** The proof of the run. The proof that is made of reading it has this one in it, so nobody else needs it. */
  readonly receipt: Uint8Array
}
/** A sealed run as `run-axioms` and `kept-code` read it. */
export function runToRead(run: RunToRead): Uint8Array {
  const { rules, reference, purpose, sealed } = JSON.parse(run.journal) as { readonly rules: string; readonly reference: string; readonly purpose: string; readonly sealed: Readonly<Record<string, string>> }
  return concatBytes(
    value(utf8(rules)), hexToBytes(reference), hexToBytes(purpose), ...FIELDS.map(f => hexToBytes(sealed[f]!)), number(run.openings.length),
    ...run.openings.flatMap(o => [number(FIELDS.indexOf(o.field)), hexToBytes(o.key), value(fromBase64(o.valueBase64))]), value(run.receipt),
  )
}
/** The input of `run-axioms`. It has all that is to be hidden. `state`: 32 random bytes each, for a topic: the key of the state before, of the one after, and of the code. */
export const runAxiomsInput = (run: RunToRead, state?: { readonly key: string; readonly nextKey: string; readonly codeKey: string }): Uint8Array =>
  concatBytes(runToRead(run), ...(state === undefined ? [] : [state.key, state.nextKey, state.codeKey].map(hexToBytes)))

/** All that a hidden program is given besides its input, of any run of it (`run.sealed.values`). */
export type PrivateCodeValues = Readonly<Record<typeof CODE[number], Uint8Array>>
/** What `privateCode` commits to. */
export const privateCodeBytes = (values: PrivateCodeValues): Uint8Array => concatBytes(...CODE.map(f => value(values[f])))
/** `config.code` of a topic: which program it is, with everything that it is given besides its input. */
export const privateCode = (codeKey: string, values: PrivateCodeValues): string => commitState(sha256, codeKey, privateCodeBytes(values))
/** The state of a hidden program as a value for `privateHead`. */
export const privateJson = (state: JsonValue): Uint8Array => utf8(canonicalJson(state))

export const runAxiomsArgs = (axioms: readonly RunAxiom[]): readonly string[] => ['run-axioms', canonicalJson(axioms)]
/** The same for a topic, by this author and for these words. */
export const privateAxiomsArgs = (axioms: readonly RunAxiom[], at: { readonly author: string; readonly says?: JsonValue }): readonly string[] =>
  privateStateArgs(principalOf(at.author), canonicalJson(at.says ?? null), canonicalJson(axioms))

/**
 * What the hidden program says in public of its run, from the fields that the proof of `run-axioms` opens, once the axioms hold of just the run that `journal` is of. Whoever asks
 * has verified that one proof. Throws if it is about other axioms or another run.
 */
export function readRunAxioms(opened: { readonly args?: Uint8Array; readonly module?: Uint8Array; readonly outcome?: Uint8Array; readonly stdout?: Uint8Array }, wants: { readonly axioms: readonly RunAxiom[]; readonly journal: string }): JsonValue {
  const { args, module, outcome, stdout } = opened
  if (args === undefined || module === undefined || outcome === undefined || stdout === undefined) throw new Error('RUN_AXIOMS_HIDDEN')
  if (decodeUtf8(module) !== JSON.stringify(RUN_AXIOMS_REF)) throw new Error('RUN_AXIOMS_PROGRAM')
  if (decodeUtf8(args) !== JSON.stringify(runAxiomsArgs(wants.axioms))) throw new Error('RUN_AXIOMS_OTHERS')
  if (decodeUtf8(outcome) !== '{"exitCode":0,"outcome":"exit"}') throw new Error('RUN_AXIOMS_REFUSED')
  const said = JSON.parse(decodeUtf8(stdout)) as { readonly format: string; readonly run: string; readonly says: JsonValue }
  if (said.format !== 'chronolog-run-axioms/v1' || said.run !== sha256(utf8(wants.journal))) throw new Error('RUN_AXIOMS_RUN')
  return said.says
}

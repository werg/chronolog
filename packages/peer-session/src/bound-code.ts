/**
 * What somebody says of the program that a log runs without showing it (docs/HIDDEN_CODE.md): the question for `bound-code`, which its owner keeps, and the answer,
 * which a sealed process proof opens. The program that answers is public, and everybody has the same.
 */
import { hexToBytes } from '@chronolog/canonical'
import { encodeKernelCbor, shownPart } from '@chronolog/kernel'
import type { OpenFields } from '../../materializer/src/wasi-process-proof.js'
import { saidBy } from './said-by.js'
import { BOUND_CODE_REF, BOUND_CODE_SIGNATURES_REF } from './sealed-programs.generated.js'
import { SHOWN_BINDING_FORMAT, type ShownBinding } from './shown-binding.js'

const ASK = 'chronolog/bound-code-ask/v1', ANSWER = 'chronolog-bound-code/v1'

/** What can be said of a program. The answer has each as it was claimed, so whoever reads it sees how much that is. */
export type CodeClaim =
  /** The sandbox gives it nothing besides its state but these. */
  | readonly ['builtins-within' | 'imports-within', readonly string[]]
  | readonly ['interpreter', string]
  /** Of the module's own bytes: the functions of its host that it can call at all (`module.name`), and the most memory it can have. */
  | readonly ['wasm-imports-within', readonly string[]]
  | readonly ['wasm-memory-pages', number]

export interface BoundCodeAsk {
  readonly binding: ShownBinding
  /** The logs of which it is one, in hex: which one stays hidden. Null: the answer has the root, and whoever reads it needs the word of its signers beside it. */
  readonly among: readonly string[] | null
  /** Whether the answer names the topic. */
  readonly topic: boolean
  readonly unchangedSinceMs?: number
  /** For each hidden run of the bound program: the key that opens `program` there (`runKey`). The answer has the leaves, and none of the keys. */
  readonly runs?: readonly Uint8Array[]
  readonly claims?: readonly CodeClaim[]
  /** The module's bytes, for what is claimed of them. */
  readonly module?: Uint8Array
}

export interface BoundCode {
  readonly format: typeof ANSWER
  readonly under: { readonly root: string } | { readonly logs: readonly string[]; readonly throughMs: number }
  readonly topic: string | null
  readonly unchangedSinceMs: number | null
  readonly sealed: boolean
  /** The leaves of `program` of hidden runs by the bound module, in hex. */
  readonly programs: readonly string[]
  readonly claims: readonly CodeClaim[]
}

/** The input of `bound-code`. It has all that is to be hidden. */
export function boundCodeAsk({ binding, among, topic, unchangedSinceMs, runs = [], claims = [], module }: BoundCodeAsk): Uint8Array {
  const [row, ...more] = binding.format === SHOWN_BINDING_FORMAT ? binding.shown.rows : []
  if (row === undefined || more.length > 0) throw new Error('BOUND_CODE_FORM')
  // The root alone is nobody's word: the log would be named by it
  const part = shownPart(0, among === null ? { ...row, of: null, word: null } : row)
  return encodeKernelCbor([
    ASK, [part, among === null ? [] : binding.shown.keys], binding.program, among === null ? null : among.map(hexToBytes), binding.topic, topic,
    unchangedSinceMs ?? null, runs, claims, module ?? null,
  ])
}

/** What `bound-code` said in a hidden run, from the fields that its proof opens (`verifyWasiProcessProof`). Throws if another program said it, or if it refused. */
export function readBoundCode(open: OpenFields): BoundCode {
  const said = saidBy(open, { program: [BOUND_CODE_REF, BOUND_CODE_SIGNATURES_REF] }, why => { throw new Error(`BOUND_CODE_${why}`) }) as unknown as BoundCode
  if (said.format !== ANSWER) throw new Error('BOUND_CODE_ANSWER')
  return said
}

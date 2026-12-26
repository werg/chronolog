/**
 * What somebody says of the program that a log runs without showing it (docs/HIDDEN_CODE.md): the question for `bound-code`, which its owner keeps, and the answer,
 * which a sealed process proof opens. The program that answers is public, and everybody has the same.
 */
import { decodeUtf8, hexToBytes } from '@chronolog/canonical'
import { encodeKernelCbor, shownPart } from '@chronolog/kernel'
import { BOUND_CODE_REF, BOUND_CODE_SIGNATURES_REF } from './bound-code-programs.generated.js'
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
  /** For each sealed run of the bound program: the key that opens `module` there. The answer has the commitments, and none of the keys. */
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
  /** Commitments to the bound module, as sealed journals have them in `sealed.module`. */
  readonly modules: readonly string[]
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

/** What `bound-code` said in a sealed run, from the fields that its proof opens (`verifyWasiProcessSealedProof`). Throws if another program said it, or if it refused. */
export function readBoundCode(opened: { readonly module?: Uint8Array; readonly outcome?: Uint8Array; readonly stdout?: Uint8Array }): BoundCode {
  const { module, outcome, stdout } = opened
  if (module === undefined || outcome === undefined || stdout === undefined) throw new Error('BOUND_CODE_HIDDEN')
  const program = JSON.parse(decodeUtf8(module)) as unknown
  if (program !== BOUND_CODE_REF && program !== BOUND_CODE_SIGNATURES_REF) throw new Error('BOUND_CODE_PROGRAM')
  const ended = JSON.parse(decodeUtf8(outcome)) as { readonly outcome: string; readonly exitCode: number | null }
  if (ended.outcome !== 'exit' || ended.exitCode !== 0) throw new Error('BOUND_CODE_REFUSED')
  const said = JSON.parse(decodeUtf8(stdout)) as BoundCode
  if (said.format !== ANSWER) throw new Error('BOUND_CODE_ANSWER')
  return said
}

/**
 * That a hidden program was proved to keep a law, whatever it is asked (docs/HIDDEN_CODE.md). The law is public: a checker of proofs, what it is asked, and the shell around
 * every program. Its checker reads the program and the proof in a sealed run of its own. `kept-code` is public too: it checks the proof of that run in another sealed run, and says
 * by which commitment others know the program that passed. That is the one proof that anybody else needs.
 */
import { bytesToHex, concatBytes, hexToBytes } from '@chronolog/canonical'
import { canonicalJson } from '@chronolog/protocol'
import type { OpenFields } from '../../materializer/src/wasi-process-proof.js'
import { number, type PrivateCodeValues, privateCodeBytes, type RunToRead, runToRead, value } from './run-axioms.js'
import { saidBy } from './said-by.js'
import { KEPT_CODE_REF } from './sealed-programs.generated.js'

export interface KeptLaw {
  /** The checker with the law's library in its memory, as a program that takes the proof as its input: it ends with 0 if it holds. */
  readonly checker: string
  /** What is to be proved: a core term with one gap `{file}` for the program's bytes. */
  readonly statement: string
  /** What stands around every program, or null (`link` of `@chronolog/proof-checker`). A program that a log runs needs one that is a WASI command. */
  readonly shell: string | null
  /** The image of the checker's translation, if its runs are proved with that and not with the reference image. Whoever takes the law has to know that it is one. */
  readonly image?: string
}

/** What `kept-code` has to see of the checker's run. Its proof shows none of it. */
export const KEPT_CODE_READS = ['program', 'args', 'environment', 'grants', 'outcome', 'reads', 'given'] as const

/** The bytes as a `Wasm.File.File`, 256 of them in each number. */
export function fileTerm(bytes: Uint8Array): string {
  const pieces: string[] = []
  for (let at = 0; at < bytes.length; at += 256) {
    const piece = bytes.slice(at, at + 256)
    pieces.push(`"std.List.Defs.◌∷◌" (record {0 = \\nat ${piece.length}; 1 = \\nat ${BigInt(`0x${bytesToHex(piece.reverse())}`)}}) `)
  }
  return `${pieces.join('(')}"std.List.Defs.[]"${')'.repeat(Math.max(pieces.length - 1, 0))}`
}
/** The arguments of the checker's run. The proof is its input. Nothing else may be given to it: no variables, no files, no other proofs. */
export const lawCheckerArgs = (law: KeptLaw, program: Uint8Array): readonly string[] =>
  ['antt-core', '--proves', law.statement.replace('{file}', () => fileTerm(program)), 'submission.a']

const lawText = ({ checker, statement, shell, image }: KeptLaw): string => canonicalJson({ checker, statement, shell, ...(image === undefined ? {} : { image }) })
export const keptCodeArgs = (law: KeptLaw): readonly string[] => ['kept-code', lawText(law)]

/** The input of `kept-code`. All of it is to be hidden. */
export const keptCodeInput = (of: {
  /** The checker's run, with `KEPT_CODE_READS`. */
  readonly run: RunToRead
  /** The program as it was proved, without the shell. */
  readonly program: Uint8Array
  readonly shell?: Uint8Array
  /** Runs of the whole module: the key of `program` of each (`runKey`). */
  readonly programKeys?: readonly Uint8Array[]
  /** Hidden programs of topics: what `privateCode` was given. */
  readonly codes?: readonly { readonly codeKey: string; readonly values: PrivateCodeValues }[]
}): Uint8Array => concatBytes(
  runToRead(of.run), value(of.program), ...(of.shell === undefined ? [] : [value(of.shell)]),
  number(of.programKeys?.length ?? 0), ...(of.programKeys ?? []),
  number(of.codes?.length ?? 0), ...(of.codes ?? []).flatMap(c => [hexToBytes(c.codeKey), privateCodeBytes(c.values)]),
)

/**
 * Whether the hidden program `of` was proved to keep `law`. `of`: the leaf of `program` of a run by it, in hex, or `config.code` of a topic.
 * `open`: what the proof of `kept-code` opens. Whoever asks has verified it. Throws if it is about another law or program.
 */
export function readKeptCode(open: OpenFields, wants: { readonly law: KeptLaw; readonly of: string }): void {
  const said = saidBy(open, { program: [KEPT_CODE_REF], args: keptCodeArgs(wants.law) }, why => { throw new Error(`KEPT_CODE_${why === 'ASKED' ? 'LAW' : why}`) }) as { readonly format: string; readonly programs: readonly string[]; readonly codes: readonly string[] }
  if (said.format !== 'chronolog-kept-code/v1') throw new Error('KEPT_CODE_PROGRAM')
  if (![...said.programs, ...said.codes].includes(wants.of)) throw new Error('KEPT_CODE_OTHER')
}
